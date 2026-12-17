#!/usr/bin/env python3
"""
NSP Guard — Offline Threat Feed & YARA-Forge Synchronizer
1. Downloads free phishing & malware intelligence feeds into an atomic, indexed
   read-only SQLite DB at /var/lib/siscan-feeds/threat_feeds.db (< 1 ms lookups):
   - OpenPhish active phishing URLs
   - Phishing.Database active phishing URLs & domains
   - abuse.ch MalwareBazaar recent SHA-256 malware hashes (when MALWAREBAZAAR_API_KEY is set)
   - abuse.ch ThreatFox 24h IOCs (SHA-256 hashes, domains, URLs)
   - DigitalSide Threat-Intel confirmed malware SHA-256 hashes (free, no key)
2. Automatically refreshes YARA-Forge Core ruleset weekly (> 7 days old or --update-yara),
   verifying clean compilation before replacing rules and rebuilding malware_rules.yarc.
"""

import argparse
import datetime
import hashlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile

TARGET_DB = os.getenv("NSP_THREAT_FEEDS_DB", "/var/lib/siscan-feeds/threat_feeds.db")
RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
YARA_FORGE_PATH = os.path.join(RULES_DIR, "yara_forge_core.yar")
YARA_CUSTOM_PATH = os.path.join(RULES_DIR, "malware_rules.yar")
YARA_CACHE_PATH = os.path.join(RULES_DIR, "malware_rules.yarc")
YARA_MAX_AGE_DAYS = 7

URL_FEEDS = [
    ("OpenPhish", "Phishing Site", "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"),
    ("PhishingDB", "Active Phishing Link", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"),
]

DOMAIN_FEEDS = [
    ("PhishingDB", "Active Phishing Domain", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"),
]

PUBLIC_HASH_FEEDS: list[tuple[str, str, str]] = []

# Never allow major benign platforms into the domain blocklist even if a noisy feed lists them
_PROTECTED_ROOTS = {
    "google.com", "youtube.com", "youtu.be", "facebook.com", "fb.com",
    "instagram.com", "tiktok.com", "vt.tiktok.com", "telegram.org", "t.me",
    "telegram.me", "github.com", "microsoft.com", "apple.com", "icloud.com",
    "wikipedia.org", "cloudflare.com", "amazonaws.com", "googleapis.com",
    "aba.com.kh", "ababank.com", "acledabank.com.kh", "wingbank.com.kh",
    "paypal.com", "binance.com", "discord.com", "discord.gg",
}


def _fetch_text(url: str, timeout: int = 25, headers: dict | None = None) -> str:
    hdrs = {"User-Agent": "nspguard-feed-sync/1.1"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def _load_existing_hashes(target_db: str) -> dict[str, tuple[str, str]]:
    """Preserves previously accumulated MalwareBazaar/ThreatFox hashes across syncs (rolling memory)."""
    existing: dict[str, tuple[str, str]] = {}
    if not os.path.exists(target_db):
        return existing
    try:
        conn = sqlite3.connect(f"file:{target_db}?mode=ro", uri=True, timeout=2.0)
        for sha, src, sig in conn.execute("SELECT sha256, source, signature FROM malware_hashes LIMIT 250000"):
            existing[sha] = (src, sig)
        conn.close()
    except Exception:
        pass
    return existing


def _fetch_abusech_iocs(api_key: str) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """Fetches recent MalwareBazaar hashes and 24h ThreatFox IOCs using configured Auth-Key."""
    hashes: list[tuple[str, str, str]] = []
    urls: list[tuple[str, str, str]] = []
    domains: list[tuple[str, str, str]] = []
    if not api_key:
        return hashes, urls, domains

    # 1. MalwareBazaar recent 100 samples
    try:
        req = urllib.request.Request(
            "https://mb-api.abuse.ch/api/v1/",
            data=urllib.parse.urlencode({"query": "get_recent", "selector": "100"}).encode("utf-8"),
            headers={"Auth-Key": api_key, "User-Agent": "nspguard-feed-sync/1.1"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        if data.get("query_status") == "ok":
            for item in (data.get("data") or []):
                sha = str(item.get("sha256_hash") or "").strip().lower()
                sig = str(item.get("signature") or item.get("file_type") or "MalwareBazaar Sample").strip()
                if len(sha) == 64:
                    hashes.append((sha, "MalwareBazaar", sig[:80]))
            print(f"[FeedSync] MalwareBazaar recent hashes: {len(hashes)}")
    except Exception as e:
        print(f"[FeedSync] MalwareBazaar recent warning: {type(e).__name__}: {e}")

    # 2. ThreatFox 7-day IOCs (confirmed malware SHA-256 hashes, C2 URLs & domains)
    try:
        req = urllib.request.Request(
            "https://threatfox-api.abuse.ch/api/v1/",
            data=json.dumps({"query": "get_iocs", "days": 7}).encode("utf-8"),
            headers={"Auth-Key": api_key, "Content-Type": "application/json", "User-Agent": "nspguard-feed-sync/1.1"},
        )
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        if data.get("query_status") == "ok":
            tf_h = tf_u = tf_d = 0
            for item in (data.get("data") or []):
                itype = str(item.get("ioc_type") or "").lower()
                val = str(item.get("ioc") or "").strip()
                sig = str(item.get("malware_printable") or item.get("threat_type") or "ThreatFox IOC").strip()[:80]
                if itype == "sha256_hash" and len(val) == 64:
                    hashes.append((val.lower(), "ThreatFox", sig))
                    tf_h += 1
                elif itype == "url" and val.startswith(("http://", "https://")):
                    urls.append((hashlib.sha256(val.encode("utf-8", errors="ignore")).hexdigest(), "ThreatFox", sig))
                    tf_u += 1
                elif itype == "domain":
                    dom = val.lower()
                    if dom.startswith("www."):
                        dom = dom[4:]
                    if dom and "." in dom and dom not in _PROTECTED_ROOTS and not any(dom.endswith(f".{p}") for p in _PROTECTED_ROOTS):
                        domains.append((dom, "ThreatFox", sig))
                        tf_d += 1
            print(f"[FeedSync] ThreatFox 7d IOCs: hashes={tf_h}, urls={tf_u}, domains={tf_d}")
    except Exception as e:
        print(f"[FeedSync] ThreatFox 7d warning: {type(e).__name__}: {e}")

    # 3. URLhaus recent 1,000 confirmed malware payloads (SHA-256)
    try:
        req = urllib.request.Request(
            "https://urlhaus-api.abuse.ch/v1/payloads/recent/limit/1000/",
            headers={"Auth-Key": api_key, "User-Agent": "nspguard-feed-sync/1.1"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        if data.get("query_status") == "ok":
            uh_h = 0
            for item in (data.get("payloads") or []):
                sha = str(item.get("sha256_hash") or "").strip().lower()
                sig = str(item.get("signature") or item.get("file_type") or "URLhaus Malware Payload").strip()[:80]
                if len(sha) == 64:
                    hashes.append((sha, "URLhaus", sig))
                    uh_h += 1
            print(f"[FeedSync] URLhaus recent payload hashes: {uh_h}")
    except Exception as e:
        print(f"[FeedSync] URLhaus payloads warning: {type(e).__name__}: {e}")

    # 4. URLhaus recent 1,000 active malware distribution URLs
    try:
        req = urllib.request.Request(
            "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/",
            headers={"Auth-Key": api_key, "User-Agent": "nspguard-feed-sync/1.1"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        if data.get("query_status") == "ok":
            uh_u = 0
            for item in (data.get("urls") or []):
                u = str(item.get("url") or "").strip()
                sig = str(item.get("threat") or "Malware Distribution URL").strip()[:80]
                if u.startswith(("http://", "https://")):
                    urls.append((hashlib.sha256(u.encode("utf-8", errors="ignore")).hexdigest(), "URLhaus", sig))
                    uh_u += 1
            print(f"[FeedSync] URLhaus recent URLs: {uh_u}")
    except Exception as e:
        print(f"[FeedSync] URLhaus URLs warning: {type(e).__name__}: {e}")

    return hashes, urls, domains


def update_yara_forge(force: bool = False) -> dict:
    """Downloads latest YARA-Forge Core release weekly, test-compiles, and updates .yarc atomically."""
    if not force and os.path.exists(YARA_FORGE_PATH):
        age_days = (time.time() - os.path.getmtime(YARA_FORGE_PATH)) / 86400.0
        if age_days < YARA_MAX_AGE_DAYS:
            return {"updated": False, "reason": f"fresh ({age_days:.1f}d old)"}

    try:
        import yara
        rel_json = json.loads(_fetch_text("https://api.github.com/repos/YARAHQ/yara-forge/releases/latest", timeout=15))
        tag = rel_json.get("tag_name") or "latest"
        dl_url = None
        for asset in (rel_json.get("assets") or []):
            name = str(asset.get("name") or "").lower()
            if "core" in name and name.endswith(".zip"):
                dl_url = asset.get("browser_download_url")
                break
        if not dl_url:
            return {"updated": False, "error": "No core zip asset found"}

        req = urllib.request.Request(dl_url, headers={"User-Agent": "nspguard-feed-sync/1.1"})
        with urllib.request.urlopen(req, timeout=45) as resp:
            zip_bytes = resp.read()

        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            yar_member = next((n for n in zf.namelist() if n.endswith(".yar")), None)
            if not yar_member:
                return {"updated": False, "error": "No .yar file inside release zip"}
            yar_bytes = zf.read(yar_member)

        tmp_yar = f"{YARA_FORGE_PATH}.tmp"
        tmp_yarc = f"{YARA_CACHE_PATH}.tmp"
        with open(tmp_yar, "wb") as f:
            f.write(yar_bytes)

        # Verify full compilation BEFORE replacing production rules!
        filepaths = {"custom": YARA_CUSTOM_PATH, "yara_forge": tmp_yar}
        compiled = yara.compile(filepaths=filepaths)
        compiled.save(tmp_yarc)
        os.chmod(tmp_yar, 0o644)
        os.chmod(tmp_yarc, 0o644)
        os.replace(tmp_yar, YARA_FORGE_PATH)
        os.replace(tmp_yarc, YARA_CACHE_PATH)
        print(f"[YARA-Forge] Updated to release {tag} and rebuilt .yarc cache")
        return {"updated": True, "tag": tag}
    except Exception as e:
        for p in (f"{YARA_FORGE_PATH}.tmp", f"{YARA_CACHE_PATH}.tmp"):
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass
        print(f"[YARA-Forge] Update skipped/error: {type(e).__name__}: {e}")
        return {"updated": False, "error": str(e)}


def sync_all(target_db: str = TARGET_DB, force_yara: bool = False) -> dict:
    os.makedirs(os.path.dirname(target_db), exist_ok=True)
    existing_hashes = _load_existing_hashes(target_db)

    fd, tmp_db = tempfile.mkstemp(prefix="threat_feeds_", suffix=".db", dir=os.path.dirname(target_db))
    os.close(fd)

    conn = sqlite3.connect(tmp_db)
    try:
        conn.execute("PRAGMA journal_mode=OFF")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute("CREATE TABLE malware_hashes (sha256 TEXT PRIMARY KEY, source TEXT NOT NULL, signature TEXT NOT NULL)")
        conn.execute("CREATE TABLE malicious_urls (url_sha256 TEXT PRIMARY KEY, source TEXT NOT NULL, threat TEXT NOT NULL)")
        conn.execute("CREATE TABLE malicious_domains (domain TEXT PRIMARY KEY, source TEXT NOT NULL, threat TEXT NOT NULL)")
        conn.execute("CREATE TABLE feed_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")

        hash_map = dict(existing_hashes)
        url_rows = []
        domain_rows = []
        seen_urls = set()
        seen_domains = set()

        # 1. Public free malware SHA-256 feeds
        for source, sig, feed_url in PUBLIC_HASH_FEEDS:
            try:
                added = 0
                for raw in _fetch_text(feed_url, timeout=20).splitlines():
                    h = raw.strip().lower()
                    if len(h) == 64 and all(c in "0123456789abcdef" for c in h):
                        if h not in hash_map:
                            hash_map[h] = (source, sig)
                            added += 1
                print(f"[FeedSync] {source} SHA-256 hashes added: {added}")
            except Exception as e:
                print(f"[FeedSync] Warning fetching {source}: {type(e).__name__}: {e}")

        # 2. abuse.ch MalwareBazaar + ThreatFox (if MALWAREBAZAAR_API_KEY is configured)
        mb_key = os.getenv("MALWAREBAZAAR_API_KEY", "").strip()
        if mb_key:
            ab_hashes, ab_urls, ab_domains = _fetch_abusech_iocs(mb_key)
            for sha, src, sig in ab_hashes:
                hash_map[sha] = (src, sig)
            for uh, src, threat in ab_urls:
                if uh not in seen_urls:
                    seen_urls.add(uh)
                    url_rows.append((uh, src, threat))
            for dom, src, threat in ab_domains:
                if dom not in seen_domains:
                    seen_domains.add(dom)
                    domain_rows.append((dom, src, threat))

        # 3. OpenPhish + Phishing.Database URLs
        for source, threat, feed_url in URL_FEEDS:
            try:
                lines = _fetch_text(feed_url).splitlines()
                added = 0
                for raw in lines:
                    u = raw.strip()
                    if not u or u.startswith("#") or not u.startswith(("http://", "https://")):
                        continue
                    uh = hashlib.sha256(u.encode("utf-8", errors="ignore")).hexdigest()
                    if uh not in seen_urls:
                        seen_urls.add(uh)
                        url_rows.append((uh, source, threat))
                        added += 1
                print(f"[FeedSync] {source} URLs: {added}")
            except Exception as e:
                print(f"[FeedSync] Warning fetching {source}: {type(e).__name__}: {e}")

        # 4. Phishing.Database Active Domains
        for source, threat, feed_url in DOMAIN_FEEDS:
            try:
                lines = _fetch_text(feed_url).splitlines()
                added = 0
                for raw in lines:
                    d = raw.strip().lower()
                    if not d or d.startswith("#") or "." not in d or " " in d or "/" in d:
                        continue
                    if d.startswith("www."):
                        d = d[4:]
                    if d in _PROTECTED_ROOTS or any(d.endswith(f".{p}") for p in _PROTECTED_ROOTS):
                        continue
                    if d not in seen_domains:
                        seen_domains.add(d)
                        domain_rows.append((d, source, threat))
                        added += 1
                print(f"[FeedSync] {source} Domains: {added}")
            except Exception as e:
                print(f"[FeedSync] Warning fetching {source}: {type(e).__name__}: {e}")

        hash_rows = [(sha, src, sig) for sha, (src, sig) in hash_map.items()]
        if hash_rows:
            conn.executemany("INSERT OR IGNORE INTO malware_hashes VALUES (?,?,?)", hash_rows)
        if url_rows:
            conn.executemany("INSERT OR IGNORE INTO malicious_urls VALUES (?,?,?)", url_rows)
        if domain_rows:
            conn.executemany("INSERT OR IGNORE INTO malicious_domains VALUES (?,?,?)", domain_rows)

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn.execute("INSERT OR REPLACE INTO feed_meta VALUES ('updated_at', ?)", (now_iso,))
        conn.commit()
        conn.close()

        if not url_rows and not domain_rows and not hash_rows and os.path.exists(target_db):
            os.unlink(tmp_db)
            return {"ok": False, "error": "No feed data downloaded; kept existing DB"}

        os.chmod(tmp_db, 0o644)
        os.replace(tmp_db, target_db)

        yara_res = update_yara_forge(force=force_yara)
        return {
            "ok": True,
            "hashes": len(hash_rows),
            "urls": len(url_rows),
            "domains": len(domain_rows),
            "yara_forge": yara_res,
            "updated_at": now_iso,
        }
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        if os.path.exists(tmp_db):
            try:
                os.unlink(tmp_db)
            except OSError:
                pass
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--update-yara", action="store_true")
    args = parser.parse_args()
    res = sync_all(force_yara=args.update_yara)
    print("[FeedSync] Done:", res)
