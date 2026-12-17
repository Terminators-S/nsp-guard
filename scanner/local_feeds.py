"""
NSP Guard — Local Offline Threat Feed Index (Zero-Rate-Limit, <1ms Lookups)
Reads a periodically synced SQLite database at /var/lib/nspguard/threat_feeds.db
(mounted read-only into Bubblewrap) containing active phishing domains/URLs and
confirmed malware SHA-256 hashes from free open threat feeds.
"""

import hashlib
import os
import sqlite3
from urllib.parse import urlparse
from typing import Dict, Any, Optional

DEFAULT_FEED_DB = os.getenv("NSP_THREAT_FEEDS_DB", "/var/lib/siscan-feeds/threat_feeds.db")

# Shared hosting / multi-tenant / second-level public suffixes where parent-domain matching
# MUST NOT be applied (a single malicious subdomain must never poison the entire platform).
_NON_INHERITED_PARENT_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "com.kh", "org.kh", "gov.kh", "edu.kh", "net.kh", "com.sg", "com.vn",
    "com.my", "co.th", "co.jp", "co.kr", "com.cn", "com.tw", "com.hk",
    "com.br", "com.mx", "co.in", "co.id", "com.ph", "com.tr", "co.za",
    "workers.dev", "pages.dev", "netlify.app", "vercel.app", "github.io",
    "gitlab.io", "web.app", "firebaseapp.com", "trycloudflare.com",
    "ngrok-free.app", "ngrok.io", "blogspot.com", "wordpress.com",
    "weebly.com", "wixsite.com", "herokuapp.com", "azurewebsites.net",
    "cloudfront.net", "amazonaws.com", "googleusercontent.com", "appspot.com",
    "duckdns.org", "ddns.net", "no-ip.org", "hopto.org", "zapto.org",
    "google.com", "facebook.com", "tiktok.com", "telegram.org", "t.me",
    "youtube.com", "github.com", "microsoft.com", "apple.com", "icloud.com",
}


def _domain_lookup_candidates(hostname: str) -> list[str]:
    """Returns exact hostname, bare host (www. stripped), and safe parent domains
    so subdomains of known phishing domains (e.g. login.aba.evil-phish.xyz) match
    even when the offline DB only lists evil-phish.xyz."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host or "." not in host:
        return []
    bare = host[4:] if host.startswith("www.") else host
    candidates: list[str] = []
    for h in (host, bare):
        if h and h not in candidates:
            candidates.append(h)

    parts = bare.split(".")
    # Walk parent suffixes down to 2-label root (e.g. a.b.evil.xyz -> b.evil.xyz -> evil.xyz)
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if parent in _NON_INHERITED_PARENT_SUFFIXES:
            break
        if parent not in candidates:
            candidates.append(parent)
    return candidates


def _open_readonly(db_path: str = DEFAULT_FEED_DB) -> Optional[sqlite3.Connection]:
    if not db_path or not os.path.exists(db_path):
        return None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
        return conn
    except Exception:
        return None


def lookup_local_hash(sha256: str, db_path: str = DEFAULT_FEED_DB) -> Optional[Dict[str, Any]]:
    """Checks offline synced malware SHA-256 hash table in < 1 ms."""
    if not sha256 or len(sha256) != 64:
        return None
    conn = _open_readonly(db_path)
    if conn is None:
        return None
    try:
        row = conn.execute(
            "SELECT source, signature FROM malware_hashes WHERE sha256=? LIMIT 1",
            (sha256.lower(),),
        ).fetchone()
        if row:
            return {
                "found": True,
                "source": row[0] or "OfflineFeed",
                "signature": row[1] or "Confirmed Malware Hash",
            }
    except Exception:
        pass
    finally:
        conn.close()
    return None


def lookup_local_url(url: str, db_path: str = DEFAULT_FEED_DB) -> Optional[Dict[str, Any]]:
    """Checks offline synced phishing/malware URL & domain tables in < 1 ms."""
    if not url:
        return None
    clean = url.strip().rstrip("\u2060\u200b\u200c\u200d\ufeff")
    parsed = urlparse(clean)
    hostname = (parsed.netloc or "").rsplit("@", 1)[-1].split(":")[0].lower()
    if hostname.startswith("www."):
        bare_host = hostname[4:]
    else:
        bare_host = hostname

    conn = _open_readonly(db_path)
    if conn is None:
        return None
    try:
        url_sha = hashlib.sha256(clean.encode("utf-8", errors="ignore")).hexdigest()
        row = conn.execute(
            "SELECT source, threat FROM malicious_urls WHERE url_sha256=? LIMIT 1",
            (url_sha,),
        ).fetchone()
        if row:
            return {
                "found": True,
                "source": row[0] or "OfflineFeed",
                "threat": row[1] or "Phishing / Malware URL",
                "match_type": "exact_url",
            }

        # Check exact hostname, bare hostname (strip www.), and safe parent domains
        candidates = _domain_lookup_candidates(hostname)
        for cand in candidates:
            drow = conn.execute(
                "SELECT source, threat FROM malicious_domains WHERE domain=? LIMIT 1",
                (cand,),
            ).fetchone()
            if drow:
                return {
                    "found": True,
                    "source": drow[0] or "OfflineFeed",
                    "threat": drow[1] or "Active Phishing / Malware Domain",
                    "match_type": "domain" if cand in (hostname, bare_host) else "parent_domain",
                    "matched_domain": cand,
                }
    except Exception:
        pass
    finally:
        conn.close()
    return None


def get_feeds_stats(db_path: str = DEFAULT_FEED_DB) -> Dict[str, Any]:
    """Returns summary counts and sync timestamp for health reporting."""
    conn = _open_readonly(db_path)
    if conn is None:
        return {"ready": False, "hashes": 0, "urls": 0, "domains": 0, "updated_at": None}
    try:
        h_cnt = conn.execute("SELECT COUNT(*) FROM malware_hashes").fetchone()[0]
        u_cnt = conn.execute("SELECT COUNT(*) FROM malicious_urls").fetchone()[0]
        d_cnt = conn.execute("SELECT COUNT(*) FROM malicious_domains").fetchone()[0]
        meta = conn.execute("SELECT value FROM feed_meta WHERE key='updated_at'").fetchone()
        return {
            "ready": (h_cnt + u_cnt + d_cnt) > 0,
            "hashes": h_cnt,
            "urls": u_cnt,
            "domains": d_cnt,
            "updated_at": meta[0] if meta else None,
        }
    except Exception:
        return {"ready": False, "hashes": 0, "urls": 0, "domains": 0, "updated_at": None}
    finally:
        conn.close()
