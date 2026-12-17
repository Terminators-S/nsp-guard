"""
NSP Guard — High-Speed URL & Phishing Scanner
Local-first cascade:
1. Offline synced OpenPhish + Phishing.Database SQLite index (< 0.5 ms, 0 rate limits)
2. Offline anti-phishing, homoglyph, obfuscated IP, and Cambodian bank brand heuristics
3. Trusted official root fast-path in group mode (eliminates VT quota waste on TikTok/FB/YT shares)
4. Multi-provider cloud intel (VirusTotal + Google Safe Browsing v4 + URLhaus/ThreatFox + AlienVault OTX)
"""

import os
import re
import base64
import ipaddress
import socket
import aiohttp
import asyncio
from urllib.parse import urlparse, urljoin
from typing import Dict, Any, Optional
from .local_feeds import lookup_local_url

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
MB_API_KEY = os.getenv("MALWAREBAZAAR_API_KEY", "").strip()
GSB_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
OTX_API_KEY = os.getenv("OTX_API_KEY", "").strip()

_BLIND_SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "v.gd", "rebrand.ly",
    "rb.gy", "shorturl.at", "t.co", "ow.ly", "tiny.cc", "bl.ink",
    "goo.gl", "lnkd.in", "buff.ly", "s.id", "short.io", "clck.ru",
    "shrtco.de", "adf.ly", "bc.vc", "ouo.io",
}

_OFFICIAL_BRAND_DOMAINS = {
    "telegram.org", "t.me", "telegram.me", "binance.com", "metamask.io",
    "aba.com.kh", "ababank.com", "payway.com.kh", "acledabank.com.kh",
    "wingbank.com.kh", "canadiabank.com.kh", "sathapana.com.kh",
    "princebank.com.kh", "nbc.gov.kh", "trc.gov.kh",
    "paypal.com", "apple.com", "icloud.com", "google.com", "microsoft.com",
    "facebook.com", "fb.com", "instagram.com", "tiktok.com", "youtube.com",
    "youtu.be", "wikipedia.org", "steamcommunity.com",
    "discord.com", "discord.gg", "github.com",
}

# Verified major social/content roots that should not burn VT quota on every group share
# (only when offline feeds are clean and heuristic score is 0 — direct executable/phish paths still escalate).
_GROUP_FAST_TRUSTED_ROOTS = {
    "tiktok.com", "facebook.com", "fb.com", "instagram.com", "youtube.com",
    "youtu.be", "wikipedia.org", "icloud.com", "apple.com", "google.com",
    "aba.com.kh", "ababank.com", "acledabank.com.kh", "wingbank.com.kh",
}

_CLOUD_PHISHING_HOSTS = (
    ".workers.dev", ".pages.dev", ".netlify.app", ".vercel.app",
    ".github.io", ".web.app", ".firebaseapp.com", ".trycloudflare.com",
    ".ngrok-free.app", ".ngrok.io", ".blogspot.com", ".weebly.com",
)


def _has_mixed_script_homoglyph(hostname: str) -> bool:
    """Detects Cyrillic or Greek lookalike characters mixed into a Latin domain name."""
    has_latin = bool(re.search(r"[a-zA-Z]", hostname))
    has_cyrillic_or_greek = bool(re.search(r"[\u0400-\u04ff\u0370-\u03ff]", hostname))
    return has_latin and has_cyrillic_or_greek


def _is_trusted_group_root(url: str) -> bool:
    try:
        parsed = urlparse(url)
        raw_netloc = parsed.netloc or ""
        if "@" in raw_netloc:
            return False
        hostname = raw_netloc.split(":")[0].lower()
        return any(hostname == d or hostname.endswith(f".{d}") for d in _GROUP_FAST_TRUSTED_ROOTS)
    except Exception:
        return False


def analyze_url_heuristics(url: str) -> Dict[str, Any]:
    findings = []
    suspicious_score = 0
    try:
        parsed = urlparse(url)
        raw_netloc = parsed.netloc or ""
        hostname = raw_netloc.rsplit("@", 1)[-1].split(":")[0].lower()
        path = (parsed.path or "").lower()
        query = (parsed.query or "").lower()
        full_lower = f"{hostname}{path}?{query}"

        is_official = any(hostname == d or hostname.endswith(f".{d}") for d in _OFFICIAL_BRAND_DOMAINS)

        # 1. Direct IPv4 / obfuscated integer/hex/octal IP in Hostname (common C2 / dropper)
        if (
            re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname)
            or re.match(r"^0x[0-9a-f]{6,16}$", hostname)
            or re.match(r"^\d{8,10}$", hostname)
            or (hostname.startswith("[") and hostname.endswith("]"))
        ):
            findings.append("Direct or obfuscated IP address used in hostname (common C2 / malware dropper indicator)")
            suspicious_score += 45

        # 2. Misleading Credentials syntax (RFC 3986 userinfo trick, e.g. https://google.com@evil.com/)
        if "@" in raw_netloc:
            findings.append("URL obfuscation: embedded '@' credentials syntax masking true destination host")
            suspicious_score += 60

        # 3. Punycode / Unicode Homograph domain attack
        if "xn--" in hostname or _has_mixed_script_homoglyph(hostname):
            findings.append("Internationalized/homoglyph domain name detected; possible lookalike spoofing attack")
            suspicious_score += 45

        # 4. Dangerous file payload directly linked in path
        dangerous_exts = ('.exe', '.scr', '.bat', '.cmd', '.vbs', '.ps1', '.hta', '.apk', '.iso', '.jar', '.msi', '.lnk', '.dmg')
        if any(path.endswith(ext) for ext in dangerous_exts):
            ext_found = next(ext for ext in dangerous_exts if path.endswith(ext))
            findings.append(f"Direct executable/script payload download link ({ext_found})")
            suspicious_score += 50

        # 5. Phishing keyword on high-risk generic/cheap TLD or abused free cloud host
        high_risk_tlds = (
            '.top', '.xyz', '.club', '.work', '.rest', '.tk', '.ml', '.ga', '.cf',
            '.gq', '.buzz', '.surf', '.icu', '.monster', '.click', '.sbs', '.cfd',
            '.shop', '.vip', '.cc', '.cyou', '.bond', '.loan',
        )
        sensitive_keywords = (
            'telegram', 'binance', 'metamask', 'wallet', 'crypto', 'login', 'secure',
            'bank', 'verify', 'update', 'support', 'gift', 'airdrop', 'aba',
            'acleda', 'wing', 'payway', 'bakong', 'canadia', 'sathapana', 'princebank',
        )

        has_risky_tld = any(hostname.endswith(tld) for tld in high_risk_tlds)
        has_cloud_host = any(hostname.endswith(ch) for ch in _CLOUD_PHISHING_HOSTS)
        matched_kw = [kw for kw in sensitive_keywords if kw in hostname or kw in path]
        if has_risky_tld and matched_kw:
            findings.append(f"High-risk TLD combined with sensitive brand targets ({', '.join(matched_kw[:4])})")
            suspicious_score += 55
        elif has_cloud_host and len(matched_kw) >= 2 and not is_official:
            findings.append(f"Free cloud/tunnel host mimicking sensitive brand/login ({', '.join(matched_kw[:3])})")
            suspicious_score += 55

        # 6. Typosquatting & Brand Impersonation on non-official domains
        if not is_official:
            typosquat_patterns = [
                (r"te[1l!i]egram|telegrarn|teleram|tg-?(?:login|verify|premium|gift|auth|web)", "Telegram brand impersonation / phishing domain"),
                (r"aba-?(?:bank|pay|kh|verify|reward|claim|mobile)|payway-?(?:kh|verify|claim)", "ABA Bank / PayWay phishing impersonation"),
                (r"acleda-?(?:bank|kh|verify|login|mobile)|wing-?(?:bank|money|claim|pay)|bakong-?(?:kh|pay|verify|claim)", "Cambodian banking / Bakong brand impersonation"),
                (r"(?:canadia|sathapana|prince)-?(?:bank|kh|verify|login)", "Cambodian banking brand impersonation"),
                (r"b[1l!i]nance|metamask-?(?:io|wallet|claim|sync)|trust-?wallet-?(?:sync|claim)", "Crypto exchange / wallet phishing impersonation"),
                (r"steamcommun[1l!i]ty|stearncommunity|d[1l!i]scord-?(?:gift|nitro|app)", "Steam / Discord credential & gift phishing"),
                (r"paypa[1l!i]-?(?:secure|login|verify)|m[1l!i]cros0ft|app1e-?(?:id|support)", "Global account credential phishing domain"),
            ]
            for pat, desc in typosquat_patterns:
                if re.search(pat, full_lower):
                    findings.append(desc)
                    suspicious_score += 65
                    break

            phish_paths = (
                "seed-phrase", "recovery-phrase", "wallet-connect", "claim-airdrop",
                "free-nitro", "verify-account", "confirm-otp", "telegram-auth",
                "unlock-account", "kyc-verify",
            )
            if any(pp in full_lower for pp in phish_paths):
                findings.append("Credential / seed-phrase harvesting path indicator")
                suspicious_score += 50

        # 7. Excessive subdomain nesting (domain spoofing)
        if hostname.count('.') >= 4:
            findings.append("Deeply nested subdomains (possible brand spoofing or DNS tunneling)")
            suspicious_score += 25

    except Exception:
        pass

    return {
        "score": suspicious_score,
        "findings": findings
    }


def _parse_vt_attr(attr: dict, target_url: str, domain_fallback: bool = False) -> Dict[str, Any]:
    stats = attr.get("last_analysis_stats", {})
    results = attr.get("last_analysis_results", {})
    flagged = []
    for engine, r in results.items():
        cat = r.get("category")
        if cat in ("malicious", "suspicious"):
            flagged.append({
                "engine": engine,
                "category": cat,
                "result": r.get("result") or "Malicious Flag"
            })
    total = sum(stats.values()) or 90
    return {
        "found": True,
        "domain_fallback": domain_fallback,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "total": total,
        "flagged_vendors": flagged[:15],
        "categories": list((attr.get("categories") or {}).values()),
        "final_url": attr.get("last_final_url") or target_url,
        "title": attr.get("title", "")
    }


async def query_virustotal_url(target_url: str) -> Optional[Dict[str, Any]]:
    from .threat_intel import get_available_vt_keys, mark_vt_key_limited

    available_keys = get_available_vt_keys()
    if not available_keys:
        fallback = (os.getenv("VIRUSTOTAL_API_KEY", "") or VT_API_KEY).strip()
        if not fallback:
            return None
        available_keys = [fallback]

    clean_target = target_url.strip().rstrip("\u2060\u200b\u200c\u200d\ufeff")
    url_id = base64.urlsafe_b64encode(clean_target.encode("utf-8")).decode("utf-8").strip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        async with aiohttp.ClientSession() as session:
            for vt_key in available_keys:
                headers = {"x-apikey": vt_key, "Accept": "application/json"}
                async with session.get(api_url, headers=headers, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                    if resp.status in (429, 401, 403):
                        mark_vt_key_limited(vt_key, resp.status, (await resp.text())[:240])
                        continue
                    if resp.status == 200:
                        data = await resp.json()
                        attr = data.get("data", {}).get("attributes", {})
                        return _parse_vt_attr(attr, clean_target, domain_fallback=False)
                    elif resp.status in (404, 400):
                        submit_url = "https://www.virustotal.com/api/v3/urls"
                        queued = False
                        try:
                            async with session.post(submit_url, headers=headers, data={"url": clean_target}, timeout=aiohttp.ClientTimeout(total=4)) as post_resp:
                                if post_resp.status in (429, 401, 403):
                                    mark_vt_key_limited(vt_key, post_resp.status, (await post_resp.text())[:240])
                                else:
                                    queued = post_resp.status in (200, 201)
                        except Exception:
                            pass

                        raw_host = (urlparse(clean_target).netloc or "").rsplit("@", 1)[-1].split(":")[0].lower()
                        hostname = raw_host[4:] if raw_host.startswith("www.") else raw_host
                        if hostname and "." in hostname and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
                            candidates = [hostname]
                            parts = hostname.split(".")
                            if len(parts) > 2:
                                parent = ".".join(parts[-2:])
                                if len(parts[-1]) <= 2 and len(parts[-2]) <= 3 and len(parts) >= 3:
                                    parent = ".".join(parts[-3:])
                                if parent not in candidates:
                                    candidates.append(parent)
                            for dom in candidates:
                                dom_url = f"https://www.virustotal.com/api/v3/domains/{dom}"
                                async with session.get(dom_url, headers=headers, timeout=aiohttp.ClientTimeout(total=6)) as dresp:
                                    if dresp.status == 200:
                                        ddata = await dresp.json()
                                        dattr = ddata.get("data", {}).get("attributes", {})
                                        parsed_dom = _parse_vt_attr(dattr, clean_target, domain_fallback=True)
                                        if dom in _BLIND_SHORTENER_DOMAINS and parsed_dom["malicious"] == 0 and parsed_dom["suspicious"] == 0:
                                            return {"found": False, "queued": queued, "shortener": True}
                                        if parsed_dom["total"] >= 10:
                                            return parsed_dom
                        return {"found": False, "queued": queued}
                    break
    except Exception as e:
        print(f"[URL Scanner] VirusTotal error: {e}")
    return None


async def query_urlhaus(target_url: str) -> Optional[Dict[str, Any]]:
    """Query abuse.ch URLhaus (URL + Host) and ThreatFox for known malware/phishing distribution sites."""
    mb_key = (os.getenv("MALWAREBAZAAR_API_KEY", "") or MB_API_KEY).strip()
    if not mb_key:
        return {"found": False, "available": False}
    headers = {"Auth-Key": mb_key}
    api_url = "https://urlhaus-api.abuse.ch/v1/url/"
    hostname = (urlparse(target_url).netloc or "").rsplit("@", 1)[-1].split(":")[0].lower()
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(api_url, data={"url": target_url}, headers=headers, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                if resp.status in (401, 403):
                    return {"found": False, "available": False}
                if resp.status == 200:
                    data = await resp.json()
                    status = data.get("query_status")
                    if status == "ok":
                        return {
                            "found": True,
                            "threat": data.get("threat") or "Malware Site",
                            "status": data.get("url_status"),
                            "tags": data.get("tags") or []
                        }
            if hostname and "." in hostname and hostname not in _OFFICIAL_BRAND_DOMAINS:
                tf_url = "https://threatfox-api.abuse.ch/api/v1/"
                norm_host = hostname.lower().removeprefix("www.")
                norm_target = target_url.strip().lower().rstrip("/")
                async with session.post(
                    tf_url,
                    json={"query": "search_ioc", "search_term": norm_host, "exact_match": True},
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=5),
                ) as tf_resp:
                    if tf_resp.status == 200:
                        tf_data = await tf_resp.json()
                        if tf_data.get("query_status") == "ok" and isinstance(tf_data.get("data"), list) and tf_data["data"]:
                            matched_entry = None
                            for entry in tf_data["data"]:
                                if not isinstance(entry, dict) or not entry.get("ioc"):
                                    continue
                                conf = entry.get("confidence_level")
                                if isinstance(conf, (int, float)) and conf < 50:
                                    continue
                                ioc_val = str(entry["ioc"]).strip().lower().rstrip("/")
                                ioc_type = str(entry.get("ioc_type") or "").lower()
                                if ioc_type == "domain" and ioc_val.removeprefix("www.") == norm_host:
                                    matched_entry = entry
                                    break
                                if ioc_type == "url" and ioc_val == norm_target:
                                    matched_entry = entry
                                    break
                                if ioc_type == "ip:port" and ioc_val.split(":")[0] == norm_host:
                                    matched_entry = entry
                                    break
                            if matched_entry:
                                return {
                                    "found": True,
                                    "threat": matched_entry.get("malware_printable") or matched_entry.get("threat_type") or "Botnet C2 / Phishing",
                                    "status": "online",
                                    "tags": matched_entry.get("tags") or [],
                                }
            return {"found": False, "available": True}
    except Exception as e:
        print(f"[URL Scanner] URLhaus error: {e}")
    return None


async def query_google_safe_browsing(target_url: str) -> Optional[Dict[str, Any]]:
    """Google Safe Browsing Lookup API v4 (10,000 req/day free tier)."""
    api_key = (os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "") or GSB_API_KEY).strip()
    if not api_key or not target_url:
        return None
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "nspguard", "clientVersion": "2.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": target_url}],
        },
    }
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(endpoint, json=payload, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    matches = data.get("matches") or []
                    if matches:
                        threat_type = matches[0].get("threatType") or "SOCIAL_ENGINEERING"
                        return {"found": True, "threat": threat_type}
                    return {"found": False}
    except Exception:
        pass
    return None


async def query_otx_url(target_url: str) -> Optional[Dict[str, Any]]:
    """AlienVault OTX domain reputation pulse check."""
    api_key = (os.getenv("OTX_API_KEY", "") or OTX_API_KEY).strip()
    if not api_key:
        return None
    hostname = (urlparse(target_url).netloc or "").rsplit("@", 1)[-1].split(":")[0].lower()
    if not hostname or "." not in hostname or hostname in _OFFICIAL_BRAND_DOMAINS:
        return None
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{hostname}/general"
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers={"X-OTX-API-KEY": api_key}, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    count = int((data.get("pulse_info") or {}).get("count") or 0)
                    return {"found": count >= 2, "pulse_count": count}
    except Exception:
        pass
    return None


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _is_public_http_url(url: str) -> bool:
    """SSRF guard: ensures scheme is http/https and resolved host is strictly public (no RFC1918/loopback/metadata)."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not raw_host or raw_host in ("localhost", "localhost.localdomain") or raw_host.endswith((".local", ".internal", ".localhost")):
            return False
        # Direct IP literal check
        try:
            ipaddress.ip_address(raw_host)
            return _is_public_ip(raw_host)
        except ValueError:
            pass
        # DNS resolution check (reject if ANY resolved address is non-public)
        infos = socket.getaddrinfo(raw_host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        if not infos:
            return False
        return all(_is_public_ip(info[4][0]) for info in infos)
    except Exception:
        return False


def _is_shortener_url(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
        bare = host[4:] if host.startswith("www.") else host
        return bare in _BLIND_SHORTENER_DOMAINS or any(bare.endswith(f".{d}") for d in _BLIND_SHORTENER_DOMAINS)
    except Exception:
        return False


async def resolve_redirects(target_url: str, max_hops: int = 5) -> str:
    """Safely follows HTTP redirects hop-by-hop (up to max_hops) with strict SSRF protection
    at every hop to reveal the real destination of shortened/obfuscated URLs."""
    current = target_url
    try:
        timeout = aiohttp.ClientTimeout(total=3.5)
        headers = {"User-Agent": "Mozilla/5.0 (compatible; NSPGuard/2.0)"}
        async with aiohttp.ClientSession(headers=headers) as session:
            for _ in range(max_hops):
                if not await asyncio.to_thread(_is_public_http_url, current):
                    break
                location = None
                try:
                    async with session.head(current, allow_redirects=False, timeout=timeout) as resp:
                        if resp.status in (301, 302, 303, 307, 308):
                            location = resp.headers.get("Location")
                        elif resp.status in (405, 403, 400):
                            async with session.get(current, allow_redirects=False, timeout=timeout) as gresp:
                                if gresp.status in (301, 302, 303, 307, 308):
                                    location = gresp.headers.get("Location")
                except Exception:
                    try:
                        async with session.get(current, allow_redirects=False, timeout=timeout) as gresp:
                            if gresp.status in (301, 302, 303, 307, 308):
                                location = gresp.headers.get("Location")
                    except Exception:
                        break
                if not location:
                    break
                next_url = urljoin(current, location.strip())
                if next_url == current:
                    break
                if not await asyncio.to_thread(_is_public_http_url, next_url):
                    break
                current = next_url
    except Exception:
        pass
    return current


async def scan_url_pipeline(target_url: str, scan_mode: str = "full") -> Dict[str, Any]:
    """
    Executes local-first, quota-smart URL scanning:
    1. SSRF-safe redirect unwrapping for shortened links (bit.ly, tinyurl, t.co, etc.)
    2. Offline OpenPhish + Phishing.Database + URLhaus SQLite index (< 0.5 ms, unlimited)
    3. Offline URL/homoglyph/brand heuristics (checked on both original & unwrapped target)
    4. Group-mode fast path for verified official platforms (0 cloud quota burned)
    5. Concurrent VirusTotal + Google Safe Browsing + URLhaus/ThreatFox + OTX
    """
    effective_url = target_url
    unwrapped = False
    if _is_shortener_url(target_url):
        resolved = await resolve_redirects(target_url)
        if resolved and resolved != target_url:
            effective_url = resolved
            unwrapped = True

    heur_orig = analyze_url_heuristics(target_url)
    heur_eff = analyze_url_heuristics(effective_url) if unwrapped else heur_orig
    merged_findings = list(heur_eff["findings"])
    for f in heur_orig["findings"]:
        if f not in merged_findings:
            merged_findings.append(f)
    heur = {
        "score": max(heur_orig["score"], heur_eff["score"]),
        "findings": merged_findings,
    }

    # 1. Unlimited offline feed check (< 0.5 ms) — check both resolved & original URL
    local_hit = lookup_local_url(effective_url)
    if not (local_hit and local_hit.get("found")) and unwrapped:
        local_hit = lookup_local_url(target_url)
    if local_hit and local_hit.get("found"):
        detected = [f"{local_hit['source']}: {local_hit['threat']}"] + heur["findings"]
        from .threat_explainer import explain_threat
        label = "Phishing / Fake Login"
        return {
            "url": target_url,
            "final_url": effective_url,
            "verdict": "Malicious",
            "threat_score": 95,
            "threat_label": label,
            "detected_threats": detected,
            "categories": ["phishing"],
            "page_title": "",
            "explanation": explain_threat(label, detected, ["phishing"]),
            "virustotal": None,
            "urlhaus": local_hit,
        }

    # 2. Group-mode fast-path for clean verified official social/media/banking roots (saves VT quota)
    if scan_mode == "group" and heur["score"] == 0 and _is_trusted_group_root(effective_url):
        return {
            "url": target_url,
            "final_url": effective_url,
            "verdict": "Clean",
            "threat_score": 0,
            "threat_label": None,
            "detected_threats": [],
            "categories": ["verified_platform"],
            "page_title": "",
            "explanation": None,
            "virustotal": {"found": True, "malicious": 0, "suspicious": 0, "total": 90, "fast_trusted": True},
            "urlhaus": {"found": False},
        }

    # 3. Concurrent multi-provider cloud checks
    vt_res, uh_res, gsb_res, otx_res = await asyncio.gather(
        query_virustotal_url(effective_url),
        query_urlhaus(effective_url),
        query_google_safe_browsing(effective_url),
        query_otx_url(effective_url),
    )

    mal_count = (vt_res.get("malicious", 0) if vt_res else 0)
    susp_count = (vt_res.get("suspicious", 0) if vt_res else 0)
    uh_detected = bool(uh_res and uh_res.get("found"))
    gsb_detected = bool(gsb_res and gsb_res.get("found"))
    otx_detected = bool(otx_res and otx_res.get("found"))

    threat_score = 0
    detected_threats = []

    TIER1_URL_ENGINES = {
        "Google Safe Browsing", "Kaspersky", "BitDefender", "Sophos",
        "Fortinet", "Avast", "ESET", "Microsoft", "URLhaus"
    }

    tier1_hits = 0
    if uh_detected:
        threat_score = 90
        detected_threats.append(f"URLhaus: Known threat '{uh_res.get('threat')}'")
        tier1_hits += 1

    if gsb_detected:
        threat_score = max(threat_score, 90)
        detected_threats.append(f"Google Safe Browsing: {gsb_res.get('threat')}")
        tier1_hits += 1

    if otx_detected:
        detected_threats.append(f"AlienVault OTX: Flagged in {otx_res.get('pulse_count')} threat pulses")

    if mal_count > 0:
        for v in (vt_res.get("flagged_vendors") or [])[:6]:
            eng = v.get("engine", "")
            detected_threats.append(f"{eng}: {v['result']}")
            if any(t.lower() in eng.lower() for t in TIER1_URL_ENGINES):
                tier1_hits += 1

    if heur["findings"]:
        detected_threats.extend(heur["findings"])

    categories = list(set((vt_res.get("categories") or []) if vt_res else []))
    is_phishing = (
        any("phish" in c.lower() for c in categories)
        or any("phish" in t.lower() or "impersonation" in t.lower() or "social_engineering" in t.lower() for t in detected_threats)
    )

    # Rigorous Multi-Vector Evaluation
    if (
        uh_detected
        or gsb_detected
        or (tier1_hits >= 1 and mal_count >= 2)
        or mal_count >= 3
        or (heur["score"] >= 80)
        or (heur["score"] >= 50 and (mal_count >= 1 or otx_detected))
    ):
        threat_score = max(75, min(100, mal_count * 20 if mal_count > 0 else max(threat_score, heur["score"])))
        verdict = "Malicious"
    elif tier1_hits >= 1 or mal_count >= 1 or susp_count >= 1 or otx_detected or (susp_count >= 3 and is_phishing) or heur["score"] >= 45:
        threat_score = max(35, min(70, max(threat_score, heur["score"])))
        verdict = "Suspicious"
    else:
        cloud_verified = bool((vt_res and vt_res.get("found")) or (gsb_res is not None and not gsb_detected))
        verdict = "Clean" if cloud_verified else "Unverified"
        threat_score = 0
        detected_threats = []

    final_dest = (vt_res.get("final_url") if vt_res and not unwrapped else effective_url) or effective_url

    if verdict == "Clean":
        threat_label = None
        explanation = None
    else:
        threat_label = "Phishing / Fake Login" if is_phishing else ("Malicious URL" if verdict == "Malicious" else "Suspicious Link")
        from .threat_explainer import explain_threat
        explanation = explain_threat(threat_label, detected_threats, categories)

    return {
        "url": target_url,
        "final_url": final_dest,
        "verdict": verdict,
        "threat_score": threat_score,
        "threat_label": threat_label,
        "detected_threats": detected_threats,
        "categories": categories[:3],
        "page_title": (vt_res.get("title") if vt_res else "") or "",
        "explanation": explanation,
        "virustotal": vt_res,
        "urlhaus": uh_res
    }
