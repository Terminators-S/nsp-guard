import asyncio
import json
import os
import re
import time
import aiohttp
from typing import Optional, Dict, Any, List

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
VT_API_KEYS = os.getenv("VIRUSTOTAL_API_KEYS", "").strip()
MB_API_KEY = os.getenv("MALWAREBAZAAR_API_KEY", "").strip()
METADEFENDER_API_KEY = os.getenv("METADEFENDER_API_KEY", "").strip()
HYBRID_ANALYSIS_API_KEY = os.getenv("HYBRID_ANALYSIS_API_KEY", "").strip()
OTX_API_KEY = os.getenv("OTX_API_KEY", "").strip()
TRIAGE_API_KEY = os.getenv("TRIAGE_API_KEY", "").strip()

# Per-provider short circuit breaker on HTTP 429 to prevent burst stalls.
# Persists across ephemeral Bubblewrap runs when NSP_INTEL_STATE_DIR is mounted.
_PROVIDER_COOLDOWN: Dict[str, float] = {}


def _cooldown_state_path() -> Optional[str]:
    state_dir = os.getenv("NSP_INTEL_STATE_DIR", "").strip()
    if state_dir and os.path.isdir(state_dir):
        return os.path.join(state_dir, "cooldowns.json")
    return None


def _read_shared_cooldowns() -> Dict[str, float]:
    path = _cooldown_state_path()
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            return {str(k): float(v) for k, v in raw.items() if isinstance(v, (int, float))}
    except Exception:
        pass
    return {}


def _write_shared_cooldowns(provider: str, until_wall: float) -> None:
    path = _cooldown_state_path()
    if not path:
        return
    try:
        now = time.time()
        current = {k: v for k, v in _read_shared_cooldowns().items() if v > now}
        current[provider] = max(current.get(provider, 0.0), until_wall)
        tmp = f"{path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(current, f)
        os.replace(tmp, path)
    except Exception:
        pass


def _is_cooled_down(provider: str) -> bool:
    until = _PROVIDER_COOLDOWN.get(provider, 0.0)
    if time.monotonic() < until:
        return True
    shared = _read_shared_cooldowns()
    shared_until = shared.get(provider, 0.0)
    if shared_until > time.time():
        _PROVIDER_COOLDOWN[provider] = time.monotonic() + (shared_until - time.time())
        return True
    return False


def _trip_cooldown(provider: str, seconds: float = 60.0) -> None:
    _PROVIDER_COOLDOWN[provider] = time.monotonic() + seconds
    _write_shared_cooldowns(provider, time.time() + seconds)


_VT_KEY_CURSOR = 0


def get_vt_api_keys() -> List[str]:
    """Returns deduplicated list of configured VirusTotal API keys (multi-key pool + primary key)."""
    raw_pool = os.getenv("VIRUSTOTAL_API_KEYS", "") or VT_API_KEYS
    raw_single = os.getenv("VIRUSTOTAL_API_KEY", "") or VT_API_KEY
    keys: List[str] = []
    seen = set()
    for chunk in (raw_pool, raw_single):
        if not chunk:
            continue
        for token in re.split(r"[\s,;]+", chunk.strip()):
            clean = token.strip().strip("\"'")
            if clean and clean not in seen:
                seen.add(clean)
                keys.append(clean)
    return keys


def _vt_key_cooldown_id(api_key: str) -> str:
    return f"virustotal:{api_key[:10]}"


def mark_vt_key_limited(api_key: str, status: int = 429, body: str = "") -> None:
    """Marks a single VT API key as temporarily rate-limited so traffic immediately switches to other keys."""
    if not api_key:
        return
    low = (body or "").lower()
    if status in (401, 403):
        ttl = 600.0
    elif "quota" in low or "daily" in low or "month" in low:
        ttl = 300.0
    else:
        ttl = 65.0
    _trip_cooldown(_vt_key_cooldown_id(api_key), ttl)


def get_available_vt_keys() -> List[str]:
    """Returns currently healthy (non-cooled-down) VT API keys in round-robin order."""
    global _VT_KEY_CURSOR
    all_keys = get_vt_api_keys()
    if not all_keys:
        return []
    start = _VT_KEY_CURSOR % len(all_keys)
    _VT_KEY_CURSOR = (_VT_KEY_CURSOR + 1) % len(all_keys)
    rotated = all_keys[start:] + all_keys[:start]
    return [k for k in rotated if not _is_cooled_down(_vt_key_cooldown_id(k))]


PRIORITY_ENGINES = {
    "Microsoft", "Kaspersky", "BitDefender", "ESET-NOD32", "Avast",
    "Malwarebytes", "Sophos", "CrowdStrike", "SentinelOne", "Symantec",
    "Fortinet", "Google", "TrendMicro", "F-Secure", "DrWeb", "GData",
    "AhnLab-V3", "Ikarus", "McAfee", "BitDefenderFalx",
}


async def _query_vt_behaviours(session: aiohttp.ClientSession, sha256: str, headers: Dict[str, str]) -> Dict[str, Any]:
    """
    Fetches dynamic sandbox execution reports (/files/{sha256}/behaviours) from VirusTotal v3.
    Catches threats in >50MB APKs/installers where static AV scanners time out, but Zenbox/R2DBox/Capa
    sandboxes observe dynamic DEX loading, root shell execution, anti-dedexer exploits, or C2 alerts.
    """
    url = f"https://www.virustotal.com/api/v3/files/{sha256}/behaviours"
    findings: List[str] = []
    score_bonus = 0
    sandbox_malicious = False

    try:
        async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=5)) as resp:
            if resp.status != 200:
                return {"findings": findings, "score_bonus": 0, "sandbox_malicious": False}
            payload = await resp.json()
            reports = payload.get("data") or []
            seen_sigs = set()

            for rep in reports:
                attr = rep.get("attributes") or {}
                sb_name = attr.get("sandbox_name") or "VT Sandbox"
                verdicts = [str(v).upper() for v in (attr.get("verdicts") or [])]
                if "MALICIOUS" in verdicts:
                    sandbox_malicious = True
                    score_bonus = max(score_bonus, 60)
                    findings.append(f"{sb_name}: Dynamic sandbox verdict MALICIOUS")
                elif "SUSPICIOUS" in verdicts:
                    score_bonus = max(score_bonus, 35)
                    findings.append(f"{sb_name}: Dynamic sandbox verdict SUSPICIOUS")

                tags = [str(t).upper() for t in (attr.get("tags") or [])]
                if "DETECT_DEBUG_ENVIRONMENT" in tags and "anti_debug" not in seen_sigs:
                    seen_sigs.add("anti_debug")
                    score_bonus += 10
                    findings.append(f"{sb_name}: Detects debug/analysis environment (Anti-Analysis)")

                for sig in (attr.get("signature_matches") or []):
                    sig_id = str(sig.get("id") or "")
                    desc = str(sig.get("description") or "")
                    match_data = " ".join(str(x) for x in (sig.get("match_data") or []))
                    sev = str(sig.get("severity") or "")

                    if (sig_id == "1188" or "additional dex file" in desc.lower()) and "dyn_dex" not in seen_sigs:
                        seen_sigs.add("dyn_dex")
                        score_bonus += 25
                        findings.append(f"{sb_name}: Dynamically loads hidden DEX payload at runtime")
                    elif (sig_id == "1023" or "executes native commands" in desc.lower()) and "native_exec" not in seen_sigs:
                        if "su" in match_data.lower() or "chmod" in match_data.lower() or "sh" in match_data.lower():
                            seen_sigs.add("native_exec")
                            score_bonus += 25
                            findings.append(f"{sb_name}: Executes native root/shell commands ({match_data[:60]})")
                    elif (sig_id == "1039" or "break dedexer" in desc.lower()) and "dedex_exploit" not in seen_sigs:
                        seen_sigs.add("dedex_exploit")
                        score_bonus += 20
                        findings.append(f"{sb_name}: Anti-decompiler exploit to break DEX analysis tools")
                    elif "HIGH" in sev.upper() and desc and desc not in seen_sigs:
                        seen_sigs.add(desc)
                        score_bonus += 25
                        findings.append(f"{sb_name}: {desc}")

                for alert in (attr.get("ids_alerts") or [])[:2]:
                    msg = alert.get("rule_msg") or alert.get("rule_category")
                    if msg and f"ids:{msg}" not in seen_sigs:
                        seen_sigs.add(f"ids:{msg}")
                        score_bonus += 15
                        findings.append(f"Network IDS Alert: {msg}")
    except Exception:
        pass

    return {
        "findings": findings[:8],
        "score_bonus": min(85, score_bonus),
        "sandbox_malicious": sandbox_malicious,
    }


async def _vt_lookup_with_session(
    session: aiohttp.ClientSession,
    sha256: str,
    headers: Dict[str, str],
) -> Optional[Dict[str, Any]]:
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    for attempt in range(2):
        async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=8)) as resp:
            if resp.status == 200:
                data = await resp.json()
                attr = data.get("data", {}).get("attributes", {})
                stats = attr.get("last_analysis_stats", {})
                results = attr.get("last_analysis_results", {})

                flagged = []
                for engine, result in results.items():
                    category = result.get("category")
                    if category in ("malicious", "suspicious"):
                        flagged.append({
                            "engine": engine,
                            "category": category,
                            "result": result.get("result") or "Generic Threat",
                            "priority": 0 if engine in PRIORITY_ENGINES else 1
                        })

                flagged.sort(key=lambda x: (x["priority"], x["engine"]))

                extra_findings: List[str] = []
                extra_score = 0

                for sb_name, sb_val in (attr.get("sandbox_verdicts") or {}).items():
                    cat = str(sb_val.get("category") or "").lower()
                    if cat in ("malicious", "suspicious"):
                        mal_names = ", ".join(sb_val.get("malware_names") or sb_val.get("malware_classification") or [cat.upper()])
                        extra_findings.append(f"VT Sandbox ({sb_name}): {mal_names}")
                        extra_score = max(extra_score, 55 if cat == "malicious" else 35)

                for y_hit in (attr.get("crowdsourced_yara_results") or [])[:4]:
                    r_name = y_hit.get("rule_name") or "Crowdsourced_YARA"
                    extra_findings.append(f"VT Crowdsourced YARA: {r_name}")
                    extra_score += 35

                sigma_stats = attr.get("sigma_analysis_stats") or {}
                if sigma_stats.get("critical", 0) > 0 or sigma_stats.get("high", 0) > 0:
                    extra_findings.append(
                        f"VT Sigma Behavioral Match (Critical: {sigma_stats.get('critical', 0)}, High: {sigma_stats.get('high', 0)})"
                    )
                    extra_score += 40

                for ids_hit in (attr.get("crowdsourced_ids_results") or [])[:2]:
                    msg = ids_hit.get("rule_msg") or ids_hit.get("rule_category")
                    if msg:
                        extra_findings.append(f"VT Suricata IDS: {msg}")
                        extra_score += 15

                mal_cnt = stats.get("malicious", 0)
                susp_cnt = stats.get("suspicious", 0)
                timeout_cnt = stats.get("timeout", 0) + stats.get("confirmed-timeout", 0)
                tags = [str(t).lower() for t in (attr.get("tags") or [])]

                should_check_behaviours = (
                    mal_cnt == 0
                    and (
                        timeout_cnt >= 3
                        or extra_score > 0
                        or any(t in tags for t in ("runtime-modules", "detect-debug-environment", "reflection"))
                    )
                )
                if should_check_behaviours:
                    beh = await _query_vt_behaviours(session, sha256, headers)
                    for bf in beh.get("findings", []):
                        if bf not in extra_findings:
                            extra_findings.append(bf)
                    extra_score = min(90, extra_score + beh.get("score_bonus", 0))

                return {
                    "found": True,
                    "malicious": mal_cnt,
                    "suspicious": susp_cnt,
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "timeouts": timeout_cnt,
                    "total": sum(stats.values()) or 70,
                    "flagged_vendors": flagged[:20],
                    "suggested_threat": (attr.get("popular_threat_classification") or {}).get("suggested_threat_label"),
                    "meaningful_name": attr.get("meaningful_name") or attr.get("type_description"),
                    "behaviour_findings": extra_findings[:8],
                    "behaviour_score": min(90, extra_score),
                    "tags": tags,
                    "first_seen": attr.get("first_submission_date"),
                    "times_submitted": attr.get("times_submitted", 0),
                }
            elif resp.status == 404:
                return {"found": False}
            elif resp.status in (429, 401, 403):
                body = ""
                try:
                    body = (await resp.text())[:240]
                except Exception:
                    pass
                mark_vt_key_limited(headers.get("x-apikey", ""), resp.status, body)
                return {"_rate_limited": True, "_status": resp.status}
            break
    return None


async def query_virustotal(sha256: str, session: Optional[aiohttp.ClientSession] = None) -> Optional[Dict[str, Any]]:
    """
    Query VirusTotal v3 API for the file hash with automatic multi-key failover.
    If one API key hits rate limit (429/QuotaExceeded), immediately switches to the next healthy key.
    """
    if not sha256:
        return None
    available_keys = get_available_vt_keys()
    if not available_keys:
        return None

    async def _run(sess: aiohttp.ClientSession) -> Optional[Dict[str, Any]]:
        for api_key in available_keys:
            headers = {"x-apikey": api_key, "Accept": "application/json"}
            res = await _vt_lookup_with_session(sess, sha256, headers)
            if isinstance(res, dict) and res.get("_rate_limited"):
                continue
            return res
        return None

    try:
        if session is not None:
            return await _run(session)
        async with aiohttp.ClientSession() as own_session:
            return await _run(own_session)
    except Exception as e:
        print(f"[ThreatIntel] VirusTotal query error: {e}")
    return None


async def _mb_lookup_with_session(
    session: aiohttp.ClientSession,
    sha256: str,
    headers: Dict[str, str],
) -> Optional[Dict[str, Any]]:
    url = "https://mb-api.abuse.ch/api/v1/"
    data = {"query": "get_info", "hash": sha256}
    async with session.post(url, data=data, headers=headers, timeout=aiohttp.ClientTimeout(total=6)) as resp:
        if resp.status in (401, 403):
            return {"found": False, "available": False}
        if resp.status == 429:
            _trip_cooldown("malwarebazaar", 60.0)
            return None
        if resp.status == 200:
            res = await resp.json()
            status = res.get("query_status")
            if status == "ok" and res.get("data"):
                item = res["data"][0]
                return {
                    "found": True,
                    "signature": item.get("signature") or "Unknown Malware Family",
                    "file_type": item.get("file_type"),
                    "tags": item.get("tags") or [],
                    "reporter": item.get("reporter")
                }
    tf_url = "https://threatfox-api.abuse.ch/api/v1/"
    async with session.post(
        tf_url,
        json={"query": "search_hash", "hash": sha256},
        headers=headers,
        timeout=aiohttp.ClientTimeout(total=5),
    ) as tf_resp:
        if tf_resp.status == 200:
            tf_data = await tf_resp.json()
            if tf_data.get("query_status") == "ok" and tf_data.get("data"):
                item = tf_data["data"][0]
                return {
                    "found": True,
                    "signature": item.get("malware_printable") or item.get("threat_type") or "ThreatFox IOC Match",
                    "file_type": item.get("ioc_type"),
                    "tags": item.get("tags") or [],
                    "reporter": item.get("reporter") or "ThreatFox",
                }
    return {"found": False, "available": True}


async def query_malware_bazaar(sha256: str, session: Optional[aiohttp.ClientSession] = None) -> Optional[Dict[str, Any]]:
    """
    Query abuse.ch MalwareBazaar + ThreatFox API (Global malware research DB).
    Fast-paths to unavailable when MALWAREBAZAAR_API_KEY is unset.
    """
    if not sha256 or _is_cooled_down("malwarebazaar"):
        return None
    mb_key = (os.getenv("MALWAREBAZAAR_API_KEY", "") or MB_API_KEY).strip()
    if not mb_key:
        return {"found": False, "available": False}
    headers = {"Auth-Key": mb_key}

    try:
        if session is not None:
            return await _mb_lookup_with_session(session, sha256, headers)
        async with aiohttp.ClientSession() as own_session:
            return await _mb_lookup_with_session(own_session, sha256, headers)
    except Exception as e:
        print(f"[ThreatIntel] MalwareBazaar/ThreatFox query error: {e}")
    return None


async def query_metadefender(sha256: str, session: Optional[aiohttp.ClientSession] = None) -> Optional[Dict[str, Any]]:
    """OPSWAT MetaDefender Cloud (30+ commercial AV engines) hash reputation lookup."""
    api_key = (os.getenv("METADEFENDER_API_KEY", "") or METADEFENDER_API_KEY).strip()
    if not api_key or not sha256 or _is_cooled_down("metadefender"):
        return None
    url = f"https://api.metadefender.com/v4/hash/{sha256}"
    headers = {"apikey": api_key, "Accept": "application/json"}

    async def _run(sess: aiohttp.ClientSession):
        async with sess.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=7)) as resp:
            if resp.status == 404:
                return {"found": False}
            if resp.status == 429:
                _trip_cooldown("metadefender", 60.0)
                return None
            if resp.status != 200:
                return None
            data = await resp.json()
            sr = data.get("scan_results") or {}
            details = sr.get("scan_details") or {}
            flagged = []
            for eng, info in details.items():
                threat = info.get("threat_found")
                if threat:
                    flagged.append({"engine": eng, "result": threat})
            total = int(sr.get("total_avs") or len(details) or 0)
            detected = int(sr.get("total_detected_avs") or len(flagged))
            return {
                "found": True,
                "malicious": detected,
                "total": total,
                "flagged_vendors": flagged[:12],
                "suggested_threat": flagged[0]["result"] if flagged else None,
            }

    try:
        if session is not None:
            return await _run(session)
        async with aiohttp.ClientSession() as own:
            return await _run(own)
    except Exception:
        return None


async def query_hybrid_analysis(sha256: str, session: Optional[aiohttp.ClientSession] = None) -> Optional[Dict[str, Any]]:
    """Hybrid Analysis / CrowdStrike Falcon Sandbox hash lookup."""
    api_key = (os.getenv("HYBRID_ANALYSIS_API_KEY", "") or HYBRID_ANALYSIS_API_KEY).strip()
    if not api_key or not sha256 or _is_cooled_down("hybrid_analysis"):
        return None
    url = f"https://www.hybrid-analysis.com/api/v2/overview/{sha256}"
    headers = {"api-key": api_key, "User-Agent": "Falcon Sandbox", "Accept": "application/json"}

    async def _run(sess: aiohttp.ClientSession):
        async with sess.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=7)) as resp:
            if resp.status == 404:
                return {"found": False}
            if resp.status == 429:
                _trip_cooldown("hybrid_analysis", 60.0)
                return None
            if resp.status != 200:
                return None
            data = await resp.json()
            verdict = str(data.get("verdict") or "").lower()
            score = int(data.get("threat_score") or 0)
            vx_family = data.get("vx_family") or None
            av_detect = int(data.get("multiscan_result") or 0)
            findings = []
            if verdict == "malicious":
                findings.append(f"HybridAnalysis (Falcon): Malicious ({vx_family or f'score {score}'})")
            elif verdict == "suspicious":
                findings.append(f"HybridAnalysis (Falcon): Suspicious ({vx_family or f'score {score}'})")
            return {
                "found": True,
                "verdict": verdict,
                "threat_score": score,
                "vx_family": vx_family,
                "av_detect": av_detect,
                "findings": findings,
            }

    try:
        if session is not None:
            return await _run(session)
        async with aiohttp.ClientSession() as own:
            return await _run(own)
    except Exception:
        return None


async def query_otx_file(sha256: str, session: Optional[aiohttp.ClientSession] = None) -> Optional[Dict[str, Any]]:
    """AlienVault OTX file hash pulse lookup."""
    api_key = (os.getenv("OTX_API_KEY", "") or OTX_API_KEY).strip()
    if not api_key or not sha256 or _is_cooled_down("otx"):
        return None
    url = f"https://otx.alienvault.com/api/v1/indicators/file/{sha256}/general"
    headers = {"X-OTX-API-KEY": api_key, "Accept": "application/json"}

    async def _run(sess: aiohttp.ClientSession):
        async with sess.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=6)) as resp:
            if resp.status == 404:
                return {"found": False}
            if resp.status == 429:
                _trip_cooldown("otx", 60.0)
                return None
            if resp.status != 200:
                return None
            data = await resp.json()
            pulse_info = data.get("pulse_info") or {}
            pulses = pulse_info.get("pulses") or []
            count = int(pulse_info.get("count") or len(pulses))
            families = []
            for p in pulses[:5]:
                for mf in (p.get("malware_families") or []):
                    name = mf.get("display_name") if isinstance(mf, dict) else str(mf)
                    if name and name not in families:
                        families.append(name)
            return {
                "found": count > 0,
                "pulse_count": count,
                "malware_families": families[:4],
                "pulse_names": [p.get("name", "") for p in pulses[:3] if p.get("name")],
            }

    try:
        if session is not None:
            return await _run(session)
        async with aiohttp.ClientSession() as own:
            return await _run(own)
    except Exception:
        return None


async def query_triage(sha256: str, session: Optional[aiohttp.ClientSession] = None) -> Optional[Dict[str, Any]]:
    """Hatching Tria.ge dynamic malware sandbox hash lookup."""
    api_key = (os.getenv("TRIAGE_API_KEY", "") or TRIAGE_API_KEY).strip()
    if not api_key or not sha256 or _is_cooled_down("triage"):
        return None
    url = f"https://tria.ge/api/v0/search?query=sha256:{sha256}"
    headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}

    async def _run(sess: aiohttp.ClientSession):
        async with sess.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=6)) as resp:
            if resp.status == 429:
                _trip_cooldown("triage", 60.0)
                return None
            if resp.status != 200:
                return None
            data = await resp.json()
            items = data.get("data") or []
            if not items:
                return {"found": False}
            top = items[0]
            # Tria.ge score is 1..10 (>=7 malicious, 5-6 suspicious)
            score = int(top.get("score") or 0)
            tags = [str(t) for t in (top.get("tags") or []) if not str(t).startswith(("os:", "arch:"))]
            return {
                "found": True,
                "score": score,
                "tags": tags[:6],
                "sample_id": top.get("id"),
            }

    try:
        if session is not None:
            return await _run(session)
        async with aiohttp.ClientSession() as own:
            return await _run(own)
    except Exception:
        return None


async def query_secondary_intel(sha256: str) -> Dict[str, Any]:
    """Concurrently queries any configured secondary providers (MetaDefender, Hybrid Analysis, OTX, Tria.ge).
    Returns immediately with {} if no secondary API keys are set (zero overhead).
    """
    has_md = bool((os.getenv("METADEFENDER_API_KEY", "") or METADEFENDER_API_KEY).strip())
    has_ha = bool((os.getenv("HYBRID_ANALYSIS_API_KEY", "") or HYBRID_ANALYSIS_API_KEY).strip())
    has_otx = bool((os.getenv("OTX_API_KEY", "") or OTX_API_KEY).strip())
    has_tr = bool((os.getenv("TRIAGE_API_KEY", "") or TRIAGE_API_KEY).strip())
    if not (has_md or has_ha or has_otx or has_tr) or not sha256:
        return {}

    async with aiohttp.ClientSession() as session:
        tasks = {}
        if has_md:
            tasks["metadefender"] = query_metadefender(sha256, session=session)
        if has_ha:
            tasks["hybrid_analysis"] = query_hybrid_analysis(sha256, session=session)
        if has_otx:
            tasks["otx"] = query_otx_file(sha256, session=session)
        if has_tr:
            tasks["triage"] = query_triage(sha256, session=session)

        keys = list(tasks.keys())
        results = await asyncio.gather(*[tasks[k] for k in keys], return_exceptions=True)
        out: Dict[str, Any] = {}
        for k, val in zip(keys, results):
            if isinstance(val, dict):
                out[k] = val
        return out


MAX_VT_DIRECT_UPLOAD_BYTES = 32 * 1024 * 1024
MAX_VT_LARGE_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_MD_UPLOAD_BYTES = 32 * 1024 * 1024


def _safe_upload_filename(filename: str) -> str:
    base = os.path.basename(str(filename or "sample.bin")).replace("\r", "").replace("\n", "").strip()
    if not base:
        base = "sample.bin"
    return base[:120]


def _parse_vt_analysis_payload(attr: Dict[str, Any], filename: str) -> Dict[str, Any]:
    stats = attr.get("stats") or {}
    results = attr.get("results") or {}
    flagged = []
    for engine, result in results.items():
        if not isinstance(result, dict):
            continue
        category = result.get("category")
        if category in ("malicious", "suspicious"):
            flagged.append({
                "engine": engine,
                "category": category,
                "result": result.get("result") or "Generic Threat",
                "priority": 0 if engine in PRIORITY_ENGINES else 1,
            })
    flagged.sort(key=lambda x: (x["priority"], x["engine"]))
    mal_cnt = int(stats.get("malicious") or 0)
    susp_cnt = int(stats.get("suspicious") or 0)
    timeout_cnt = int(stats.get("timeout") or 0) + int(stats.get("confirmed-timeout") or 0)
    total = sum(int(v or 0) for v in stats.values()) or len(results)
    suggested = flagged[0]["result"] if flagged else None
    return {
        "found": True,
        "malicious": mal_cnt,
        "suspicious": susp_cnt,
        "harmless": int(stats.get("harmless") or 0),
        "undetected": int(stats.get("undetected") or 0),
        "timeouts": timeout_cnt,
        "total": total or 70,
        "flagged_vendors": flagged[:20],
        "suggested_threat": suggested,
        "meaningful_name": filename,
        "behaviour_findings": [],
        "behaviour_score": 0,
        "tags": [],
        "first_seen": int(time.time()),
        "times_submitted": 1,
        "uploaded_live": True,
    }


async def upload_and_scan_virustotal(
    filepath: str,
    filename: str,
    sha256: str,
    max_wait_seconds: float = 55.0,
) -> Optional[Dict[str, Any]]:
    """Actively uploads an unknown file to VirusTotal v3 (70+ AV engines) with automatic multi-key failover."""
    available_keys = get_available_vt_keys()
    if not available_keys or not filepath or not os.path.isfile(filepath):
        return None
    try:
        file_size = os.path.getsize(filepath)
    except OSError:
        return None
    if file_size <= 0 or file_size > MAX_VT_LARGE_UPLOAD_BYTES:
        return None

    safe_name = _safe_upload_filename(filename)
    deadline = time.monotonic() + max(15.0, float(max_wait_seconds))

    try:
        with open(filepath, "rb") as f:
            file_bytes = f.read()

        async with aiohttp.ClientSession() as session:
            analysis_id = ""
            active_key_idx = 0

            # 1. Upload with automatic key switching on 429/401/403
            for idx, api_key in enumerate(available_keys):
                if deadline - time.monotonic() <= 5.0:
                    break
                headers = {"x-apikey": api_key, "Accept": "application/json"}
                upload_url = "https://www.virustotal.com/api/v3/files"
                if file_size > MAX_VT_DIRECT_UPLOAD_BYTES:
                    async with session.get(
                        "https://www.virustotal.com/api/v3/files/upload_url",
                        headers=headers,
                        timeout=aiohttp.ClientTimeout(total=10),
                    ) as u_resp:
                        if u_resp.status in (429, 401, 403):
                            mark_vt_key_limited(api_key, u_resp.status, (await u_resp.text())[:240])
                            continue
                        if u_resp.status != 200:
                            continue
                        u_data = await u_resp.json()
                        upload_url = str(u_data.get("data") or "").strip()
                        if not upload_url.startswith("https://"):
                            continue

                form = aiohttp.FormData()
                form.add_field(
                    "file",
                    file_bytes,
                    filename=safe_name,
                    content_type="application/octet-stream",
                )
                upload_timeout = max(15.0, min(30.0, deadline - time.monotonic()))
                async with session.post(
                    upload_url,
                    data=form,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=upload_timeout),
                ) as resp:
                    if resp.status in (429, 401, 403):
                        mark_vt_key_limited(api_key, resp.status, (await resp.text())[:240])
                        continue
                    if resp.status not in (200, 201):
                        return None
                    up_data = await resp.json()
                    analysis_id = str((up_data.get("data") or {}).get("id") or "").strip()
                    active_key_idx = idx
                    break

            if not analysis_id:
                return None

            # 2. Poll analysis with automatic key rotation if the polling key hits 429
            poll_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
            poll_intervals = (10.0, 12.0, 14.0, 14.0, 15.0)
            last_attr: Dict[str, Any] = {}

            for delay in poll_intervals:
                rem = deadline - time.monotonic()
                if rem <= 2.0:
                    break
                await asyncio.sleep(min(delay, max(1.0, rem - 2.0)))
                rem = deadline - time.monotonic()
                if rem <= 1.0:
                    break

                # Try current active key first, then any remaining healthy keys
                poll_keys = [
                    k for k in (available_keys[active_key_idx:] + available_keys[:active_key_idx])
                    if not _is_cooled_down(_vt_key_cooldown_id(k))
                ]
                if not poll_keys:
                    break

                for poll_key in poll_keys:
                    rem = deadline - time.monotonic()
                    if rem <= 1.0:
                        break
                    headers = {"x-apikey": poll_key, "Accept": "application/json"}
                    async with session.get(
                        poll_url,
                        headers=headers,
                        timeout=aiohttp.ClientTimeout(total=min(10.0, rem)),
                    ) as p_resp:
                        if p_resp.status in (429, 401, 403):
                            mark_vt_key_limited(poll_key, p_resp.status, (await p_resp.text())[:240])
                            continue
                        if p_resp.status != 200:
                            break
                        p_data = await p_resp.json()
                        last_attr = (p_data.get("data") or {}).get("attributes") or {}
                        status = str(last_attr.get("status") or "").lower()
                        if status == "completed":
                            if sha256:
                                full_report = await query_virustotal(sha256, session=session)
                                if full_report and full_report.get("found"):
                                    full_report["uploaded_live"] = True
                                    return full_report
                            return _parse_vt_analysis_payload(last_attr, safe_name)
                        break

            # Even if VT is still queued/in-progress at deadline, return partial results if threats appeared
            if last_attr:
                stats = last_attr.get("stats") or {}
                if int(stats.get("malicious") or 0) > 0 or int(stats.get("suspicious") or 0) > 0:
                    return _parse_vt_analysis_payload(last_attr, safe_name)
                if sum(int(v or 0) for v in stats.values()) >= 25:
                    return _parse_vt_analysis_payload(last_attr, safe_name)

            return {"found": False, "upload_queued": True, "analysis_id": analysis_id}
    except Exception as e:
        print(f"[ThreatIntel] VirusTotal active upload error: {e}")
        return None


async def upload_and_scan_metadefender(
    filepath: str,
    filename: str,
    max_wait_seconds: float = 35.0,
) -> Optional[Dict[str, Any]]:
    """Actively uploads an unknown file to OPSWAT MetaDefender Cloud (30+ AV engines) and polls until complete."""
    api_key = (os.getenv("METADEFENDER_API_KEY", "") or METADEFENDER_API_KEY).strip()
    if not api_key or not filepath or not os.path.isfile(filepath) or _is_cooled_down("metadefender"):
        return None
    try:
        file_size = os.path.getsize(filepath)
    except OSError:
        return None
    if file_size <= 0 or file_size > MAX_MD_UPLOAD_BYTES:
        return None

    safe_name = _safe_upload_filename(filename)
    ascii_name = safe_name.encode("ascii", "ignore").decode("ascii").strip() or "sample.bin"
    deadline = time.monotonic() + max(10.0, float(max_wait_seconds))

    try:
        async with aiohttp.ClientSession() as session:
            with open(filepath, "rb") as f:
                payload = f.read()

            up_headers = {
                "apikey": api_key,
                "filename": ascii_name,
                "Content-Type": "application/octet-stream",
                "Accept": "application/json",
            }
            async with session.post(
                "https://api.metadefender.com/v4/file",
                data=payload,
                headers=up_headers,
                timeout=aiohttp.ClientTimeout(total=min(20.0, max(5.0, deadline - time.monotonic()))),
            ) as resp:
                if resp.status == 429:
                    _trip_cooldown("metadefender", 60.0)
                    return None
                if resp.status not in (200, 201):
                    return None
                up_data = await resp.json()

            data_id = str(up_data.get("data_id") or "").strip()
            if not data_id:
                return None

            poll_url = f"https://api.metadefender.com/v4/file/{data_id}"
            poll_headers = {"apikey": api_key, "Accept": "application/json"}
            last_sr: Dict[str, Any] = {}

            while True:
                rem = deadline - time.monotonic()
                if rem <= 1.5:
                    break
                await asyncio.sleep(min(4.0, max(1.0, rem - 1.5)))
                rem = deadline - time.monotonic()
                if rem <= 1.0:
                    break

                async with session.get(
                    poll_url,
                    headers=poll_headers,
                    timeout=aiohttp.ClientTimeout(total=min(8.0, rem)),
                ) as p_resp:
                    if p_resp.status == 429:
                        _trip_cooldown("metadefender", 60.0)
                        break
                    if p_resp.status != 200:
                        continue
                    p_data = await p_resp.json()
                    sr = p_data.get("scan_results") or {}
                    last_sr = sr
                    progress = int(sr.get("progress_percentage") or 0)
                    if progress >= 100:
                        details = sr.get("scan_details") or {}
                        flagged = []
                        for eng, info in details.items():
                            if isinstance(info, dict) and info.get("threat_found"):
                                flagged.append({"engine": eng, "result": info["threat_found"]})
                        total = int(sr.get("total_avs") or len(details) or 0)
                        detected = int(sr.get("total_detected_avs") or len(flagged))
                        return {
                            "found": True,
                            "malicious": detected,
                            "total": total,
                            "flagged_vendors": flagged[:12],
                            "suggested_threat": flagged[0]["result"] if flagged else None,
                            "uploaded_live": True,
                        }

            if last_sr:
                details = last_sr.get("scan_details") or {}
                flagged = [
                    {"engine": eng, "result": info["threat_found"]}
                    for eng, info in details.items()
                    if isinstance(info, dict) and info.get("threat_found")
                ]
                if flagged:
                    return {
                        "found": True,
                        "malicious": len(flagged),
                        "total": int(last_sr.get("total_avs") or len(details) or len(flagged)),
                        "flagged_vendors": flagged[:12],
                        "suggested_threat": flagged[0]["result"],
                        "uploaded_live": True,
                    }
            return {"found": False, "upload_queued": True}
    except Exception as e:
        print(f"[ThreatIntel] MetaDefender active upload error: {e}")
        return None
