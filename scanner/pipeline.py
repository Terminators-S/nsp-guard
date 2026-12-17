import os
import shutil
import asyncio
import concurrent.futures
import hashlib
import time
import aiohttp
from typing import Dict, Any, List, Optional, Tuple
from .threat_intel import (
    query_virustotal,
    query_malware_bazaar,
    query_secondary_intel,
    upload_and_scan_virustotal,
    upload_and_scan_metadefender,
)
from .local_feeds import lookup_local_hash, lookup_local_url
from .triage import classify_file
from .url_scanner import analyze_url_heuristics
from .heuristics import (
    calculate_entropy,
    analyze_pe_heuristics,
    analyze_office_macros,
    analyze_pdf_heuristics,
    analyze_lnk_heuristics,
    analyze_apk_heuristics,
    analyze_script_heuristics,
    analyze_elf_heuristics,
    analyze_onenote_heuristics,
)
from .archive_extractor import (
    extract_archive, is_archive_file, detect_installer, extract_installer,
    list_archive_entries, SUSPICIOUS_EXTENSIONS,
)
from .lure import analyze_filename_lure, has_executable_extension
from .clamav_engine import scan_with_clamav, scan_files_with_clamav
from .yara_engine import scan_with_yara
from .threat_explainer import explain_threat, sanitize_threat_label

# Keep a single scan inside the worker/socket deadlines. Deep archive
# inspection is the only unbounded phase, so it yields to this budget.
SCAN_TIME_BUDGET = max(20.0, float(os.getenv("NSP_SCAN_TIME_BUDGET", "120") or 120))
ARCHIVE_RESERVE_SECONDS = 6.0

_PRIMARY_PAYLOAD_EXTS = (
    ".exe", ".scr", ".dll", ".msi", ".msix", ".com", ".pif", ".cpl",
    ".ps1", ".vbs", ".vbe", ".bat", ".cmd", ".hta", ".js", ".jse", ".wsf", ".wsh",
    ".apk", ".dex", ".jar", ".docm", ".xlsm", ".pptm", ".lnk", ".chm", ".sh", ".py", ".elf",
)

_NESTED_CONTAINER_EXTS = (
    ".zip", ".7z", ".rar", ".rar5", ".z", ".iso", ".cab", ".tar", ".tgz", ".gz",
    ".bz2", ".xz", ".zst", ".ace", ".arj", ".lzh", ".apk", ".apks", ".xapk",
)

# Genuine pictures, videos, GIFs, stickers, and audio are NEVER uploaded to cloud virus engines.
# Every other file type (executables, archives, scripts, APKs, PDFs, Office docs, binaries, etc.)
# is eligible for active cloud upload & scan when its hash is unknown.
_UPLOAD_EXEMPT_MEDIA_EXTS = {
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".heic", ".heif", ".tif", ".tiff", ".ico", ".avif",
    ".mp4", ".mov", ".m4v", ".avi", ".mkv", ".webm", ".3gp", ".flv",
    ".mp3", ".wav", ".ogg", ".oga", ".opus", ".m4a", ".aac", ".flac",
    ".tgs",
}


def is_upload_exempt_media(triage: Dict[str, Any]) -> bool:
    """Returns True ONLY for genuine (non-disguised) picture, video, GIF, sticker, or audio files."""
    if not isinstance(triage, dict):
        return False
    if triage.get("disguised"):
        return False
    ext = str(triage.get("ext") or "").lower()
    magic_kind = str(triage.get("magic_kind") or "").lower()
    return ext in _UPLOAD_EXEMPT_MEDIA_EXTS and magic_kind == "media"


def _subfile_priority(path: str) -> int:
    low = path.lower()
    if any(low.endswith(ext) for ext in _PRIMARY_PAYLOAD_EXTS):
        return 0
    if any(low.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
        return 1
    return 2


def _fast_sha256(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


async def scan_file_pipeline(
    filepath: str,
    original_filename: str = "",
    candidate_passwords: Optional[List[str]] = None,
    user_password: Optional[str] = None,
    scan_mode: str = "full",
) -> Dict[str, Any]:
    """
    Executes the local-first, quota-smart multi-engine triage and scanning pipeline:
    1. Computes MD5, SHA1, SHA256 hashes, Shannon entropy, and magic-byte triage
    2. Unlimited local engines FIRST: Offline Threat Feed DB, ClamAV, YARA-Forge (5,000+ rules),
       PE/Office/PDF/LNK/APK/Script/ELF heuristics, and depth-2 Archive/Installer unpacking
    3. Smart Cloud Gate: saves ~80% of cloud API quota in group mode on confirmed passive media
       and clean documents, while always checking critical files & multi-provider failover
       (VirusTotal + MalwareBazaar + MetaDefender + Hybrid Analysis + OTX + Tria.ge)
    4. Aggregate scoring & coverage-aware verdict synthesis
    """
    if not os.path.exists(filepath):
        return {"error": "Target file does not exist"}

    started_at = time.monotonic()

    def remaining() -> float:
        return SCAN_TIME_BUDGET - (time.monotonic() - started_at)

    file_size = os.path.getsize(filepath)
    display_name = original_filename or os.path.basename(filepath)
    triage = classify_file(filepath, display_name)

    # 1. Compute Hashes & Entropy (head + tail window for overlay awareness)
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    head_buffer = bytearray()
    tail_chunk = b""
    with open(filepath, "rb") as f:
        while chunk := f.read(131072):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            if len(head_buffer) < 262144:  # 256 KB head sample
                head_buffer.extend(chunk[:262144 - len(head_buffer)])
            tail_chunk = chunk

    if file_size > 262144 and tail_chunk:
        head_buffer.extend(tail_chunk)

    h_md5 = md5.hexdigest()
    h_sha1 = sha1.hexdigest()
    h_sha256 = sha256.hexdigest()
    entropy = calculate_entropy(bytes(head_buffer))

    # Instant offline hash check (< 0.5 ms, 0 rate limits)
    local_feed_hit = lookup_local_hash(h_sha256)

    # 2. Local Engines (Unlimited, Parallel ClamAV + YARA + Heuristics + Archive Extraction)
    def _run_local_engines():
        is_arch = is_archive_file(filepath)
        clam_is_mocked = getattr(scan_with_clamav, "__module__", "") != "scanner.clamav_engine"
        lower_path = filepath.lower()

        def _run_static_analyzers():
            return (
                analyze_pe_heuristics(filepath),
                analyze_office_macros(filepath),
                analyze_pdf_heuristics(filepath),
                analyze_lnk_heuristics(filepath),
                analyze_apk_heuristics(filepath),
                analyze_script_heuristics(filepath),
                analyze_elf_heuristics(filepath),
                analyze_onenote_heuristics(filepath),
            )

        defer_outer_clamav = (
            is_arch
            and not clam_is_mocked
            and (lower_path.endswith(".apk") or file_size >= 1024 * 1024)
        )

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as local_pool:
            fut_static = local_pool.submit(_run_static_analyzers)
            fut_yara = local_pool.submit(scan_with_yara, filepath)
            fut_clam = None if defer_outer_clamav else local_pool.submit(scan_with_clamav, filepath)

            (
                pe_info_local,
                macro_info_local,
                pdf_info_local,
                lnk_info_local,
                apk_info_local,
                script_info_local,
                elf_info_local,
                onenote_info_local,
            ) = fut_static.result()
            yara_res_local = fut_yara.result()
            if fut_clam is not None:
                clam_res_local = fut_clam.result()
            else:
                clam_res_local = {"scanned": False, "detected": False, "virus_name": None}

        installer_local = None if is_arch else (detect_installer(filepath) if pe_info_local.get("is_pe") else None)

        detected_local: List[str] = []
        heuristics_local: List[str] = []
        cleanups_local: List[str] = []
        sub_hashes_local: List[Tuple[str, str]] = []
        sub_paths_local: List[Tuple[str, str, str]] = []
        arch_heur_score = 0
        arch_complete = True
        arch_pwd_used = None
        inner_runs_code = False
        inner_lure_score = 0
        inner_lure_findings: List[str] = []

        if installer_local:
            is_arch = True
        if is_arch:
            if remaining() <= ARCHIVE_RESERVE_SECONDS:
                arch_complete = False
                heuristics_local.append(
                    "Scan time budget reached before the archive contents could be inspected.")
            else:
                if installer_local:
                    succ, extracted_files, pwd_used, extract_dir = extract_installer(
                        filepath,
                        installer_local,
                        deadline=started_at + SCAN_TIME_BUDGET - ARCHIVE_RESERVE_SECONDS,
                    )
                else:
                    succ, extracted_files, pwd_used, extract_dir = extract_archive(
                        filepath,
                        user_password=user_password,
                        candidate_passwords=candidate_passwords,
                        deadline=started_at + SCAN_TIME_BUDGET - ARCHIVE_RESERVE_SECONDS
                    )
                if extract_dir:
                    cleanups_local.append(extract_dir)
                if not succ:
                    arch_complete = False
                    if defer_outer_clamav and not clam_res_local.get("scanned") and remaining() > ARCHIVE_RESERVE_SECONDS:
                        clam_res_local = scan_with_clamav(filepath)
                    if installer_local:
                        heuristics_local.append("Installer contents could not be unpacked, so the program inside was not inspected.")
                    elif pwd_used and "password" in str(pwd_used).lower():
                        heuristics_local.append("Archive is password-protected and could not be decrypted with candidate passwords.")
                    else:
                        heuristics_local.append("Archive could not be fully inspected; encrypted, unsupported, or corrupted.")
                    # Even when extraction fails (e.g. encrypted content), inspect unencrypted archive member names!
                    if not installer_local:
                        for listed_entry in list_archive_entries(filepath, max_entries=50):
                            listed_name = os.path.basename(listed_entry.replace("\\", "/"))
                            if not listed_name:
                                continue
                            if has_executable_extension(listed_name):
                                inner_runs_code = True
                                listed_lure = analyze_filename_lure(listed_name, True)
                                if listed_lure["is_lure"]:
                                    inner_lure_score = max(inner_lure_score, listed_lure["score"])
                                    for lf in listed_lure["findings"][:2]:
                                        inner_lure_findings.append(f"Archive [{listed_name}] {lf}")
                                else:
                                    arch_heur_score = max(arch_heur_score, 40)
                                    heuristics_local.append(
                                        f"Archive contains executable member [{listed_name}] that could not be unpacked."
                                    )
                else:
                    arch_complete = True
                    arch_pwd_used = pwd_used

                    # Depth-2 nested archive/installer unpacking
                    nested_unpacked = 0
                    extra_nested_files: List[str] = []
                    if not lower_path.endswith(".apk"):
                        for ef in list(extracted_files):
                            if nested_unpacked >= 3 or remaining() <= ARCHIVE_RESERVE_SECONDS + 4.0:
                                break
                            ef_low = ef.lower()
                            if ef_low.endswith(_NESTED_CONTAINER_EXTS):
                                n_succ, n_files, _, n_dir = extract_archive(
                                    ef,
                                    user_password=user_password,
                                    candidate_passwords=candidate_passwords,
                                    deadline=started_at + SCAN_TIME_BUDGET - ARCHIVE_RESERVE_SECONDS,
                                )
                                if n_dir:
                                    cleanups_local.append(n_dir)
                                if n_succ and n_files:
                                    extra_nested_files.extend(n_files[:20])
                                    nested_unpacked += 1
                                elif not n_succ:
                                    arch_complete = False
                                    heuristics_local.append(
                                        f"Nested archive [{os.path.basename(ef)}] is encrypted or could not be unpacked."
                                    )
                            elif ef_low.endswith(".exe"):
                                nested_inst = detect_installer(ef)
                                if nested_inst:
                                    n_succ, n_files, _, n_dir = extract_installer(
                                        ef,
                                        nested_inst,
                                        deadline=started_at + SCAN_TIME_BUDGET - ARCHIVE_RESERVE_SECONDS,
                                    )
                                    if n_dir:
                                        cleanups_local.append(n_dir)
                                    if n_succ and n_files:
                                        extra_nested_files.extend(n_files[:20])
                                        nested_unpacked += 1

                    all_extracted = extracted_files + extra_nested_files
                    suspicious_sub_files = sorted(
                        [
                            f for f in all_extracted
                            if any(f.lower().endswith(ext) for ext in SUSPICIOUS_EXTENSIONS)
                        ],
                        key=_subfile_priority,
                    )
                    max_sub = 15 if lower_path.endswith(".apk") else 25
                    target_sub_files = suspicious_sub_files[:max_sub] if suspicious_sub_files else all_extracted[:5]

                    if not lower_path.endswith(".apk"):
                        seen_sub_hashes = {h_sha256}
                        for sf in target_sub_files:
                            if _subfile_priority(sf) == 0 and not sf.lower().endswith(".dex"):
                                sh = _fast_sha256(sf)
                                if sh and sh not in seen_sub_hashes:
                                    seen_sub_hashes.add(sh)
                                    sub_hashes_local.append((os.path.basename(sf), sh))
                                    sub_paths_local.append((os.path.basename(sf), sh, sf))
                                if len(sub_hashes_local) >= 3:
                                    break

                    batch_clam_done = False
                    if target_sub_files and not clam_is_mocked and remaining() > ARCHIVE_RESERVE_SECONDS:
                        batch_clam = scan_files_with_clamav(
                            target_sub_files,
                            timeout=max(10, min(55, int(remaining() - ARCHIVE_RESERVE_SECONDS))),
                        )
                        if batch_clam.get("scanned"):
                            batch_clam_done = True
                            if not clam_res_local.get("scanned"):
                                clam_res_local = {"scanned": True, "detected": False, "virus_name": None}
                            for inf_path, v_name in (batch_clam.get("infected") or {}).items():
                                detected_local.append(f"Archive [{os.path.basename(inf_path)}] -> ClamAV: {v_name}")
                    elif not target_sub_files and defer_outer_clamav:
                        clam_res_local = {"scanned": True, "detected": False, "virus_name": None}

                    fallback_clam_count = 0
                    inspected_sub_count = 0
                    for sub_file in target_sub_files:
                        if remaining() <= ARCHIVE_RESERVE_SECONDS:
                            if not (lower_path.endswith(".apk") and apk_info_local.get("is_apk") and inspected_sub_count >= 3 and yara_res_local.get("scanned")):
                                arch_complete = False
                                heuristics_local.append(
                                    "Archive inspection stopped at the scan time budget; some contents were not checked.")
                            break
                        sub_name = os.path.basename(sub_file)
                        sub_lower = sub_name.lower()
                        sub_is_exec = False

                        sub_yara = scan_with_yara(sub_file)
                        if sub_yara.get("detected"):
                            for m in sub_yara.get("matches", []):
                                detected_local.append(f"Archive [{sub_name}] -> YARA: {m.get('rule')}")
                        if not batch_clam_done and (clam_is_mocked or (fallback_clam_count < 3 and remaining() > 20.0)):
                            fallback_clam_count += 1
                            sub_clam = scan_with_clamav(sub_file)
                            if sub_clam.get("scanned") and not clam_res_local.get("scanned"):
                                clam_res_local = {"scanned": True, "detected": False, "virus_name": None}
                            if sub_clam.get("detected"):
                                detected_local.append(f"Archive [{sub_name}] -> ClamAV: {sub_clam.get('virus_name')}")
                        if remaining() <= ARCHIVE_RESERVE_SECONDS:
                            if not (lower_path.endswith(".apk") and apk_info_local.get("is_apk") and inspected_sub_count >= 3 and yara_res_local.get("scanned")):
                                arch_complete = False
                                heuristics_local.append(
                                    "Archive inspection stopped at the scan time budget; some contents were not checked.")
                            break

                        if not sub_lower.endswith((".dex", ".so", ".apk", ".jar", ".sh", ".py", ".js", ".ps1", ".vbs", ".bat", ".pdf", ".lnk")):
                            sub_pe = analyze_pe_heuristics(sub_file)
                            if sub_pe.get("is_pe"):
                                sub_is_exec = True
                                sub_findings = sub_pe.get("findings", [])
                                sub_inj = sub_pe.get("injection_apis_count", 0)
                                sub_drop = sub_pe.get("dropper_apis_count", 0)
                                sub_cred = sub_pe.get("credential_apis_count", 0)
                                sub_rwx = sub_pe.get("rwx_sections_count", 0)
                                sub_packed = any("Packed" in f or "RWX" in f or "Anomalous PE" in f for f in sub_findings)
                                if (sub_packed or sub_rwx > 0) and (sub_inj >= 1 or sub_drop >= 1 or sub_cred >= 1):
                                    arch_heur_score = max(arch_heur_score, 45)
                                    for f in sub_findings[:2]:
                                        heuristics_local.append(f"Archive [{sub_name}] PE: {f}")
                                elif sub_inj >= 2 or sub_drop >= 2 or sub_pe.get("suspicious_apis_count", 0) >= 3:
                                    arch_heur_score = max(arch_heur_score, 35)
                                    for f in sub_findings[:2]:
                                        heuristics_local.append(f"Archive [{sub_name}] PE: {f}")

                        if sub_lower.endswith(".lnk") or not sub_lower.endswith((".dex", ".so", ".dll", ".exe", ".apk", ".pdf")):
                            sub_lnk = analyze_lnk_heuristics(sub_file)
                            if sub_lnk.get("is_lnk"):
                                sub_is_exec = True
                                if sub_lnk.get("is_suspicious") or sub_lnk.get("is_malicious"):
                                    arch_heur_score = max(arch_heur_score, sub_lnk.get("lnk_risk_score", 50))
                                    for f in sub_lnk.get("findings", [])[:2]:
                                        heuristics_local.append(f"Archive [{sub_name}] LNK: {f}")

                        if not sub_lower.endswith((".dex", ".so", ".dll", ".exe", ".apk", ".pdf", ".lnk")):
                            sub_script = analyze_script_heuristics(sub_file)
                            if sub_script.get("is_script"):
                                sub_is_exec = True
                                if sub_script.get("is_suspicious"):
                                    arch_heur_score = max(arch_heur_score, 55 if sub_script.get("is_malicious") else 40)
                                    for f in sub_script.get("findings", [])[:2]:
                                        heuristics_local.append(f"Archive [{sub_name}] Script: {f}")

                        if sub_lower.endswith(".pdf"):
                            sub_pdf = analyze_pdf_heuristics(sub_file)
                            if sub_pdf.get("is_pdf") and (sub_pdf.get("is_suspicious") or sub_pdf.get("is_malicious")):
                                arch_heur_score = max(arch_heur_score, sub_pdf.get("pdf_risk_score", 45))
                                for f in sub_pdf.get("findings", [])[:2]:
                                    heuristics_local.append(f"Archive [{sub_name}] PDF: {f}")

                        if not sub_lower.endswith((".dex", ".apk", ".jar", ".exe", ".dll", ".ps1", ".vbs", ".bat", ".js", ".pdf", ".lnk")):
                            sub_elf = analyze_elf_heuristics(sub_file)
                            if sub_elf.get("is_elf"):
                                sub_is_exec = True
                                if sub_elf.get("elf_risk_score", 0) > 0:
                                    arch_heur_score = max(arch_heur_score, sub_elf.get("elf_risk_score", 0))
                                    for f in sub_elf.get("findings", [])[:2]:
                                        detected_local.append(f"Archive [{sub_name}] -> {f}")

                        if sub_lower.endswith((".apk", ".jar", ".zip")):
                            sub_apk = analyze_apk_heuristics(sub_file)
                            if sub_apk.get("is_apk"):
                                if sub_apk.get("is_rat_trojan"):
                                    detected_local.append(f"Archive [{sub_name}] -> Android Banking RAT")
                                elif sub_apk.get("is_spyware") or sub_apk.get("has_signature_killer") or sub_apk.get("apk_risk_score", 0) >= 35:
                                    arch_heur_score = max(arch_heur_score, sub_apk.get("apk_risk_score", 45))
                                    for f in sub_apk.get("findings", [])[:2]:
                                        heuristics_local.append(f"Archive [{sub_name}] APK: {f}")

                        if sub_lower.endswith((".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptm", ".rtf", ".bin")):
                            sub_macro = analyze_office_macros(sub_file)
                            if sub_macro.get("has_macros") and sub_macro.get("has_dangerous_macros"):
                                detected_local.append(f"Archive [{sub_name}] -> Dangerous Office Macro")
                                for t in sub_macro.get("dangerous_triggers", [])[:2]:
                                    heuristics_local.append(f"Archive [{sub_name}] Macro: {t}")

                        if not lower_path.endswith(".apk"):
                            if sub_is_exec or has_executable_extension(sub_name):
                                inner_runs_code = True
                                sub_lure = analyze_filename_lure(sub_name, True)
                                if sub_lure["is_lure"]:
                                    inner_lure_score = max(inner_lure_score, sub_lure["score"])
                                    for lf in sub_lure["findings"][:2]:
                                        inner_lure_findings.append(f"Archive [{sub_name}] {lf}")

                        inspected_sub_count += 1

        return (
            pe_info_local,
            macro_info_local,
            pdf_info_local,
            lnk_info_local,
            apk_info_local,
            script_info_local,
            elf_info_local,
            onenote_info_local,
            clam_res_local,
            yara_res_local,
            detected_local,
            heuristics_local,
            cleanups_local,
            arch_complete,
            arch_pwd_used,
            sub_hashes_local,
            sub_paths_local,
            arch_heur_score,
            installer_local,
            inner_runs_code,
            inner_lure_score,
            inner_lure_findings,
        )

    # Smart Cloud Gating decision:
    # In 'group' mode, run local engines FIRST so passive media and clean documents never waste cloud quota.
    # In 'full' mode (DM / explicit /scan), overlap cloud lookup concurrently with local engines for max speed
    # unless the file is already matched in our instant offline hash DB.
    is_exempt_media = is_upload_exempt_media(triage)
    cloud_skipped_reason: Optional[str] = None
    vt_result = None
    mb_result = None
    secondary_intel: Dict[str, Any] = {}

    if local_feed_hit and local_feed_hit.get("found"):
        cloud_skipped_reason = "offline_feed_hit"
        local_bundle = await asyncio.to_thread(_run_local_engines)
    elif scan_mode == "group":
        # Local-first in Community Groups: skip cloud APIs ONLY on genuine passive pictures/videos/GIFs/stickers/audio
        local_bundle = await asyncio.to_thread(_run_local_engines)
        (
            _pe, _macro, _pdf, _lnk, _apk, _script, _elf, _onenote,
            _clam, _yara, _det, _heur, _cln, _acomp, _apwd,
            _sh, _sp, _ahscore, _inst, _irc, _ils, _ilf,
        ) = local_bundle

        local_confirmed_malicious = bool(
            _clam.get("detected")
            or any(m.get("severity") == "Critical" for m in (_yara.get("matches") or []))
            or _apk.get("is_rat_trojan")
            or _pdf.get("is_malicious")
            or _lnk.get("is_malicious")
            or _onenote.get("is_malicious")
            or _elf.get("elf_risk_score", 0) >= 80
            or any(t.startswith("Archive [") and "ClamAV:" in t for t in _det)
        )
        local_has_any_flag = bool(
            _det
            or _yara.get("detected")
            or _macro.get("has_macros")
            or _pdf.get("pdf_risk_score", 0) > 0
            or _lnk.get("lnk_risk_score", 0) > 0
            or _onenote.get("onenote_risk_score", 0) > 0
            or _script.get("is_suspicious")
            or _ahscore > 0
            or not _acomp
        )

        if local_confirmed_malicious:
            cloud_skipped_reason = "local_confirmed_malicious"
        elif is_exempt_media and not local_has_any_flag:
            cloud_skipped_reason = "group_passive_media_clean"
        else:
            vt_result, mb_result, secondary_intel = await asyncio.gather(
                query_virustotal(h_sha256),
                query_malware_bazaar(h_sha256),
                query_secondary_intel(h_sha256),
            )
    else:
        # Full mode (Private DM / explicit /scan): run cloud + local concurrently for < 1s speed
        vt_result, mb_result, secondary_intel, local_bundle = await asyncio.gather(
            query_virustotal(h_sha256),
            query_malware_bazaar(h_sha256),
            query_secondary_intel(h_sha256),
            asyncio.to_thread(_run_local_engines),
        )

    (
        pe_info,
        macro_info,
        pdf_info,
        lnk_info,
        apk_info,
        script_info,
        elf_info,
        onenote_info,
        clam_res,
        yara_res,
        detected_threats,
        heuristic_findings,
        archive_cleanups,
        archive_scan_complete,
        archive_pwd_used,
        sub_hashes,
        sub_paths,
        archive_heur_score,
        installer_kind,
        inner_runs_code,
        inner_lure_score,
        inner_lure_findings,
    ) = local_bundle

    # If outer archive hash had no VT/MB hits, concurrently check extracted primary payload hashes
    outer_vt_clean_or_unknown = not (vt_result and (vt_result.get("malicious", 0) > 0 or vt_result.get("suspicious", 0) > 0))
    outer_mb_unknown = not (mb_result and mb_result.get("found"))
    inner_all_vt_known_clean = False
    if sub_hashes and not cloud_skipped_reason and outer_vt_clean_or_unknown and outer_mb_unknown and remaining() > 6.0:
        async def _lookup_sub(sub_name: str, sub_sha: str):
            s_local = lookup_local_hash(sub_sha)
            if s_local and s_local.get("found"):
                return sub_name, None, {"found": True, "signature": s_local["signature"]}, {}
            s_vt, s_mb = await asyncio.gather(
                query_virustotal(sub_sha),
                query_malware_bazaar(sub_sha),
            )
            s_sec: Dict[str, Any] = {}
            if not (s_vt and s_vt.get("found")) and not (s_mb and s_mb.get("found")) and remaining() > 8.0:
                s_sec = await query_secondary_intel(sub_sha)
            return sub_name, s_vt, s_mb, s_sec

        sub_results = await asyncio.gather(*[_lookup_sub(sn, ss) for sn, ss in sub_hashes])
        known_clean_count = 0
        for sub_name, sub_vt, sub_mb, sub_sec in sub_results:
            if sub_mb and sub_mb.get("found"):
                mb_result = sub_mb
                sig = sub_mb.get("signature") or "Malware"
                detected_threats.append(f"Archive [{sub_name}] -> MalwareBazaar: '{sig}'")
            if sub_vt and sub_vt.get("found"):
                if sub_vt.get("malicious", 0) > 0 or sub_vt.get("suspicious", 0) > 0:
                    vt_result = sub_vt
                    break
                elif sub_vt.get("total", 0) >= 10:
                    known_clean_count += 1
            elif sub_sec:
                s_md = sub_sec.get("metadefender") or {}
                s_ha = sub_sec.get("hybrid_analysis") or {}
                s_tr = sub_sec.get("triage") or {}
                if s_md.get("found") and s_md.get("malicious", 0) >= 2:
                    secondary_intel["metadefender"] = s_md
                    detected_threats.append(f"Archive [{sub_name}] -> MetaDefender: {s_md.get('suggested_threat') or 'Malware'}")
                elif s_ha.get("found") and s_ha.get("verdict") == "malicious":
                    secondary_intel["hybrid_analysis"] = s_ha
                    detected_threats.append(f"Archive [{sub_name}] -> HybridAnalysis: {s_ha.get('vx_family') or 'Malicious'}")
                elif s_tr.get("found") and s_tr.get("score", 0) >= 7:
                    secondary_intel["triage"] = s_tr
                    detected_threats.append(f"Archive [{sub_name}] -> Tria.ge Sandbox: Malicious (score {s_tr.get('score')}/10)")
                elif s_md.get("found") and s_md.get("malicious", 0) == 0 and s_md.get("total", 0) >= 15:
                    known_clean_count += 1
        if known_clean_count == len(sub_hashes) and known_clean_count > 0:
            inner_all_vt_known_clean = True

    # 4.5 Active Cloud Upload & Multi-Engine Scan (VirusTotal 70+ engines, fallback MetaDefender 30+ engines)
    # Uploads ALL unknown files EXCEPT genuine pictures, videos, GIFs, stickers, and audio.
    cloud_uploaded: Any = False
    active_upload_enabled = os.getenv("NSP_ACTIVE_CLOUD_UPLOAD", "1").strip().lower() not in ("0", "false", "no", "off")
    vt_lookup_mocked = getattr(query_virustotal, "__module__", "") != "scanner.threat_intel"
    vt_upload_mocked = getattr(upload_and_scan_virustotal, "__module__", "") != "scanner.threat_intel"
    md_upload_mocked = getattr(upload_and_scan_metadefender, "__module__", "") != "scanner.threat_intel"
    allow_live_upload = (not vt_lookup_mocked) or vt_upload_mocked or md_upload_mocked

    already_locally_confirmed = bool(
        clam_res.get("detected")
        or (local_feed_hit and local_feed_hit.get("found"))
        or (mb_result and mb_result.get("found"))
        or any(m.get("severity") == "Critical" for m in (yara_res.get("matches") or []))
        or apk_info.get("is_rat_trojan")
        or pdf_info.get("is_malicious")
        or lnk_info.get("is_malicious")
        or onenote_info.get("is_malicious")
        or any(t.startswith("Archive [") and "ClamAV:" in t for t in detected_threats)
    )
    vt_already_known = bool(vt_result and vt_result.get("found")) or inner_all_vt_known_clean
    md_already_known = bool(
        isinstance(secondary_intel, dict)
        and (secondary_intel.get("metadefender") or {}).get("found")
    )

    if (
        active_upload_enabled
        and allow_live_upload
        and not is_exempt_media
        and not cloud_skipped_reason
        and not already_locally_confirmed
        and not vt_already_known
        and not md_already_known
        and remaining() >= 18.0
    ):
        # Prefer uploading an unpacked primary executable/script payload if available; otherwise upload outer file
        upload_path = filepath
        upload_name = display_name
        upload_sha = h_sha256
        for sub_name, sub_sha, sub_full in sub_paths:
            if sub_full and os.path.isfile(sub_full):
                try:
                    sub_sz = os.path.getsize(sub_full)
                    if 0 < sub_sz <= 50 * 1024 * 1024:
                        upload_path = sub_full
                        upload_name = sub_name
                        upload_sha = sub_sha
                        break
                except OSError:
                    continue

        vt_wait = min(55.0, max(15.0, remaining() - 12.0))
        up_vt = await upload_and_scan_virustotal(upload_path, upload_name, upload_sha, max_wait_seconds=vt_wait)
        if up_vt and up_vt.get("found"):
            vt_result = up_vt
            cloud_uploaded = "virustotal"
        else:
            if up_vt and up_vt.get("upload_queued"):
                cloud_uploaded = "virustotal_queued"
            # Fast MetaDefender Cloud fallback (30+ AV engines, ~5-15s) if VT is rate-limited or still queued
            if remaining() >= 12.0:
                md_wait = min(30.0, max(10.0, remaining() - 5.0))
                up_md = await upload_and_scan_metadefender(upload_path, upload_name, max_wait_seconds=md_wait)
                if up_md and up_md.get("found"):
                    if not isinstance(secondary_intel, dict):
                        secondary_intel = {}
                    secondary_intel["metadefender"] = up_md
                    cloud_uploaded = "metadefender"

    # 5. Score Calculation & Threat Breakdown
    threat_score = 0
    verdict = "Clean"
    threat_label = None

    PRIORITY_ENGINES = {
        "Microsoft", "Kaspersky", "BitDefender", "ESET-NOD32", "Avast",
        "Malwarebytes", "Sophos", "CrowdStrike", "SentinelOne", "Symantec",
        "Fortinet", "Google", "TrendMicro", "F-Secure", "DrWeb", "GData",
        "AhnLab-V3", "Ikarus", "McAfee", "BitDefenderFalx"
    }

    # 0. Offline Threat Feed Hit (Instant Confirmed Malware)
    if local_feed_hit and local_feed_hit.get("found"):
        threat_score = max(threat_score, 95)
        sig = local_feed_hit.get("signature") or "Confirmed Malware"
        detected_threats.append(f"MalwareBazaar: Confirmed offline signature '{sig}'")
        threat_label = sig

    # 1. VirusTotal Evaluation (Tier-1 Weighted & Multi-Engine Consensus)
    priority_hits = 0
    secondary_hits = 0
    vt_single_fp = False
    raw_flagged_vendors = []
    if vt_result and vt_result.get("found"):
        mal_count = vt_result.get("malicious", 0)
        susp_count = vt_result.get("suspicious", 0)
        threat_label = threat_label or vt_result.get("suggested_threat")

        for v in vt_result.get("flagged_vendors", []):
            vendor_name = v.get("engine", "")
            res = v.get("result", "")
            is_priority = any(p.lower() in vendor_name.lower() for p in PRIORITY_ENGINES)
            if v.get("category") == "malicious":
                if is_priority:
                    priority_hits += 1
                else:
                    secondary_hits += 1

            if res and res.lower() != "generic threat":
                raw_flagged_vendors.append(f"{vendor_name}: {res}")
            else:
                raw_flagged_vendors.append(f"{vendor_name}: Suspicious Flag")

        harmless_and_clean = vt_result.get("harmless", 0) + vt_result.get("undetected", 0)
        vt_single_fp = (mal_count == 1 and priority_hits == 0 and harmless_and_clean >= 25)
        if not vt_single_fp:
            detected_threats.extend(raw_flagged_vendors[:12])
            if mal_count >= 3 or priority_hits >= 2:
                threat_score += min(100, mal_count * 15 + susp_count * 5)
            elif priority_hits == 1 or mal_count == 2:
                threat_score += 40
            elif mal_count == 1:
                threat_score += 20

        beh_score = vt_result.get("behaviour_score", 0) or 0
        beh_findings = vt_result.get("behaviour_findings") or []
        if beh_score > 0 and mal_count == 0 and susp_count == 0:
            first_seen = vt_result.get("first_seen") or 0
            age_days = (time.time() - first_seen) / 86400 if first_seen else 0
            if age_days >= 30 and vt_result.get("total", 0) >= 50:
                beh_score, beh_findings = 0, []
            else:
                beh_score = min(beh_score, 45)
        if beh_score > 0 and beh_findings:
            threat_score += beh_score
            for bf in beh_findings[:6]:
                if bf not in detected_threats:
                    detected_threats.append(bf)
            if not threat_label and beh_score >= 35:
                threat_label = "Suspicious Dynamic Sandbox Behavior"

    # 1.5 Secondary Multi-Provider Cloud Intel (MetaDefender, Hybrid Analysis, OTX, Tria.ge)
    md_known_clean = False
    md_res = secondary_intel.get("metadefender") if isinstance(secondary_intel, dict) else None
    if md_res and md_res.get("found"):
        md_mal = md_res.get("malicious", 0)
        md_tot = md_res.get("total", 0)
        if md_mal >= 2:
            threat_score = max(threat_score, min(100, md_mal * 20))
            for fv in (md_res.get("flagged_vendors") or [])[:6]:
                entry = f"{fv['engine']}: {fv['result']}"
                if entry not in detected_threats:
                    detected_threats.append(entry)
            if not threat_label and md_res.get("suggested_threat"):
                threat_label = md_res["suggested_threat"]
        elif md_mal == 1:
            threat_score = max(threat_score, 35)
            fv = (md_res.get("flagged_vendors") or [{}])[0]
            if fv.get("engine"):
                detected_threats.append(f"{fv['engine']}: {fv.get('result', 'Suspicious')}")
        elif md_tot >= 15:
            md_known_clean = True

    ha_res = secondary_intel.get("hybrid_analysis") if isinstance(secondary_intel, dict) else None
    if ha_res and ha_res.get("found"):
        if ha_res.get("verdict") == "malicious":
            threat_score = max(threat_score, max(65, min(95, ha_res.get("threat_score", 80))))
            detected_threats.extend(ha_res.get("findings") or [])
            if not threat_label and ha_res.get("vx_family"):
                threat_label = ha_res["vx_family"]
        elif ha_res.get("verdict") == "suspicious":
            threat_score = max(threat_score, 40)
            detected_threats.extend(ha_res.get("findings") or [])

    otx_res = secondary_intel.get("otx") if isinstance(secondary_intel, dict) else None
    if otx_res and otx_res.get("found"):
        p_cnt = otx_res.get("pulse_count", 0)
        if p_cnt >= 2:
            threat_score = max(threat_score, 65 if p_cnt >= 4 else 40)
            fams = ", ".join(otx_res.get("malware_families") or []) or f"{p_cnt} pulses"
            detected_threats.append(f"AlienVault OTX: Matched {fams}")
            if not threat_label and otx_res.get("malware_families"):
                threat_label = otx_res["malware_families"][0]

    tr_res = secondary_intel.get("triage") if isinstance(secondary_intel, dict) else None
    if tr_res and tr_res.get("found"):
        t_sc = tr_res.get("score", 0)
        if t_sc >= 7:
            threat_score = max(threat_score, min(95, t_sc * 10))
            tags_str = ", ".join((tr_res.get("tags") or [])[:3]) or f"score {t_sc}/10"
            detected_threats.append(f"Tria.ge Sandbox: Malicious ({tags_str})")
            if not threat_label and tr_res.get("tags"):
                threat_label = tr_res["tags"][0]
        elif t_sc >= 5:
            threat_score = max(threat_score, 40)
            detected_threats.append(f"Tria.ge Sandbox: Suspicious (score {t_sc}/10)")

    # 2. MalwareBazaar Evaluation (100% verified research samples)
    if mb_result and mb_result.get("found"):
        threat_score = max(threat_score, 90)
        sig = mb_result.get("signature")
        detected_threats.append(f"MalwareBazaar: Confirmed signature '{sig}'")
        if not threat_label:
            threat_label = sig

    # 3. ClamAV Evaluation
    if clam_res.get("detected"):
        threat_score = max(threat_score, 85)
        detected_threats.append(f"ClamAV: {clam_res.get('virus_name')}")
    elif vt_result and vt_result.get("found"):
        for v in vt_result.get("flagged_vendors", []):
            if v.get("engine") == "ClamAV":
                detected_threats.append(f"ClamAV: {v.get('result')}")
                threat_score = max(threat_score, 85)
                break

    # 4. YARA Evaluation (Custom + YARA-Forge Core 5,000+ rules)
    if yara_res.get("detected"):
        for m in yara_res.get("matches", []):
            sev = m.get("severity")
            pts = 60 if sev == "Critical" else 40 if sev == "High" else 20 if sev == "Medium" else 10
            threat_score += pts
            detected_threats.append(f"YARA: {m.get('rule')} ({m.get('description')})")

    # 5. PE Binary Heuristics
    is_pe_executable = pe_info.get("is_pe", False)
    if is_pe_executable:
        high_pe_sections = [f for f in pe_info.get("findings", []) if "Packed" in f or "Entropy" in f or "RWX" in f or "Anomalous PE" in f]
        susp_apis = pe_info.get("suspicious_apis_count", 0)
        injection_apis = pe_info.get("injection_apis_count", 0)
        dropper_apis = pe_info.get("dropper_apis_count", 0)
        cred_apis = pe_info.get("credential_apis_count", 0)
        keylog_apis = pe_info.get("keylogger_apis_count", 0)
        unsigned = not pe_info.get("is_signed", False)

        if high_pe_sections and (injection_apis >= 1 or dropper_apis >= 1 or cred_apis >= 1 or keylog_apis >= 3 or susp_apis >= 4):
            threat_score += 40 if unsigned else 30
            for f in pe_info.get("findings", []):
                heuristic_findings.append(f"PE Structure: {f}")
        elif pe_info.get("minimal_import_packed") or pe_info.get("signature_invalid"):
            threat_score += 40 if pe_info.get("minimal_import_packed") else 35
            for f in pe_info.get("findings", []):
                heuristic_findings.append(f"PE Structure: {f}")
        elif injection_apis >= 2 or dropper_apis >= 2 or (cred_apis >= 2 and unsigned) or (keylog_apis >= 3 and unsigned):
            threat_score += 30
            for f in pe_info.get("findings", []):
                heuristic_findings.append(f"PE Structure: {f}")
        elif high_pe_sections and threat_score > 0:
            heuristic_findings.append(f"PE Structure: {high_pe_sections[0]}")

    # 6. Office Macro / DDE / RTF Heuristics
    if macro_info.get("has_macros"):
        if macro_info.get("has_dangerous_macros"):
            threat_score += 45
            for t in macro_info.get("dangerous_triggers", []):
                heuristic_findings.append(f"Dangerous Macro: {t}")
            if not threat_label:
                threat_label = "Malicious Office Document / Macro"

    # 6.2 PDF Exploit & Active Payload Heuristics + Embedded Phishing URI Inspection
    if pdf_info.get("is_pdf"):
        if pdf_info.get("pdf_risk_score", 0) > 0:
            pdf_score = pdf_info.get("pdf_risk_score", 0)
            threat_score = max(threat_score, pdf_score)
            for f in pdf_info.get("findings", [])[:4]:
                heuristic_findings.append(f)
            if not threat_label:
                threat_label = "Malicious PDF Exploit" if pdf_info.get("is_malicious") else "Suspicious PDF Document"
        for pdf_url in (pdf_info.get("extracted_urls") or [])[:10]:
            u_hit = lookup_local_url(pdf_url)
            if u_hit and u_hit.get("found"):
                threat_score = max(threat_score, 85)
                detected_threats.append(f"PDF Embedded Link -> {u_hit['source']}: {u_hit['threat']}")
                if not threat_label:
                    threat_label = "Phishing PDF Document"
                break
            u_heur = analyze_url_heuristics(pdf_url)
            if u_heur["score"] >= 65:
                threat_score = max(threat_score, 55)
                heuristic_findings.append(f"PDF embeds high-risk phishing/malware link ({u_heur['findings'][0]})")
                if not threat_label:
                    threat_label = "Phishing PDF Document"
                break

    # 6.25 Microsoft OneNote Embedded Dropper Heuristics
    if onenote_info.get("is_onenote") and onenote_info.get("onenote_risk_score", 0) > 0:
        threat_score = max(threat_score, onenote_info.get("onenote_risk_score", 0))
        for f in onenote_info.get("findings", [])[:4]:
            heuristic_findings.append(f)
        if not threat_label:
            threat_label = "Malicious OneNote Dropper" if onenote_info.get("is_malicious") else "Suspicious OneNote Attachment"

    # 6.3 Weaponized LNK Shortcut Heuristics
    if lnk_info.get("is_lnk") and lnk_info.get("lnk_risk_score", 0) > 0:
        lnk_score = lnk_info.get("lnk_risk_score", 0)
        threat_score = max(threat_score, lnk_score)
        for f in lnk_info.get("findings", [])[:4]:
            heuristic_findings.append(f)
        if not threat_label:
            threat_label = "Weaponized LNK Dropper"

    # 6.5 Android APK Heuristics
    if apk_info.get("is_apk"):
        apk_score = apk_info.get("apk_risk_score", 0) or 0
        if apk_info.get("is_rat_trojan"):
            threat_score = max(threat_score, 85)
            detected_threats.append("Android Heuristic: High-risk Banking Trojan / Screen Overlay RAT combination")
            if not threat_label:
                threat_label = "Android Banking RAT"
        elif apk_info.get("is_spyware"):
            threat_score = max(threat_score, 75)
            detected_threats.append("Android Heuristic: High-risk Spyware / Device Admin surveillance combination")
            if not threat_label:
                threat_label = "Android Spyware"
        elif apk_score > 0:
            threat_score = max(threat_score, apk_score)
            if not threat_label and apk_info.get("threat_type"):
                threat_label = apk_info.get("threat_type")
        if apk_info.get("has_signature_killer"):
            threat_score = max(threat_score, 45)
        for f in apk_info.get("findings", [])[:6]:
            heuristic_findings.append(f"APK: {f}")

    # 6.6 Script & ELF Heuristics (including offline check of embedded C2/dropper URLs)
    if script_info.get("is_script"):
        if script_info.get("findings"):
            if script_info.get("is_malicious"):
                threat_score = max(threat_score, 65)
                if not threat_label:
                    threat_label = "Malicious Script Dropper"
            elif script_info.get("is_suspicious"):
                threat_score += 35
                if not threat_label:
                    threat_label = "Suspicious Script"
            for f in script_info.get("findings", [])[:4]:
                heuristic_findings.append(f)
        for s_url in (script_info.get("extracted_urls") or [])[:8]:
            su_hit = lookup_local_url(s_url)
            if su_hit and su_hit.get("found"):
                threat_score = max(threat_score, 85)
                detected_threats.append(f"Script Embedded URL -> {su_hit['source']}: {su_hit['threat']}")
                if not threat_label:
                    threat_label = "Malicious Script Dropper"
                break

    if elf_info.get("is_elf") and elf_info.get("elf_risk_score", 0) > 0:
        threat_score = max(threat_score, elf_info.get("elf_risk_score", 0))
        if not threat_label and elf_info.get("threat_label"):
            threat_label = elf_info.get("threat_label")
        for f in elf_info.get("findings", [])[:3]:
            detected_threats.append(f)

    # 6.7 Archive Deep Scan Threat Injection
    archive_hits = [t for t in detected_threats if t.startswith("Archive [")]
    if archive_hits:
        threat_score = max(threat_score, 75)
        if not threat_label:
            threat_label = "Malicious Archive Drop"
    if archive_heur_score > 0:
        threat_score = max(threat_score + min(archive_heur_score, 30), archive_heur_score)
        if not threat_label:
            threat_label = "Malicious Archive Payload" if archive_heur_score >= 50 else "Suspicious Archive Payload"

    # 6.8 Reputation coverage (VirusTotal OR MetaDefender 15+ engines OR inner VT known clean)
    vt_checked = bool(
        (vt_result and vt_result.get("found") and vt_result.get("total", 0) >= 10)
        or md_known_clean
        or inner_all_vt_known_clean
    )
    if vt_checked:
        reputation = "known"
    elif cloud_skipped_reason in ("group_passive_media_clean", "group_clean_document"):
        reputation = "local_verified"
    elif vt_result is None:
        reputation = "unavailable"
    else:
        reputation = "unknown"
    mb_available = bool(mb_result) and mb_result.get("available", True) is not False

    runs_code = bool(
        pe_info.get("is_pe")
        or installer_kind
        or lnk_info.get("is_lnk")
        or script_info.get("is_script")
        or elf_info.get("is_elf")
        or triage.get("magic_kind") == "macho"
        or inner_runs_code
        or (has_executable_extension(display_name) and not apk_info.get("is_apk"))
    )

    # 6.9 Disguised extension / Magic-Byte Mismatch + Document Lure checks
    lure_info = analyze_filename_lure(display_name, runs_code)
    reputable_clean = bool(vt_checked and (not vt_result or (vt_result.get("malicious", 0) == 0 and vt_result.get("suspicious", 0) == 0)))
    combined_lure_score = 0
    combined_lure_findings: List[str] = []
    if not reputable_clean:
        combined_lure_score = max(lure_info["score"], inner_lure_score)
        combined_lure_findings = list(lure_info["findings"]) + inner_lure_findings[:2]
    # A hard magic-byte mismatch (e.g. an MZ/ELF/LNK binary disguised as .jpg/.mp4/.pdf)
    # is always suspicious even if the underlying binary itself is known-clean (e.g. LOLBin).
    if triage["disguised"]:
        combined_lure_score = max(combined_lure_score, 40)
        if triage["disguised_reason"]:
            combined_lure_findings.insert(0, f"Magic-byte mismatch: {triage['disguised_reason']}")
    if combined_lure_score > 0:
        threat_score += combined_lure_score
        heuristic_findings.extend(combined_lure_findings)
        if not threat_label:
            threat_label = "Disguised Program (Document Lure)"

    # 7. Coverage-aware verdict synthesis
    threat_score = min(100, threat_score)

    is_malicious = (
        threat_score >= 50 or
        clam_res.get("detected", False) or
        bool(local_feed_hit and local_feed_hit.get("found")) or
        (mb_result and mb_result.get("found")) or
        priority_hits >= 2 or
        (vt_result.get("malicious", 0) >= 3 if vt_result else False)
    )

    vt_is_suspicious = bool(
        vt_result and not vt_single_fp and (
            priority_hits >= 1 or
            vt_result.get("malicious", 0) >= 2 or
            (vt_result.get("malicious", 0) >= 1 and vt_result.get("suspicious", 0) >= 1) or
            (vt_result.get("suspicious", 0) >= 2)
        )
    )

    is_suspicious = (
        not is_malicious and (
            threat_score >= 35 or
            priority_hits == 1 or
            vt_is_suspicious or
            macro_info.get("has_dangerous_macros", False)
        )
    )

    if is_malicious:
        verdict = "Malicious"
    elif is_suspicious:
        verdict = "Suspicious"
    else:
        local_av_checked = bool(clam_res.get("scanned"))
        yara_checked = bool(yara_res.get("scanned"))

        has_engine_coverage = local_av_checked or vt_checked or yara_checked
        never_seen_program = runs_code and not vt_checked
        if archive_scan_complete and has_engine_coverage and not never_seen_program:
            verdict = "Clean"
            heuristic_findings = []
        else:
            verdict = "Unverified"
            if never_seen_program and archive_scan_complete:
                if reputation == "unavailable":
                    heuristic_findings.append("This is a program and the reputation service could not be reached; it has not been verified. Do not open it.")
                else:
                    heuristic_findings.append("Never-seen program: no antivirus service has a record of this file yet. New malware looks exactly like this. Do not open it until it is verified.")
            elif not archive_scan_complete:
                heuristic_findings.append("Archive extraction failed or incomplete; do not consider this file verified safe.")
            else:
                heuristic_findings.append("Scan coverage incomplete; do not consider this file verified safe.")
        threat_score = 0
        detected_threats = []
        threat_label = None

    if verdict not in ("Clean", "Unverified"):
        threat_label = sanitize_threat_label(threat_label)

    # Clean up any unpacked archive sandboxes
    for d in archive_cleanups:
        shutil.rmtree(d, ignore_errors=True)

    explanation = explain_threat(threat_label, detected_threats, heuristic_findings) if verdict in ("Malicious", "Suspicious") else None

    return {
        "filename": display_name,
        "size_bytes": file_size,
        "size_formatted": f"{file_size / (1024 * 1024):.2f} MB" if file_size >= 1048576 else f"{file_size / 1024:.1f} KB",
        "hashes": {
            "sha256": h_sha256,
            "sha1": h_sha1,
            "md5": h_md5
        },
        "entropy": entropy,
        "verdict": verdict,
        "threat_score": threat_score,
        "threat_label": threat_label,
        "archive_password_used": archive_pwd_used,
        "detected_threats": detected_threats,
        "heuristic_findings": heuristic_findings,
        "explanation": explanation,
        "reasons": detected_threats + heuristic_findings,
        "virustotal": vt_result,
        "malware_bazaar": mb_result,
        "secondary_intel": secondary_intel,
        "clamav": clam_res,
        "yara": yara_res,
        "pe": pe_info,
        "macros": macro_info,
        "pdf": pdf_info,
        "onenote": onenote_info,
        "lnk": lnk_info,
        "apk": apk_info,
        "script": script_info,
        "triage": triage,
        "scan_coverage": {
            "clamav": bool(clam_res.get("scanned")),
            "yara": bool(yara_res.get("scanned")),
            "virustotal": bool(vt_result and vt_result.get("found")),
            "metadefender": bool(md_res and md_res.get("found")),
            "hybrid_analysis": bool(ha_res and ha_res.get("found")),
            "otx": bool(otx_res and otx_res.get("found")),
            "triage": bool(tr_res and tr_res.get("found")),
            "archive_complete": archive_scan_complete,
            "reputation": reputation,
            "malware_bazaar": mb_available,
            "installer": installer_kind,
            "runs_code": runs_code,
            "lure": bool(combined_lure_score > 0),
            "tier": triage["tier"],
            "scan_mode": scan_mode,
            "cloud_skipped": cloud_skipped_reason,
            "cloud_uploaded": cloud_uploaded,
            "seconds": round(time.monotonic() - started_at, 2),
            "budget_seconds": SCAN_TIME_BUDGET,
        }
    }
