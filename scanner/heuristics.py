import base64
import gzip
import math
import os
import re
import struct
import zipfile
import zlib
from typing import Dict, Any, List

_OFFICE_EXTENSIONS = {
    ".doc", ".docm", ".docx", ".dot", ".dotm",
    ".xls", ".xlsm", ".xlsx", ".xla", ".xlam", ".xlsb", ".slk",
    ".ppt", ".pptm", ".pptx", ".ppsm", ".potm",
    ".rtf", ".mht", ".mhtml", ".xml", ".mso",
}
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP_MAGIC = b"PK\x03\x04"
_LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00"

_PACKER_SECTION_NAMES = {
    "upx0", "upx1", "upx2", ".upx0", ".upx1",
    ".aspack", ".adata", ".vmp0", ".vmp1", ".vmp2",
    ".themida", ".winlice", ".enigma1", ".enigma2",
    ".mpress1", ".mpress2", ".petite", ".nsp0", ".nsp1",
    "mew", ".packed",
}

_B64_BLOB_RE = re.compile(rb"[A-Za-z0-9+/]{36,}={0,2}")
_PS_ENC_RE = re.compile(
    r"(?:-(?:enc(?:odedcommand)?|ec|e))\s+['\"]?([A-Za-z0-9+/]{24,}={0,2})['\"]?",
    re.IGNORECASE,
)


def calculate_entropy(data: bytes) -> float:
    """Calculates Shannon entropy of raw bytes (0.0 to 8.0) using C-level byte counting."""
    if not data:
        return 0.0
    length = len(data)
    entropy = 0.0
    log2 = math.log2
    for b in range(256):
        count = data.count(b)
        if count:
            p = count / length
            entropy -= p * log2(p)
    return round(entropy, 2)


def analyze_pe_heuristics(filepath: str) -> Dict[str, Any]:
    """Inspects Windows Portable Executable headers, sections, digital signature presence,
    packer markers, anomalous entrypoints, TLS callbacks, overlays, and suspicious imports."""
    try:
        with open(filepath, "rb") as f:
            if f.read(2) != b"MZ":
                return {"is_pe": False}
    except OSError:
        return {"is_pe": False}

    try:
        import pefile
    except ImportError:
        return {"available": False}

    pe = None
    try:
        pe = pefile.PE(filepath, fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
            ]
        )

        findings: List[str] = []
        injection_apis = {
            "VirtualAllocEx", "VirtualAllocExNuma", "WriteProcessMemory",
            "NtWriteVirtualMemory", "ZwWriteVirtualMemory", "CreateRemoteThread",
            "CreateRemoteThreadEx", "RtlCreateUserThread", "SetWindowsHookExA",
            "SetWindowsHookExW", "QueueUserAPC", "NtUnmapViewOfSection",
            "ZwUnmapViewOfSection", "NtMapViewOfSection", "SetThreadContext",
            "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtCreateThreadEx",
        }
        dropper_apis = {
            "URLDownloadToFileA", "URLDownloadToFileW",
            "URLDownloadToCacheFileA", "URLDownloadToCacheFileW",
            "InternetOpenUrlA", "InternetOpenUrlW",
            "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest",
        }
        credential_apis = {
            "CryptUnprotectData", "MiniDumpWriteDump",
            "CredEnumerateA", "CredEnumerateW", "LsaEnumerateLogonSessions",
        }
        keylogger_apis = {
            "GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW",
            "AttachThreadInput", "GetForegroundWindow", "GetClipboardData",
        }
        suspicious_apis = injection_apis | dropper_apis | credential_apis | {
            "InternetOpenA", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
            "VirtualProtect", "VirtualProtectEx", "AdjustTokenPrivileges",
            "NtQueryInformationProcess", "AmsiScanBuffer", "EtwEventWrite",
        }

        imported_suspicious = []
        imported_all = set()
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    name = imp.name.decode("utf-8", errors="ignore") if imp.name else ""
                    if name:
                        imported_all.add(name)
                    if name in suspicious_apis:
                        imported_suspicious.append(name)

        if imported_suspicious:
            findings.append(f"Suspicious API imports: {', '.join(sorted(set(imported_suspicious))[:8])}")

        keylog_hits = sorted(imported_all & keylogger_apis)
        if len(keylog_hits) >= 3:
            findings.append(f"Keylogger/Spyware API combination: {', '.join(keylog_hits[:4])}")

        # Authenticode signature presence & structural validation
        sec_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        has_signature = False
        signature_invalid = False
        try:
            if hasattr(pe, "OPTIONAL_HEADER") and len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > sec_idx:
                sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx]
                sec_off = int(getattr(sec_dir, "VirtualAddress", 0) or 0)
                sec_sz = int(getattr(sec_dir, "Size", 0) or 0)
                if sec_off and sec_sz > 0:
                    fsize = os.path.getsize(filepath)
                    if sec_sz < 16 or sec_off + sec_sz > fsize:
                        signature_invalid = True
                    else:
                        with open(filepath, "rb") as sf:
                            sf.seek(sec_off)
                            cert_hdr = sf.read(min(sec_sz, 64))
                        if len(cert_hdr) >= 12:
                            dw_len, w_rev, w_type = struct.unpack("<IHH", cert_hdr[:8])
                            # WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002; PKCS#7 starts with ASN.1 SEQUENCE (0x30)
                            if w_type == 0x0002 and dw_len >= 16 and dw_len <= sec_sz + 8 and cert_hdr[8] == 0x30:
                                has_signature = True
                            else:
                                signature_invalid = True
                        else:
                            signature_invalid = True
        except Exception:
            has_signature = False

        if signature_invalid:
            findings.append("Malformed or tampered PE Authenticode certificate table")

        high_entropy_sections = []
        rwx_sections = []
        packer_sections = []
        ep_rva = getattr(getattr(pe, "OPTIONAL_HEADER", None), "AddressOfEntryPoint", 0) or 0
        ep_anomalous = False

        for idx, section in enumerate(pe.sections):
            s_name = section.Name.decode("utf-8", errors="ignore").strip("\x00") or "unnamed"
            s_lower = s_name.lower()
            s_entropy = section.get_entropy()
            if s_entropy > 7.3:
                high_entropy_sections.append(f"{s_name} ({s_entropy:.2f})")
            if s_lower in _PACKER_SECTION_NAMES:
                packer_sections.append(s_name)
            chars = getattr(section, "Characteristics", 0) or 0
            # IMAGE_SCN_MEM_EXECUTE (0x20000000) & IMAGE_SCN_MEM_WRITE (0x80000000)
            if (chars & 0x20000000) and (chars & 0x80000000):
                rwx_sections.append(s_name)
            # Entrypoint inside writable section or packer section
            vaddr = getattr(section, "VirtualAddress", 0) or 0
            vsize = max(getattr(section, "Misc_VirtualSize", 0) or 0, getattr(section, "SizeOfRawData", 0) or 0)
            if ep_rva and vaddr <= ep_rva < vaddr + vsize:
                if (chars & 0x80000000) or s_lower in _PACKER_SECTION_NAMES:
                    ep_anomalous = True

        if packer_sections:
            findings.append(f"Packed/Obfuscated PE section names: {', '.join(packer_sections[:4])}")
        if high_entropy_sections:
            findings.append(f"Packed/Encrypted PE sections: {', '.join(high_entropy_sections)}")
        if rwx_sections:
            findings.append(f"Writable+Executable (RWX) PE sections: {', '.join(rwx_sections[:4])}")
        if ep_anomalous:
            findings.append("Anomalous PE entrypoint inside writable or packed section")
        if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
            findings.append("PE TLS callback table present (pre-entrypoint execution)")

        imphash = None
        try:
            imphash = pe.get_imphash()
        except Exception:
            pass

        # Minimal-import packed loader check (classic stub resolving all APIs dynamically at runtime)
        dynamic_resolvers = {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress"}
        minimal_import_packed = bool(
            (high_entropy_sections or packer_sections)
            and 0 < len(imported_all) <= 12
            and len(imported_all & dynamic_resolvers) >= 2
            and not has_signature
        )
        if minimal_import_packed:
            findings.append(
                f"Minimal-import packed loader stub ({len(imported_all)} total imports with dynamic API resolution)"
            )

        return {
            "is_pe": True,
            "imphash": imphash,
            "machine": hex(pe.FILE_HEADER.Machine),
            "is_signed": has_signature,
            "signature_invalid": signature_invalid,
            "minimal_import_packed": minimal_import_packed,
            "total_imports": len(imported_all),
            "suspicious_apis_count": len(set(imported_suspicious)),
            "injection_apis_count": len(set(imported_suspicious) & injection_apis),
            "dropper_apis_count": len(set(imported_suspicious) & dropper_apis),
            "credential_apis_count": len(set(imported_suspicious) & credential_apis),
            "keylogger_apis_count": len(keylog_hits),
            "rwx_sections_count": len(rwx_sections),
            "packer_sections_count": len(packer_sections),
            "ep_anomalous": ep_anomalous,
            "findings": findings,
        }
    except Exception:
        return {"is_pe": False}
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass


def _might_contain_office_macros(filepath: str) -> bool:
    """Fast header & container pre-check to avoid invoking VBA_Parser on unrelated binary/text files."""
    try:
        ext = os.path.splitext(filepath)[1].lower()
        with open(filepath, "rb") as f:
            head = f.read(64)
        if not head:
            return False
        if head.startswith(_OLE_MAGIC):
            return True
        if head.startswith(_ZIP_MAGIC):
            if ext in _OFFICE_EXTENSIONS:
                return True
            if ext in (".apk", ".jar", ".xpi"):
                return False
            # Check if ZIP contains any VBA project or Office stream
            if zipfile.is_zipfile(filepath):
                with zipfile.ZipFile(filepath, "r") as zf:
                    for name in zf.namelist()[:120]:
                        low = name.lower()
                        if "vbaproject" in low or low.endswith(".bin") or low.startswith(("word/", "xl/", "ppt/")):
                            return True
            return False
        head_stripped = head.lstrip()
        if head_stripped.startswith((b"{\\rtf", b"<?xml", b"<?mso", b"MIME-Version:", b"ID;P")):
            return True
        return ext in _OFFICE_EXTENSIONS
    except Exception:
        return False


def _analyze_office_structure(filepath: str) -> List[str]:
    """Complementary pure-Python Office OOXML/RTF exploit detector:
    catches Remote Template Injection, DDE/DDEAUTO fields, XLM 4.0 macros, and RTF Equation exploits
    even when no traditional VBA macro stream exists."""
    triggers: List[str] = []
    try:
        with open(filepath, "rb") as f:
            head = f.read(4096)
        # RTF exploit vectors (Equation Editor CVE-2017-11882 / objautlink / objupdate)
        if head.lstrip().startswith(b"{\\rtf"):
            with open(filepath, "rb") as f:
                rtf_body = f.read(2 * 1024 * 1024)
            low = rtf_body.lower()
            if (b"equation.3" in low or b"02ce0200" in low) and (b"\\objdata" in low or b"\\objautlink" in low or b"\\objupdate" in low):
                triggers.append("RTF Equation Editor / Embedded OLE Exploit (\\objdata + Equation.3)")
            elif b"\\objautlink" in low and (b"http://" in low or b"https://" in low or b"\\\\" in low):
                triggers.append("RTF External Object Auto-Link (\\objautlink remote fetch)")
            return triggers

        # OOXML container checks (Remote Template Injection, DDEAUTO, external OLE objects, vbaProject.bin)
        if head.startswith(_ZIP_MAGIC) and zipfile.is_zipfile(filepath):
            with zipfile.ZipFile(filepath, "r") as zf:
                names = zf.namelist()[:250]
                for name in names:
                    low_name = name.lower()
                    if low_name.endswith(".rels"):
                        try:
                            data = zf.read(name)[:262144].decode("utf-8", errors="ignore")
                        except Exception:
                            continue
                        if 'targetmode="external"' in data.lower():
                            if any(k in data.lower() for k in ("attachedtemplate", "oleobject", "frame", "subdocument")):
                                if re.search(r'target=["\'](?:https?://|file://|\\\\|mhtml:)', data, re.IGNORECASE):
                                    triggers.append(f"OOXML Remote Template / External OLE Injection ({os.path.basename(name)})")
                    elif low_name in ("word/document.xml", "xl/workbook.xml") or low_name.startswith("xl/macrosheets/"):
                        if low_name.startswith("xl/macrosheets/"):
                            triggers.append(f"Excel XLM 4.0 Macro Sheet ({low_name})")
                            continue
                        try:
                            data = zf.read(name)[:524288].decode("utf-8", errors="ignore")
                        except Exception:
                            continue
                        low_xml = data.lower()
                        if ("ddeauto" in low_xml or "dde " in low_xml) and any(
                            k in low_xml for k in ("powershell", "cmd.exe", "mshta", "wscript", "certutil", "bitsadmin")
                        ):
                            triggers.append("Office DDE / DDEAUTO Command Execution Field")
    except Exception:
        pass
    return triggers


def analyze_office_macros(filepath: str) -> Dict[str, Any]:
    """Analyzes Microsoft Office documents for malicious embedded VBA macros,
    DDE command execution, XLM 4.0 macros, RTF exploits, and OOXML remote template injection."""
    if not _might_contain_office_macros(filepath):
        return {"has_macros": False, "has_dangerous_macros": False}

    structural_triggers = _analyze_office_structure(filepath)
    dangerous_triggers = list(structural_triggers)
    autoexec_triggers: List[str] = []
    has_vba = False

    vba = None
    try:
        from oletools.olevba import VBA_Parser
        vba = VBA_Parser(filepath)
        if vba.detect_vba_macros():
            has_vba = True
            results = vba.analyze_macros()
            for kw_type, keyword, description in results:
                if kw_type in ("Suspicious", "IOC"):
                    dangerous_triggers.append(f"{keyword}: {description}")
                elif kw_type == "AutoExec":
                    autoexec_triggers.append(f"{keyword}: {description}")
    except Exception:
        pass
    finally:
        if vba is not None:
            try:
                vba.close()
            except Exception:
                pass

    if not has_vba and not structural_triggers:
        return {"has_macros": False, "has_dangerous_macros": False}

    has_autoexec = len(autoexec_triggers) > 0
    has_exec_dropper = any(
        any(
            k in trig.lower()
            for k in (
                "shell", "powershell", "cmd.exe", "urldownload", "xmlhttp",
                "winhttp", "virtualalloc", "wscript", "createobject", "adodb.stream",
                "remote template", "ddeauto", "dde command", "equation editor", "xlm 4.0",
            )
        )
        for trig in dangerous_triggers
    )
    is_dangerous = (
        bool(structural_triggers)
        or (has_autoexec and (has_exec_dropper or len(dangerous_triggers) >= 2))
        or has_exec_dropper
    )

    return {
        "has_macros": True,
        "has_dangerous_macros": is_dangerous,
        "dangerous_triggers": dangerous_triggers[:8],
        "autoexec_triggers": autoexec_triggers[:4],
    }


_PDF_HEX_NAME_RE = re.compile(rb"#([0-9a-fA-F]{2})")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_PDF_URI_RE = re.compile(rb"/URI\s*\((https?://[^)\s]{4,300})\)", re.IGNORECASE)


def _unescape_pdf_hex_names(data: bytes) -> bytes:
    """Normalizes PDF #XX hex-escaped name tokens (e.g. /J#61vaScript -> /JavaScript)."""
    if b"#" not in data:
        return data
    def _repl(m: re.Match) -> bytes:
        val = int(m.group(1), 16)
        return bytes([val]) if 33 <= val <= 126 else m.group(0)
    return _PDF_HEX_NAME_RE.sub(_repl, data)


def _decompress_pdf_streams(body: bytes, max_streams: int = 40, max_per_stream: int = 262144, max_total: int = 4 * 1024 * 1024) -> bytes:
    """Safely inflates bounded FlateDecode/ObjStm streams inside a PDF to reveal hidden JS, Launch, and URI payloads."""
    chunks: List[bytes] = []
    total = 0
    seen = 0
    for m in _PDF_STREAM_RE.finditer(body):
        if seen >= max_streams or total >= max_total:
            break
        raw_stream = m.group(1)
        if not raw_stream or len(raw_stream) > 1024 * 1024:
            continue
        # Only attempt zlib inflate on streams that start with common zlib header bytes (0x78 ...)
        if raw_stream[0] != 0x78:
            continue
        seen += 1
        try:
            decomp = zlib.decompressobj()
            out = decomp.decompress(raw_stream, max_per_stream)
            if out:
                chunks.append(out)
                total += len(out)
        except Exception:
            continue
    return b"\n".join(chunks)


def analyze_pdf_heuristics(filepath: str) -> Dict[str, Any]:
    """Inspects PDF documents (including FlateDecode compressed streams & #XX hex-escaped names)
    for active exploit and malware/phishing delivery vectors:
    - /Launch command execution actions
    - /OpenAction or /AA paired with /JavaScript or /JS
    - Embedded executable/script files (/EmbeddedFile)
    - /XFA + /JavaScript exploit chains
    - Direct executable download /URI links & extracted phishing /URI links
    Calibrated for near-zero false positives on ordinary benign PDFs.
    """
    try:
        with open(filepath, "rb") as f:
            head = f.read(1024)
            if b"%PDF-" not in head:
                return {"is_pdf": False}
            f.seek(0)
            raw_body = f.read(6 * 1024 * 1024)
    except Exception:
        return {"is_pdf": False}

    inflated = _decompress_pdf_streams(raw_body)
    body = _unescape_pdf_hex_names(raw_body)
    if inflated:
        body = body + b"\n" + _unescape_pdf_hex_names(inflated)

    findings: List[str] = []
    score = 0

    has_open_action = bool(re.search(rb"/OpenAction\b", body))
    has_aa = bool(re.search(rb"/AA\b", body))
    has_js = bool(re.search(rb"/(?:JavaScript|JS)\b", body))
    has_launch = bool(re.search(rb"/Launch\b", body))
    has_embedded = bool(re.search(rb"/EmbeddedFile\b", body))
    has_xfa = bool(re.search(rb"/XFA\b", body))

    # 1. /Launch action (executes external program/command when opened)
    if has_launch:
        if re.search(rb"(?:cmd\.exe|powershell|mshta|wscript|cscript|/Win\b|\.exe\b|\.bat\b|\.ps1\b)", body, re.IGNORECASE):
            findings.append("PDF /Launch action invoking Windows command or executable")
            score = max(score, 75)
        else:
            findings.append("PDF /Launch external action present")
            score = max(score, 45)

    # 2. Automatic JavaScript execution (/OpenAction or /AA + /JavaScript or /JS)
    if has_js and (has_open_action or has_aa):
        js_evasion = bool(
            re.search(rb"(?:eval\s*\(|unescape\s*\(|fromCharCode|exportDataObject|util\.printf|app\.launchURL|getAnnots|Collab\.)", body, re.IGNORECASE)
        )
        if js_evasion:
            findings.append("PDF automatic JavaScript (/OpenAction+/JS) with obfuscation or exploit API calls")
            score = max(score, 70)
        else:
            findings.append("PDF triggers embedded JavaScript automatically on open (/OpenAction + /JavaScript)")
            score = max(score, 40)

    # 3. Embedded executable or script inside PDF container
    if has_embedded:
        emb_exec = re.search(
            rb"/F\s*\([^)]{1,120}\.(?:exe|scr|dll|bat|cmd|ps1|vbs|js|hta|lnk|msi|apk|jar|iso)\)",
            body,
            re.IGNORECASE,
        )
        if emb_exec:
            findings.append("PDF embeds an executable or script attachment (/EmbeddedFile)")
            score = max(score, 65)

    # 4. XFA dynamic form with JavaScript
    if has_xfa and has_js and (has_open_action or has_aa):
        findings.append("PDF combines XFA form engine with automatic JavaScript")
        score = max(score, 50)

    # 5. Direct executable download link in /URI + collect embedded URLs for offline phishing DB lookup
    uri_exec = re.search(
        rb"/URI\s*\(https?://[^)\s]{4,240}\.(?:exe|scr|bat|cmd|ps1|vbs|hta|msi|apk|iso|lnk)\b",
        body,
        re.IGNORECASE,
    )
    if uri_exec:
        findings.append("PDF contains clickable /URI link pointing directly to an executable payload")
        score = max(score, 45)

    extracted_urls: List[str] = []
    seen_urls = set()
    for um in _PDF_URI_RE.finditer(body):
        u_str = um.group(1).decode("utf-8", errors="ignore").strip()
        if u_str and u_str not in seen_urls:
            seen_urls.add(u_str)
            extracted_urls.append(u_str)
        if len(extracted_urls) >= 15:
            break

    return {
        "is_pdf": True,
        "findings": findings[:6],
        "extracted_urls": extracted_urls,
        "pdf_risk_score": min(90, score),
        "is_malicious": score >= 60,
        "is_suspicious": score >= 40,
    }


def analyze_lnk_heuristics(filepath: str) -> Dict[str, Any]:
    """Inspects Windows ShellLink (.lnk) binary shortcuts for weaponized command-line droppers."""
    try:
        with open(filepath, "rb") as f:
            head = f.read(8)
            if head != _LNK_MAGIC:
                return {"is_lnk": False}
            body = head + f.read(512 * 1024)
    except Exception:
        return {"is_lnk": False}

    # Extract both ASCII and UTF-16LE readable strings from the binary LNK
    ascii_text = body.decode("latin-1", errors="ignore")
    utf16_chunks = re.findall(rb"(?:[\x20-\x7e]\x00){4,}", body)
    utf16_text = " ".join(c.decode("utf-16-le", errors="ignore") for c in utf16_chunks)
    combined = (ascii_text + "\n" + utf16_text).lower()
    # Strip Windows caret obfuscation (e.g. p^o^w^e^r^s^h^e^l^l)
    deobf = combined.replace("^", "").replace("`", "")

    findings: List[str] = []
    score = 0

    lolbins = [
        ("powershell", "PowerShell execution"),
        ("pwsh", "PowerShell Core execution"),
        ("mshta", "MSHTA remote script execution"),
        ("cmd.exe", "CMD shell execution"),
        ("rundll32", "Rundll32 DLL/script execution"),
        ("regsvr32", "Regsvr32 scriptlet execution"),
        ("certutil", "CertUtil downloader"),
        ("bitsadmin", "BITSAdmin downloader"),
        ("wscript", "WScript host execution"),
        ("cscript", "CScript host execution"),
        ("conhost", "Headless Conhost execution"),
        ("forfiles", "Forfiles indirect command execution"),
        ("curl.exe", "Curl remote payload fetch"),
    ]
    matched_bins = [desc for tok, desc in lolbins if tok in deobf]

    has_url = bool(re.search(r"https?://|\\\\[0-9]{1,3}\.[0-9]{1,3}\.", deobf))
    has_hidden = any(k in deobf for k in ("-w hidden", "-windowstyle hidden", "-nop", "-ep bypass", "-executionpolicy bypass", "--headless"))
    has_encoded = any(k in deobf for k in ("-enc", "-encodedcommand", "frombase64string", "iex(", "invoke-expression", "downloadstring", "downloadfile"))

    if matched_bins and (has_url or has_encoded or has_hidden):
        findings.append(f"Weaponized LNK shortcut invoking {', '.join(matched_bins[:3])}")
        score = 75 if (has_url or has_encoded) else 55
        if has_url:
            findings.append("LNK command line references remote HTTP/UNC payload destination")
        if has_encoded:
            findings.append("LNK uses encoded or dynamic in-memory script execution")
        if has_hidden:
            findings.append("LNK hides execution window or bypasses ExecutionPolicy")
    elif len(matched_bins) >= 2:
        findings.append(f"LNK chains multiple system interpreters ({', '.join(matched_bins[:3])})")
        score = 45

    return {
        "is_lnk": True,
        "findings": findings[:6],
        "lnk_risk_score": score,
        "is_malicious": score >= 65,
        "is_suspicious": score >= 40,
    }


def analyze_apk_heuristics(filepath: str) -> Dict[str, Any]:
    """
    Deep static analyzer for Android APK packages (detected by ZIP magic + AndroidManifest.xml
    so disguised .zip/.bin APKs are never skipped):
    - Manifest dangerous permission combinations (Banking RAT / Spyware / Dropper)
    - Unregistered / secondary DEX payloads (e.g., assets.dex, assets/*.dex, embedded .jar/.apk)
    - Disguised DEX/ELF/APK payloads hidden inside assets/ or res/raw/ under fake extensions
    - Dynamic runtime code loading (InMemoryDexClassLoader, DexClassLoader)
    - Root / native shell command execution (Runtime.exec("su"), /system/bin/su, Superuser.apk)
    - APK signature verification bypasses & hooking frameworks (KillerApplication, Xposed, Frida, Substrate)
    - Debug signing certificate paired with high-risk permissions
    - Anti-decompiler / dedexer crash exploits and repackaged binary patchers (e.g. rospatch/*.nxs)
    """
    try:
        with open(filepath, "rb") as f:
            if f.read(4) != _ZIP_MAGIC:
                return {"is_apk": False}
        if not zipfile.is_zipfile(filepath):
            return {"is_apk": False}
        with zipfile.ZipFile(filepath, "r") as zf:
            namelist = zf.namelist()
            if "AndroidManifest.xml" not in namelist:
                return {"is_apk": False}
            try:
                raw_manifest = zf.read("AndroidManifest.xml")
            except (RuntimeError, zipfile.BadZipFile, OSError):
                raw_manifest = b""

            dangerous_perms = {
                "BIND_ACCESSIBILITY_SERVICE": "Abuses Accessibility Service (Keylogging & UI takeover)",
                "BIND_DEVICE_ADMIN": "Requests Device Administrator privileges (prevents uninstall / locks device)",
                "RECEIVE_SMS": "Intercepts incoming SMS 2FA codes",
                "READ_SMS": "Reads user SMS messages",
                "SEND_SMS": "Sends unauthorized SMS messages",
                "SYSTEM_ALERT_WINDOW": "Displays screen overlay / fake banking login window",
                "REQUEST_INSTALL_PACKAGES": "Silently downloads and installs unknown APKs",
                "RECORD_AUDIO": "Captures microphone audio secretly",
                "READ_PHONE_STATE": "Harvests IMEI and device hardware identifiers",
                "READ_CALL_LOG": "Reads user phone call history",
                "READ_CONTACTS": "Harvests user address book and contacts",
                "CAMERA": "Captures camera photos/video",
            }
            findings: List[str] = []
            flagged: List[str] = []
            for perm, desc in dangerous_perms.items():
                if perm.encode("utf-8") in raw_manifest or perm.encode("utf-16le") in raw_manifest:
                    findings.append(f"{perm} ({desc})")
                    flagged.append(perm)

            # 1. Detect non-standard / secondary DEX files (outside classes[N].dex)
            std_dex_re = re.compile(r"^classes\d*\.dex$", re.IGNORECASE)
            all_dex_files = [n for n in namelist if n.lower().endswith(".dex")]
            hidden_dex_files = [n for n in all_dex_files if not std_dex_re.match(n)]
            custom_patcher_files = [
                n for n in namelist
                if ("rospatch/" in n.lower() and n.lower().endswith(".nxs"))
                or any(k in n.lower() for k in ("libmodmenu", "libcheat", "libxhook", "libsubstrate", "frida-gadget"))
            ]

            has_sig_killer = (
                b"KillerApplication" in raw_manifest
                or "KillerApplication".encode("utf-16le") in raw_manifest
            )
            has_dynamic_dex_loader = False
            has_in_memory_dex = False
            has_root_su_exec = False
            has_dedex_exploit = False
            has_hook_framework = False

            # Inspect up to 6 DEX files (up to 6 MB per DEX)
            for dex_name in all_dex_files[:6]:
                try:
                    with zf.open(dex_name) as dex_f:
                        dex_data = dex_f.read(6 * 1024 * 1024)
                    if (
                        b"Lbin/mt/signature/KillerApplication;" in dex_data
                        or b"ApkSignatureKiller" in dex_data
                        or b"bin.mt.signature.KillerApplication" in dex_data
                        or b"NPManager" in dex_data
                    ):
                        has_sig_killer = True
                    if b"Ldalvik/system/InMemoryDexClassLoader;" in dex_data or b"InMemoryDexClassLoader" in dex_data:
                        has_in_memory_dex = True
                        has_dynamic_dex_loader = True
                    elif b"Ldalvik/system/DexClassLoader;" in dex_data:
                        has_dynamic_dex_loader = True
                    if (
                        (b"/system/bin/su" in dex_data or b"/system/xbin/su" in dex_data)
                        and (b"Superuser.apk" in dex_data or b"/system/bin/failsafe/su" in dex_data or b"Runtime;->exec" in dex_data)
                    ):
                        has_root_su_exec = True
                    if b"Lcom/appsflyer/internal/c;" in dex_data and has_dynamic_dex_loader:
                        has_dedex_exploit = True
                    if any(
                        h in dex_data
                        for h in (
                            b"Lde/robv/android/xposed/XposedBridge;",
                            b"Lcom/saurik/substrate/MS;",
                            b"re.frida.server",
                            b"Lcom/swift/sandhook/SandHook;",
                        )
                    ):
                        has_hook_framework = True
                except Exception:
                    pass

            # Inspect assets/ & res/raw/ for disguised DEX/ELF/APK payloads (common Android dropper evasion)
            disguised_assets: List[str] = []
            asset_candidates = [
                n for n in namelist
                if (n.startswith("assets/") or n.startswith("res/raw/"))
                and not n.endswith("/")
                and not n.lower().endswith((".dex", ".so", ".apk", ".jar"))
            ][:30]
            for aname in asset_candidates:
                try:
                    with zf.open(aname) as af:
                        ahead = af.read(32)
                    if ahead.startswith((b"dex\n03", b"dex\n04", b"dey\n03")):
                        disguised_assets.append(f"{aname} (disguised DEX)")
                    elif ahead.startswith(b"\x7fELF"):
                        disguised_assets.append(f"{aname} (disguised ELF)")
                    elif ahead.startswith(_ZIP_MAGIC) and aname.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".mp3", ".wav", ".ttf", ".txt", ".json")):
                        disguised_assets.append(f"{aname} (disguised ZIP/APK)")
                except Exception:
                    continue

            # Check for Android Debug signing certificate in META-INF
            has_debug_cert = False
            for cert_name in namelist:
                if cert_name.startswith("META-INF/") and cert_name.upper().endswith((".RSA", ".DSA", ".EC")):
                    try:
                        cert_bytes = zf.read(cert_name)[:65536]
                        if b"Android Debug" in cert_bytes:
                            has_debug_cert = True
                            break
                    except Exception:
                        pass

            apk_risk_score = 0
            threat_type = None

            if has_sig_killer:
                findings.append("APK Signature Verification Bypass (ApkSignatureKiller / Repackaged Hook)")
                apk_risk_score = max(apk_risk_score, 45)
                threat_type = "Repackaged Trojan / Mod APK"

            if disguised_assets:
                findings.append(f"Disguised executable payload inside APK assets: {', '.join(disguised_assets[:3])}")
                apk_risk_score = max(apk_risk_score, 55 if has_dynamic_dex_loader else 45)
                if not threat_type:
                    threat_type = "Android Disguised Payload Dropper"

            if has_debug_cert and any(p in flagged for p in ("BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "RECEIVE_SMS", "REQUEST_INSTALL_PACKAGES")):
                findings.append("APK signed with Android Debug certificate while requesting high-risk permissions")
                apk_risk_score += 20

            if hidden_dex_files and has_dynamic_dex_loader:
                dex_list_str = ", ".join(hidden_dex_files[:3])
                loader_type = "InMemoryDexClassLoader" if has_in_memory_dex else "DexClassLoader"
                findings.append(f"Dynamic Hidden DEX Payload: '{dex_list_str}' loaded via {loader_type}")
                apk_risk_score += 30
                if not threat_type:
                    threat_type = "Android Dynamic DEX Dropper"

            if has_root_su_exec:
                findings.append("Root Shell & Privilege Probe (/system/bin/su, Superuser.apk, Runtime.exec)")
                apk_risk_score += 20

            if has_dedex_exploit:
                findings.append("Anti-Decompiler / Dedexer Exploit (Obfuscated static analysis evasion)")
                apk_risk_score += 15

            if has_hook_framework:
                findings.append("Embedded Runtime Hooking Framework (Xposed / Frida / SandHook / Substrate)")
                apk_risk_score += 30
                if not threat_type:
                    threat_type = "Android Hook / Tamper Package"

            if custom_patcher_files:
                findings.append(f"Embedded Binary Client Patcher ({len(custom_patcher_files)} patch scripts e.g. {os.path.basename(custom_patcher_files[0])})")
                apk_risk_score += 25
                if not threat_type:
                    threat_type = "Repackaged Mod / Patched APK"

            is_rat_trojan = (
                ("BIND_ACCESSIBILITY_SERVICE" in flagged or "BIND_DEVICE_ADMIN" in flagged)
                and (
                    "RECEIVE_SMS" in flagged
                    or "READ_SMS" in flagged
                    or "SYSTEM_ALERT_WINDOW" in flagged
                    or "REQUEST_INSTALL_PACKAGES" in flagged
                    or ("BIND_ACCESSIBILITY_SERVICE" in flagged and "BIND_DEVICE_ADMIN" in flagged)
                )
            )
            is_spyware = (
                ("RECEIVE_SMS" in flagged or "READ_SMS" in flagged)
                and "SYSTEM_ALERT_WINDOW" in flagged
                and ("RECORD_AUDIO" in flagged or "READ_CALL_LOG" in flagged or "REQUEST_INSTALL_PACKAGES" in flagged)
            )
            if is_rat_trojan:
                apk_risk_score = max(apk_risk_score, 85)
                threat_type = "Android Banking RAT"
            elif is_spyware:
                apk_risk_score = max(apk_risk_score, 75)
                threat_type = "Android Spyware"

            return {
                "is_apk": True,
                "flagged_perms": flagged,
                "findings": findings,
                "is_rat_trojan": is_rat_trojan,
                "is_spyware": is_spyware,
                "has_signature_killer": has_sig_killer,
                "hidden_dex_files": hidden_dex_files,
                "has_dynamic_dex_loader": has_dynamic_dex_loader,
                "has_root_su_exec": has_root_su_exec,
                "apk_risk_score": min(90, apk_risk_score),
                "threat_type": threat_type,
            }
    except Exception:
        return {"is_apk": False}


_CHARCODE_CALL_RE = re.compile(r"(?:String\.fromCharCode|chr)\s*\(\s*([0-9,\s]{6,600})\s*\)", re.IGNORECASE)
_PS_CHAR_ARRAY_RE = re.compile(r"(?:\[char\]\s*(?:0x[0-9a-f]+|\d+)\s*\+?\s*){4,}", re.IGNORECASE)
_CONCAT_STR_RE = re.compile(r"""(['"])([A-Za-z0-9_.:/\-]{1,40})\1\s*(?:\+|&)\s*(['"])([A-Za-z0-9_.:/\-]{1,40})\3""")
_SCRIPT_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,260}", re.IGNORECASE)


def _try_decompress_blob(raw: bytes) -> bytes:
    """Safely attempts gzip/zlib/raw-deflate decompression (bounded to 128 KB) on decoded Base64 payloads."""
    if not raw or len(raw) < 10:
        return raw
    try:
        if raw.startswith(b"\x1f\x8b"):
            return gzip.decompress(raw)[:131072]
        if raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
            return zlib.decompressobj().decompress(raw, 131072)
    except Exception:
        pass
    # Also try raw deflate (PowerShell IO.Compression.DeflateStream) when raw bytes look non-printable
    non_print = sum(1 for b in raw[:64] if b < 9 or (13 < b < 32) or b > 126)
    if non_print > len(raw[:64]) * 0.45:
        try:
            out = zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw, 131072)
            if out:
                return out
        except Exception:
            pass
    return raw


def _deobfuscate_script_layers(text: str) -> str:
    """Collapses string concatenation ('pow'+'ershell'), String.fromCharCode(...), and [char] arrays."""
    out = text
    # Iteratively join up to 4 passes of adjacent quoted string literals
    for _ in range(4):
        new_out = _CONCAT_STR_RE.sub(lambda m: f"'{m.group(2)}{m.group(4)}'", out)
        if new_out == out:
            break
        out = new_out

    decoded_extras: List[str] = []
    for m in _CHARCODE_CALL_RE.finditer(out):
        nums = [n.strip() for n in m.group(1).split(",") if n.strip().isdigit()]
        if 4 <= len(nums) <= 200:
            chars = "".join(chr(int(n)) for n in nums if 9 <= int(n) <= 126)
            if len(chars) >= 4:
                decoded_extras.append(chars)
        if len(decoded_extras) >= 6:
            break

    for m in _PS_CHAR_ARRAY_RE.finditer(out):
        tokens = re.findall(r"0x[0-9a-f]+|\d+", m.group(0), re.IGNORECASE)
        chars = []
        for tok in tokens[:200]:
            val = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
            if 9 <= val <= 126:
                chars.append(chr(val))
        if len(chars) >= 4:
            decoded_extras.append("".join(chars))
        if len(decoded_extras) >= 12:
            break

    return out + ("\n" + "\n".join(decoded_extras) if decoded_extras else "")


def _decode_embedded_base64(text: str, raw_bytes: bytes) -> str:
    """Safely decodes PowerShell -EncodedCommand (UTF-16LE), gzip/deflate-compressed Base64,
    and embedded Base64 blobs so obfuscated script droppers are inspected in cleartext."""
    decoded_parts: List[str] = []

    for m in _PS_ENC_RE.finditer(text):
        blob = m.group(1)
        try:
            padded = blob + "=" * (-len(blob) % 4)
            raw = _try_decompress_blob(base64.b64decode(padded, validate=False))
            for enc in ("utf-16-le", "utf-8"):
                candidate = raw.decode(enc, errors="ignore")
                printable = sum(32 <= ord(ch) <= 126 or ch in "\r\n\t" for ch in candidate)
                if len(candidate) >= 8 and printable / max(1, len(candidate)) >= 0.75:
                    decoded_parts.append(candidate)
                    break
        except Exception:
            continue
        if len(decoded_parts) >= 4:
            break

    # Also inspect up to 4 large Base64 literals in scripts (e.g. Python/JS/PHP/HTML/PowerShell GzipStream)
    if len(decoded_parts) < 4:
        for m in _B64_BLOB_RE.finditer(raw_bytes[:131072]):
            blob_b = m.group(0)
            if len(blob_b) > 16384:
                continue
            try:
                padded = blob_b + b"=" * (-len(blob_b) % 4)
                raw = _try_decompress_blob(base64.b64decode(padded, validate=False))
                for enc in ("utf-16-le", "utf-8"):
                    candidate = raw.decode(enc, errors="ignore")
                    printable = sum(32 <= ord(ch) <= 126 or ch in "\r\n\t" for ch in candidate)
                    if len(candidate) >= 16 and printable / max(1, len(candidate)) >= 0.85:
                        decoded_parts.append(candidate)
                        break
            except Exception:
                continue
            if len(decoded_parts) >= 6:
                break

    return "\n".join(decoded_parts)


def analyze_script_heuristics(filepath: str) -> Dict[str, Any]:
    """Inspects PowerShell, Batch, VBS, JS, Python, Shell, HTA, HTML, and SVG scripts
    for dropper, stealer, smuggling, and obfuscation patterns (including Base64/caret/backtick deobfuscation)."""
    ext = filepath.lower().rsplit(".", 1)[-1] if "." in os.path.basename(filepath) else ""
    is_script_ext = ext in (
        "ps1", "vbs", "vbe", "bat", "cmd", "js", "jse", "sh", "hta",
        "wsf", "wsh", "py", "php", "html", "htm", "svg",
    )

    try:
        with open(filepath, "rb") as fb:
            if not is_script_ext:
                head_probe = fb.read(256)
                stripped = head_probe.lstrip()
                if not stripped.startswith((b"#!", b"<script", b"<hta:", b"powershell", b"@echo off", b"<?php", b"<svg")):
                    return {"is_script": False}
                raw_head = head_probe + fb.read(262144 - len(head_probe))
            else:
                raw_head = fb.read(262144)
    except Exception:
        return {"is_script": False}

    raw_text = raw_head.decode("utf-8", errors="ignore")
    # Deobfuscate Windows batch caret (^), PowerShell backtick (`), string concat, char-code arrays, and Base64/Gzip
    deobf_text = _deobfuscate_script_layers(raw_text.replace("^", "").replace("`", ""))
    decoded_b64 = _decode_embedded_base64(deobf_text, raw_head)
    combined_cleartext = raw_text + "\n" + deobf_text + "\n" + decoded_b64
    content_lower = combined_cleartext.lower()

    findings: List[str] = []

    # Dedicated HTML / SVG Smuggling check
    if ext in ("html", "htm", "svg") or "<svg" in content_lower[:512] or "<html" in content_lower[:512]:
        if "atob(" in content_lower and "new blob(" in content_lower and ("createobjecturl(" in content_lower or "mssaveoropenblob" in content_lower):
            findings.append("Suspicious Script IOC: HTML/SVG Smuggling binary download chain (atob + Blob + URL)")
            findings.append("Suspicious Script IOC: Client-side hidden payload assembly")
        if ext == "svg" and "<script" in content_lower and any(k in content_lower for k in ("window.location", "atob(", "eval(", "document.write", "fetch(")):
            findings.append("Suspicious Script IOC: Weaponized SVG embedding active JavaScript redirect/loader")
            findings.append("Suspicious Script IOC: Active script inside vector image")

    suspicious_patterns = [
        ("invoke-expression", "Dynamic PowerShell script execution (IEX)"),
        ("downloadstring", "Web delivery dropper download"),
        ("downloadfile", "Silent binary dropper download"),
        ("net.webclient", "PowerShell Net.WebClient downloader"),
        ("powershell -enc", "Base64 encoded hidden PowerShell payload"),
        ("powershell -e ", "Short-flag encoded PowerShell payload"),
        ("-encodedcommand", "Base64 encoded PowerShell command"),
        ("-ep bypass", "PowerShell ExecutionPolicy bypass"),
        ("-executionpolicy bypass", "PowerShell ExecutionPolicy bypass"),
        ("powershell.exe -w hidden", "Hidden background PowerShell window execution"),
        ("-windowstyle hidden", "Hidden PowerShell window execution"),
        ("-w hidden", "Hidden PowerShell window flag"),
        ("certutil -urlcache", "CertUtil living-off-the-land file download"),
        ("bitsadmin /transfer", "Bitsadmin background dropper download"),
        ("mshta http", "MSHTA remote payload execution"),
        ("regsvr32 /s /n /u /i:", "Regsvr32 remote scriptlet execution"),
        ("wscript.shell", "VBS/JS background shell runner"),
        ("adodb.stream", "COM binary stream file dropper"),
        ("frombase64string", "Deobfuscating embedded base64 code"),
        ("vssadmin delete shadows", "Ransomware volume shadow copy deletion"),
        ("wbadmin delete catalog", "Ransomware backup catalog deletion"),
        ("bcdedit /set {default} recoveryenabled no", "Ransomware boot recovery disable"),
        ("add-mppreference -exclusionpath", "Windows Defender exclusion tampering"),
        ("set-mppreference -disablerealtimemonitoring", "Windows Defender real-time monitoring disable"),
        ("amsiinitfailed", "AMSI antimalware scan bypass"),
        ("/dev/tcp/", "Bash reverse shell socket connection"),
        ("nc -e /bin/", "Netcat reverse shell execution"),
        ("curl -fs", "Silent curl payload fetch"),
        ("| sh", "Piped remote shell execution"),
        ("| bash", "Piped remote bash execution"),
        ("chmod +x /tmp/", "Temporary dropper execution staging"),
        ("xmrig", "Cryptominer payload indicator (XMRig)"),
        ("stratum+tcp://", "Cryptomining pool protocol connection"),
        ("cryptunprotectdata", "Windows DPAPI credential decryption"),
        ("telegram desktop\\tdata", "Telegram desktop session theft target"),
        ("discord\\local storage\\leveldb", "Discord token theft target"),
        ("api.telegram.org/bot", "Telegram Bot API data exfiltration channel"),
        ("discord.com/api/webhooks/", "Discord Webhook data exfiltration channel"),
    ]

    seen_descs = set(findings)
    for pat, desc in suspicious_patterns:
        if pat in content_lower:
            label = f"Suspicious Script IOC: {desc}"
            if label not in seen_descs:
                seen_descs.add(label)
                findings.append(label)

    if decoded_b64 and len(findings) >= 1:
        findings.append("Suspicious Script IOC: Obfuscated Base64 payload decoded malicious instructions")

    # Plain HTML/SVG without active script IOCs shouldn't be treated as executable code
    is_passive_markup = ext in ("html", "htm", "svg") and not findings

    extracted_urls: List[str] = []
    seen_urls = set()
    for um in _SCRIPT_URL_RE.finditer(combined_cleartext):
        u_str = um.group(0).rstrip("'\");,]>")
        if u_str and u_str not in seen_urls:
            seen_urls.add(u_str)
            extracted_urls.append(u_str)
        if len(extracted_urls) >= 10:
            break

    return {
        "is_script": not is_passive_markup,
        "findings": findings[:8],
        "extracted_urls": extracted_urls,
        "is_suspicious": len(findings) >= 2,
        "is_malicious": len(findings) >= 3,
    }


_ONENOTE_MAGIC = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d"
_ONENOTE_FILE_DATA_GUID = b"\xe7\x16\xe3\xbd\x65\x26\x11\x45\xa4\xc4\x8d\x4d\x0b\x7a\x9e\xac"


def analyze_onenote_heuristics(filepath: str) -> Dict[str, Any]:
    """Inspects Microsoft OneNote (.one) documents for embedded executable/script dropper payloads
    inside FileDataStoreObject blocks (a common Telegram/phishing malware delivery format)."""
    try:
        with open(filepath, "rb") as f:
            head = f.read(16)
            if not head.startswith(_ONENOTE_MAGIC):
                return {"is_onenote": False}
            body = head + f.read(8 * 1024 * 1024)
    except Exception:
        return {"is_onenote": False}

    findings: List[str] = []
    score = 0
    pos = 0
    embedded_count = 0
    while embedded_count < 20:
        idx = body.find(_ONENOTE_FILE_DATA_GUID, pos)
        if idx < 0:
            break
        embedded_count += 1
        # FileDataStoreObject: 16-byte GUID + 8-byte cbLength + 4-byte unused + 8-byte reserved = 36 bytes header
        payload_start = idx + 36
        chunk = body[payload_start:payload_start + 8192]
        pos = payload_start + 16
        if not chunk:
            continue
        chunk_low = chunk.lower()
        if chunk.startswith(b"MZ") and b"PE\x00\x00" in chunk[:1024]:
            findings.append("OneNote embeds a Windows PE executable payload (FileDataStoreObject)")
            score = max(score, 85)
        elif chunk.startswith(_LNK_MAGIC):
            findings.append("OneNote embeds a Windows .lnk shortcut dropper")
            score = max(score, 75)
        elif any(tok in chunk_low for tok in (b"<hta:", b"powershell", b"wscript.shell", b"mshta ", b"@echo off", b"cmd.exe /c", b"invoke-expression", b"downloadstring")):
            findings.append("OneNote embeds an executable script dropper (PowerShell/HTA/Batch/VBS)")
            score = max(score, 80)
        elif chunk.startswith((_ZIP_MAGIC, b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07")):
            findings.append("OneNote embeds an archive payload attachment")
            score = max(score, 45)

    return {
        "is_onenote": True,
        "embedded_objects": embedded_count,
        "findings": list(dict.fromkeys(findings))[:6],
        "onenote_risk_score": min(90, score),
        "is_malicious": score >= 65,
        "is_suspicious": score >= 45,
    }


def analyze_elf_heuristics(filepath: str) -> Dict[str, Any]:
    """Inspects Linux/Android ELF binaries for botnet (Mirai/Gafgyt), cryptominer (XMRig),
    C2 implants (Sliver/Meterpreter), and LD_PRELOAD rootkit markers."""
    try:
        with open(filepath, "rb") as f:
            magic = f.read(4)
            if magic != b"\x7fELF":
                return {"is_elf": False}
            body = magic + f.read(4 * 1024 * 1024)
    except Exception:
        return {"is_elf": False}

    findings: List[str] = []
    score = 0
    threat_label = None
    body_lower = body.lower()

    if b"stratum+tcp://" in body or b"stratum+ssl://" in body or (b"xmrig" in body_lower and b"donate-level" in body_lower):
        findings.append("ELF Cryptominer: Embedded Stratum mining pool protocol / XMRig configuration")
        score = max(score, 85)
        threat_label = "Linux.Cryptominer.XMRig"

    if b"/bin/busybox" in body and (b"/dev/watchdog" in body or b"/dev/misc/watchdog" in body or b"Telnet" in body):
        findings.append("ELF IoT Botnet: Mirai/Gafgyt watchdog & busybox command markers")
        score = max(score, 90)
        threat_label = "Linux.Botnet.Mirai"

    if b"LD_PRELOAD" in body and b"/etc/ld.so.preload" in body:
        findings.append("ELF Rootkit: Shared library preload hijacking (/etc/ld.so.preload)")
        score = max(score, 80)
        threat_label = "Linux.Rootkit.Preload"

    if b"github.com/bishopfox/sliver/implant" in body or b"sliverpb.Register" in body:
        findings.append("ELF C2 Implant: Sliver remote access framework markers")
        score = max(score, 90)
        threat_label = "Linux.Backdoor.Sliver"

    return {
        "is_elf": True,
        "findings": findings,
        "elf_risk_score": score,
        "threat_label": threat_label,
    }
