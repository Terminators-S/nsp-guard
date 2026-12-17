"""
NSP Guard — Archive Unpacker & Password Cracker
Automatically extracts ZIP/7Z/TAR/RAR archives, including password-protected malware drops.
Optimized for high-speed analysis of large archives (>20 MB) with zero-cost pre-flight listing,
targeted executable payload extraction, decompression bomb guards, symlink/zip-slip guards,
and non-interactive decryption of header-encrypted (-hp / -mhe) and content-encrypted archives.
"""

import os
import re
import time
import zipfile
import shutil
import tempfile
import subprocess
from typing import List, Tuple, Optional

COMMON_PASSWORDS = [
    "1234", "12345", "123456", "password", "infected",
    "2026", "2025", "2024", "malware", "virus",
    "invoice", "admin", "pass", "secret", "12345678",
    "Professor", "wetv", "crack", "tools", "setup",
    "document", "payment", "archive",
    "1111", "9999", "123", "0000"
]

SUSPICIOUS_EXTENSIONS = (
    ".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".apk", ".apks", ".xapk", ".jar", ".msi", ".msix",
    ".com", ".pif", ".elf", ".so", ".bin", ".iso", ".img", ".vhd", ".vhdx", ".cab",
    ".dex", ".py", ".sh", ".php", ".pl", ".rb", ".doc", ".docx",
    ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptm", ".rtf",
    ".pdf", ".lnk", ".chm", ".reg", ".inf", ".cpl", ".one", ".svg", ".html", ".htm",
    ".zip", ".7z", ".rar", ".rar5", ".z", ".tar", ".tgz", ".gz", ".bz2", ".xz",
    ".zst", ".ace", ".arj", ".lzh", ".lzma", ".r00", ".001",
)

MAX_EXTRACT_FILES = 50
MAX_TOTAL_EXTRACT_BYTES = 500 * 1024 * 1024  # 500 MB target extraction ceiling in sandbox


def _clear_dir(path: str) -> None:
    """Removes all contents of an extraction staging directory without removing the directory itself."""
    try:
        for entry in os.listdir(path):
            full = os.path.join(path, entry)
            if os.path.islink(full) or os.path.isfile(full):
                try:
                    os.unlink(full)
                except OSError:
                    pass
            elif os.path.isdir(full):
                shutil.rmtree(full, ignore_errors=True)
    except OSError:
        pass


def _collect_safe_files(extract_dir: str, require_nonempty: bool = False) -> List[str]:
    """Walks extract_dir safely, ignoring symlinks and optionally ignoring 0-byte stubs."""
    results: List[str] = []
    for root, _, files in os.walk(extract_dir):
        for f in files:
            full = os.path.join(root, f)
            if os.path.islink(full):
                continue
            try:
                if require_nonempty and os.path.getsize(full) == 0:
                    continue
            except OSError:
                continue
            results.append(full)
    return results


def is_archive_file(filepath: str) -> bool:
    """Checks if file is an archive by extension or magic signature."""
    lower = filepath.lower()
    if any(lower.endswith(ext) for ext in [
        ".zip", ".7z", ".rar", ".rar5", ".z", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".zst",
        ".ace", ".arj", ".lzh", ".lzma", ".r00", ".001", ".cpio",
        ".apk", ".apks", ".xapk", ".jar", ".cab", ".iso", ".img", ".vhd", ".vhdx", ".msi",
    ]):
        return True
    try:
        with open(filepath, "rb") as f:
            magic = f.read(8)
        if magic.startswith((
            b"7z\xbc\xaf\x27\x1c",
            b"Rar!\x1a\x07",
            b"\x1f\x8b\x08",
            b"\x1f\x9d",
            b"\x1f\xa0",
            b"BZh",
            b"\xfd7zXZ\x00",
            b"(\xb5/\xfd",
            b"MSCF\x00\x00\x00\x00",
        )):
            return True
        if zipfile.is_zipfile(filepath):
            return True
    except Exception:
        pass
    return False


def _is_rar_magic(filepath: str) -> bool:
    try:
        with open(filepath, "rb") as f:
            return f.read(6).startswith(b"Rar!\x1a\x07")
    except OSError:
        return False


def list_archive_entries(filepath: str, max_entries: int = 100) -> List[str]:
    """Safely lists member paths inside an archive without extracting (immune to bombs)."""
    entries: List[str] = []
    if not filepath or not os.path.exists(filepath):
        return entries

    if zipfile.is_zipfile(filepath):
        try:
            with zipfile.ZipFile(filepath, "r") as zf:
                for info in zf.infolist():
                    if not info.is_dir() and info.filename:
                        entries.append(info.filename)
                        if len(entries) >= max_entries:
                            break
            if entries:
                return entries
        except Exception:
            pass

    cmd_7z = shutil.which("7z") or ("/usr/bin/7z" if os.path.exists("/usr/bin/7z") else None)
    if cmd_7z:
        try:
            proc = subprocess.run(
                [cmd_7z, "l", "-p-", "-slt", filepath],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            if proc.returncode == 0:
                in_items = False
                for raw in proc.stdout.splitlines():
                    line = raw.strip()
                    if line == "----------":
                        in_items = True
                        continue
                    if in_items and line.startswith("Path = "):
                        p = line[7:].strip()
                        if p and p != filepath:
                            entries.append(p)
                            if len(entries) >= max_entries:
                                break
                if entries:
                    return entries
        except Exception:
            pass

    cmd_unrar = shutil.which("unrar") or ("/usr/bin/unrar" if os.path.exists("/usr/bin/unrar") else None)
    if cmd_unrar and (_is_rar_magic(filepath) or filepath.lower().endswith((".rar", ".rar5", ".r00"))):
        try:
            proc = subprocess.run(
                [cmd_unrar, "lb", "-p-", filepath],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            if proc.returncode == 0:
                for raw in proc.stdout.splitlines():
                    p = raw.strip()
                    if p:
                        entries.append(p)
                        if len(entries) >= max_entries:
                            break
        except Exception:
            pass

    return entries


_INSTALLER_SCAN_BYTES = 4 * 1024 * 1024
_INSTALLER_TIMEOUT = 45


def detect_installer(filepath: str) -> Optional[str]:
    """Identifies a Windows program that is really a container for other files.

    Returns "inno", "nsis", "sfx" or None. Installers are the usual wrapper for
    droppers: every engine only sees the harmless setup stub unless the
    payload behind it is unpacked first.
    """
    try:
        with open(filepath, "rb") as f:
            if f.read(2) != b"MZ":
                return None
            f.seek(0)
            head = f.read(_INSTALLER_SCAN_BYTES)
    except OSError:
        return None

    overlay = b""
    try:
        import pefile
        pe = pefile.PE(data=head, fast_load=True)
        try:
            offset = pe.get_overlay_data_start_offset()
        finally:
            pe.close()
        if offset:
            with open(filepath, "rb") as f:
                f.seek(offset)
                overlay = f.read(4096)
    except Exception:
        overlay = b""

    if b"rDlPtS" in head or "Inno Setup".encode("utf-16-le") in head or b"Inno Setup Setup Data" in head or b"Inno Setup Setup Data" in overlay or overlay.startswith((b"zlb\x1a", b"idska32\x1a")):
        return "inno"
    if b"NullsoftInst" in head[:1024 * 1024] or b"NullsoftInst" in overlay:
        return "nsis"
    if overlay.startswith((b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"PK\x03\x04", b"MSCF")):
        return "sfx"
    for magic in (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"MSCF\x00\x00\x00\x00"):
        if magic in overlay:
            return "sfx"
    return None


def _prioritised_files(extract_dir: str) -> List[str]:
    found = _collect_safe_files(extract_dir, require_nonempty=False)

    def rank(path: str) -> int:
        return 0 if path.lower().endswith(SUSPICIOUS_EXTENSIONS) else 1

    found.sort(key=lambda p: (rank(p), -os.path.getsize(p)))
    return found[:MAX_EXTRACT_FILES]


def extract_installer(
    filepath: str,
    kind: str,
    deadline: Optional[float] = None,
) -> Tuple[bool, List[str], Optional[str], Optional[str]]:
    """Unpacks an installer/self-extractor without running it.

    Same return contract as extract_archive(). Nothing from the sample is
    executed: innoextract and 7z only parse the container format.
    """
    def budget() -> float:
        if deadline is None:
            return float(_INSTALLER_TIMEOUT)
        return max(0.0, min(float(_INSTALLER_TIMEOUT), deadline - time.monotonic()))

    extract_dir = tempfile.mkdtemp(prefix="nsp_extract_")
    commands = []
    inno = shutil.which("innoextract")
    seven = shutil.which("7z") or ("/usr/bin/7z" if os.path.exists("/usr/bin/7z") else None)
    if kind == "inno" and inno:
        commands.append([inno, "--silent", "--extract", "--output-dir", extract_dir, filepath])
    if seven:
        commands.append([seven, "x", "-p-", "-y", f"-o{extract_dir}", filepath])

    for cmd in commands:
        if budget() < 3.0:
            break
        _clear_dir(extract_dir)
        try:
            subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=budget())
        except Exception:
            pass
        files = _prioritised_files(extract_dir)
        # 7z on a plain PE yields only its own sections (.text, .rsrc ...);
        # that is not the payload, so it does not count as a successful unpack.
        real = [p for p in files if not os.path.basename(p).startswith(".") and os.path.basename(p) != "[0]"]
        if real:
            return True, real, None, extract_dir

    shutil.rmtree(extract_dir, ignore_errors=True)
    return False, [], "Installer could not be unpacked", None


def extract_candidate_passwords(text: str, entities: list = None) -> List[str]:
    """
    Extracts high-confidence password candidates from message caption or text.
    Handles Telegram code entities, inline backticks, and common password labels
    (Khmer, English, Vietnamese, Chinese).
    """
    if not text:
        return []
    candidates = []

    def add(cand):
        if not cand:
            return
        c = str(cand).strip(" \t\r\n`'\".,:;!?()[]{}\\/|")
        if c and 1 <= len(c) <= 64 and not c.startswith(("http://", "https://", "t.me/")):
            if c.lower() not in ("password", "pass", "pwd", "rar", "zip", "7z", "word", "the", "is", "for", "and"):
                if c not in candidates:
                    candidates.append(c)

    # 1. Telethon / Telegram AST entities
    if entities:
        for ent in entities:
            ent_type = type(ent).__name__
            if "Code" in ent_type or "Pre" in ent_type:
                offset = getattr(ent, "offset", None)
                length = getattr(ent, "length", None)
                if offset is not None and length is not None:
                    add(text[offset:offset + length])

    # 2. Markdown backticked inline code blocks e.g. `Professor`
    for m in re.finditer(r"`([^`\r\n]{1,64})`", text):
        add(m.group(1))

    # 3. Labelled password patterns
    patterns = [
        r"(?:\b(?:password|passwd|pass|pwd|passcode|key)\b|[🗝🔑]|ពាក្យសម្ងាត់|កូដ|mật\s*khẩu|解压密码)\s*(?:rar|zip|7z|file|archive)?\s*[:=~-]\s*[`'\"]?([^\s`'\"]+)",
        r"\b(?:password|pass|pwd)\b\s*(?:is|គឺ)\s*[:=~-]?\s*[`'\"]?([^\s`'\"]+)",
    ]
    for p in patterns:
        for m in re.finditer(p, text, re.IGNORECASE):
            add(m.group(1))

    return candidates


def extract_archive(
    filepath: str,
    user_password: Optional[str] = None,
    candidate_passwords: Optional[List[str]] = None,
    deadline: Optional[float] = None
) -> Tuple[bool, List[str], Optional[str], Optional[str]]:
    """
    Attempts to extract files from an archive.
    Returns (success, extracted_file_paths, password_used_or_error, extract_dir)
    Caller is responsible for cleaning up extract_dir with shutil.rmtree(extract_dir, ignore_errors=True).

    ``deadline`` is an absolute time.monotonic() value; password guessing stops
    when it passes so one archive cannot occupy a worker indefinitely.
    """
    if not os.path.exists(filepath):
        return False, [], "File not found", None

    def expired() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    extract_dir = tempfile.mkdtemp(prefix="nsp_extract_")
    archive_size = os.path.getsize(filepath)

    # Compile password attempts: user-supplied -> caption candidates -> common dictionary
    passwords_to_try: List[str] = []
    if user_password and user_password not in passwords_to_try:
        passwords_to_try.append(user_password)
    if candidate_passwords:
        for cp in candidate_passwords:
            if cp and cp not in passwords_to_try:
                passwords_to_try.append(cp)
    for cp in COMMON_PASSWORDS:
        if cp not in passwords_to_try:
            passwords_to_try.append(cp)

    # 1. Try python zipfile first for standard ZIP files, APKs, and JARs
    if zipfile.is_zipfile(filepath):
        try:
            with zipfile.ZipFile(filepath, "r") as zf:
                infos = zf.infolist()

                # Filter out path traversal (POSIX & Windows backslashes), symlinks, and decompression bombs
                safe_infos = []
                for info in infos:
                    if info.is_dir():
                        continue
                    # Skip ZIP symlink entries (POSIX mode 0120000 in upper 16 bits of external_attr)
                    unix_mode = (info.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000:
                        continue
                    norm_raw = info.filename.replace("\\", "/")
                    clean_name = os.path.normpath(norm_raw).lstrip("/")
                    if clean_name == ".." or clean_name.startswith("../") or "/../" in clean_name or norm_raw.startswith("/"):
                        continue
                    # Per-file decompression bomb guard: ratio > 150x AND expanded size > 50 MB
                    if info.compress_size > 0 and (info.file_size / info.compress_size > 150) and info.file_size > 50 * 1024 * 1024:
                        continue
                    safe_infos.append(info)

                def get_priority(info):
                    lower = info.filename.lower()
                    # Highest priority: split-APK inner .apk, hidden/embedded DEX, executables, scripts, LNK
                    if lower.endswith((".dex", ".exe", ".dll", ".scr", ".bat", ".ps1", ".vbs", ".vbe", ".hta", ".lnk", ".apk", ".apks", ".xapk", ".jar", ".elf", ".sh", ".msi")):
                        if lower.endswith(".apk") or (lower.endswith(".dex") and ("/" in lower or not lower.startswith("classes"))):
                            return -1
                        return 0
                    if lower.endswith(".so"):
                        # Prefer arm64-v8a first when deduplicating multi-ABI native libraries
                        if "arm64-v8a/" in lower:
                            return 1
                        if "armeabi-v7a/" in lower:
                            return 2
                        return 3
                    if any(lower.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS) or "androidmanifest.xml" in lower:
                        return 4
                    return 5

                safe_infos.sort(key=get_priority)
                # Deduplicate multi-ABI native libraries (lib/<abi>/libfoo.so) by basename
                seen_so_basenames = set()
                deduped_infos = []
                for info in safe_infos:
                    lower = info.filename.lower()
                    if lower.endswith(".so") and lower.startswith("lib/"):
                        so_base = os.path.basename(lower)
                        if so_base in seen_so_basenames:
                            continue
                        seen_so_basenames.add(so_base)
                    deduped_infos.append(info)

                priority_infos = [i for i in deduped_infos if get_priority(i) <= 4]
                if priority_infos and len(deduped_infos) > 25:
                    non_priority = [i for i in deduped_infos if get_priority(i) > 4][:3]
                    target_infos = priority_infos[:MAX_EXTRACT_FILES] + non_priority
                else:
                    target_infos = deduped_infos

                is_apk_file = filepath.lower().endswith(".apk")

                def do_zip_extract(pwd_bytes=None) -> List[str]:
                    _clear_dir(extract_dir)
                    extracted_count = 0
                    extracted_bytes = 0
                    skipped_errors = 0
                    for info in target_infos:
                        if extracted_count >= MAX_EXTRACT_FILES or extracted_bytes >= MAX_TOTAL_EXTRACT_BYTES:
                            break
                        if info.file_size > MAX_TOTAL_EXTRACT_BYTES - extracted_bytes:
                            continue
                        if is_apk_file and pwd_bytes is None:
                            # Modded/obfuscated APKs (e.g. ApkProtector / apkdone) often set a
                            # fake ZIP encryption bit (flag_bits & 0x1) on decoy resource entries.
                            # Extract readable entries per-file instead of aborting the whole APK.
                            try:
                                zf.extract(info, extract_dir, pwd=None)
                                extracted_count += 1
                                extracted_bytes += info.file_size
                            except (RuntimeError, zipfile.BadZipFile, zipfile.LargeZipFile, OSError):
                                skipped_errors += 1
                                continue
                        else:
                            zf.extract(info, extract_dir, pwd=pwd_bytes)
                            extracted_count += 1
                            extracted_bytes += info.file_size
                    files = _collect_safe_files(extract_dir)
                    if is_apk_file and pwd_bytes is None and not files and skipped_errors > 0:
                        raise RuntimeError("All APK entries failed extraction")
                    return files

                # Try without password first
                try:
                    extracted = do_zip_extract(None)
                    if extracted:
                        return True, extracted, None, extract_dir
                    elif not safe_infos:
                        return True, [], None, extract_dir
                except (RuntimeError, zipfile.BadZipFile):
                    _clear_dir(extract_dir)

                # If protected, try cracking with candidate and common passwords
                for pwd in passwords_to_try:
                    if expired():
                        break
                    try:
                        pwd_bytes = pwd.encode("utf-8")
                        extracted = do_zip_extract(pwd_bytes)
                        if extracted:
                            return True, extracted, pwd, extract_dir
                    except Exception:
                        _clear_dir(extract_dir)
                        continue
        except Exception:
            _clear_dir(extract_dir)

    # 2. Try 7z CLI (with unrar fallback for RAR4/RAR5) for RAR, 7Z, TAR, ISO, or AES-encrypted/complex archives
    cmd_7z = shutil.which("7z") or ("/usr/bin/7z" if os.path.exists("/usr/bin/7z") else None)
    cmd_unrar = shutil.which("unrar") or ("/usr/bin/unrar" if os.path.exists("/usr/bin/unrar") else None)
    is_rar = _is_rar_magic(filepath) or filepath.lower().endswith((".rar", ".rar5", ".r00"))

    def _run_unrar_extract(pwd_arg: str, timeout_sec: int) -> Tuple[bool, List[str]]:
        if not cmd_unrar or not is_rar:
            return False, []
        _clear_dir(extract_dir)
        cmd = [cmd_unrar, "x", pwd_arg, "-y", "-o+", "-inul", filepath, extract_dir + os.sep]
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout_sec,
            )
            if proc.returncode != 0:
                _clear_dir(extract_dir)
                return False, []
            files = _collect_safe_files(extract_dir, require_nonempty=False)
            return bool(files), files
        except Exception:
            _clear_dir(extract_dir)
            return False, []

    if cmd_7z:
        exec_patterns = [f"-ir!*{ext}" for ext in SUSPICIOUS_EXTENSIONS]

        def _run_7z_extract(pwd_arg: str, selective: bool, timeout_sec: int) -> Tuple[bool, List[str], str]:
            _clear_dir(extract_dir)
            cmd = [cmd_7z, "x", pwd_arg, "-y", f"-o{extract_dir}", filepath]
            if selective:
                cmd.extend(exec_patterns)
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout_sec,
            )
            err_blob = ((proc.stdout or "") + "\n" + (proc.stderr or "")).lower()
            if proc.returncode != 0:
                _clear_dir(extract_dir)
                return False, [], err_blob
            files = _collect_safe_files(extract_dir, require_nonempty=False)
            return bool(files), files, err_blob

        # 2a. Pre-flight non-interactive probe with -p- (prevents hanging on stdin)
        try:
            listing = subprocess.run(
                [cmd_7z, "l", "-p-", "-slt", filepath],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10
            )
        except Exception:
            listing = None

        if listing and listing.returncode == 0:
            # Unencrypted headers: inspect contents & check if individual files are encrypted
            is_encrypted = "Encrypted = +" in listing.stdout
            has_suspicious = False
            for line in listing.stdout.splitlines():
                line_str = line.strip()
                if line_str.startswith("Path = "):
                    p = line_str[7:].strip()
                    if p and p != filepath and any(p.lower().endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
                        has_suspicious = True
                        break

            # If not encrypted, extract directly (7z first, then unrar fallback for RAR5/RAR4)
            if not is_encrypted:
                unsupported_method = False
                try:
                    use_sel = archive_size > 20 * 1024 * 1024 and has_suspicious
                    ok, extracted, err_blob = _run_7z_extract("-p-", use_sel, 30)
                    if not ok and use_sel:
                        ok, extracted, err_blob = _run_7z_extract("-p-", False, 30)
                    if ok and extracted:
                        return True, extracted[:MAX_EXTRACT_FILES], None, extract_dir
                    if "unsupported method" in err_blob or "cannot open the file as" in err_blob:
                        unsupported_method = True
                except Exception:
                    _clear_dir(extract_dir)

                if is_rar and cmd_unrar:
                    ok_u, ext_u = _run_unrar_extract("-p-", 30)
                    if ok_u and ext_u:
                        return True, ext_u[:MAX_EXTRACT_FILES], None, extract_dir

                if unsupported_method:
                    shutil.rmtree(extract_dir, ignore_errors=True)
                    return False, [], "Archive extraction failed (unsupported compression method)", None

            # If files are encrypted (unencrypted headers), try candidate passwords
            if is_encrypted:
                for pwd in passwords_to_try:
                    if expired():
                        break
                    try:
                        use_sel = archive_size > 20 * 1024 * 1024 and has_suspicious
                        ok, extracted, err_blob = _run_7z_extract(f"-p{pwd}", use_sel, 25)
                        if not ok and use_sel:
                            ok, extracted, err_blob = _run_7z_extract(f"-p{pwd}", False, 25)
                        if ok and extracted:
                            return True, extracted[:MAX_EXTRACT_FILES], pwd, extract_dir
                        if is_rar and cmd_unrar and "unsupported method" in err_blob:
                            ok_u, ext_u = _run_unrar_extract(f"-p{pwd}", 25)
                            if ok_u and ext_u:
                                return True, ext_u[:MAX_EXTRACT_FILES], pwd, extract_dir
                    except Exception:
                        _clear_dir(extract_dir)
                        continue

                shutil.rmtree(extract_dir, ignore_errors=True)
                return False, [], "Archive is password-protected and could not be decrypted", None

            shutil.rmtree(extract_dir, ignore_errors=True)
            return False, [], "Archive extraction failed or archive is corrupted", None

        else:
            # 2b. Listing failed with code != 0: Encrypted headers (-hp in RAR or -mhe in 7z)
            # First try unrar unencrypted if 7z could not open a RAR archive at all
            if is_rar and cmd_unrar:
                ok_u, ext_u = _run_unrar_extract("-p-", 30)
                if ok_u and ext_u:
                    return True, ext_u[:MAX_EXTRACT_FILES], None, extract_dir

            # Fast-probe candidate passwords via '7z l -p{pwd}' (<50ms per candidate)
            matched_pwd = None
            has_suspicious = False
            for pwd in passwords_to_try:
                if expired():
                    break
                try:
                    probe = subprocess.run(
                        [cmd_7z, "l", f"-p{pwd}", "-slt", filepath],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=8
                    )
                    if probe.returncode == 0:
                        matched_pwd = pwd
                        for line in probe.stdout.splitlines():
                            line_str = line.strip()
                            if line_str.startswith("Path = "):
                                p = line_str[7:].strip()
                                if p and p != filepath and any(p.lower().endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
                                    has_suspicious = True
                                    break
                        break
                except Exception:
                    continue

            if matched_pwd:
                try:
                    use_sel = archive_size > 20 * 1024 * 1024 and has_suspicious
                    ok, extracted, err_blob = _run_7z_extract(f"-p{matched_pwd}", use_sel, 30)
                    if not ok and use_sel:
                        ok, extracted, err_blob = _run_7z_extract(f"-p{matched_pwd}", False, 30)
                    if ok and extracted:
                        return True, extracted[:MAX_EXTRACT_FILES], matched_pwd, extract_dir
                    if is_rar and cmd_unrar:
                        ok_u, ext_u = _run_unrar_extract(f"-p{matched_pwd}", 30)
                        if ok_u and ext_u:
                            return True, ext_u[:MAX_EXTRACT_FILES], matched_pwd, extract_dir
                except Exception:
                    _clear_dir(extract_dir)

            shutil.rmtree(extract_dir, ignore_errors=True)
            return False, [], "Archive is password-protected (encrypted headers)", None

    # 3. Direct unrar fallback when 7z is unavailable
    if is_rar and cmd_unrar:
        ok_u, ext_u = _run_unrar_extract("-p-", 30)
        if ok_u and ext_u:
            return True, ext_u[:MAX_EXTRACT_FILES], None, extract_dir
        for pwd in passwords_to_try:
            if expired():
                break
            ok_u, ext_u = _run_unrar_extract(f"-p{pwd}", 25)
            if ok_u and ext_u:
                return True, ext_u[:MAX_EXTRACT_FILES], pwd, extract_dir
        shutil.rmtree(extract_dir, ignore_errors=True)
        return False, [], "Archive is password-protected and could not be decrypted", None

    shutil.rmtree(extract_dir, ignore_errors=True)
    return False, [], "Archive decryption failed or unsupported format", None
