"""
NSP Guard — Smart File & Telegram Attachment Triage
Classifies incoming files by magic bytes + extension and applies tailored
Telegram routing policies for Individual DM vs. Community Groups.
"""

import os
from typing import Dict, Any, Optional

_CRITICAL_EXTENSIONS = {
    # Windows / Native Executables & Installers
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".msi", ".msix",
    ".appx", ".ocx", ".drv", ".efi", ".elf", ".so", ".dylib", ".dmg", ".pkg",
    ".appimage", ".deb", ".rpm",
    # Mobile & JVM Packages
    ".apk", ".apks", ".xapk", ".aab", ".ipa", ".dex", ".jar", ".war", ".class",
    # Archives & Disk Images
    ".zip", ".rar", ".rar5", ".7z", ".z", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".zst",
    ".iso", ".img", ".vhd", ".vhdx", ".cab", ".ace", ".arj", ".lzh", ".lzma", ".r00", ".001", ".cpio",
    # Scripts, Shortcuts, Active Web & OneNote
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".lnk", ".chm", ".sh", ".bash", ".zsh",
    ".py", ".pyw", ".php", ".pl", ".rb", ".reg", ".inf", ".scf", ".url",
    ".svg", ".html", ".htm", ".mht", ".mhtml", ".one", ".hta",
    # Unknown / Raw binary
    ".bin", ".dat", ".tmp", ".payload",
}

_DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docm", ".docx", ".dot", ".dotm",
    ".xls", ".xlsm", ".xlsx", ".xla", ".xlam", ".xlsb", ".slk",
    ".ppt", ".pptm", ".pptx", ".ppsm", ".potm",
    ".rtf", ".odt", ".ods", ".odp", ".xml",
}

_PASSIVE_MEDIA_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".heic", ".heif", ".tif", ".tiff", ".ico",
    ".mp4", ".mov", ".m4v", ".avi", ".mkv", ".webm", ".3gp", ".flv",
    ".mp3", ".wav", ".ogg", ".oga", ".opus", ".m4a", ".aac", ".flac",
    ".txt", ".csv", ".tsv", ".log", ".md", ".json", ".yaml", ".yml", ".srt", ".vtt",
}

_DANGEROUS_MAGIC_MAP = (
    (b"MZ", "pe", "Windows executable (PE/MZ)"),
    (b"\x7fELF", "elf", "Linux/Android executable (ELF)"),
    (b"\xcf\xfa\xed\xfe", "macho", "macOS executable (Mach-O)"),
    (b"\xfe\xed\xfa\xcf", "macho", "macOS executable (Mach-O)"),
    (b"\xca\xfe\xba\xbe", "macho", "macOS/Java binary"),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "lnk", "Windows ShellLink shortcut (.lnk)"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"),
    (b"Rar!\x1a\x07", "rar", "RAR archive"),
    (b"PK\x03\x04", "zip", "ZIP/APK/Office container"),
    (b"\x1f\x8b\x08", "gzip", "GZIP archive"),
    (b"BZh", "bzip2", "BZIP2 archive"),
    (b"\xfd7zXZ\x00", "xz", "XZ archive"),
    (b"(\xb5/\xfd", "zstd", "Zstandard archive"),
    (b"\x1f\x9d", "compress_z", "Unix compress (.Z) archive"),
    (b"\x1f\xa0", "compress_z", "Unix compress (.Z) archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2", "Microsoft OLE2 compound document"),
    (b"%PDF-", "pdf", "PDF document"),
    (b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", "onenote", "Microsoft OneNote document"),
    (b"MSCF\x00\x00\x00\x00", "cab", "Windows Cabinet archive"),
    (b"dex\n03", "dex", "Android Dalvik bytecode (DEX)"),
)


def detect_magic_type(filepath: str) -> tuple[str, str]:
    """Reads first 512 bytes to identify real file format independent of filename extension."""
    try:
        with open(filepath, "rb") as f:
            head = f.read(512)
    except OSError:
        return "unknown", "Unreadable file"

    if not head:
        return "empty", "Empty file"

    for sig, kind, label in _DANGEROUS_MAGIC_MAP:
        if head.startswith(sig):
            return kind, label
    if b"%PDF-" in head[:64]:
        return "pdf", "PDF document"

    stripped = head.lstrip()
    low = stripped[:128].lower()
    if stripped.startswith(b"{\\rtf"):
        return "rtf", "RTF document"
    if stripped.startswith(b"#!") or low.startswith((b"@echo off", b"<hta:", b"<script", b"<?php", b"powershell")):
        return "script", "Executable script"
    if low.startswith((b"<svg", b"<!doctype html", b"<html")):
        return "html_svg", "HTML/SVG active markup"

    # Genuine passive media magic bytes
    if (
        head.startswith(b"\xff\xd8\xff")
        or head.startswith(b"\x89PNG\r\n\x1a\n")
        or head.startswith((b"GIF87a", b"GIF89a"))
        or (head.startswith(b"RIFF") and (b"WEBP" in head[:16] or b"WAVE" in head[:16] or b"AVI " in head[:16]))
        or b"ftyp" in head[4:16]
        or head.startswith((b"OggS", b"fLaC", b"ID3", b"\xff\xfb", b"\xff\xf3", b"\x1a\x45\xdf\xa3"))
    ):
        return "media", "Passive media file"

    # Plain UTF-8/ASCII text check
    non_text = sum(1 for b in head if b < 9 or (13 < b < 32 and b != 27))
    if non_text == 0:
        return "text", "Plain text"

    return "unknown", "Unknown binary"


def classify_file(filepath: str, filename: str = "") -> Dict[str, Any]:
    """Classifies a file into Tier A ('critical'), Tier B ('document'), or Tier C ('passive_media').
    Any passive extension whose magic bytes reveal an executable, archive, script, PDF, or OLE2
    file is automatically marked disguised and promoted to 'critical'.
    """
    display = (filename or os.path.basename(filepath) or "").strip()
    ext = os.path.splitext(display.lower())[1]
    magic_kind, magic_label = detect_magic_type(filepath)

    disguised = False
    disguised_reason: Optional[str] = None

    # Detect magic-byte spoofing on passive extensions (e.g. photo.jpg that is actually an EXE/ZIP/PDF/script)
    if ext in _PASSIVE_MEDIA_EXTENSIONS:
        if magic_kind in ("pe", "elf", "macho", "lnk", "dex", "script", "onenote", "cab", "rar", "7z", "zip", "ole2", "pdf", "rtf", "html_svg"):
            # Allow .txt/.md/.json to contain html snippets only if not active executable magic
            if not (ext in (".txt", ".md", ".log", ".json", ".csv") and magic_kind == "html_svg"):
                disguised = True
                disguised_reason = f"File extension '{ext}' does not match real content ({magic_label})"
                return {
                    "tier": "critical",
                    "ext": ext,
                    "magic_kind": magic_kind,
                    "magic_label": magic_label,
                    "disguised": True,
                    "disguised_reason": disguised_reason,
                    "is_passive": False,
                }
        return {
            "tier": "passive_media",
            "ext": ext,
            "magic_kind": magic_kind,
            "magic_label": magic_label,
            "disguised": False,
            "disguised_reason": None,
            "is_passive": True,
        }

    # Check if a document extension is actually an executable/LNK/script in disguise
    if ext in _DOCUMENT_EXTENSIONS:
        if magic_kind in ("pe", "elf", "macho", "lnk", "dex", "script"):
            disguised = True
            disguised_reason = f"Document extension '{ext}' masks real executable content ({magic_label})"
            return {
                "tier": "critical",
                "ext": ext,
                "magic_kind": magic_kind,
                "magic_label": magic_label,
                "disguised": True,
                "disguised_reason": disguised_reason,
                "is_passive": False,
            }
        return {
            "tier": "document",
            "ext": ext,
            "magic_kind": magic_kind,
            "magic_label": magic_label,
            "disguised": False,
            "disguised_reason": None,
            "is_passive": False,
        }

    # Detect archive-extension spoofing (e.g. RAR5/7z/PE disguised behind .z/.gz/.tar to evade filters)
    _LEGACY_ARCHIVE_EXTS = {".z", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".zst", ".lzma", ".cpio"}
    _ALL_ARCHIVE_EXTS = _LEGACY_ARCHIVE_EXTS | {".zip", ".rar", ".rar5", ".7z", ".cab", ".iso", ".img", ".ace", ".arj", ".lzh"}
    if ext in _ALL_ARCHIVE_EXTS:
        if magic_kind in ("pe", "elf", "macho", "lnk", "dex", "script"):
            disguised = True
            disguised_reason = f"Archive extension '{ext}' masks real executable content ({magic_label})"
        elif ext in _LEGACY_ARCHIVE_EXTS and magic_kind in ("rar", "7z"):
            disguised = True
            disguised_reason = f"Extension '{ext}' disguises a real {magic_label} (common AV-evasion technique)"

    # Critical extensions, extensionless files, or unknown binary formats -> always Tier A
    return {
        "tier": "critical",
        "ext": ext,
        "magic_kind": magic_kind,
        "magic_label": magic_label,
        "disguised": disguised,
        "disguised_reason": disguised_reason,
        "is_passive": False,
    }


def classify_telegram_attachment(
    msg: dict,
    *,
    is_group: bool = False,
    is_explicit_scan: bool = False,
    scan_media: bool = True,
    ai_vision_enabled: bool = False,
) -> str:
    """Smart Telegram-native routing decision BEFORE downloading bytes:
    - 'skip': ignore completely (stickers, voice, and native compressed video/animation/audio in groups)
    - 'vision_only': native compressed Telegram photo in group -> fast AI Vision Scam Guard only (0 AV/VT calls)
    - 'scan_group': document attachment in community group -> Bubblewrap local-first + smart cloud gate
    - 'scan_full': private DM or explicit /scan -> full multi-engine security lab scan
    """
    if not isinstance(msg, dict):
        return "skip"

    if msg.get("voice") or msg.get("sticker"):
        return "skip"

    doc = msg.get("document")
    if isinstance(doc, dict):
        doc_mime = str(doc.get("mime_type") or "").lower()
        doc_fname = str(doc.get("file_name") or "").lower()
        if doc_mime == "application/x-tgsticker" or doc_fname in ("sticker.webp", "sticker.tgs", "sticker.webm"):
            return "skip"
        # Telegram NEVER re-encodes documents: always scan them!
        return "scan_full" if (not is_group or is_explicit_scan) else "scan_group"

    # Native Telegram compressed photo
    if msg.get("photo"):
        if not is_group or is_explicit_scan:
            return "scan_full"
        if not scan_media:
            return "skip"
        # Telegram re-encodes native photos into JPEG; only visual scam/fake-slip threats apply
        return "vision_only" if ai_vision_enabled else "skip"

    # Native Telegram compressed video / animation (GIF) / video_note / audio
    if msg.get("video") or msg.get("animation") or msg.get("video_note") or msg.get("audio"):
        if not is_group or is_explicit_scan:
            return "scan_full"
        # In community groups, skip downloading/sandboxing multi-MB native videos/GIFs/audio
        # (their captions & caption URLs are still checked independently by Text Guard + URL Scanner)
        return "skip"

    return "skip"
