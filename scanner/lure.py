"""Filename deception checks: a program dressed up as a document.

Pure string logic, no file access. The score is a hint for the verdict
synthesis in pipeline.py and is capped so a name alone can never produce a
Malicious verdict or an automatic removal.
"""
import os
import re
import unicodedata
from typing import Any, Dict, List

EXECUTABLE_EXTENSIONS = (
    ".exe", ".scr", ".com", ".pif", ".cpl", ".msi", ".msix", ".dll",
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".hta", ".lnk", ".chm", ".jar", ".reg",
)

# Extensions people expect to be passive content.
_PASSIVE_EXTENSIONS = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic",
    ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".ogg", ".wav", ".csv",
)

# Words that describe a document, not a program. Matched on word boundaries.
_DOCUMENT_WORDS = (
    "invitation", "letter", "invoice", "receipt", "document", "documents",
    "contract", "agreement", "statement", "payment", "payslip", "salary",
    "resume", "cv", "photo", "photos", "quotation", "notice", "announcement",
    "certificate", "passport", "visa", "itinerary", "memo", "minutes",
    "transcript", "exam", "bill", "tax", "ministry", "government", "kingdom",
    "embassy", "police", "court", "summons", "complaint", "report",
    "regulation", "regulations", "policy", "guideline", "guidelines",
    "schedule", "timetable", "student", "school", "circular", "directive",
    "decree", "payroll", "notification",
)
_DOCUMENT_WORDS_KHMER = (
    "លិខិត", "វិក្កយបត្រ", "ឯកសារ", "របាយការណ៍", "សេចក្តីជូនដំណឹង",
    "សេចក្ដីជូនដំណឹង", "រូបថត", "បញ្ជី", "កិច្ចសន្យា", "ប្រាក់ខែ",
    "ពាក្យសុំ", "អញ្ជើញ", "ក្រសួង", "រាជរដ្ឋាភិបាល", "ធនាគារ",
    "បទប្បញ្ញត្តិ", "សាលារៀន", "សិស្ស", "ប្រកាស", "សារាចរ",
    "សេចក្តីសម្រេច", "សេចក្ដីសម្រេច", "វិញ្ញាបនបត្រ", "តារាង",
    "កាលវិភាគ", "សំណើ", "គោលការណ៍", "អនុក្រឹត្យ", "ព្រះរាជក្រឹត្យ", "នាយកដ្ឋាន",
)
_ARCHIVE_LURE_EXTENSIONS = (
    ".zip", ".rar", ".rar5", ".7z", ".z", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".iso", ".img", ".cab",
)
_SEP_DOC_SUFFIX_RE = re.compile(
    r"(?:^|[\s._\-\u00a0\u2000-\u200b\u3000])"
    r"(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|webp|bmp|heic|mp3|mp4|mov|avi|mkv|csv)$",
    re.IGNORECASE,
)
# Bidirectional controls used to reverse the visible extension.
_BIDI_CONTROLS = "‪‫‭‮⁦⁧⁨‏‎"

MAX_LURE_SCORE = 45
_WORD = re.compile(r"[a-z]+")


def has_executable_extension(filename: str) -> bool:
    return os.path.splitext((filename or "").strip().lower())[1] in EXECUTABLE_EXTENSIONS


def analyze_filename_lure(filename: str, content_is_executable: bool) -> Dict[str, Any]:
    """Scores how strongly ``filename`` pretends an executable is a document.

    ``content_is_executable`` is True when the bytes are a program, script or
    installer (decided from content by the caller) or the name ends in an
    executable extension.
    """
    findings: List[str] = []
    score = 0
    raw = filename or ""
    name = unicodedata.normalize("NFKC", raw).strip()
    lower = name.lower()
    stem, ext = os.path.splitext(lower)
    runs_as_program = content_is_executable or ext in EXECUTABLE_EXTENSIONS
    if not name or not runs_as_program:
        return {"score": 0, "findings": [], "is_lure": False}

    if any(c in raw for c in _BIDI_CONTROLS):
        score = max(score, 45)
        findings.append("Deceptive name: hidden text-direction characters disguise the real file type.")

    if ext in EXECUTABLE_EXTENSIONS:
        inner_ext = os.path.splitext(stem.rstrip())[1]
        if inner_ext in _PASSIVE_EXTENSIONS:
            score = max(score, 45)
            findings.append(f"Deceptive name: double extension '{inner_ext}{ext}' makes a program look like a document.")
        else:
            sep_m = _SEP_DOC_SUFFIX_RE.search(stem.rstrip())
            if sep_m:
                decoy = sep_m.group(1).lower()
                score = max(score, 45)
                findings.append(f"Deceptive name: fake document suffix '_{decoy}{ext}' disguises an executable as a {decoy.upper()} document.")
        if re.search(r"[\s_  -​　]{8,}\.[a-z0-9]{2,5}$", lower):
            score = max(score, 45)
            findings.append("Deceptive name: long padding pushes the real extension out of view.")
    elif ext in _ARCHIVE_LURE_EXTENSIONS and content_is_executable:
        sep_m = _SEP_DOC_SUFFIX_RE.search(stem.rstrip())
        if sep_m:
            decoy = sep_m.group(1).lower()
            score = max(score, 45)
            findings.append(f"Deceptive archive name: '_{decoy}{ext}' wraps an executable payload disguised as a {decoy.upper()} document.")
    elif ext in _PASSIVE_EXTENSIONS and content_is_executable:
        score = max(score, 45)
        findings.append(f"Deceptive name: the file is a program but is named like '{ext}' content.")

    words = set(_WORD.findall(stem))
    doc_hits = sorted(w for w in _DOCUMENT_WORDS if w in words)
    khmer_hits = [w for w in _DOCUMENT_WORDS_KHMER if w in name]
    if doc_hits or khmer_hits:
        score = max(score, 40)
        shown = ", ".join((doc_hits + khmer_hits)[:3])
        findings.append(f"Program named like a document ({shown}); real documents are never programs.")

    score = min(MAX_LURE_SCORE, score)
    return {"score": score, "findings": findings, "is_lure": score > 0}
