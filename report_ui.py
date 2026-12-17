"""Unified presentation for scans: clean professional typography, tasteful emojis, Telegram HTML."""
import json
import html
import re

DIVIDER = "━━━━━━━━━━━━━━━━━━━━━"

LABELS = {
    "Clean": ("🟢", "VERIFIED BENIGN · NO THREAT DETECTED", "Standard computing precautions apply. While no known threats were identified in completed checks, only install software from sources you personally trust."),
    "Suspicious": ("🟡", "CAUTION ADVISED · SUSPICIOUS INDICATORS", "Avoid opening, executing, or sharing this file until independently verified by an administrator."),
    "Malicious": ("🔴", "CRITICAL RISK · THREAT CONFIRMED", "Do not open or execute. Multiple independent security engines confirmed malicious indicators."),
    "Unverified": ("⚪", "VERIFICATION INCOMPLETE · UNVERIFIED", "Scanning was incomplete due to extraction safety limits. Do not assume this file is safe."),
}


def clean(value, length=190):
    txt = re.sub(r"[\x00-\x1f\x7f]", " ", str(value or ""))
    return " ".join(txt.split())[:length] or "Unknown"


def score(value):
    if value is None or value == "":
        return "Not scored"
    try:
        number = float(value)
        if not 0 <= number <= 100:
            return "Not scored"
        return f"{number:g} / 100"
    except (TypeError, ValueError, OverflowError):
        return "Not scored"


def indicators(raw):
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            return []
    return raw if isinstance(raw, list) else []


BAR_FULL, BAR_EMPTY = "▰", "▱"


def risk_bar(value, width=10):
    try:
        n = max(0.0, min(100.0, float(value)))
    except (TypeError, ValueError):
        n = 0.0
    filled = round(n / 100 * width)
    return BAR_FULL * filled + BAR_EMPTY * (width - filled)


def _detections(scan, limit=3):
    out = []
    primary = indicators(scan.get("detected_threats"))
    source = primary if primary else indicators(scan.get("heuristic_findings"))
    for item in source[:limit]:
        if isinstance(item, dict):
            engine = item.get("engine")
            threat = item.get("threat") or item.get("name")
            item = f"{engine}: {threat}" if engine and threat else (threat or engine or "Unknown")
        out.append(f"• <code>{html.escape(clean(item, 110))}</code>")
    return out


def _unverified_reason(scan, km):
    findings = " ".join(str(x) for x in indicators(scan.get("heuristic_findings"))).lower()
    if "never-seen" in findings or "no antivirus service has a record" in findings:
        return ("កម្មវិធីថ្មីនេះមិនទាន់មានកំណត់ត្រាក្នុងប្រព័ន្ធកំចាត់មេរោគសកលនៅឡើយទេ (មេរោគថ្មីច្រើនមានលក្ខណៈបែបនេះ)។ ហាមបើកប្រើប្រសិនបើមិនស្គាល់ប្រភពច្បាស់លាស់។" if km else
                "Never-seen executable: no global antivirus database has a record of this program yet. Do not run it unless you completely trust the source.")
    if "reputation service could not be reached" in findings:
        return ("មិនអាចភ្ជាប់ទៅប្រព័ន្ធផ្ទៀងផ្ទាត់កេរ្តិ៍ឈ្មោះសកលបានទេ ដូច្នេះមិនអាចបញ្ជាក់សុវត្ថិភាពកម្មវិធីនេះបានឡើយ។" if km else
                "The global reputation service could not be reached, so this executable could not be verified.")
    if "installer contents could not be unpacked" in findings:
        return ("មិនអាចពន្លាកម្មវិធីដំឡើង (Installer) ដើម្បីពិនិត្យកូដខាងក្នុងបានឡើយ។" if km else
                "Installer contents could not be unpacked, so the inner payload was not inspected.")
    if "password" in findings or "encrypted" in findings:
        return ("ឯកសារមានលេខសម្ងាត់ការពារ មិនអាចពន្លាពិនិត្យកូដខាងក្នុងបានឡើយ។" if km else
                "The archive is password-protected; its contents could not be inspected.")
    if "corrupt" in findings:
        return ("ឯកសារខូចទម្រង់ ឬមិនពេញលេញ មិនអាចពិនិត្យរចនាសម្ព័ន្ធបានឡើយ។" if km else
                "The file looks corrupted or incomplete and could not be fully inspected.")
    if "decompression" in findings or "exhaustion" in findings:
        return ("សមាសភាគខាងក្នុងមានទំហំធំលើសកម្រិតកំណត់សុវត្ថិភាព archive ដូច្នេះមិនអាចបញ្ជាក់សុវត្ថិភាពបានឡើយ។" if km else
                "Inner components exceeded archive safety limits, so safety cannot be certified.")
    if "time budget" in findings:
        return ("ការពិនិត្យមិនទាន់ចប់ក្នុងពេលកំណត់ សូមផ្ញើម្ដងទៀត។" if km else
                "The scan hit its time limit before finishing. Please resend the file.")
    return ("ការត្រួតពិនិត្យមិនទាន់ចប់សព្វគ្រប់ សូមកុំសន្និដ្ឋានថាមានសុវត្ថិភាព។" if km else
            "Coverage was incomplete, so this file cannot be certified safe.")


KM = {
    "Clean": ("🟢", "សុវត្ថិភាព · មិនមានមេរោគឡើយ",
              "ការត្រួតពិនិត្យកូដ និងរចនាសម្ព័ន្ធឯកសារ មិនបានរកឃើញមេរោគ ឬសកម្មភាពគួរឱ្យសង្ស័យឡើយ។",
              "អាចប្រើបានធម្មតា។ គួរដំឡើងតែកម្មវិធីដែលលោកអ្នកទុកចិត្តប្រភព។"),
    "Suspicious": ("🟡", "សូមប្រុងប្រយ័ត្ន · មានចំណុចសង្ស័យ",
                   "រកឃើញកូដមានទម្រង់ប្លែក ឬការកែច្នៃមិនប្រក្រតី (riskware) ដែលអាចបង្កហានិភ័យ។",
                   "កុំបើក ឬដំឡើង ប្រសិនបើមិនស្គាល់ប្រភព។"),
    "Malicious": ("🔴", "គ្រោះថ្នាក់ខ្ពស់ · រកឃើញមេរោគជាក់ស្ដែង",
                  "ប្រព័ន្ធសុវត្ថិភាពបានផ្ទៀងផ្ទាត់ឃើញមេរោគ ដែលអាចលួចព័ត៌មាន ឬគ្រប់គ្រងឧបករណ៍។",
                  "កុំបើក ឬដំឡើងជាដាច់ខាត! សូមលុបឯកសារនេះចេញពីឧបករណ៍របស់អ្នកជាបន្ទាន់។"),
    "Unverified": ("⚪", "ការផ្ទៀងផ្ទាត់មិនពេញលេញ", None,
                   "កុំបើក ឬដំឡើងឯកសារដែលមិនទាន់បានផ្ទៀងផ្ទាត់។"),
}
EN = {
    "Clean": ("🟢", "Safe · no threats found",
              "Code and file structure checks found no malware or suspicious behaviour.",
              "Fine to use — only install software from sources you trust."),
    "Suspicious": ("🟡", "Caution · suspicious signs",
                   "Unusual code or tampering patterns (possible riskware) were found.",
                   "Don't open or install unless you trust the source."),
    "Malicious": ("🔴", "Danger · malware confirmed",
                  "Security engines confirmed malicious code built to steal data or control devices.",
                  "Do not open or install. Delete this file now."),
    "Unverified": ("⚪", "Verification incomplete", None,
                   "Do not open files that could not be verified."),
}


def render(scan, is_cached=False, language="km"):
    scan = dict(scan or {})
    verdict = scan.get("verdict")
    state = scan.get("status")
    if verdict not in LABELS or (state and str(state).lower() not in ("completed", "complete", "done")):
        verdict = "Unverified"
    km = language == "km"
    symbol, headline, reasoning, guidance = (KM if km else EN)[verdict]
    if reasoning is None:
        reasoning = _unverified_reason(scan, km)

    name = clean(scan.get("url") or scan.get("filename") or scan.get("file_name"), 120)
    link = scan.get("scan_type") == "url" or name.startswith(("https://", "http://"))
    size = scan.get("size_formatted")
    sha = scan.get("sha256") or (scan.get("hashes") or {}).get("sha256")
    entropy = scan.get("entropy")
    flagged = verdict in ("Suspicious", "Malicious")

    subject = f"<code>{html.escape(name)}</code>"
    if not link and size:
        subject += f" · {html.escape(clean(size, 30))}"
    lines = [f"{symbol} <b>{headline}</b>", subject]
    if scan.get("sender_name"):
        lines.append(f"👤 {'អ្នកផ្ញើ' if km else 'Sender'}: <b>{html.escape(clean(scan['sender_name'], 40))}</b>")
    if scan.get("show_hash") and sha:
        sh = clean(sha, 70)
        lines.append(f"🔑 <code>{html.escape(sh[:12])}…{html.escape(sh[-6:])}</code>")

    if flagged:
        value = scan.get("threat_score")
        risk = score(value)
        lines.append("")
        lines.append(f"{'ហានិភ័យ' if km else 'Risk'}  <code>{risk_bar(value)}</code>  <b>{risk}</b>")
        if scan.get("threat_label"):
            lines.append(f"🦠 <b>{html.escape(clean(scan['threat_label'], 80))}</b>")
        det = _detections(scan, int(scan.get("max_detections") or 3))
        if det:
            lines.extend(det)

    lines.append("")
    lines.append(f"<blockquote>{reasoning}</blockquote>")
    lines.append(f"💡 {guidance}")
    if scan.get("action_note"):
        lines.append(f"⚙️ {html.escape(clean(scan['action_note'], 200))}")

    details = []
    if not flagged and verdict == "Clean":
        details.append(f"{'ពិន្ទុហានិភ័យ' if km else 'Risk score'}: {score(scan.get('threat_score'))}")
    if scan.get("archive_password_used"):
        details.append(f"{'ពាក្យសម្ងាត់' if km else 'Archive password'}: {html.escape(clean(scan['archive_password_used'], 50))}")
    cov = scan.get("scan_coverage")
    if isinstance(cov, dict):
        engines = []
        if cov.get("clamav"):
            engines.append("ClamAV")
        if cov.get("yara"):
            engines.append("YARA")
        if cov.get("virustotal"):
            engines.append("VirusTotal")
        if cov.get("malware_bazaar"):
            engines.append("MalwareBazaar")
        if engines:
            sec = cov.get("seconds")
            suffix = f" ({sec}s)" if isinstance(sec, (int, float)) else ""
            details.append(f"Engines: {' · '.join(engines)}{suffix}")
    if entropy:
        details.append(f"Entropy: {entropy} / 8.00")
    if sha:
        details.append(f"SHA-256: {html.escape(clean(sha, 70))}")
    if details:
        lines.append("")
        lines.append("<blockquote expandable>" + "\n".join(details) + "</blockquote>")
    lines.append("")
    lines.append("🛡️ <i>NSP GUARD</i>" + (" · ⚡ cached" if is_cached else ""))
    return "\n".join(lines)
