"""
NSP Guard — Threat Explainer Engine
Translates technical malware signatures and EDR verdicts into plain-language
executive summaries in English and Khmer.
"""

from typing import Dict, List, Optional

# Threat category knowledge base
CATEGORY_EXPLANATIONS = {
    "infostealer": {
        "en": "This malware is designed to secretly steal saved browser passwords, cryptocurrency wallets, session cookies, and credit card numbers from your device.",
        "km": "មេរោគនេះត្រូវបានបង្កើតឡើងដើម្បីលួចយកពាក្យសម្ងាត់ពីកម្មវិធីរុករក (Browser), កាបូបលុយគ្រីបតូ, និងព័ត៌មានកាតធនាគារពីកុំព្យូទ័ររបស់អ្នកដោយសម្ងាត់។",
        "action_en": "Do NOT open this file. If already opened, immediately change your passwords from a separate clean device.",
        "action_km": "ហាមបើកឯកសារនេះជាដាច់ខាត! ប្រសិនបើបានបើករួច សូមប្តូរពាក្យសម្ងាត់គណនីរបស់អ្នកជាបន្ទាន់ពីឧបករណ៍ផ្សេងដែលមានសុវត្ថិភាព។"
    },
    "dropper": {
        "en": "This is a Trojan Dropper. It disguises itself as a harmless file (like an invoice or spreadsheet) to sneak past antivirus and quietly download additional dangerous malware in the background.",
        "km": "នេះគឺជាមេរោគប្រភេទ Trojan Dropper ដែលក្លែងបន្លំជាឯកសារធម្មតា (ដូចជាវិក្កយបត្រ ឬតារាង Excel) ដើម្បីគេចផុតពីកម្មវិធីកំចាត់មេរោគ និងទាញយកមេរោគគ្រោះថ្នាក់ផ្សេងទៀតមកក្នុងម៉ាស៊ីន។",
        "action_en": "Delete immediately. Keep Windows Defender and real-time protection enabled.",
        "action_km": "សូមលុបឯកសារនេះចោលជាបន្ទាន់ និងត្រូវប្រាកដថាកម្មវិធីការពារកំចាត់មេរោគរបស់អ្នកកំពុងដំណើរការ។"
    },
    "ransomware": {
        "en": "Critical Threat: This is Ransomware. It will permanently encrypt all your personal photos, documents, and system files, demanding a ransom payment to recover them.",
        "km": "ការគំរាមកំហែងធ្ងន់ធ្ងរ៖ នេះជាមេរោគជម្រិតទារប្រាក់ (Ransomware) ដែលនឹងចាក់សោរឯកសារ រូបថត និងប្រព័ន្ធកុំព្យូទ័ររបស់អ្នកទាំងអស់ ហើយទាមទារប្រាក់លោះ។",
        "action_en": "CRITICAL RISK! Disconnect your device from the local network and internet immediately if opened.",
        "action_km": "គ្រោះថ្នាក់បំផុត! ហាមបើកជាដាច់ខាត! ប្រសិនបើបានបើក សូមផ្តាច់អ៊ីនធឺណិត និងបណ្តាញ Network ជាបន្ទាន់។"
    },
    "backdoor": {
        "en": "This is a Backdoor Trojan. It grants unauthorized attackers remote access to control your computer, log your keystrokes, and monitor your screen.",
        "km": "នេះជាមេរោគលួចចូលប្រព័ន្ធ (Backdoor) ដែលអនុញ្ញាតឱ្យជនអនាមិកអាចបញ្ជា និងគ្រប់គ្រងកុំព្យូទ័ររបស់អ្នកពីចម្ងាយ លួចមើលអេក្រង់ និងកត់ត្រាការវាយអក្សររបស់អ្នក។",
        "action_en": "Delete immediately and scan your workstation with full antivirus.",
        "action_km": "សូមលុបឯកសារនេះចោលជាបន្ទាន់ និងស្កេនកុំព្យូទ័ររបស់អ្នកទាំងមូល។"
    },
    "macro": {
        "en": "This document contains hidden malicious macros or external exploit links. Opening this file in Microsoft Office may automatically trigger unauthorized background scripts.",
        "km": "ឯកសារនេះមានផ្ទុកកូដបង្កប់ (Malicious Macro ឬតំណភ្ជាប់គ្រោះថ្នាក់)។ ការបើកឯកសារនេះក្នុង Microsoft Office អាចដំណើរការស្គ្រីបគ្រោះថ្នាក់ដោយស្វ័យប្រវត្តិ។",
        "action_en": "Do not enable macros or editing when opening documents from untrusted senders.",
        "action_km": "ហាមចុច 'Enable Editing' ឬ 'Enable Content' លើឯកសារនេះជាដាច់ខាត។"
    },
    "pdf_exploit": {
        "en": "This PDF contains active scripting, launch actions, or embedded executable payloads designed to compromise your system when opened.",
        "km": "ឯកសារ PDF នេះមានផ្ទុកកូដ JavaScript ដំណើរការស្វ័យប្រវត្តិ ឬឯកសារកម្មវិធីបង្កប់ដែលអាចបង្កគ្រោះថ្នាក់ដល់ម៉ាស៊ីននៅពេលបើក។",
        "action_en": "Do not open this PDF in a desktop reader or click any prompts inside it. Delete immediately.",
        "action_km": "ហាមបើកឯកសារ PDF នេះ ឬចុចអនុញ្ញាតលើផ្ទាំងណាមួយឡើយ។ សូមលុបចោលជាបន្ទាន់។"
    },
    "lure_disguised": {
        "en": "This executable program is disguised to look like an ordinary document or image (e.g., invoice, letter, or photo). Legitimate documents are never executable programs.",
        "km": "ឯកសារកម្មវិធីនេះត្រូវបានក្លែងបន្លំឈ្មោះឱ្យមើលទៅដូចឯកសារ ឬរូបភាពធម្មតា (ដូចជាលិខិត ឬវិក្កយបត្រ)។ ឯកសារពិតប្រាកដមិនដែលជាកម្មវិធី .exe ឡើយ។",
        "action_en": "Do NOT run this file. Delete it immediately.",
        "action_km": "ហាមបើក ឬដំណើរការឯកសារនេះជាដាច់ខាត! សូមលុបវាចេញភ្លាម។"
    },
    "cryptominer": {
        "en": "This file is an unauthorized Cryptocurrency Miner that hijacks your CPU/GPU to mine digital currency secretly, causing overheating and severe slowdown.",
        "km": "ឯកសារនេះជាកម្មវិធីជីកលុយគ្រីបតូសម្ងាត់ (Cryptominer) ដែលប្រើប្រាស់កម្លាំងម៉ាស៊ីនរបស់អ្នកដោយគ្មានការអនុញ្ញាត ធ្វើឱ្យម៉ាស៊ីនយឺត និងឡើងកំដៅខ្លាំង។",
        "action_en": "Delete immediately and inspect running background processes.",
        "action_km": "សូមលុបចោលជាបន្ទាន់ និងពិនិត្យមើលកម្មវិធីដែលកំពុងដំណើរការក្នុងម៉ាស៊ីន។"
    },
    "phishing": {
        "en": "This link is a fraudulent Phishing destination designed to trick you into entering your login credentials, Telegram code, or banking information on a fake replica site.",
        "km": "តំណភ្ជាប់នេះជាទំព័របោកបញ្ឆោត (Phishing) ដែលក្លែងបន្លំដើម្បីលួចយកគណនី ពាក្យសម្ងាត់ លេខកូដ Telegram ឬព័ត៌មានធនាគាររបស់អ្នក។",
        "action_en": "Do not click this link or submit any phone numbers or passwords.",
        "action_km": "ហាមចុចចូល ឬបំពេញលេខទូរស័ព្ទ និងពាក្យសម្ងាត់របស់អ្នកនៅលើតំណភ្ជាប់នេះជាដាច់ខាត។"
    },
    "generic_trojan": {
        "en": "This file contains a Trojan Horse. It presents itself as legitimate software but carries malicious code intended to compromise your system security.",
        "km": "ឯកសារនេះមានផ្ទុកមេរោគ Trojan ដែលក្លែងបន្លំជាកម្មវិធីធម្មតា ប៉ុន្តែមានផ្ទុកកូដគ្រោះថ្នាក់បំផ្លាញប្រព័ន្ធសុវត្ថិភាពរបស់អ្នក។",
        "action_en": "Delete this file immediately from your downloads.",
        "action_km": "សូមលុបឯកសារនេះចេញពីកុំព្យូទ័ររបស់អ្នកជាបន្ទាន់។"
    },
    "mobile_trojan": {
        "en": "This Android package is an invasive Banking Trojan or Screen-Overlay RAT designed to intercept SMS 2FA codes, log keypresses, and steal mobile banking credentials.",
        "km": "ឯកសារ APK នេះជាមេរោគលួចគណនីធនាគារ (Banking Trojan/RAT) លើទូរស័ព្ទ Android ដែលលួចយកលេខកូដ SMS 2FA និងលេខសម្ងាត់ធនាគាររបស់អ្នក។",
        "action_en": "Do NOT install this APK! If already installed, immediately uninstall it from Android Safe Mode.",
        "action_km": "ហាមដំឡើង (Install) ឯកសារ APK នេះជាដាច់ខាត! ប្រសិនបើបានដំឡើងរួច សូមចូលទៅកាន់ Settings ហើយលុបវាចេញជាបន្ទាន់។"
    }
}

# Known malware family signatures
FAMILY_MAP = {
    "silverfox": "dropper",
    "valleyrat": "backdoor",
    "agenttesla": "infostealer",
    "redline": "infostealer",
    "lumma": "infostealer",
    "vidar": "infostealer",
    "formbook": "infostealer",
    "stealc": "infostealer",
    "rhadamanthys": "infostealer",
    "metastealer": "infostealer",
    "aurora": "infostealer",
    "snakekeylogger": "infostealer",
    "amos": "infostealer",
    "wacatac": "generic_trojan",
    "amadey": "dropper",
    "lockbit": "ransomware",
    "wannacry": "ransomware",
    "stop": "ransomware",
    "djvu": "ransomware",
    "medusa": "ransomware",
    "cobalt": "backdoor",
    "beacon": "backdoor",
    "sliver": "backdoor",
    "havoc": "backdoor",
    "metasploit": "backdoor",
    "meterpreter": "backdoor",
    "asyncrat": "backdoor",
    "remcos": "backdoor",
    "nanocore": "backdoor",
    "njrat": "backdoor",
    "xworm": "backdoor",
    "dcrat": "backdoor",
    "warzone": "backdoor",
    "sparkcat": "backdoor",
    "mirai": "backdoor",
    "xmrig": "cryptominer",
    "cryptominer": "cryptominer",
    "spynote": "mobile_trojan",
    "chameleon": "mobile_trojan",
    "craxsrat": "mobile_trojan",
    "anatsa": "mobile_trojan",
    "blackrock": "mobile_trojan",
    "sharkbot": "mobile_trojan",
    "macro": "macro",
    "vba": "macro",
    "ddeauto": "macro",
    "phish": "phishing",
    "document lure": "lure_disguised",
    "disguised program": "lure_disguised",
}


def sanitize_threat_label(label: Optional[str]) -> Optional[str]:
    """Sanitizes raw vendor threat labels (e.g. 'trojan.' -> 'Trojan / Generic')."""
    if not label:
        return None
    cleaned = label.strip(". ;:-_")
    if not cleaned:
        return None
    low = cleaned.lower()
    if low in ("trojan", "trojan."):
        return "Trojan / Generic"
    if low in ("malware", "malware."):
        return "Malicious Payload"
    if "/" in cleaned:
        parts = cleaned.split("/")
        cleaned = parts[-1] if len(parts[-1]) > 3 else parts[0]
    return cleaned.strip().title() if len(cleaned) < 30 else cleaned


def explain_threat(threat_label: Optional[str], detected_threats: List[str], heuristic_findings: List[str] = None) -> Dict[str, str]:
    """
    Analyzes threat signatures and returns human-friendly explanations in English and Khmer.
    """
    combined_text = " ".join([threat_label or ""] + (detected_threats or []) + (heuristic_findings or [])).strip().lower()
    if not combined_text:
        return {
            "category": "clean",
            "en": "Verified clean across security engines with no malicious indicators.",
            "km": "ប្រព័ន្ធបានផ្ទៀងផ្ទាត់ថាមិនមានវត្តមានមេរោគ ឬកូដបង្កប់គ្រោះថ្នាក់ណាមួយឡើយ។",
            "action_en": "Safe to open and use.",
            "action_km": "មានសុវត្ថិភាពក្នុងការបើក និងប្រើប្រាស់។"
        }

    # 1. Match specific family
    matched_cat = "generic_trojan"
    for keyword, category in FAMILY_MAP.items():
        if keyword in combined_text:
            matched_cat = category
            break

    # 2. Check for broad keywords
    if matched_cat == "generic_trojan":
        if "stealer" in combined_text or "password" in combined_text or "spy" in combined_text or "credential" in combined_text:
            matched_cat = "infostealer"
        elif "pdf" in combined_text and ("javascript" in combined_text or "launch" in combined_text or "embeddedfile" in combined_text):
            matched_cat = "pdf_exploit"
        elif "lure" in combined_text or "deceptive name" in combined_text:
            matched_cat = "lure_disguised"
        elif "miner" in combined_text or "stratum" in combined_text:
            matched_cat = "cryptominer"
        elif "drop" in combined_text or "kryptik" in combined_text or "lnk" in combined_text or "smuggling" in combined_text:
            matched_cat = "dropper"
        elif "ransom" in combined_text or "lockbit" in combined_text or "wannacry" in combined_text or "cryptolocker" in combined_text:
            matched_cat = "ransomware"
        elif "rat" in combined_text or "backdoor" in combined_text or "bot" in combined_text:
            matched_cat = "backdoor"
        elif "macro" in combined_text or "remote template" in combined_text:
            matched_cat = "macro"
        elif "phish" in combined_text or "impersonation" in combined_text:
            matched_cat = "phishing"

    info = CATEGORY_EXPLANATIONS.get(matched_cat, CATEGORY_EXPLANATIONS["generic_trojan"])

    return {
        "category": matched_cat,
        "en": info["en"],
        "km": info["km"],
        "action_en": info["action_en"],
        "action_km": info["action_km"]
    }
