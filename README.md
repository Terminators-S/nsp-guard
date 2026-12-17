<div align="center">

<img src="assets/nsp_guard_hero_banner.jpg" alt="NSP Guard — Multi-Engine Malware, Phishing & Scam Defense" width="100%" />

# 🛡️ NSP Guard (`@nspguardbot`) — Powered by SIScan

**Real-time Multi-Engine Malware, Phishing & Bilingual Scam Defense for Telegram Chats and Communities**  
**ប្រព័ន្ធការពារមេរោគ តំណភ្ជាប់បោកបញ្ឆោត និងការឆបោកពីរភាសា (អង់គ្លេស + ខ្មែរ) សម្រាប់ Telegram**

[![Try @nspguardbot](https://img.shields.io/badge/Telegram-@nspguardbot-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/nspguardbot)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](#)
[![Sandboxed](https://img.shields.io/badge/Isolation-Bubblewrap%20Sandbox-critical?style=for-the-badge)](#)
[![Languages](https://img.shields.io/badge/Languages-English%20%7C%20%E1%9E%81%E1%9F%92%E1%9E%98%E1%9F%82%E1%9E%9A-success?style=for-the-badge)](#)

</div>

---

## 🚀 Why NSP Guard? | ហេតុអ្វីត្រូវប្រើ NSP Guard?

**English:**  
Telegram groups and private chats are flooded with fake invoices disguised as `.exe` / `.apk` payloads, shortened phishing links mimicking local banks, and Khmer/English crypto or OTP scams. **NSP Guard (`@nspguardbot`)** sits quietly inside your chats and runs a **local-first, kernel-sandboxed, multi-engine security pipeline (SIScan)** on files, archives (up to **2 GB**), URLs, and suspicious messages—explaining every threat in **plain English and Khmer**.

**ភាសាខ្មែរ:**  
ក្រុម Telegram និងការជជែកឯកជនជារឿយៗរងការគំរាមកំហែងពីឯកសារក្លែងបន្លំ (ដូចជាវិក្កយបត្រ ឬឯកសារ PDF ក្លែងក្លាយដែលបង្កប់ `.exe` ឬ `.apk`) តំណភ្ជាប់ Phishing ក្លែងបន្លំធនាគារ និងសារឆបោក OTP / វិនិយោគក្លែងក្លាយ។ **NSP Guard (`@nspguardbot`)** ជួយការពារសហគមន៍របស់អ្នកដោយស្វ័យប្រវត្តិ តាមរយៈប្រព័ន្ធស្កេនមេរោគច្រើនម៉ាស៊ីន (**SIScan**) ដែលអាចវិភាគឯកសារធំៗរហូតដល់ **2 GB**, តំណភ្ជាប់, និងសារឆបោក ព្រមទាំងបកស្រាយលទ្ធផលជា **ភាសាខ្មែរ និងអង់គ្លេស** យ៉ាងច្បាស់លាស់។

---

## ✨ Key Features | មុខងារសំខាន់ៗ

| Capability | What It Protects Against | មុខងារការពារ (Khmer) |
| :--- | :--- | :--- |
| **Zero-Delay File Scanning** | `.exe`, `.msi`, `.apk`, `.docm`/`.xlsm`, `.pdf`, `.lnk`, `.one`, scripts, and nested archives (`.zip`, `.rar`/RAR5, `.7z`, `.zst`, `.iso`) up to **2 GB** | ស្កេនឯកសារកម្មវិធី, APK, ឯកសារ Office/PDF, និងឯកសារបង្ហាប់រហូតដល់ **2 GB** |
| **Deceptive Lure Detection** | Catches double extensions (`invoice.pdf.exe`), bidirectional Unicode extension spoofing, magic-byte mismatches, and Khmer/English document lures | ចាប់យកឯកសារក្លែងបន្លំឈ្មោះ (ឧ. `.pdf.exe`) និងការបន្លំប្រភេទឯកសារ |
| **Smart Password Unpacking** | Auto-extracts passwords from Telegram captions + built-in dictionary to inspect encrypted `.zip`/`.rar`/`.7z` payloads | ដោះសោរឯកសារបង្ហាប់ដោយស្វ័យប្រវត្តិតាមពាក្យសម្ងាត់ក្នុង Caption ឬពាក្យសម្ងាត់ទូទៅ |
| **Phishing & URL Shield** | SSRF-safe redirect unwrapping, homoglyph/punycode checks, `@` credential spoofing, and Cambodian banking brand protection (ABA, ACLEDA, Wing, Bakong) | ពិនិត្យតំណភ្ជាប់ខ្លីៗ តំណភ្ជាប់ក្លែងបន្លំធនាគារ និងវេបសាយឆបោក |
| **Bilingual Threat Explainer** | Translates raw AV/EDR signatures (infostealers, droppers, ransomware, banking RATs) into plain English & Khmer action steps | បកប្រែឈ្មោះមេរោគស្មុគស្មាញទៅជាភាសាខ្មែរ និងអង់គ្លេសងាយយល់ ព្រមទាំងវិធីការពារ |
| **Evidence-Gated Group Guard** | Native emoji reactions (`👌` Clean, `👀` Suspicious, `🤨` Unverified), auto-deletion of confirmed malware in groups, and `/stealth` mode | ប្រតិកម្ម Emoji ស្វ័យប្រវត្តិ លុបឯកសារមេរោគក្នុង Group និងមុខងារ `/stealth` |
| **AI Security Assistant** | `/ask` or `@nspguardbot <question>` for text, screenshots, or voice notes; `/agent` for admin actions with `[Approve]`/`[Cancel]` confirmation | ជំនួយការ AI (`/ask`, `/agent`) សម្រាប់សួរព័ត៌មានសុវត្ថិភាព និងគ្រប់គ្រង Group |

---

## 📱 Try the Bot in 10 Seconds | សាកល្បងប្រើប្រាស់

1. **Private Chat (Direct Scan):** Open [**@nspguardbot**](https://t.me/nspguardbot) on Telegram and send or forward any file, archive, link, or suspicious message.
2. **Group Protection:** Add `@nspguardbot` to your Telegram group and grant **Admin Rights with Delete Messages** so confirmed malware and phishing links are removed automatically.
3. **Essential Commands:**
   - `/scan` — Reply to any file or message to inspect it
   - `/guard` & `/summary` — View community protection status and group summary
   - `/stealth` — Silence routine clean-scan messages while keeping threat alerts active
   - `/history` — View your recent scan history
   - `/ask <question>` or `@nspguardbot <question>` — Ask the AI assistant (supports replied photos & voice notes)
   - `/agent <instruction>` — Run group management requests with human-in-the-loop admin approval

**Reaction Legend:**  
`👌` No known threats found in completed checks · `👀` Suspicious — review recommended · `🤨` Scan incomplete — do not assume safe

---

## ⚙️ How It Works Behind the Scenes | របៀបដំណើរការនៅពីក្រោយប្រព័ន្ធ

Unlike simple bots that only call a single public API, **SIScan** uses a **local-first, defense-in-depth architecture** engineered for speed, privacy, API-quota efficiency, and isolation from untrusted malware samples.

### End-to-End Architecture

```mermaid
flowchart TD
    TG["Telegram User / Group Message"] --> ROUTER["Fast Intake & Cryptographic Cache<br/>(SHA-256 + file_unique_id)"]

    ROUTER -->|"URL / Link"| URL["SSRF-Safe URL Unwrapper & Phishing Engine<br/>(scanner/url_scanner.py)"]
    ROUTER -->|"Text / Caption / Receipt"| TEXT["L1 Regex < 0.05ms (18 Scam Archetypes)<br/>→ L2 Multimodal AI Escalation"]
    ROUTER -->|"File <= 20 MB"| BWRAP["Kernel-Isolated Bubblewrap Sandbox<br/>(isolated_scan.py · uid=65534 · --unshare-all)"]
    ROUTER -->|"File > 20 MB up to 2 GB"| CLOUD["Cloud Offloader (scan_cli.py)<br/>Telethon MTProto 16-Conn / 32-Worker Stream"]

    BWRAP --> PIPE["Local-First Multi-Engine Pipeline<br/>(scanner/pipeline.py)"]
    CLOUD --> PIPE

    subgraph LOCAL ["Stage 1: Unlimited Local Engines (< 1ms – 2s)"]
        PIPE --> FEEDS["Offline SQLite Threat Feeds<br/>(OpenPhish · PhishingDB · MalwareBazaar · ThreatFox · DigitalSide)"]
        PIPE --> CLAM["ClamAV Daemon<br/>(Direct zINSTREAM UNIX Socket · 4 Workers)"]
        PIPE --> YARA["YARA + YARA-Forge Core<br/>(Precompiled .yarc Binary Rules)"]
        PIPE --> HEUR["Static Heuristics & Lure Analysis<br/>(PE · ELF · APK · PDF · Office VBA · LNK · OneNote · Scripts)"]
        PIPE --> ARCH["Safe Archive & Installer Unpacker<br/>(ZIP · RAR/RAR5 · 7z · Zstd · ISO · Modded APK)"]
    end

    LOCAL --> GATE{"Stage 2: Smart Cloud Gate<br/>(Skip Genuine Media & Known Clean/Confirmed)"}
    GATE -->|"Unknown Executable / Doc / Archive"| INTEL["Multi-Provider Cloud Intel + Failover<br/>VirusTotal Pool → MalwareBazaar → MetaDefender<br/>→ Hybrid Analysis → AlienVault OTX → Tria.ge"]
    GATE -->|"Confirmed Locally / Exempt Media"| SCORE["Consensus Scoring & Coverage Synthesis"]
    INTEL --> SCORE

    SCORE --> EXPLAIN["Bilingual Threat Explainer (EN + KM)<br/>(scanner/threat_explainer.py & report_ui.py)"]
    EXPLAIN --> ACTION["Telegram Reaction / Report / Evidence-Gated Group Moderation"]
```

---

### Behind-the-Scenes Deep Dive

#### 1. Magic-Byte Triage & Deception Detection (`scanner/triage.py`, `scanner/lure.py`)
Every incoming file is classified by **actual binary magic bytes**, not just its filename extension:
- Detects executables (`PE`, `ELF`, `Mach-O`, `DEX`, `.lnk`) masquerading as `.pdf`, `.jpg`, `.mp4`, or passive archives (`.z`, `.gz`, `.tar`).
- Catches **archive-extension spoofing** (e.g., RAR5 or 7z payloads hidden behind `.z`/`.gz` to slip past legacy filters).
- Flags **bidirectional Unicode overrides** (RTLO spoofing), excessive whitespace padding, and **Khmer & English document lures** (e.g., fake ministry letters, payrolls, bank receipts, or `_pdf.exe` / `_jpg.rar` patterns).

#### 2. Fail-Closed Kernel Sandbox (`isolated_scan.py`, `worker_entry.py`)
Files scanned locally never touch the host bot process:
- Local worker jobs execute inside **Bubblewrap (`bwrap`)** with `--unshare-all`, `--uid 65534 --gid 65534`, `--cap-drop ALL`, and `--die-with-parent`.
- The sandbox mounts **only** read-only Python runtime libraries, `scanner/`, `rules/`, `/run/clamav`, read-only offline threat feeds, the single read-only sample (`/sample/input.*`), and a private per-scan scratch directory.
- Bot databases, Telegram sessions, `.env` credentials, and host paths are **never mounted** inside the sandbox.

#### 3. High-Throughput Cloud Streaming for Large Files up to 2 GB (`scan_cli.py`, `progress_reporting.py`)
Telegram Bot API caps direct downloads at 20 MB. For larger files (up to **2 GB**):
- `scan_cli.py` spins up a **Telethon MTProto** multi-connection chunk pipeline (**16 concurrent connections / 32 multiplexed chunk workers** with `512 KB` parts and atomic `pwrite` placement).
- Live transfer speed (`MB/s`) and stage updates are streamed back to Telegram with retry-safe progress edits (`progress_reporting.py`).

#### 4. Unlimited Local-First Detection Stack (`scanner/pipeline.py`, `sync_feeds.py`)
Before touching any external API, SIScan runs five local layers in parallel:
1. **Offline SQLite Threat Feeds (`< 1 ms`)**: Synced via `sync_feeds.py` from OpenPhish, Phishing.Database, abuse.ch MalwareBazaar, ThreatFox 24h IOCs, and DigitalSide Threat-Intel — with a protected-roots allowlist so major legitimate platforms are never false-blocked.
2. **ClamAV Daemon (`scanner/clamav_engine.py`)**: Streams bytes directly over `/run/clamav/clamd.ctl` using `zINSTREAM` (up to 4 concurrent workers matching `MaxThreads`), avoiding subprocess startup inside Bubblewrap.
3. **YARA + YARA-Forge Core (`scanner/yara_engine.py`, `rules/malware_rules.yar`)**: Combines custom rules (HTML smuggling, Cobalt Strike beacons, ransomware, webshells, reverse shells) with YARA-Forge Core compiled into a `.yarc` binary cache.
4. **Format-Specific Static Heuristics (`scanner/heuristics.py`)**:
   - **Shannon Entropy**: Samples head + tail overlay bytes to spot packed/encrypted droppers.
   - **Windows PE / Linux ELF**: Suspicious sections, imports, and execution indicators.
   - **Android APK**: Identifies Banking Trojans, SMS interceptors, and invasive Accessibility Service RAT patterns.
   - **Office / PDF / LNK / OneNote / Scripts**: Extracts and inspects VBA macros, PDF `/JS` / `/Launch` actions, `.lnk` command arguments, and obfuscated PowerShell/JS/Batch chains.
5. **Safe Archive & Modded APK Extraction (`scanner/archive_extractor.py`)**:
   - Supports `.zip`, `.rar`/RAR5 (`7z` + `unrar` fallback), `.7z`, `.zst`, `.xz`, `.bz2`, `.tar`, `.iso`, `.cab`, installers, and modded APKs that set fake ZIP encryption flags.
   - Uses `list_archive_entries` for bomb-safe inspection and extracts candidate passwords from the Telegram message/caption + dictionary list.

#### 5. Quota-Smart Multi-Provider Cloud Intelligence & Consensus (`scanner/threat_intel.py`)
- **Media Privacy Gate**: Genuine, non-disguised photos, videos, GIFs, stickers, and audio are **exempt from third-party cloud uploads**.
- **Multi-Key Rotation & Failover**: Rotates across a pool of VirusTotal API keys (`VIRUSTOTAL_API_KEYS`) with persistent HTTP 429 cooldown state (`cooldowns.json`), and automatically queries/fails over across **MalwareBazaar**, **MetaDefender Cloud** (30+ AV engines), **Hybrid Analysis**, **AlienVault OTX**, and **Tria.ge Sandbox**.
- **False-Positive Suppression**: Uses weighted Priority Engine consensus so a single low-confidence vendor flag against 25+ clean engines won't falsely panic users.

#### 6. Bilingual Threat Explainer & Evidence-Gated Moderation (`scanner/threat_explainer.py`, `community_guard.py`)
- Translates cryptic engine names (e.g., `Trojan:Win32/Wacatac`, `RedLine`, `Lumma`, `LockBit`) into clear **English and Khmer** explanations (`CATEGORY_EXPLANATIONS` + `FAMILY_MAP`) with actionable safety advice.
- In Telegram groups, moderation decisions (`community_guard.py`) are strictly **evidence-gated**: verified signature/malicious detections trigger removal, while incomplete or ambiguous scans honestly report `Unverified` instead of guessing.

---

## 📁 Repository Structure

```text
nsp-guard/
├── assets/
│   └── nsp_guard_hero_banner.jpg   # Official NSP Guard hero artwork
├── scanner/
│   ├── pipeline.py                 # Local-first multi-engine orchestration & scoring
│   ├── triage.py                   # Magic-byte classification & extension-spoofing checks
│   ├── lure.py                     # Deceptive filename & Khmer/English document-lure detector
│   ├── archive_extractor.py        # Safe unpacker (ZIP/RAR5/7z/Zstd/ISO/modded APK)
│   ├── clamav_engine.py            # Direct zINSTREAM ClamAV UNIX socket scanner
│   ├── yara_engine.py              # Custom + YARA-Forge (.yarc) rule engine
│   ├── heuristics.py               # PE, ELF, APK, PDF, Office VBA, LNK, OneNote & script analysis
│   ├── local_feeds.py              # Sub-millisecond SQLite threat-feed lookup
│   ├── threat_intel.py             # Multi-key VirusTotal rotation & 6-provider cloud failover
│   ├── url_scanner.py              # SSRF-safe redirect unwrapper & phishing heuristics
│   ├── threat_explainer.py         # Bilingual (EN + KM) malware family & action explainer
│   └── quarantine.py               # AES-encrypted quarantine packaging
├── rules/
│   └── malware_rules.yar           # Curated YARA detection signatures
├── isolated_scan.py                # Fail-closed Bubblewrap (bwrap) sandbox launcher
├── worker_entry.py                 # Unprivileged sandbox worker entrypoint
├── scan_cli.py                     # 16-connection MTProto cloud runner & callback reporter
├── sync_feeds.py                   # Offline threat feeds & weekly YARA-Forge synchronizer
├── community_guard.py              # Evidence-gated group moderation policy
├── progress_reporting.py           # Live Telegram download/scan progress updater
├── report_ui.py                    # Unified Telegram HTML scan report renderer
├── app.py                          # Standalone Gradio Web Dashboard + Aiogram Bot runner
├── tests/                          # Unit tests for extraction, triage, safety, UI & callbacks
├── Dockerfile                      # Containerized deployment (ClamAV + YARA + Python)
└── requirements.txt
```

---

## 🛠️ Self-Hosting & Running Tests

### Run the Test Suite

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -q
```

### Sync Offline Threat Feeds & YARA-Forge Rules

```bash
.venv/bin/python sync_feeds.py --update-yara
```

### Run Standalone Dashboard + Bot (`app.py`)

```bash
cp .env.example .env
# Add TELEGRAM_BOT_TOKEN and optional threat-intel API keys to .env
.venv/bin/python app.py
```

Or build with Docker:

```bash
docker build -t nsp-guard-siscan .
docker run -p 7860:7860 --env-file .env nsp-guard-siscan
```

---

<div align="center">

**Protect your Telegram community today:** [**Launch @nspguardbot**](https://t.me/nspguardbot)

*Built with defense-in-depth for Cambodia and global Telegram communities.*

</div>
