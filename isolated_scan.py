"""Fail-closed Bubblewrap isolation for locally submitted untrusted files.

The worker sees only Python/runtime libraries, scanner rules, ClamAV's socket,
read-only offline threat feeds, its one readonly sample and a private temporary
directory. No bot DB, Telegram session, GitHub token, vault or arbitrary /root
paths are mounted.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
VENV = Path("/root/siscan-bot/venv")
THREAT_FEEDS_DB = Path("/var/lib/siscan-feeds/threat_feeds.db")
INTEL_STATE_DIR = Path("/run/nspguard-scanner/intel_state")
MAX_BYTES = 350 * 1024 * 1024


class IsolatedScanError(RuntimeError):
    pass


def sandbox_available() -> bool:
    try:
        return bool(shutil.which("bwrap") and VENV.is_dir() and (ROOT / "scanner").is_dir())
    except OSError:
        return False


def scan_file_isolated(
    filepath: str,
    original_filename: str = "",
    timeout: int = 175,
    candidate_passwords: list | None = None,
    user_password: str | None = None,
    scan_mode: str = "full",
) -> dict:
    if not sandbox_available():
        raise IsolatedScanError("Scanner isolation unavailable; file was not scanned")
    source = Path(filepath).resolve(strict=True)
    if not source.is_file() or source.stat().st_size > MAX_BYTES:
        raise IsolatedScanError("File missing, invalid or exceeds isolated scan limit")
    ext = source.suffix.lower()
    if not ext.isascii() or not ext.replace('.', '').isalnum() or len(ext) > 16:
        ext = ".bin"
    sandbox_sample = "/sample/input" + ext
    safe_candidates = [
        str(p)[:64] for p in (candidate_passwords or [])[:16]
        if isinstance(p, str) and p.strip()
    ]
    safe_user_pwd = str(user_password)[:64] if isinstance(user_password, str) and user_password.strip() else ""
    safe_mode = "group" if str(scan_mode or "").strip().lower() == "group" else "full"

    feed_binds: list[str] = []
    try:
        has_feeds = THREAT_FEEDS_DB.is_file()
    except OSError:
        has_feeds = False
    if has_feeds:
        feed_binds = ["--dir", "/var/lib", "--dir", "/var/lib/siscan-feeds",
                      "--ro-bind", str(THREAT_FEEDS_DB), str(THREAT_FEEDS_DB)]

    # Mount shared host-side 429 cooldown state dir (writable by uid 65534) so circuit breakers persist across scans
    intel_state_binds: list[str] = []
    intel_state_env = ""
    try:
        if os.geteuid() == 0 and INTEL_STATE_DIR.parent.is_dir():
            INTEL_STATE_DIR.mkdir(mode=0o700, exist_ok=True)
            os.chown(INTEL_STATE_DIR, 65534, 65534)
        if INTEL_STATE_DIR.is_dir():
            intel_state_binds = ["--dir", "/run/nspguard-scanner", "--bind", str(INTEL_STATE_DIR), "/run/nspguard-scanner/intel_state"]
            intel_state_env = "/run/nspguard-scanner/intel_state"
    except OSError:
        intel_state_binds = []
        intel_state_env = ""

    # Use a private per-scan disk-backed /tmp scratch dir when running as root so 4 concurrent
    # 500 MB archive extractions never exhaust RAM/tmpfs inside siscan-worker's MemoryMax cgroup.
    scratch_ctx = None
    tmp_binds: list[str] = ["--tmpfs", "/tmp"]
    if os.geteuid() == 0:
        try:
            scratch_ctx = tempfile.TemporaryDirectory(prefix="nsp_bwrap_tmp_")
            os.chown(scratch_ctx.name, 65534, 65534)
            os.chmod(scratch_ctx.name, 0o700)
            tmp_binds = ["--bind", scratch_ctx.name, "/tmp"]
        except OSError:
            if scratch_ctx is not None:
                scratch_ctx.cleanup()
                scratch_ctx = None
            tmp_binds = ["--tmpfs", "/tmp"]

    cmd = ["bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--share-net",
           "--uid", "65534", "--gid", "65534", "--cap-drop", "ALL",
           "--ro-bind", "/usr", "/usr",
           "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
           # /usr/bin/7z is a "#!/bin/sh" wrapper; without /bin it cannot start
           # and every 7z/RAR archive is misreported as password-protected.
           "--symlink", "usr/bin", "/bin",
           "--ro-bind", str(VENV), "/venv",
           "--dir", "/app", "--ro-bind", str(ROOT / "scanner"), "/app/scanner",
           "--ro-bind", str(ROOT / "rules"), "/app/rules",
           "--ro-bind", str(ROOT / "worker_entry.py"), "/app/worker_entry.py",
           "--dir", "/sample", "--ro-bind", str(source), sandbox_sample,
           *tmp_binds, "--proc", "/proc", "--dev", "/dev",
           "--dir", "/run", "--ro-bind", "/run/clamav", "/run/clamav",
           *intel_state_binds,
           "--dir", "/var", "--symlink", "/run", "/var/run",
           *feed_binds,
           "--ro-bind", "/etc/ssl", "/etc/ssl",
           "--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf",
           "--ro-bind", "/etc/hosts", "/etc/hosts",
           "--ro-bind", "/etc/nsswitch.conf", "/etc/nsswitch.conf",
           "--ro-bind", "/etc/clamav", "/etc/clamav",
           "--chdir", "/app",
           "--setenv", "PATH", "/usr/bin:/bin",
           "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
           "--", "/venv/bin/python", "/app/worker_entry.py", sandbox_sample,
           (original_filename or source.name)[:180]]
    child_env = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "VIRUSTOTAL_API_KEY": os.environ.get("VIRUSTOTAL_API_KEY", ""),
        "VIRUSTOTAL_API_KEYS": os.environ.get("VIRUSTOTAL_API_KEYS", ""),
        "MALWAREBAZAAR_API_KEY": os.environ.get("MALWAREBAZAAR_API_KEY", ""),
        "METADEFENDER_API_KEY": os.environ.get("METADEFENDER_API_KEY", ""),
        "HYBRID_ANALYSIS_API_KEY": os.environ.get("HYBRID_ANALYSIS_API_KEY", ""),
        "OTX_API_KEY": os.environ.get("OTX_API_KEY", ""),
        "TRIAGE_API_KEY": os.environ.get("TRIAGE_API_KEY", ""),
        "GOOGLE_SAFE_BROWSING_API_KEY": os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", ""),
        "NSP_INTEL_STATE_DIR": intel_state_env,
        "NSP_CANDIDATE_PASSWORDS": json.dumps(safe_candidates) if safe_candidates else "",
        "NSP_USER_PASSWORD": safe_user_pwd,
        "NSP_SCAN_MODE": safe_mode,
        "NSP_ACTIVE_CLOUD_UPLOAD": os.environ.get("NSP_ACTIVE_CLOUD_UPLOAD", "1"),
    }
    try:
        try:
            run = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                 check=False, env=child_env)
            if run.returncode != 0 and "Can't mount proc" in run.stderr and "--proc" in cmd:
                proc_idx = cmd.index("--proc")
                cmd_proc = cmd[:proc_idx] + ["--ro-bind", "/proc", "/proc"] + cmd[proc_idx+2:]
                run = subprocess.run(cmd_proc, capture_output=True, text=True, timeout=timeout,
                                     check=False, env=child_env)
        except subprocess.TimeoutExpired as exc:
            raise IsolatedScanError("Isolated scanner exceeded deadline") from exc
    finally:
        if scratch_ctx is not None:
            try:
                scratch_ctx.cleanup()
            except OSError:
                pass
    if run.returncode != 0:
        raise IsolatedScanError("Isolated scanner failed (exit %s): %s" %
                                (run.returncode, run.stderr[-350:]))
    try:
        result = json.loads(run.stdout)
    except ValueError as exc:
        raise IsolatedScanError("Isolated scanner produced invalid output") from exc
    if result.get("verdict") not in ("Clean", "Suspicious", "Malicious", "Unverified"):
        raise IsolatedScanError("Isolated scanner returned unsupported verdict")
    return result
