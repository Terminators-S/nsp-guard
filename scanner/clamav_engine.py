import os
import concurrent.futures
import importlib.util
import shutil
import socket
import struct
import subprocess
import time
from typing import Dict, Any, List, Optional

SOCKET_PATH = "/run/clamav/clamd.ctl"
MAX_INSTREAM_BYTES = 240 * 1024 * 1024  # Below clamd StreamMaxLength (250M)
_CLAM_PARALLEL_WORKERS = 4  # Matches clamd.conf MaxThreads=4


def _instream_scan_socket(filepath: str, timeout: float = 20.0) -> Optional[Dict[str, Any]]:
    """
    Streams file contents directly to clamd over UNIX domain socket using zINSTREAM.
    Works inside Bubblewrap (uid 65534) without spawning a clamdscan subprocess.
    """
    if not os.path.exists(SOCKET_PATH):
        return None
    try:
        fsize = os.path.getsize(filepath)
        if fsize > MAX_INSTREAM_BYTES:
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(SOCKET_PATH)
            sock.sendall(b"zINSTREAM\x00")
            with open(filepath, "rb") as f:
                while True:
                    chunk = f.read(131072)  # 128 KB chunks reduce syscall overhead
                    if not chunk:
                        break
                    sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(b"\x00\x00\x00\x00")
            resp = bytearray()
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                resp.extend(part)
                if b"\x00" in part or b"\n" in part:
                    break
        text = resp.decode("utf-8", errors="ignore").strip("\x00\r\n ")
        if text.endswith("FOUND"):
            rhs = text.split(":", 1)[-1]
            virus_name = rhs[:-5].strip() or "Malware.Detected"
            return {"scanned": True, "detected": True, "virus_name": virus_name}
        if text.endswith("OK"):
            return {"scanned": True, "detected": False, "virus_name": None}
    except Exception:
        return None
    return None


def _parse_clam_output(stdout_text: str) -> Dict[str, str]:
    infected: Dict[str, str] = {}
    for raw_line in (stdout_text or "").splitlines():
        line = raw_line.strip()
        if not line or "FOUND" not in line or ":" not in line:
            continue
        f_path, rhs = line.rsplit(":", 1)
        virus_name = rhs.replace("FOUND", "").strip() or "Malware.Detected"
        infected[f_path.strip()] = virus_name
    return infected


def scan_files_with_clamav(filepaths: List[str], timeout: int = 20) -> Dict[str, Any]:
    """
    Scans multiple files concurrently using direct zINSTREAM UNIX socket streaming
    (up to 4 parallel workers matching clamd MaxThreads) or a batched clamdscan fallback.
    """
    valid_paths = [p for p in (filepaths or []) if p and os.path.exists(p)]
    if not valid_paths:
        return {"scanned": True, "detected": False, "virus_name": None, "infected": {}}

    # Fast path: concurrent zINSTREAM over UNIX socket when available
    if os.path.exists(SOCKET_PATH):
        try:
            if all(os.path.getsize(p) <= MAX_INSTREAM_BYTES for p in valid_paths):
                infected: Dict[str, str] = {}
                deadline = time.monotonic() + max(5.0, float(timeout))
                per_file_timeout = max(3.0, min(float(timeout), 15.0))
                workers = min(_CLAM_PARALLEL_WORKERS, len(valid_paths))

                def _scan_one(path: str):
                    rem = deadline - time.monotonic()
                    if rem <= 1.0:
                        return path, None
                    return path, _instream_scan_socket(path, timeout=min(per_file_timeout, rem))

                all_ok = True
                if workers <= 1:
                    for p in valid_paths:
                        _, res = _scan_one(p)
                        if not res or not res.get("scanned"):
                            all_ok = False
                            break
                        if res.get("detected"):
                            infected[p] = res.get("virus_name") or "Malware.Detected"
                else:
                    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                        futs = [pool.submit(_scan_one, p) for p in valid_paths]
                        for fut in concurrent.futures.as_completed(futs):
                            p, res = fut.result()
                            if not res or not res.get("scanned"):
                                all_ok = False
                            elif res.get("detected"):
                                infected[p] = res.get("virus_name") or "Malware.Detected"

                if all_ok or infected:
                    first_virus = next(iter(infected.values()), None)
                    return {
                        "scanned": True,
                        "detected": bool(infected),
                        "virus_name": first_virus,
                        "infected": infected,
                    }
        except Exception:
            pass

    if shutil.which("clamdscan"):
        try:
            mode_flag = "--stream" if os.geteuid() != 0 else "--fdpass"
            proc = subprocess.run(
                ["clamdscan", mode_flag, "--multiscan", "--no-summary", *valid_paths],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
            )
            if proc.returncode in (0, 1):
                infected = _parse_clam_output(proc.stdout)
                first_virus = next(iter(infected.values()), None)
                return {
                    "scanned": True,
                    "detected": bool(infected),
                    "virus_name": first_virus,
                    "infected": infected,
                }
        except Exception:
            pass

    if shutil.which("clamscan"):
        try:
            proc = subprocess.run(
                ["clamscan", "--no-summary", *valid_paths],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=max(timeout, 30),
            )
            if proc.returncode in (0, 1):
                infected = _parse_clam_output(proc.stdout)
                first_virus = next(iter(infected.values()), None)
                return {
                    "scanned": True,
                    "detected": bool(infected),
                    "virus_name": first_virus,
                    "infected": infected,
                }
        except Exception:
            pass

    return {"scanned": False, "detected": False, "virus_name": None, "infected": {}}


def scan_with_clamav(filepath: str) -> Dict[str, Any]:
    """
    Scans a local file using ClamAV daemon via UNIX socket if available.
    Uses a bounded 20-second timeout and streams or passes file descriptors safely to clamd.
    """
    # 1. Try native zINSTREAM over UNIX socket first (works in both host and Bubblewrap sandbox)
    instream_res = _instream_scan_socket(filepath, timeout=20.0)
    if instream_res is not None:
        return instream_res

    # 2. Try pyclamd when running on host namespace where clamd can resolve the path
    if (
        os.geteuid() == 0
        and not str(filepath).startswith("/sample/")
        and os.path.exists(SOCKET_PATH)
        and importlib.util.find_spec("pyclamd") is not None
    ):
        try:
            import pyclamd
            cd = pyclamd.ClamdUnixSocket(SOCKET_PATH)
            if cd.ping():
                res = cd.scan_file(filepath)
                if res and filepath in res:
                    status, virus_name = res[filepath]
                    if status == "FOUND":
                        return {"scanned": True, "detected": True, "virus_name": virus_name}
                    return {"scanned": True, "detected": False, "virus_name": None}
        except Exception as e:
            print(f"[ClamAV] Socket scan error: {e}")

    # 3. Try clamdscan via stream/descriptor passing (for large files >240MB or fallback)
    if shutil.which("clamdscan"):
        try:
            proc = subprocess.run(
                ["clamdscan", "--stream" if os.geteuid() != 0 else "--fdpass", "--no-summary", filepath],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=20
            )
            if proc.returncode == 1 and "FOUND" in proc.stdout:
                parts = proc.stdout.strip().split(":")
                virus_name = parts[-1].replace("FOUND", "").strip() if len(parts) > 1 else "Malware.Detected"
                return {"scanned": True, "detected": True, "virus_name": virus_name}
            elif proc.returncode == 0:
                return {"scanned": True, "detected": False, "virus_name": None}
        except Exception:
            pass

    # 4. Try standalone clamscan CLI if daemon is not running
    if shutil.which("clamscan"):
        try:
            proc = subprocess.run(
                ["clamscan", "--no-summary", filepath],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30
            )
            if proc.returncode == 1 and "FOUND" in proc.stdout:
                parts = proc.stdout.strip().split(":")
                virus_name = parts[-1].replace("FOUND", "").strip() if len(parts) > 1 else "Malware.Detected"
                return {"scanned": True, "detected": True, "virus_name": virus_name}
            elif proc.returncode == 0:
                return {"scanned": True, "detected": False, "virus_name": None}
        except Exception:
            pass

    return {"scanned": False, "detected": False, "virus_name": None}
