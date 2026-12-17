"""The restricted worker entry point. Never invoke as a privileged service."""
import asyncio
import contextlib
import json
import resource
import os
import sys

from scanner.pipeline import scan_file_pipeline


def main():
    if os.geteuid() == 0:
        raise RuntimeError("Refusing to analyze an untrusted file as root")
    if len(sys.argv) != 3:
        raise ValueError("Required arguments: sample_path display_name")
    # Limits are enforced inside the single-threaded, unprivileged worker;
    # do not run preexec_fn in the multi-threaded Telegram bot process.
    resource.setrlimit(resource.RLIMIT_CPU, (110, 115))
    resource.setrlimit(resource.RLIMIT_AS, (2048 * 1024 * 1024, 2048 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (350 * 1024 * 1024, 350 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    # Diagnostics go to stderr; stdout contains exactly one JSON result.
    raw_candidates = os.environ.get("NSP_CANDIDATE_PASSWORDS", "").strip()
    candidate_passwords = None
    if raw_candidates:
        try:
            parsed = json.loads(raw_candidates)
            if isinstance(parsed, list):
                candidate_passwords = [str(p)[:64] for p in parsed[:16] if isinstance(p, str) and p.strip()]
        except Exception:
            candidate_passwords = None
    user_password = os.environ.get("NSP_USER_PASSWORD", "").strip() or None
    raw_mode = os.environ.get("NSP_SCAN_MODE", "full").strip().lower()
    scan_mode = "group" if raw_mode == "group" else "full"
    with contextlib.redirect_stdout(sys.stderr):
        result = asyncio.run(
            scan_file_pipeline(
                sys.argv[1],
                sys.argv[2],
                candidate_passwords=candidate_passwords,
                user_password=user_password,
                scan_mode=scan_mode,
            )
        )
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
