"""
NSP Guard — Quarantine Vault Engine
Securely captures, encrypts, and catalogs live malware samples for cybersecurity
research and forensic reverse-engineering.

Standard:
- Password-protected encrypted ZIP (Standard researcher password: 'infected')
- Neutralized extension inside archive (.sample)
- Accompanying JSON metadata catalog
"""

import os
import json
import shutil
import hashlib
import datetime
import subprocess
from typing import Optional, Dict, Any, List

VAULT_DIR = "/root/siscan-bot/quarantine_vault"
DEFAULT_VAULT_PASSWORD = "infected"

def init_vault():
    os.makedirs(VAULT_DIR, exist_ok=True)
    # Ensure secure directory permissions (owner only)
    os.chmod(VAULT_DIR, 0o700)

def quarantine_sample(
    file_bytes_or_path: str | bytes,
    filename: str,
    metadata: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Encrypts a malicious sample into the quarantine vault with password 'infected'.
    """
    init_vault()

    # Determine bytes and SHA-256
    temp_clean = False
    if isinstance(file_bytes_or_path, str):
        if not os.path.exists(file_bytes_or_path):
            return {"ok": False, "error": "Source file does not exist"}
        with open(file_bytes_or_path, "rb") as f:
            raw_bytes = f.read()
    else:
        raw_bytes = file_bytes_or_path

    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
    md5_hash = hashlib.md5(raw_bytes).hexdigest()
    sha1_hash = hashlib.sha1(raw_bytes).hexdigest()
    size_bytes = len(raw_bytes)

    zip_filename = f"{sha256_hash}.zip"
    meta_filename = f"{sha256_hash}.meta.json"
    zip_path = os.path.join(VAULT_DIR, zip_filename)
    meta_path = os.path.join(VAULT_DIR, meta_filename)

    # If already quarantined, update metadata and return
    if os.path.exists(zip_path) and os.path.exists(meta_path):
        return {
            "ok": True,
            "already_quarantined": True,
            "sha256": sha256_hash,
            "zip_path": zip_path,
            "password": DEFAULT_VAULT_PASSWORD
        }

    # Write temporary payload file to pack
    temp_stage_dir = f"/tmp/vault_stage_{sha256_hash[:12]}"
    os.makedirs(temp_stage_dir, exist_ok=True)
    neutralized_name = f"{sha256_hash}.sample"
    stage_file_path = os.path.join(temp_stage_dir, neutralized_name)

    try:
        with open(stage_file_path, "wb") as f:
            f.write(raw_bytes)

        # Use 7z to create password-protected standard zip with password 'infected'
        cmd = [
            "/usr/bin/7z", "a",
            f"-p{DEFAULT_VAULT_PASSWORD}",
            "-tzip",
            "-y",
            zip_path,
            stage_file_path
        ]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            return {"ok": False, "error": f"7z encryption failed: {res.stderr}"}

        # Set secure read/write permissions on vault zip
        os.chmod(zip_path, 0o600)

        # Assemble forensic metadata
        vault_record = {
            "sha256": sha256_hash,
            "sha1": sha1_hash,
            "md5": md5_hash,
            "original_filename": filename,
            "size_bytes": size_bytes,
            "size_formatted": metadata.get("size_formatted") or f"{size_bytes / 1024:.1f} KB",
            "verdict": metadata.get("verdict", "Malicious"),
            "threat_score": metadata.get("threat_score", 100),
            "threat_label": metadata.get("threat_label"),
            "detected_threats": metadata.get("detected_threats", []),
            "heuristic_findings": metadata.get("heuristic_findings", []),
            "entropy": metadata.get("entropy", 0.0),
            "source": metadata.get("source", "system"),
            "chat_id": str(metadata.get("chat_id", "")),
            "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "vault_file": zip_filename,
            "internal_name": neutralized_name,
            "vault_password": DEFAULT_VAULT_PASSWORD
        }

        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(vault_record, f, indent=2)
        os.chmod(meta_path, 0o600)

        return {
            "ok": True,
            "sha256": sha256_hash,
            "zip_path": zip_path,
            "password": DEFAULT_VAULT_PASSWORD,
            "record": vault_record
        }

    except Exception as e:
        return {"ok": False, "error": str(e)}
    finally:
        shutil.rmtree(temp_stage_dir, ignore_errors=True)

def list_quarantined_samples() -> List[Dict[str, Any]]:
    """Lists all cataloged samples in the quarantine vault."""
    init_vault()
    samples = []
    for fname in os.listdir(VAULT_DIR):
        if fname.endswith(".meta.json"):
            fpath = os.path.join(VAULT_DIR, fname)
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    samples.append(json.load(f))
            except Exception:
                pass
    samples.sort(key=lambda x: x.get("captured_at", ""), reverse=True)
    return samples

def get_quarantined_sample(sha256_hash: str) -> Optional[Dict[str, Any]]:
    """Retrieves a specific sample record and zip path by SHA-256."""
    init_vault()
    meta_path = os.path.join(VAULT_DIR, f"{sha256_hash}.meta.json")
    zip_path = os.path.join(VAULT_DIR, f"{sha256_hash}.zip")
    if os.path.exists(meta_path) and os.path.exists(zip_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                record = json.load(f)
            record["zip_path"] = zip_path
            return record
        except Exception:
            return None
    return None
