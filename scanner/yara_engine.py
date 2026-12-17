import os
from typing import Dict, Any, List

RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "rules")
RULES_PATH = os.path.join(RULES_DIR, "malware_rules.yar")
COMPILED_CACHE_PATH = os.path.join(RULES_DIR, "malware_rules.yarc")
_compiled_rules = None


def _list_rule_files() -> List[str]:
    if not os.path.isdir(RULES_DIR):
        return [RULES_PATH] if os.path.exists(RULES_PATH) else []
    files = sorted(
        os.path.join(RULES_DIR, f)
        for f in os.listdir(RULES_DIR)
        if f.endswith((".yar", ".yara")) and os.path.isfile(os.path.join(RULES_DIR, f))
    )
    return files


def compile_and_save_cache() -> bool:
    """Pre-compiles all YARA rules (custom + YARA-Forge Core) into a binary .yarc cache."""
    try:
        import yara
        rule_files = _list_rule_files()
        if not rule_files:
            return False
        filepaths = {f"r{i}": p for i, p in enumerate(rule_files)}
        compiled = yara.compile(filepaths=filepaths)
        compiled.save(COMPILED_CACHE_PATH)
        try:
            os.chmod(COMPILED_CACHE_PATH, 0o644)
        except OSError:
            pass
        return True
    except Exception as e:
        print(f"[YARA] Failed to save compiled cache: {e}")
        return False


def get_yara_rules():
    global _compiled_rules
    if _compiled_rules is not None:
        return _compiled_rules

    try:
        import yara
        rule_files = _list_rule_files()
        if not rule_files:
            return None

        # Fast-path: load precompiled binary cache when newer than all .yar sources
        if os.path.exists(COMPILED_CACHE_PATH):
            try:
                cache_mtime = os.path.getmtime(COMPILED_CACHE_PATH)
                newest_src = max(os.path.getmtime(p) for p in rule_files)
                if cache_mtime >= newest_src:
                    _compiled_rules = yara.load(filepath=COMPILED_CACHE_PATH)
                    return _compiled_rules
            except Exception:
                pass

        if len(rule_files) == 1:
            _compiled_rules = yara.compile(filepath=rule_files[0])
        else:
            _compiled_rules = yara.compile(filepaths={f"r{i}": p for i, p in enumerate(rule_files)})

        # Opportunistically refresh binary cache when filesystem is writable
        try:
            if os.access(RULES_DIR, os.W_OK):
                _compiled_rules.save(COMPILED_CACHE_PATH)
                os.chmod(COMPILED_CACHE_PATH, 0o644)
        except Exception:
            pass
    except Exception as e:
        print(f"[YARA] Failed to compile rules: {e}")
    return _compiled_rules


def _resolve_severity(meta: dict, rule_name: str) -> str:
    """Maps custom 'severity' or YARA-Forge numeric 'score' into standardized severity tiers."""
    explicit = meta.get("severity")
    if explicit in ("Critical", "High", "Medium", "Low"):
        return explicit

    raw_score = meta.get("score")
    try:
        sc = int(raw_score)
    except (TypeError, ValueError):
        sc = 60

    upper = (rule_name or "").upper()
    if any(tok in upper for tok in ("_PUA_", "_ADWARE_", "_GEN_", "_INDICATOR_")):
        return "Low" if sc < 70 else "Medium"
    if sc >= 75:
        return "Critical"
    if sc >= 65:
        return "High"
    if sc >= 50:
        return "Medium"
    return "Low"


_SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def scan_with_yara(filepath: str) -> Dict[str, Any]:
    """Scans target file using compiled YARA signature rules (custom + YARA-Forge Core)."""
    rules = get_yara_rules()
    if not rules:
        return {"scanned": False, "matches": []}

    try:
        matches = rules.match(filepath, timeout=10)
        results: List[Dict[str, Any]] = []
        for match in matches:
            sev = _resolve_severity(match.meta or {}, match.rule)
            results.append({
                "rule": match.rule,
                "severity": sev,
                "description": (match.meta or {}).get("description", "Matched malicious signature pattern")
            })
        results.sort(key=lambda x: (_SEV_RANK.get(x["severity"], 9), x["rule"]))
        return {
            "scanned": True,
            "detected": len(results) > 0,
            "matches": results[:8]
        }
    except Exception as e:
        print(f"[YARA] Scan error: {e}")
        return {"scanned": False, "matches": []}
