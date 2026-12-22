"""Verify the frozen v14 against results/tables/v14_final_reference.json.

v14 adds no fitted model; it wraps the frozen v13 artifacts. This check confirms the frozen REVIEW rule
and that the v13 reference and joblib v14 wraps are byte-identical to what was pinned at freeze time.

    python -I scripts/run_isolated.py src.v14.check
"""
import hashlib
import json
from pathlib import Path

from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.v14.final import PERSIST, RULE, FinalV14

REFERENCE = OUT_DIR / "v14_final_reference.json"


def _sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def check():
    ref = json.loads(REFERENCE.read_text(encoding="utf-8"))
    problems = []
    if ref["rule"] != RULE:
        problems.append(f"rule {RULE!r} != reference {ref['rule']!r}")
    if ref["persist"] != PERSIST:
        problems.append(f"persist {PERSIST} != reference {ref['persist']}")
    v13ref = OUT_DIR / "v13_final_reference.json"
    v13job = ROOT / load_config()["paths"]["processed_dir"] / "v13" / "final.joblib"
    w = ref["wraps_v13_artifacts"]
    if v13ref.exists() and _sha256(v13ref) != w["v13_final_reference_json_sha256"]:
        problems.append("v13_final_reference.json sha256 mismatch")
    if v13job.exists() and _sha256(v13job) != w["v13_final_joblib_sha256"]:
        problems.append("v13 final.joblib sha256 mismatch")
    # the wrapped detector must load and carry the frozen rule
    fv = FinalV14()
    if fv.rule != ref["rule"]:
        problems.append("FinalV14().rule disagrees with reference")
    if problems:
        raise SystemExit("v14 freeze check FAILED:\n  " + "\n  ".join(problems))
    print(f"v14 freeze OK: rule={RULE} persist={PERSIST}; wraps v13 reference "
          f"{w['v13_final_reference_json_sha256'][:12]}… joblib {w['v13_final_joblib_sha256'][:12]}…")
    return True


if __name__ == "__main__":
    check()
