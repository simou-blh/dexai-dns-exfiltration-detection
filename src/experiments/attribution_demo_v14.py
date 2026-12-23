"""The frozen v14 verdict per client on the demonstration recording: a DISPLAY run (docs/v14_demo_display_run.md).

Same traffic as src/experiments/attribution_demo.py (the Tu et al. campus capture after the baseline, with the
same six placed thefts, same seed, same hours), scored once by the frozen final detector v14 through the same
path as the live monitor (dashboard/verdict.score). The recording has no query type, so Déguisement does not
run and v14 decides with Rapide (v3) and Patient (v6) only, with its scope filter and Patient uniqueness floor.
Nothing is fitted, tuned or retried. Not a benchmark.

Output: results/tables/attribution_demo_v14.json -- client labels, verdicts and counts only. A domain is
written only when it is one of the placed theft domains (reserved .test names); real domains are never written.
The v3+v6 file results/tables/attribution_demo.json is not touched.

Run from the project root:  python -m src.experiments.attribution_demo_v14
"""
import json

import numpy as np

from dashboard import names, verdict
from src.data.inspect_quality import OUT_DIR, ROOT, load_config
from src.experiments import attribution_demo as demo
from src.live import engine
from src.tunnel.pipeline import write_json
from src.v14.final import RULE, FinalV14

OUT = OUT_DIR / "attribution_demo_v14.json"


def main():
    proc = ROOT / load_config()["paths"]["processed_dir"]
    ev, truth, free = demo.place(demo.traffic(proc), proc)
    if verdict.has_qtype(ev):
        raise SystemExit("the recording carries a query type: this display run assumes it does not")
    units, _ = verdict.score(ev, engine.detectors(), FinalV14())
    units = units[np.isin(np.floor(units["hour"].to_numpy(float) + 1e-9).astype(int), free)]    # the same hours as the v3+v6 file
    carriers = {t["host"]: t["domain"] for t in truth}
    flagged = units[units["decision"] != "BENIGN"]
    hosts = []
    for h, g in flagged.groupby("host", sort=True):
        mal = g["decision"] == "MALICIOUS"
        own = g["domain"] == carriers.get(h)
        hosts.append({"host": h, "v14": "MALICIOUS" if mal.any() else "REVIEW", "theft_added": h in carriers,
                      "malicious_units": int(mal.sum()), "review_units": int((~mal).sum()),
                      "malicious_on_added_theft": int((mal & own).sum()), "malicious_elsewhere": int((mal & ~own).sum()),
                      "rapide_alert": bool((g.loc[mal, names.RAPIDE] == "alerte").any()), "patient_alert": bool((g.loc[mal, names.PATIENT] == "alerte").any()),
                      "first_hour": int(g["hour"].min())})
    hosts.sort(key=lambda r: (r["v14"] != "MALICIOUS", not r["theft_added"], r["host"]))
    placed = []
    for t in truth:
        g = units[(units["host"] == t["host"]) & (units["domain"] == t["domain"])]
        placed.append({"tunnel": t["tunnel"], "host": t["host"], "domain": t["domain"],
                       "v14": "MALICIOUS" if (g["decision"] == "MALICIOUS").any() else "REVIEW" if (g["decision"] == "REVIEW").any() else "BENIGN"})
    mal_hosts = {r["host"] for r in hosts if r["v14"] == "MALICIOUS"}
    doc = {"note": ("Display run of the frozen v14 on the demonstration recording (docs/v14_demo_display_run.md). Not a benchmark. "
                    "No query type in this recording: Déguisement did not run; v14 decided with Rapide and Patient only."),
           "system": f"v14 (rule {RULE}), Déguisement not run", "hours": len(free), "clients": int(units["host"].nunique()),
           "decisions": {d: int(n) for d, n in units["decision"].value_counts().items()},
           "summary": {"thefts_added": len(truth), "thefts_found": sum(p["v14"] == "MALICIOUS" for p in placed),
                       "hosts_malicious": len(mal_hosts), "false_alarm_hosts": len(mal_hosts - set(carriers)),
                       "hosts_review_only": sum(r["v14"] == "REVIEW" for r in hosts)},
           "hosts": hosts, "placed_tunnels": placed}
    write_json(OUT, doc)
    print(json.dumps(doc["summary"]), "\n", json.dumps(hosts, indent=0))


if __name__ == "__main__":
    main()
