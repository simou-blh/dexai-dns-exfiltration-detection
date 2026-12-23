"""Pages Live Monitor and Alerts & Hosts. They read files and write nothing; they never start a capture and never run a command."""
import json
from datetime import datetime, timezone

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import names, ui, verdict
from src.data.inspect_quality import ROOT, load_config
from src.live import engine, log, reader
from src.response import attribution as at

DEMO, LIVE, UPLOAD = "Recorded demo", "Live log", "Upload a file"
CENTRAL = "Central DNS server"            # every PC of a server's query log, each judged alone (src.live.server)
REFRESH = (LIVE, CENTRAL)                   # the sources that are read again every 20 seconds
SIM_PAGES = ("Simulation", "Simulation (tous les scénarios)")   # the simple page and the expert one share the scenario
MAX_TABLE = 2000
COMMANDS = """# 1. Only after the 48-hour capture has ended. Administrator window, leave it open:
powershell -ExecutionPolicy Bypass -File scripts\\live_capture.ps1 start -OwnCaptureStopped

# 2. Scorer, in a normal window:
.venv\\Scripts\\python.exe -m src.live.watch this-pc

# Stop the capture, from any window:
powershell -ExecutionPolicy Bypass -File scripts\\live_capture.ps1 stop"""
SERVER = """# A central DNS server you are allowed to monitor (docs/DEPLOYMENT.md): turn its query log on, copy the log
# here (read-only), then follow the copy. Every PC is judged on its own: source "Central DNS server".
.venv\\Scripts\\python.exe -m src.live.server C:\\dexai\\copie\\queries.log --label my-server --kind bind --tz Africa/Algiers

# Or, without a query log: capture queries only, one file an hour
tcpdump -i any -s 400 -G 3600 -w dns_%Y%m%d%H.pcap 'udp dst port 53 or tcp dst port 53'

# Here, for every copied file. Delete the file afterwards:
.venv\\Scripts\\python.exe -I scripts\\run_isolated.py src.live.collect add dns_2026010112.pcap my-server
.venv\\Scripts\\python.exe -m src.live.watch my-server --once"""


@st.cache_resource(show_spinner="Loading the frozen detectors")
def frozen():
    return engine.detectors()


@st.cache_resource(show_spinner="Loading the final system v14")
def v14_model():
    """The frozen final system v14 (Gardien DEXAI). Loaded on demand; None when its weights are not on this computer."""
    try:
        from src.v14.final import FinalV14
        return FinalV14()
    except (FileNotFoundError, SystemExit):
        return None


# the Gardien DEXAI panel: the three detectors in the order they watch, with the overall v14 verdict
DET_ORDER = (names.RAPIDE, names.DEGUISEMENT, names.PATIENT)
LEVEL_COLOR = {"alerte": ui.STATUS["MALICIOUS"], "doute": ui.STATUS["REVIEW"], "—": "#737d8c"}
LEVEL_FR = {"alerte": "alerte", "doute": "doute", "—": "rien"}
VERDICT_FR = {"MALICIOUS": ("attaque détectée", ui.STATUS["MALICIOUS"]), "REVIEW": ("à vérifier", ui.STATUS["REVIEW"]),
              "BENIGN": ("normal", ui.STATUS["BENIGN"]), None: ("rien à décider", "#737d8c")}


def _det_card(name, info):
    inactive = name == names.DEGUISEMENT and not info["qtype_active"]
    if inactive:
        chip, color, note = "inactif", "#737d8c", "type de requête absent"
    else:
        lvl = info["level"][name]
        chip, color, note = LEVEL_FR[lvl], LEVEL_COLOR[lvl], names.SUBTITLES[name]
    return (f'<div class="dx-card" style="opacity:{0.6 if inactive else 1}">'
            f'<div class="dx-label">{ui.esc(name)} · {ui.esc(names.WINDOWS[name])}</div>'
            f'<div class="dx-value" style="font-size:1.05rem;color:{color}">{ui.esc(chip)}</div>'
            f'<div class="dx-note">{ui.esc(note)}</div></div>')


def gardien_panel(info, when=""):
    """The final system v14 (Gardien DEXAI) verdict: overall decision + its three detectors. `when` names the
    time span when it is not the whole traffic (a live log shows the last hour, like the scene)."""
    word, color = VERDICT_FR[info.get("decision")]
    st.markdown(
        f'<div class="dx-label" style="margin-bottom:.4rem">{ui.esc(names.GARDIEN)} — décision finale (v14){ui.esc(when)} : '
        f'<b style="color:{color}">{ui.esc(word)}</b></div>'
        f'<div class="dx-row">{"".join(_det_card(n, info) for n in DET_ORDER)}</div>', unsafe_allow_html=True)
    if not info["qtype_active"]:
        st.caption(f"{names.DEGUISEMENT} est inactif : ce flux n'a que l'heure et le nom, pas le type de requête. "
                   f"La décision est {names.GARDIEN} (v14) avec {names.RAPIDE} et {names.PATIENT} seuls ; "
                   f"{names.DEGUISEMENT} ne peut qu'ajouter des détections, jamais en retirer.")


def demo():
    """The recorded demonstration: with real domain names when the local file exists, masked otherwise."""
    local = ROOT / load_config()["paths"]["processed_dir"] / "live" / "demo.json"
    versioned = ROOT / "results" / "tables" / "attribution_demo.json"
    real = local.exists() and st.session_state.get("real_names", False)
    f = local if real else versioned
    if not f.exists():
        return None
    d = json.loads(f.read_text(encoding="utf-8"))
    return {"title": DEMO, "note": d["note"], "queries": d["queries"], "hours": d["hours"], "decisions": d["decisions"], "limit": d["limit_v6"], "v6": "active",
            "timeline": pd.DataFrame(d["timeline"]), "incidents": d["incident_list"], "truth": pd.DataFrame(d["placed_tunnels"]), "rows": None, "has_local": local.exists(), "clients": d.get("clients")}


def demo_v14():
    """The frozen v14 verdict per client on the same recording (src/experiments/attribution_demo_v14.py, a display
    run: docs/v14_demo_display_run.md), or None when the file is missing."""
    f = ROOT / "results" / "tables" / "attribution_demo_v14.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None


def view(title, note, rows, shap, info, rule):
    """Everything the two pages show, from engine.score."""
    found = at.describe(at.incidents(rows), rows, lambda r: engine.evidence(r, shap, rule))
    t = rows.assign(hour=rows["start"].astype(float).astype(int)).groupby(["host", "detector", "decision", "hour"]).size().reset_index(name="rows") if len(rows) else \
        pd.DataFrame(columns=["host", "detector", "decision", "hour", "rows"])
    return {"title": title, "note": note, "queries": info["queries"], "hours": info["hours"], "limit": info["limit"], "v6": info["v6"], "timeline": t, "incidents": found,
            "decisions": {k: g["decision"].value_counts().to_dict() for k, g in rows.groupby("detector")} if len(rows) else {}, "truth": None,
            "rows": rows.assign(reason=why(rows, shap, rule)) if len(rows) else rows}


def why(rows, shap, rule):
    """One short reason per decision."""
    out = []
    for r in rows.itertuples():
        if r.detector == "v3":
            text = f"names above {100 * r.name_percentile:.1f}% and volume above {100 * r.volume_percentile:.1f}% of benign windows"
            if r.decision != engine.BENIGN:
                top = [w for w, _ in at.top_shap(shap[0].loc[int(r.window)].to_dict(), 2)] + [w for w, _ in at.top_shap(shap[1].loc[int(r.window)].to_dict(), 1)]
                text += f"; {int(r.votes)} of 5 seeds alert; SHAP: {', '.join(top)}"
        else:
            text = f"{r.count:.0f} rarely repeated names in 24 h, limit {r.limit:.0f}"
            if r.decision != engine.BENIGN:
                text += f"; over it in {int(r.high_hours)} of the last {rule['n']} hours, {rule['k']} needed"
        out.append(text)
    return out


def deguisement_incidents(records, existing):
    """Incidents from the Déguisement (query-type) layer, which v3 and v6 cannot see. Built from the units
    the live scorer stored; a unit is an attack when Déguisement alerted there. Deduplicated against the
    v3/v6 incidents of the same host and domain, so an attack found by several layers is one card."""
    if not records:
        return []
    u = pd.DataFrame(records)
    seen = {(i["host"], i["domain"]) for i in existing}
    dec = u[names.DEGUISEMENT].map({"alerte": at.ALERT, "doute": at.REVIEW}).fillna("BENIGN")
    rows = pd.DataFrame({"detector": "qtype", "host": u["host"].astype(str), "domain": u["domain"].astype(str),
                         "start": u["hour"].astype(float), "end": u["hour"].astype(float) + 1.0, "decision": dec}).reset_index(drop=True)   # v14 units are hourly
    found = at.describe(at.incidents(rows), rows, lambda r: {})
    return [i for i in found if (i["host"], i["domain"]) not in seen]


def live(label, d=None, note=None):
    """(status, view) of one live source: a "Ce poste" log (data/live/<label>), or one PC of a central server
    (d = its folder, src.live.server). Both were written by the same scorer, src.live.watch.run_once."""
    d = log.folder(label) if d is None else d
    if not (d / "decisions.json").exists():
        return None, None
    status, x = (json.loads((d / f"{n}.json").read_text(encoding="utf-8")) for n in ("status", "decisions"))
    if not x:
        return status, None
    shap = tuple(pd.DataFrame.from_dict(x[k], orient="index").rename(index=int) for k in ("name_shap", "volume_shap"))
    rule = {"k": 4, "n": 6} if not engine.ready() else frozen()["rule"]
    v = view(label, note or "DNS names and times of this source. The log has no client address, so every query belongs to the source as a whole.",
             pd.DataFrame(x["rows"], columns=[*engine.COLUMNS, "window"]), shap, {"queries": status["queries"], "hours": x["info"]["hours"], "limit": x["info"]["limit"], "v6": x["info"]["v6"]}, rule)
    v["learning"] = status.get("learning", False)
    info = status.get("v14")
    if info is not None:                                   # the full Gardien DEXAI (v14) ran: show it and add Déguisement incidents
        now = (status.get("now") or {}).get("v14")
        v["v14"], v["v14_window"] = (now, info) if now is not None else (info, None)   # the panel agrees with the scene: NOW
        extra = deguisement_incidents(x.get("deg_units") or [], v["incidents"])
        if extra:
            v["incidents"] = v["incidents"] + extra
    v["incidents"] = sorted(v["incidents"], key=lambda i: -i["end_h"])   # a live monitor: the newest incident first
    return status, v


def upload():
    if not engine.ready():
        st.info("The frozen detectors are not stored on this computer yet. Run `python -m src.live.engine` once (about three minutes; it needs the processed data).")
        return None
    f = st.file_uploader("CSV with a time and a name column (optional: src), or PCAP / PCAPNG", type=["csv", "pcap", "pcapng"])
    if f is not None and st.button("Analyse", type="primary"):
        try:
            ev = reader.read(f.name, f.getvalue())
        except (ValueError, pd.errors.ParserError) as e:
            st.error(f"The file could not be read: {e}")
            return st.session_state.get("upload")
        alias = reader.pseudonyms(ev["src"])
        aliased = ev.assign(src=ev["src"].map(alias))
        with st.spinner("Scoring"):
            rows, shap, info = engine.score(aliased, frozen())
            v = view(UPLOAD, "Offline analysis of one file. It stays in the memory of this session and is not saved.", rows, shap, info, frozen()["rule"])
            fv14 = v14_model()
            if fv14 is not None:                     # the real final system v14 on the raw events (Gardien DEXAI)
                try:
                    _, v["v14"] = verdict.score(aliased, frozen(), fv14)
                except Exception:                    # the verdict panel is a view: never let it break the page
                    import logging
                    logging.getLogger(__name__).warning("v14 verdict failed on the uploaded file", exc_info=True)
        st.session_state["upload"] = v
        st.session_state["alias"] = {v2: str(k) for k, v2 in alias.items()}
    return st.session_state.get("upload")


def source(page):
    """The traffic both pages look at."""
    srcs = [DEMO, LIVE, CENTRAL, UPLOAD]
    with ui.glass(f"source-{page}"):
        pick = st.radio("Traffic", srcs, horizontal=True, help="The background and both traffic pages follow this choice.", key=f"source_{page}", index=srcs.index(st.session_state.get("source", DEMO)))
        st.session_state["source"] = pick
        if pick == CENTRAL:
            return pick, central_source(page)
        if pick == DEMO:
            v = demo()
            if v is None:
                st.info("No demonstration file. Run `python -m src.experiments.attribution_demo`.")
            elif v["has_local"]:
                if st.checkbox("Show real domain names (local file, never versioned)", key=f"real_{page}", value=st.session_state.get("real_names", False)) != st.session_state.get("real_names", False):
                    st.session_state["real_names"] = not st.session_state.get("real_names", False)
                    v = demo()
            return pick, v
        if pick == UPLOAD:
            return pick, upload()
        labels = log.labels()
        if not labels:
            st.info("There is no live log. Do not start one while the 48-hour capture runs: both use the same Windows tool.")
            return pick, None
        kept = st.session_state.get("label")
        label = st.selectbox("Source", labels, key=f"label_{page}", index=labels.index(kept) if kept in labels else 0)
        st.session_state["label"] = label
        status, v = live(label)
        if status is None:
            st.info("This log has not been scored yet. Start the scorer: `python -m src.live.watch <label>`.")
        else:
            last = datetime.fromtimestamp(status["last_query"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if status.get("last_query") else "none"
            st.caption(f"Last query {last}. Scored {status['scored_at']}. Baseline of v6: {status['baseline_hours']} of {status['baseline_needed']} hours.")
        return pick, v


def central_source(page):
    """A central DNS server: pick the server, then one of its PCs (worst first). Its view is read exactly as a
    "Ce poste" source is (live)."""
    from dashboard import central
    from src.live import server
    labels = server.labels()
    if not labels:
        st.info("No central DNS server log has been read on this computer. See docs/DEPLOYMENT.md: "
                "`python -m src.live.server <copy of the query log> --label <name>`.")
        return None
    kept = central.chosen()
    label = st.selectbox("Server", labels, key=f"server_{page}", index=labels.index(kept))
    st.session_state["server_label"] = label
    s, pcs = central.read(label)
    if not pcs:
        st.info("The server log is read, but no PC has been seen yet.")
        return None
    words = {"ATTACK": "MALICIOUS now", "REVIEW": "REVIEW now", "SAFE": "normal now", "LEARNING": "learning", "NONE": "not scored yet"}
    names_ = [f"{central.name(p)} · {words[p['state']]}" for p in pcs]
    kept_pc = st.session_state.get("server_pc")
    i = next((k for k, p in enumerate(pcs) if p["label"] == kept_pc), 0)
    pc = pcs[names_.index(st.selectbox("PC", names_, key=f"server_pc_{page}", index=i))]
    st.session_state["server_pc"] = pc["label"]
    c = s["counts"]
    st.caption(f"{s['kind']} log {s['file']}, read {s['read_at']}: {c['queries']:,} queries from {len(pcs)} PCs, {c['other']:,} other lines, "
               f"{c['unreadable']:,} unreadable lines, {c['rotations']} rotations. Each PC is judged alone; its address only names the group.")
    status, v = central.live(label, pc)
    if status is None:
        st.info("This PC has not been scored yet.")
    return v


LEVEL_FROM_WORD = {"alerte": "red", "doute": "amber", "—": "idle"}


def _level(counts):
    """A detector's scene level from its decision counts: red > amber > idle."""
    if counts.get("MALICIOUS", 0):
        return "red"
    if counts.get("REVIEW", 0):
        return "amber"
    return "idle"


def _det(name, level, note=None):
    return {"name": name, "sub": names.WINDOWS[name], "level": level, "note": note}   # short: a long job line overlaps the scene


def scene_counts(v):
    """The decision counts that set the scene STATE, so the badge agrees with the lit detectors: the real
    Gardien DEXAI (v14) verdict when present -- it alone sees the Déguisement layer, which v3/v6 cannot --
    otherwise the per-detector engine output (v3, v6)."""
    info = v.get("v14") if v else None
    if info is not None:
        return {"MALICIOUS": info["MALICIOUS"], "REVIEW": info["REVIEW"], "BENIGN": info["BENIGN"]}
    return {d: total(v, d) for d in ui.MARK} if v else None


def scene_detectors(v, overall=None):
    """The three detectors (Rapide, Déguisement, Patient), in scene order, each with a level
    drawn from the REAL decisions: red (fired MALICIOUS), amber (REVIEW/doute), grey (inactive:
    Déguisement without a query type), idle (normal). A live log stores no per-detector split, so
    `overall` (its aggregate counts) then sets Rapide and Patient together; Déguisement stays grey."""
    info = v.get("v14") if v else None
    dec = (v or {}).get("decisions", {})
    deg_note = None
    if info is not None:                                   # upload / live with a ready baseline: the real v14 per-layer level
        rap, pat = LEVEL_FROM_WORD[info["level"][names.RAPIDE]], LEVEL_FROM_WORD[info["level"][names.PATIENT]]
        deg = LEVEL_FROM_WORD[info["level"][names.DEGUISEMENT]] if info["qtype_active"] else "grey"
        if not info["qtype_active"]:
            deg_note = "pas possible sur ce trafic"
    elif overall is not None:                              # old live log: only the aggregate is kept
        rap = pat = _level(overall)
        deg = "grey"
    else:                                                  # demo / recorded / learning: per-detector v3, v6; no v14 yet
        rap, pat, deg = _level(dec.get("v3", {})), _level(dec.get("v6", {})), "grey"
    return [_det(names.RAPIDE, rap), _det(names.DEGUISEMENT, deg, deg_note), _det(names.PATIENT, pat)]


def inactive():
    """The three detectors when there is nothing to watch (no live log yet): all grey, "inactif"."""
    return [_det(n, "grey") for n in (names.RAPIDE, names.DEGUISEMENT, names.PATIENT)]


def live_scene(status, label="live"):
    """(counts, where, detectors) of a live status.json, for the scene. The scene shows the state NOW
    (decisions whose window ended in the last hour), so it returns to normal once an attack is over; the
    pages keep the whole 72-hour window. While the 24 h baseline is being learned, and nothing fired, the
    state is LEARNING ("apprentissage en cours"), never "normal"."""
    now = status.get("now")
    if now is None:                                        # a status written by an older scorer: aggregate only
        counts = status.get("decisions") or {}
        return counts, f"journal en direct {label}", scene_detectors(None, overall=counts)
    # the real v14 verdict once the baseline is ready, otherwise the per-detector v3/v6 counts,
    # so Rapide and Patient are told apart instead of being lit together
    v = {"v14": now.get("v14"), "decisions": now.get("per_detector") or {}}
    counts, dets = scene_counts(v), scene_detectors(v)
    if status.get("learning"):                             # baseline not ready: Patient learns it, Déguisement waits for it
        for dd in dets:
            if dd["name"] in (names.PATIENT, names.DEGUISEMENT) and dd["level"] in ("grey", "idle"):
                dd["level"], dd["note"] = "grey", "apprend ce qui est normal" if dd["name"] == names.PATIENT else "après l'apprentissage"
        if not (counts and (counts.get("MALICIOUS") or counts.get("REVIEW"))):
            counts = {"LEARNING": 1}                       # nothing fired: say "learning", never "normal"
    if counts is not None and not sum(counts.values()) and status.get("queries"):
        counts = {"BENIGN": 1}                             # traffic scored, nothing in the last hour: normal now, not "nothing scored"
    return counts, f"journal en direct {label} · dernière heure", dets


def latest():
    """(counts, name, detectors) of the traffic chosen on the two pages, for the scene behind the dashboard.
    `detectors` is the three-detector level list (scene_detectors); the scene lights red only those that really fired."""
    if st.session_state.get("page") in SIM_PAGES:          # on a Simulation page the background follows the chosen scenario
        sim, key = st.session_state.get("sim", {}), st.session_state.get("sim_pick")
        v = sim.get(key)
        if v:
            return scene_counts(v), f"simulation · {key}", scene_detectors(v)
        return None, "simulation", scene_detectors(None)
    pick = st.session_state.get("source", DEMO)
    if pick == CENTRAL:                                    # the PC whose state is the state of the network
        from dashboard import central
        return central.scene(central.chosen())
    if pick == LIVE:
        labels = log.labels()
        label = st.session_state.get("label") or (labels[0] if labels else None)
        f = log.folder(label) / "status.json" if label else None
        if f and f.exists():
            return live_scene(json.loads(f.read_text(encoding="utf-8")), label)
        return None, "pas de journal en direct", inactive()        # nothing to watch: all three grey, no traffic drawn
    v = st.session_state.get("upload") if pick == UPLOAD else demo()
    where = "fichier envoyé" if pick == UPLOAD else "enregistrement, pas en direct"
    if not v:
        return None, where, scene_detectors(None)
    dets = scene_detectors(v)
    if pick == DEMO:                                       # the recording keeps time, client and name only: no query type
        dets = [{**d, "note": d.get("note") or "non testé dans cette démo"} if d["level"] == "grey" else d for d in dets]
    return scene_counts(v), where, dets


def total(v, decision):
    return sum(d.get(decision, 0) for d in v["decisions"].values())


def numbers(v):
    ui.kpis([("Queries", f"{v['queries']:,}", f"{v['hours']} hours with traffic", "How many times a computer asked DNS for a name in this traffic."),
             (f"{ui.MARK['MALICIOUS']} MALICIOUS", f"{total(v, 'MALICIOUS'):,}", "decisions, not queries", "The detector sees a hidden channel. One tunnel gives many decisions, so this is not the number of attacks."),
             (f"{ui.MARK['REVIEW']} REVIEW", f"{total(v, 'REVIEW'):,}", "unsure; never an alert", "Close to the limit. A person may look at it, but no alert is raised."),
             (f"{ui.MARK['BENIGN']} BENIGN", f"{total(v, 'BENIGN'):,}", "not proof that the traffic is clean", "The rule found nothing suspicious here. Some tricks are known to escape it: see Results, Honest limits."),
             ("Limit of v6", f"{v['limit']:.0f} names" if v["limit"] else "none", "per day and domain, learned from this traffic" if v["v6"] == "active" else v["v6"],
              "A domain with more rarely repeated names than this in 24 hours is suspicious to v6. It alerts only if this lasts for several hours.")])


def flagged_by_hour(v, key):
    t = v["timeline"]
    t = t[t["decision"] != engine.BENIGN] if len(t) else t
    if t.empty:
        st.success("No MALICIOUS or REVIEW decision in this traffic.")
        return
    fig = go.Figure()
    for d in ("MALICIOUS", "REVIEW"):
        g = t[t["decision"] == d].groupby("hour")["rows"].sum()
        fig.add_bar(x=g.index, y=g.values, name=f"{ui.MARK[d]} {d}", marker_color=ui.STATUS[d], hovertemplate="hour %{x}: %{y} decisions<extra>" + d + "</extra>")
    fig.update_layout(barmode="stack")
    ui.chart(fig, key, x="hours since the start of the recording", y="decisions")


def monitor_body(v, key):
    with ui.glass(f"gardien-{key}"):
        st.subheader(f"{names.GARDIEN} — le système final", help="v14 = les trois détecteurs réunis. Une seule couche qui alerte suffit. Rien n'est bloqué.")
        if v.get("v14") is not None:
            if v.get("v14_window") is not None:          # live: the state NOW, as the scene; the 72 h summary on one line
                gardien_panel(v["v14"], " · état actuel, dernière heure")
                w = v["v14_window"]
                st.caption("Sur toute la fenêtre (72 h) : " + " · ".join(f"{n} {w['level'][n] if w['level'][n] != '—' else 'rien'}" for n in DET_ORDER)
                           + ". Les incidents de ces 72 h restent listés sur Alerts & Hosts, le plus récent en premier.")
            else:
                gardien_panel(v["v14"])
        elif v.get("learning"):
            st.info(f"⏳ **apprentissage en cours** — {names.PATIENT} (v6) apprend la normale de ce réseau sur ses "
                    f"**24 premières heures** ; {names.GARDIEN} au complet (dont {names.DEGUISEMENT}) démarre ensuite. "
                    f"En attendant, **{names.RAPIDE}** (v3) décide déjà, minute par minute. Ce n'est pas « normal » : c'est l'apprentissage.")
        else:
            st.caption(f"Ce flux ({'enregistrement' if v['title'] == DEMO else 'journal en direct, sans verdict v14 sur cet ordinateur'}) : "
                       f"**{names.DEGUISEMENT} est inactif**. Les décisions ci-dessous sont les couches "
                       f"**{names.RAPIDE}** (v3) et **{names.PATIENT}** (v6) de {names.GARDIEN}. Pour voir {names.GARDIEN} au complet, "
                       f"avec {names.DEGUISEMENT}, chargez une capture qui garde le type de requête (page *Upload*), ou voyez les résultats du labo (page Results).")
    numbers(v)
    st.caption(v["note"])
    with ui.glass(f"hours-{key}"):
        st.subheader("MALICIOUS and REVIEW decisions per hour", help="Each bar counts decisions, not queries. BENIGN decisions are left out.")
        flagged_by_hour(v, f"hours-{key}")
    with ui.glass(f"rows-{key}"):
        st.subheader("Decisions", help="One row for each domain and period. Confidence is the margin of the rule, not a probability.")
        r = v["rows"]
        if r is None:
            st.caption("The demonstration file keeps incidents only. They are on the page Alerts & Hosts.")
        elif r.empty:
            st.write("No decision: no domain reached 5 queries in a minute, and v6 has no baseline yet.")
        else:
            want = st.multiselect("Show", list(ui.MARK), default=["MALICIOUS", "REVIEW"], key=f"want-{key}")
            x = r[r["decision"].isin(want)].sort_values("start", ascending=False)
            st.dataframe(x[["decision", "confidence", "detector", "host", "domain", "start", "reason"]].head(MAX_TABLE).round(2), hide_index=True,
                         column_config={"start": "hour", "confidence": st.column_config.ProgressColumn("confidence", min_value=0, max_value=1, format="%.2f")})
            if len(x) > MAX_TABLE:
                st.caption(f"First {MAX_TABLE:,} of {len(x):,} rows.")
        st.caption("Confidence is the margin of the rule, not a probability. v3: share of the five seeds that agree. v6: share of the hours over the limit, or the distance to the limit "
                   "when BENIGN. v3 judges a domain with at least 5 queries in 60 seconds, v6 one with at least 5 in 24 hours; anything below is not judged.")


def page_live():
    ui.hero("Live Monitor", f"Choose some DNS traffic and see what the final system {names.GARDIEN} (v14) decides about it, hour by hour. It only watches. It never blocks anything.")
    ui.guide(f"The final system is **{names.GARDIEN}** (v14) = **{names.RAPIDE}** (v3) + **{names.DEGUISEMENT}** (type de requête) + **{names.PATIENT}** (v6).",
             "Choose the traffic first. The **recorded demo** is a recording with SYNTHETIC tunnels placed in it, not live traffic.",
             "**MALICIOUS**: a detector sees a hidden channel. **REVIEW** (*à vérifier*): unsure, and this is never an alert. **BENIGN**: nothing suspicious was found, which is not proof.",
             f"One decision covers one domain during one minute ({names.RAPIDE}) or one hour ({names.PATIENT}). It is not one query.", "In the chart, tall bars show the hours to look at first.")
    st.info(f"Final system **{names.GARDIEN}** (v14) = **{names.RAPIDE}** (v3) + **{names.PATIENT}** (v6) + the **{names.DEGUISEMENT}** layer (query-type mix). "
            f"A live log now records the **time, the name and the query type** (A, TXT, …, read from the question section), so {names.GARDIEN} runs **in full** on it "
            f"once {names.PATIENT} has learned its **24-hour baseline**; until then the scene says *apprentissage en cours* and only {names.RAPIDE} decides. "
            f"A live log written before this change, and the recorded demo, have no query type: there **{names.DEGUISEMENT} is inactive** (grey) and the verdict uses "
            f"{names.RAPIDE} and {names.PATIENT} only — a lower bound, since {names.DEGUISEMENT} can only *add* detections.  \n"
            f"*Le fond montre l'état **actuel** (décisions de la dernière heure) ; les incidents restent listés sur 72 h.*")
    pick, v = source("live")
    if pick == LIVE and v is not None:
        @st.fragment(run_every="20s")
        def refresh():
            label = st.session_state["label_live"]
            fresh = live(label)[1]
            if fresh is not None:
                monitor_body(fresh, "live")
        refresh()
    elif v is not None:
        monitor_body(v, "still")
    with st.expander("How to collect live DNS names"):
        st.warning("Do not start this while the 48-hour capture runs. The script refuses to start in that case, and it needs the switch -OwnCaptureStopped.")
        st.write("Only monitor a PC or server that you own or are allowed to monitor. The log holds times, names and query types, no answers and no addresses. It still shows which sites are used: keep it private.")
        st.code(COMMANDS, language="text")
        st.code(SERVER, language="text")
        st.caption("This page does not run these commands. Files rotate in data/live (git-ignored), at most about 100 MB per source. Encrypted DNS in browsers and VPNs is not visible.")


def host_chart(v):
    t = v["timeline"]
    t = t[t["decision"] == at.ALERT].groupby(["host", "detector", "hour"], as_index=False)["rows"].sum()
    order = at.rank_hosts(v["incidents"])["host"].tolist()[:20][::-1]
    fig = go.Figure()
    for d, c, s in (("v3", ui.CYAN, "circle"), ("v6", ui.ORANGE, "diamond")):
        g = t[(t["detector"] == d) & t["host"].isin(order)]
        fig.add_scatter(x=g["hour"], y=g["host"], mode="markers", name=f"{names.shown(d)} alerte", customdata=g["rows"],
                        marker={"color": c, "symbol": s, "size": 11, "line": {"color": ui.SURFACE, "width": 2}}, hovertemplate="%{y}, heure %{x} : %{customdata} alertes<extra>" + names.shown(d) + "</extra>")
    fig.update_yaxes(categoryorder="array", categoryarray=order)
    ui.chart(fig, "hosts", height=120 + 30 * len(order), x="hours since the start of the recording", y="")


def _duration(h):
    """A span in hours as plain French."""
    return f"{h * 60:.0f} min" if h < 1 else f"{h:.1f} h"


def _cell(label, value, big=False):
    size = "1.45rem" if big else "1rem"
    return (f'<div class="dx-card"><div class="dx-label">{ui.esc(label)}</div>'
            f'<div class="dx-value" style="font-size:{size};word-break:break-word">{value}</div></div>')


def incident_fields(i, found):
    """The seven plain-French facts of one attack, each as (label, html value). Readable in ten seconds."""
    host, domain, ev, al = i["host"], i["domain"], i.get("evidence", {}), i["alerts"]
    dets = [names.shown(d) for d in al]                                    # Rapide / Patient
    others = sorted({j["host"] for j in found if j["domain"] == domain and j["host"] != host})
    # Comment: attack style in plain words; no tool is named (the tool is not known on live/uploaded traffic)
    style = []
    if "v3" in al:
        style.append("des noms à l'allure encodée, envoyés en rafale (vol rapide)")
    if "v6" in al:
        style.append("un même domaine revu heure après heure (vol lent)")
    if "qtype" in al:
        style.append("un mélange de types de requête inhabituel : des données cachées dans des noms ordinaires (déguisement)")
    # Combien: queries and max data volume, both estimates
    parts = []
    if "v3" in ev:
        parts.append(f"≈ {ev['v3']['windows'] * ev['v3']['median_queries']:,.0f} requêtes")
    if "v6" in ev:
        parts.append(f"≈ {ev['v6']['info_bytes']:,.0f} octets/jour")
    combien = "<br>".join(ui.esc(p) for p in parts) + '<div class="dx-note">estimation</div>' if parts else '<span class="dx-note">estimation indisponible</span>'
    pcs = f'<div class="dx-note">aussi : {ui.esc(", ".join(others))}</div>' if others else '<div class="dx-note">seul PC concerné</div>'
    return [
        ("Quand", f'heure {i["start_h"]:.1f} → {i["end_h"]:.1f}<div class="dx-note">durée {ui.esc(_duration(i["end_h"] - i["start_h"]))} · depuis le début de l\'enregistrement</div>'),
        ("Quel PC", f'{ui.esc(host)}{pcs}', True),
        ("Vers où", f'{ui.esc(domain)}<div class="dx-note">résolveur : inconnu (non capturé)</div>'),
        ("Comment", (" ; ".join(ui.esc(s) for s in style) or "activité suspecte")),
        ("Combien", combien),
        ("Pourquoi", f'Détecté par : <b>{ui.esc(" + ".join(dets))}</b>'),
    ]


def incident_why(i):
    """Two or three simple sentences: why it was flagged."""
    ev, al, out = i.get("evidence", {}), i["alerts"], []
    if "v3" in ev:
        e = ev["v3"]
        out.append(f"{names.RAPIDE} : les noms ressemblent plus à un tunnel que {100 * e['name_percentile']:.1f} % du trafic normal, et le volume aussi.")
    if "v6" in ev:
        e = ev["v6"]
        out.append(f"{names.PATIENT} : le domaine a dépassé la limite du réseau ({e['limit']:.0f} noms rares/jour) pendant plusieurs heures de suite.")
    if "qtype" in al:
        out.append(f"{names.DEGUISEMENT} : la part des types de requête (A, TXT, NULL…) s'écarte de l'habitude — le signe de données cachées dans des noms d'apparence ordinaire.")
    if len(al) > 1:
        out.append("Deux méthodes différentes sont d'accord : c'est le plus solide.")
    return out[:3]


def incident_actions(i):
    """Text-only recommendations, plain French. Nothing is run or blocked."""
    host, domain = i["host"], i["domain"]
    return [f"Regarder le journal DNS de {host} entre l'heure {i['start_h']:.1f} et {i['end_h']:.1f}, et confirmer les noms envoyés à {domain}.",
            f"Trouver le programme sur {host} qui demande {domain}, et interroger la personne qui utilise la machine.",
            f"Vérifier qui gère {domain} : un réseau de contenu ou un produit de sécurité utilise aussi beaucoup de noms nouveaux."]


def incident_card(i, n, found):
    head = f"{n}. {ui.MARK['MALICIOUS']} {i['host']} · {i['domain']}".replace("_", "\\_").replace("*", "\\*").replace("[", "(").replace("]", ")")
    with st.expander(head, expanded=n == 1):
        cells = incident_fields(i, found)
        st.markdown(f'<div class="dx-row">{"".join(_cell(a, b, *rest) for a, b, *rest in cells)}</div>', unsafe_allow_html=True)
        st.markdown("**Pourquoi** — " + " ".join(incident_why(i)))
        st.markdown("**Que faire** (texte seulement, rien n'est bloqué automatiquement) :")
        for k, x in enumerate(incident_actions(i), 1):
            st.markdown(f"{k}. {x}")
        if i["review_rows"]:
            st.caption(f"◆ {i['review_rows']} décision(s) *à vérifier* à proximité (REVIEW) — ce n'est pas une attaque, seulement compté ici.")
        with st.expander("Détails techniques (v3 / v6, SHAP, exemples de règles)"):
            for x in i["reasons"]:
                st.text(x)
            r = i["suggested_rules"]
            st.markdown(f"**Exemples de règles : {r['status']}**")
            st.code("\n\n".join(f"{k}:\n{x}" for k, x in r.items() if k != "status"), language="text")


def page_alerts():
    ui.hero("Alerts & Hosts", "Which computer (host) contacted which suspicious domain, why it was flagged, and what a person could check next.")
    ui.guide("An **incident** groups the alerts of one host and one domain that are close in time.", f"Start with hosts that **both detectors** ({names.RAPIDE} and {names.PATIENT}) name, at the top of the table.",
             "Each card is readable in ten seconds: **Quand, Quel PC, Vers où, Comment, Combien, Pourquoi, Que faire**. The technical details are in a closed panel.",
             "**REVIEW** means *à vérifier*, never an attack. Example rules are text: nothing is run. An alert can be wrong — content networks and security products can look like a hidden channel.")
    st.error("DRY-RUN. Recommendations only. Nothing is blocked and no command is executed. REVIEW never alerts.")
    _, v = source("alerts")
    if v is None:
        return
    found = v["incidents"]
    if st.session_state.get("alias") and v["title"] == UPLOAD and st.checkbox("Show the addresses of the uploaded file (this session only)"):
        alias = st.session_state["alias"]
        with ui.glass("alias"):
            st.dataframe(pd.DataFrame({"host": list(alias), "address or source": list(alias.values())}), hide_index=True)
            st.caption("Addresses group the queries. They are never a model feature.")
    hosts = at.rank_hosts(found)
    ui.kpis([("Hosts to check", len(hosts), "with at least one incident", "Computers or sources with at least one MALICIOUS decision."), ("Incidents", len(found), f"same host and domain, less than {at.GAP_H} hours apart", "Alerts about the same computer and the same domain are counted once when they are close in time."),
             ("Both detectors agree", int((hosts["detectors"] > 1).sum()) if len(hosts) else 0, "hosts; look at these first", "Computers named by v3 and by v6. Two different methods agree, so start here."),
             ("REVIEW decisions", f"{total(v, 'REVIEW'):,}", "shown, never alerted", "The detector was unsure. These do not open an incident.")])
    st.caption(v["note"])
    if not found:
        st.success("No incident. This does not prove that the traffic is clean.")
        return
    with ui.glass("hosts"):
        st.subheader("Hosts by time", help=f"Each mark is an hour with at least one alert for this host. Circle: {names.RAPIDE}. Diamond: {names.PATIENT}.")
        host_chart(v)
        st.dataframe(hosts.rename(columns={"first_h": "first alert (hour)"}).round(1), hide_index=True)
        st.caption("Order: number of detectors that agree, then number of alerts. This is a rule for reading, not a probability of infection.")
    if v["truth"] is not None:
        t = v["truth"]
        with ui.glass("truth"):
            st.subheader("Check: were the placed tunnels traced to the right host?")
            carriers = set(t["host"])
            others = int((~hosts["host"].isin(carriers)).sum())
            st.write(f"{int(t['right_host'].sum())} of {len(t)} tunnels were found on the right host. {others} other hosts were named although no tunnel was placed there: these are false alarms or unknown traffic.")
            cols = {"start_h": "start (hour)", "found_by": "found by", "right_host": "right host", "rank_of_host": "rank of host", "hours_to_alert": "hours to alert"}
            st.dataframe(t.round(2).rename(columns=cols), hide_index=True)
    st.subheader("Incidents")
    for n, i in enumerate(found[:30], 1):
        incident_card(i, n, found)
    if len(found) > 30:
        st.caption(f"First 30 of {len(found)} incidents.")
