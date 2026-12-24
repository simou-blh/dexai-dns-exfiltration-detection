"""Generate docs/prize/dexguarddz_background.html: the dashboard's animated DNS scene as a standalone,
offline, single-file illustration.

The scene is the dashboard's OWN assets/network_bg.js, inlined unchanged except that its ES-module
`export default` is turned into a global function so a plain <script> can call it -- so the standalone
file and the dashboard draw byte-for-byte the same scene. The colours, detector names, subtitles and
the state/verdict words are injected from the dashboard modules, so nothing drifts. The committed file is
pinned by its sha256 (tests/test_export_background.py); after changing the scene on purpose, re-run
`python -m dashboard.export_background` and update that hash. The older docs/prize/dexai_background.html
(name DEXAI) stays frozen as it is.

This is a VISUAL ILLUSTRATION: in the standalone file the state and which detectors light up are chosen
by hand (buttons / URL), not decided by the detector. The real, engine-driven scene is in the dashboard.
"""
import json
from pathlib import Path

from dashboard import background, names

HERE = Path(__file__).resolve().parent
SCENE_JS = HERE / "assets" / "network_bg.js"
OUT = HERE.parent / "docs" / "prize" / "dexguarddz_background.html"

EXPORT_LINE = "export default function ({ data }) {"
GLOBAL_LINE = "window.__dexguarddzMountScene = function ({ data }) {"


def scene_code():
    """The dashboard scene, verbatim, with only its module export turned into a global function."""
    src = SCENE_JS.read_text(encoding="utf-8")
    if src.count(EXPORT_LINE) != 1:
        raise RuntimeError("the scene's export signature changed; update dashboard/export_background.py")
    return src.replace(EXPORT_LINE, GLOBAL_LINE)


def constants_js():
    """Colours, names, subtitles and words taken from the dashboard, so the standalone file matches it."""
    data = {
        "colours": background.COLOURS,
        "verdict": {k: background.VERDICT[k] for k in ("SAFE", "REVIEW", "ATTACK")},
        "titles": {k: background.TITLES[k] for k in ("SAFE", "REVIEW", "ATTACK")},
        "names": {"rapide": names.RAPIDE, "deguisement": names.DEGUISEMENT, "patient": names.PATIENT},
        "subtitles": names.SUBTITLES,
    }
    return "const DX = " + json.dumps(data, ensure_ascii=False, indent=2) + ";"


HARNESS = r"""
// --- Illustration harness. VISUAL ILLUSTRATION ONLY: the state and the detectors that light up are
// --- chosen here BY HAND (buttons / URL / data attributes), NOT decided by the detector. The same scene,
// --- driven by the real frozen engine, is in the DexGuardDz dashboard (Simulation page).
const STATE_KEY = { normal: "SAFE", review: "REVIEW", attack: "ATTACK" };
const ALL_DETS = ["rapide", "deguisement", "patient"];
const DET_NAME = { rapide: DX.names.rapide, deguisement: DX.names.deguisement, patient: DX.names.patient };
const ON = { SAFE: "idle", REVIEW: "amber", ATTACK: "red" };

function readConfig() {
  const url = new URLSearchParams(location.search), ds = document.documentElement.dataset;
  let state = (url.get("state") || ds.state || "attack").toLowerCase();
  if (!STATE_KEY[state]) state = "attack";
  const raw = (url.get("detectors") || ds.detectors || ALL_DETS.join(",")).toLowerCase();
  let sel = raw.split(",").map((s) => s.trim()).filter((s) => ALL_DETS.includes(s));
  if (!sel.length) sel = ALL_DETS.slice();
  return { state, sel };
}

// In the attack (and review) state only the chosen detectors light up; normal leaves them all idle.
function detectors(stateKey, sel) {
  return ALL_DETS.map((key) => ({
    name: DET_NAME[key],
    sub: DX.subtitles[DET_NAME[key]],
    level: stateKey === "SAFE" ? "idle" : (sel.includes(key) ? ON[stateKey] : "idle"),
  }));
}

const current = readConfig();

function render() {
  const sk = STATE_KEY[current.state];
  window.__dexguarddzMountScene({ data: {
    state: sk, verdict: DX.verdict[sk], demo: false, attacker: sk === "ATTACK",
    colours: DX.colours, detectors: detectors(sk, current.sel),
  } });
  document.querySelectorAll("#dx-controls button").forEach((b) =>
    b.setAttribute("aria-pressed", String(b.dataset.state === current.state)));
}

const bar = document.getElementById("dx-controls");
for (const [state, label] of [["normal", DX.titles.SAFE], ["review", DX.titles.REVIEW], ["attack", DX.titles.ATTACK]]) {
  const b = document.createElement("button");
  b.type = "button"; b.dataset.state = state; b.textContent = label;
  b.addEventListener("click", () => { current.state = state; render(); });
  bar.appendChild(b);
}

addEventListener("keydown", (e) => {
  const k = e.key.toLowerCase();
  if (k === "1") { current.state = "normal"; render(); }
  else if (k === "2") { current.state = "review"; render(); }
  else if (k === "3") { current.state = "attack"; render(); }
  else if (k === "h") bar.classList.toggle("hidden");       // hide the buttons for a clean recording
});

render();
"""

TEMPLATE = """<!DOCTYPE html>
<!--
  DexGuardDz - standalone animated DNS scene.

  VISUAL ILLUSTRATION ONLY: here the three states (NORMAL, A VERIFIER, ATTAQUE DETECTEE) and which
  detectors light up are chosen BY HAND, not decided by the detector. For the real, engine-driven
  scene, use the DexGuardDz dashboard (Simulation page).

  Offline: just double-click this file. No Streamlit, no library, no web font, no network request.

  Switch state: the three buttons, or the keys 1 / 2 / 3. Key H hides the buttons (clean recording).

  Preset the view from the URL, or from data attributes on the <html> tag:
      dexguarddz_background.html?state=attack&detectors=rapide,deguisement,patient
      state     = normal | review | attack
      detectors = any of rapide, deguisement, patient (comma-separated)
    In the attack state, only the chosen detectors light up red.

  Embed it in another page with an iframe (the URL carries the preset):
      <iframe src="dexguarddz_background.html?state=attack&detectors=rapide,patient"
              style="border:0;width:100%;height:100%" title="DexGuardDz scene"></iframe>

  GENERATED from dashboard/assets/network_bg.js by dashboard/export_background.py, so the scene stays
  identical to the dashboard. Do not edit by hand; re-run the exporter.
-->
<html lang="fr" data-state="attack" data-detectors="rapide,deguisement,patient">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DexGuardDz - sc\u00e8ne (illustration)</title>
<style>
  html { height: 100%; background: #04080e; }
  body { margin: 0; min-height: 100vh; background: transparent; overflow: hidden;
         font-family: system-ui, "Segoe UI", sans-serif; }
  #dx-controls { position: fixed; left: 14px; bottom: 14px; z-index: 10; display: flex; gap: 8px; }
  #dx-controls.hidden { display: none; }
  #dx-controls button {
    font: 600 12px system-ui, "Segoe UI", sans-serif; letter-spacing: .02em; cursor: pointer;
    color: #9aa4b5; background: rgba(13, 17, 23, .72); border: 1px solid rgba(127, 211, 227, .35);
    border-radius: 8px; padding: 7px 12px; backdrop-filter: blur(4px); -webkit-backdrop-filter: blur(4px);
  }
  #dx-controls button:hover { color: #e9edf3; border-color: rgba(127, 211, 227, .7); }
  #dx-controls button[aria-pressed="true"] { color: #e9edf3; border-color: #7fd3e3; background: rgba(26, 159, 186, .22); }
</style>
</head>
<body>
<div id="dx-controls" aria-label="\u00c9tat de la sc\u00e8ne"></div>
<script>
__SCENE__
</script>
<script>
__CONSTANTS__
__HARNESS__
</script>
</body>
</html>
"""


def build_html():
    return (TEMPLATE
            .replace("__SCENE__", scene_code())
            .replace("__CONSTANTS__", constants_js())
            .replace("__HARNESS__", HARNESS))


def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(build_html(), encoding="utf-8", newline="\n")         # LF everywhere: one hash on every OS
    print(OUT)


if __name__ == "__main__":
    main()
