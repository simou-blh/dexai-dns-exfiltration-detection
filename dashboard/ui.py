"""Look of the dashboard: glass cards, KPI cards, badges and one Plotly style. No font, script or image is loaded from the network."""
import html

import streamlit as st

BASE, SURFACE, INK, MUTED, GRID = "#07090e", "#0d1117", "#e9edf3", "#9aa4b5", "rgba(154,164,181,0.13)"
SOFT = "#bec7d4"       # second text colour of the page; MUTED is the one of the scene
CYAN, ORANGE, VIOLET = "#1a9fba", "#e76624", "#7f6ae0"       # series colours, checked for colour-blind readers on SURFACE
STATUS = {"MALICIOUS": "#dc3c3d", "REVIEW": "#fbb315", "BENIGN": "#0aac23"}
MARK = {"MALICIOUS": "▲", "REVIEW": "◆", "BENIGN": "●"}       # a decision is never shown by colour alone

# Display names for datasets. Only maps names that differ from how they are shown; everything
# else is shown under its own name. The provenance note and references give title, institution
# and DOI.
DATASET_LABELS = {"Belgrade ISP": "Belgrade ISP dataset"}


def dataset_label(name):
    """The display name of a dataset; identity for datasets already shown under their own name."""
    return DATASET_LABELS.get(str(name), str(name))

CSS = """
<style>
/* Text stays readable where it stands: cards are smoked glass, text outside a card has its own small pill. The scene is never dimmed and the gaps stay clear.
   Neutral and nearly black. Colour comes from the scene, from the state (--dx-accent) and from the data only. */
:root { --dx-accent: #1a9fba; --dx-line: rgba(255,255,255,.085); --dx-card: rgba(11,14,20,.66); --dx-pill: rgba(7,9,14,.62); --dx-soft: #bec7d4; --dx-radius: 14px; --dx-gap: 14px; }
html[data-dx-state="ATTACK"] { --dx-accent: #dc3c3d; }
html[data-dx-state="REVIEW"] { --dx-accent: #fbb315; }
[data-testid="stAppViewContainer"], #dexguarddz-net-bg { background: linear-gradient(180deg, #0a0d14, #05070b); }
/* With the animated scene mounted, the app is transparent and the scene carries the same background. */
html.dx-net .stApp, html.dx-net [data-testid="stAppViewContainer"], html.dx-net [data-testid="stMain"] { background: transparent; }
[data-testid="stHeader"] { background: transparent; }
[data-testid="stSidebar"] { background: rgba(7,9,14,.90); border-right: 1px solid var(--dx-line); }
.block-container { padding-top: 3.4rem; max-width: 1360px; }
h1, h2, h3 { letter-spacing: -.01em; }

[class*="st-key-glass"], .dx-card, [data-testid="stExpander"] details {
  background: var(--dx-card); border: 1px solid var(--dx-line); border-radius: var(--dx-radius); backdrop-filter: blur(7px); }
[class*="st-key-glass"], .dx-card { box-shadow: 0 8px 26px rgba(0,0,0,.34); }
[class*="st-key-glass"] { padding: 1.1rem 1.2rem 1.2rem; }
.dx-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: var(--dx-gap); margin: 0 0 1rem; }   /* Streamlit pulls the next element up by 1rem */
.dx-card { padding: 1rem 1.2rem; }
.dx-label { color: var(--dx-soft); font-size: .82rem; }
.dx-value { color: #e9edf3; font-size: 1.55rem; font-weight: 650; line-height: 1.3; }
.dx-note { color: var(--dx-soft); font-size: .8rem; line-height: 1.4; }
.dx-hero { display: flex; flex-direction: column; align-items: flex-start; gap: .4rem; margin-bottom: 1rem; }
.dx-hero h1 { margin: 0; padding: .1rem .7rem .2rem; font-size: 2rem; line-height: 1.25; }
.dx-hero p { color: #e9edf3; margin: 0; padding: .25rem .7rem .3rem; max-width: 80ch; }
.dx-badge { display: inline-block; padding: .12rem .6rem; border-radius: 999px; font-size: .78rem; color: #e9edf3;
  border: 1px solid var(--dx-line); margin: 0 .35rem .35rem 0; }
[data-testid="stAlertContainer"] { background: var(--dx-card); border: 1px solid var(--dx-line); border-left: 3px solid currentColor; border-radius: var(--dx-radius); backdrop-filter: blur(7px); }
[data-testid="stAlertContainer"] p { color: #e9edf3; }   /* the kind of message is in the bar on the left */
[data-testid="stImage"] img { border-radius: 10px; filter: brightness(.86); }
[data-testid="stBaseButton-primary"] { color: #05070b; }

/* The state: a part of the page, above the title. */
.st-key-state-bar { min-height: 2rem; gap: 0; }
.dx-state { display: inline-flex; flex-wrap: wrap; gap: 0 .6rem; align-items: baseline; padding: .22rem .85rem; border-radius: 999px; font-size: .8rem;
  color: #e9edf3; border: 1px solid var(--dx-mark, var(--dx-soft)); }
.dx-state strong { letter-spacing: .02em; }
.dx-state span { color: var(--dx-soft); }
.dx-state[data-state="SAFE"] { --dx-mark: #0aac23; }
.dx-state[data-state="LEARNING"] { --dx-mark: #4ea3d6; }
.dx-state[data-state="REVIEW"] { --dx-mark: #fbb315; }
.dx-state[data-state="ATTACK"] { --dx-mark: #dc3c3d; animation: dx-pulse 1.8s ease-in-out infinite; }
@keyframes dx-pulse { 50% { box-shadow: 0 0 0 4px rgba(220,60,61,.24), 0 0 18px rgba(220,60,61,.45); } }
@media (prefers-reduced-motion: reduce) { .dx-state { animation: none !important; } }
.dx-legend { color: var(--dx-soft); font-size: .84rem; margin: 0 0 1rem; display: flex; flex-wrap: wrap; gap: .35rem; }
.dx-legend span { padding: .12rem .65rem; border-radius: 10px; }
.dx-legend b { color: #e9edf3; font-weight: 600; }

/* Text outside a card: a dark pill that hugs it. */
.dx-hero h1, .dx-hero p, .dx-badge, .dx-state, .dx-legend span,
[data-testid="stMain"] :is([data-testid="stCaptionContainer"], [data-testid="stHeading"], [data-testid="stCheckbox"]):not([class*="st-key-glass"] *, [data-testid="stExpander"] *),
[data-testid="stMain"] [role="tab"] { background: var(--dx-pill); backdrop-filter: blur(5px); }
.dx-hero h1, .dx-hero p { border-radius: 10px; }
.dx-hero [data-testid="stHeaderActionElements"] { display: none; }
[data-testid="stMain"] :is([data-testid="stCaptionContainer"], [data-testid="stHeading"], [data-testid="stCheckbox"]):not([class*="st-key-glass"] *, [data-testid="stExpander"] *) {
  width: fit-content; max-width: 100%; padding: .2rem .65rem; border-radius: 10px; }
[data-testid="stMain"] [role="tab"] { padding: .25rem .75rem; border-radius: 10px 10px 0 0; }
[data-testid="stMain"] [data-testid="stCaptionContainer"], [data-testid="stMain"] [data-testid="stCaptionContainer"] * { color: var(--dx-soft); opacity: 1; }   /* Streamlit fades captions to 60% */
h1, h2, h3, .dx-label, .dx-value, .dx-state, .dx-badge, .dx-legend, .dx-step strong, [data-testid="stMain"] [role="tab"], [data-testid="stMain"] [data-testid="stWidgetLabel"] { text-shadow: 0 1px 3px rgba(0,0,0,.8); }

/* Three steps, and the small question mark with a hint (mouse, keyboard or touch). */
.dx-steps { display: grid; grid-template-columns: 1fr auto 1fr auto 1fr; gap: 0 .6rem; align-items: center; margin: 0 0 1rem; }
.dx-steps > i { font-style: normal; color: #e9edf3; background: var(--dx-pill); border-radius: 999px; padding: 0 .45rem; }
.dx-step { display: grid; grid-template-columns: auto 1fr; gap: 0 .8rem; align-items: center; height: 100%; }
.dx-step em { font-style: normal; font-weight: 700; width: 2rem; height: 2rem; line-height: 1.9rem; text-align: center; border-radius: 50%; color: #e9edf3; border: 1px solid var(--dx-accent); }
.dx-step strong, .dx-step .dx-note { display: block; }
.dx-step strong { color: #e9edf3; }
@media (max-width: 900px) { .dx-steps { grid-template-columns: 1fr; gap: .4rem; } .dx-steps > i { justify-self: center; transform: rotate(90deg); } }
.dx-card { position: relative; }
.dx-card:has(.dx-tip:hover), .dx-card:has(.dx-tip:focus) { z-index: 20; }
.dx-tip { display: inline-block; width: 1.05rem; height: 1.05rem; line-height: 1rem; margin-left: .35rem; text-align: center; font-size: .7rem; border-radius: 50%; border: 1px solid var(--dx-soft); color: #e9edf3; cursor: help; }
.dx-tip:focus-visible { outline: 2px solid #e9edf3; outline-offset: 2px; }
.dx-tip::after { content: attr(data-tip); display: none; position: absolute; left: 0; right: 0; top: calc(100% + 6px); padding: .6rem .8rem; border-radius: 10px; text-align: left;
  font-size: .82rem; line-height: 1.45; color: #e9edf3; background: #12161e; border: 1px solid rgba(255,255,255,.2); box-shadow: 0 8px 26px rgba(0,0,0,.5); text-shadow: none; }
.dx-tip:hover::after, .dx-tip:focus::after { display: block; }

/* Navigation: neutral, with a thin bar in the colour of the state. */
.st-key-page, .st-key-page [data-testid="stRadio"] { width: 100% !important; }
.st-key-page [role="radiogroup"] { gap: 2px; width: 100%; }
.st-key-page [role="radiogroup"] > * { width: 100%; }
.st-key-page [role="radiogroup"] label { width: 100%; padding: .48rem .85rem; border-radius: 8px; box-shadow: inset 0 0 0 0 var(--dx-accent); transition: box-shadow .25s, background .25s; }
.st-key-page [role="radiogroup"] label :not(:has(p)):not(p):not(p *):not(input) { display: none; }
.st-key-page [role="radiogroup"] label:hover { background: rgba(255,255,255,.04); }
.st-key-page [role="radiogroup"] label:focus-within { outline: 2px solid var(--dx-soft); outline-offset: -2px; }
.st-key-page [role="radiogroup"] label:has(input:checked) { background: rgba(255,255,255,.065); box-shadow: inset 3px 0 0 0 var(--dx-accent); }

/* The simple pages (Accueil, Simulation, Aide): large text, a lot of empty space, one idea per block. */
.dx-big { margin: .2rem 0 1.6rem; padding: 1.5rem 2rem; border-radius: 18px; background: var(--dx-card); border-left: 8px solid var(--dx-mark, #1a9fba); }
.dx-big h1 { font-size: clamp(2rem, 3.4vw, 3rem); line-height: 1.12; margin: 0; padding: 0; }
.dx-big p { font-size: 1.3rem; color: var(--dx-soft); margin: .55rem 0 0; }
.dx-block { margin: 1.6rem 0 .6rem; font-size: 1.05rem; color: var(--dx-soft); letter-spacing: .04em; text-transform: uppercase; }
.dx-hosts { display: flex; flex-wrap: wrap; gap: .7rem 2.2rem; font-size: 1.3rem; margin: 0 0 1.4rem; }
.dx-hosts span b { font-weight: 600; } .dx-hosts i { font-style: normal; margin-right: .45rem; }
.dx-simple { padding: 1.3rem 1.8rem; border-radius: 16px; background: var(--dx-card); border: 1px solid var(--dx-line); font-size: 1.3rem; }
.dx-simple div { display: grid; grid-template-columns: 9rem 1fr; gap: 1rem; padding: .45rem 0; }
.dx-simple div > span:first-child { color: var(--dx-soft); }
.dx-help { display: grid; grid-template-columns: repeat(auto-fit, minmax(16rem, 1fr)); gap: 1.2rem; margin: .6rem 0 1.4rem; }
.dx-help > div { padding: 1.4rem 1.5rem; border-radius: 16px; background: var(--dx-card); border: 1px solid var(--dx-line); font-size: 1.2rem; }
.dx-help .dx-icon { font-size: 2.4rem; line-height: 1; display: block; margin-bottom: .6rem; }
.dx-help b { font-size: 1.4rem; display: block; margin-bottom: .3rem; }
[class*="st-key-simbtn"] button { min-height: 4.4rem; border-radius: 16px; background: rgba(11,14,20,.92); }
[class*="st-key-simbtn"] button p { font-size: 1.35rem; font-weight: 600; white-space: normal !important; overflow: visible !important; text-overflow: clip !important; line-height: 1.2; }
[class*="st-key-simbtn"] button div { white-space: normal !important; overflow: visible !important; }
.dx-say { font-size: 1.3rem; margin: .4rem 0 1.2rem; }
/* One scene per page. "full" pages (Accueil, Simulation): the headline in a clear band (.st-key-dx-top), the scene fills the
   rest of the first screen, and what follows (.st-key-dx-below) is on a solid panel. "dim" pages: the whole column is solid. */
.st-key-dx-first { min-height: calc(100vh - 3.4rem - 2rem); }
.st-key-dx-top .dx-big { margin-bottom: .4rem; background: rgba(9,12,18,.94); }
.st-key-dx-top .dx-say { display: inline-block; padding: .3rem .8rem; border-radius: 10px; background: rgba(9,12,18,.9); }
.st-key-dx-below { padding: 1.4rem 2rem 1.6rem; border-radius: 18px; background: rgba(9,12,18,.95); border: 1px solid var(--dx-line); box-shadow: 0 -10px 40px rgba(0,0,0,.5); }
.st-key-dx-below .dx-block:first-child { margin-top: 0; }
@media (max-height: 860px) {                 /* a laptop screen: the band stays small enough to leave the scene most of the window */
  .st-key-dx-top .dx-big { padding: .9rem 1.5rem; border-left-width: 6px; }
  .st-key-dx-top .dx-big h1 { font-size: clamp(1.6rem, 2.6vw, 2.1rem); }
  .st-key-dx-top .dx-big p { font-size: 1.08rem; margin-top: .35rem; }
  .st-key-dx-top .dx-say { font-size: 1.05rem; margin: 0 0 .5rem; }
  [class*="st-key-simbtn"] button { min-height: 3.3rem; }
  [class*="st-key-simbtn"] button p { font-size: 1.1rem; }
  .block-container { padding-top: 2.4rem; }
}
/* Aide and the expert pages: the scene at full strength under one black layer at 10% (network_bg.js). Only the blocks of text,
   the tables, the charts and the controls get their own semi-transparent panel; the gaps and the margins stay clear. */
html[data-dx-mode="dim"] [data-testid="stMain"] :is(
    [data-testid="stMarkdown"]:not(:has(.dx-card, .dx-row, .dx-steps, .dx-legend, .dx-state, .dx-hero, .dx-help, .dx-hosts, .dx-badge, .dx-block, .dx-say, style)),
    [data-testid="stDataFrame"], [data-testid="stTable"], [data-testid="stPlotlyChart"], [data-testid="stVegaLiteChart"], [data-testid="stCode"], [data-testid="stJson"],
    [data-testid="stRadio"], [data-testid="stSelectbox"], [data-testid="stMultiSelect"], [data-testid="stSlider"], [data-testid="stFileUploader"], [data-testid="stMetric"],
    [data-testid="stTabs"] [role="tabpanel"], .dx-block, .dx-hosts, .dx-say
  ):not([class*="st-key-glass"] *, [data-testid="stExpander"] *, .dx-card *) {
  background: var(--dx-panel); backdrop-filter: blur(11px); border-radius: 12px; padding: .55rem .9rem; }
html[data-dx-mode="dim"] [data-testid="stMain"] :is(
    [data-testid="stMarkdown"]:not(:has(.dx-card, .dx-row, .dx-steps, .dx-legend, .dx-state, .dx-hero, .dx-help, .dx-hosts, .dx-badge, .dx-block, .dx-say, style)),
    [data-testid="stRadio"], [data-testid="stSelectbox"], [data-testid="stSlider"], .dx-block, .dx-hosts, .dx-say
  ):not([class*="st-key-glass"] *, [data-testid="stExpander"] *) { width: fit-content; max-width: 100%; box-sizing: border-box; }
/* the cards of those pages: the same panel, a little denser than elsewhere, so that a moving line behind a text is only a soft glow */
html[data-dx-mode="dim"] { --dx-panel: rgba(9,12,18,.76); --dx-card: rgba(9,12,18,.76); --dx-pill: rgba(7,9,14,.76); }
html[data-dx-mode="dim"] :is([class*="st-key-glass"], .dx-card, [data-testid="stExpander"] details, [data-testid="stAlertContainer"], .dx-help > div) { backdrop-filter: blur(11px); }
html[data-dx-mode="dim"] .dx-hosts { flex-direction: column; }
/* Streamlit's own Deploy button is not part of this dashboard */
[data-testid="stAppDeployButton"] { display: none !important; }
</style>
"""

def style():
    st.markdown(CSS, unsafe_allow_html=True)


def esc(x):
    """Names and hosts come from untrusted traffic: never put them in HTML without this."""
    return html.escape(str(x))


def hero(title, text):
    st.markdown(f'<div class="dx-hero"><h1>{esc(title)}</h1><p>{esc(text)}</p></div>', unsafe_allow_html=True)


def guide(*lines):
    """"How to read this": short, closed until it is wanted."""
    with st.expander("How to read this"):
        st.markdown("\n".join(f"- {x}" for x in lines))


def tip(text):
    """A question mark with a hint."""
    return f'<span class="dx-tip" tabindex="0" role="note" aria-label="{esc(text)}" data-tip="{esc(text)}">?</span>' if text else ""


def steps(items):
    """items: (title, text), shown as 1 > 2 > 3."""
    cards = "<i>→</i>".join(f'<div class="dx-card dx-step"><em>{n}</em><div><strong>{esc(a)}</strong><span class="dx-note">{esc(b)}</span></div></div>' for n, (a, b) in enumerate(items, 1))
    st.markdown(f'<div class="dx-steps">{cards}</div>', unsafe_allow_html=True)


def kpis(items):
    """items: (label, value, note, hint). The hint is optional: what the number means in plain words."""
    cards = "".join(f'<div class="dx-card"><div class="dx-label">{esc(a)}{tip("".join(h))}</div><div class="dx-value">{esc(b)}</div><div class="dx-note">{esc(c)}</div></div>'
                    for a, b, c, *h in items)
    st.markdown(f'<div class="dx-row">{cards}</div>', unsafe_allow_html=True)


def badges(*texts):
    st.markdown("".join(f'<span class="dx-badge">{esc(t)}</span>' for t in texts), unsafe_allow_html=True)


def state_badge(state, title, note):
    """The state of the background, as a part of the page."""
    st.markdown(f'<div class="dx-state" role="status" data-state="{esc(state)}"><strong>{esc(title)}</strong><span>{esc(note)}</span></div>', unsafe_allow_html=True)


def legend():
    states = (("MALICIOUS", "ATTAQUE DÉTECTÉE", "at least one MALICIOUS decision"), ("REVIEW", "À VÉRIFIER", "unsure, not an alert"), ("BENIGN", "NORMAL", "no alert, which is not proof"))
    marks = "".join(f'<span><i style="color:{STATUS[d]};font-style:normal">{MARK[d]}</i> <b>{a}</b> {b}</span>' for d, a, b in states)
    st.markdown(f'<div class="dx-legend">{marks}<span>○ <b>AUCUNE DÉCISION</b> nothing scored</span>'
                "<span>Background follows the latest detector decisions: MALICIOUS &gt; REVIEW &gt; SAFE</span></div>", unsafe_allow_html=True)


def glass(key):
    return st.container(key=f"glass-{key}")


def chart(fig, key, height=340, x=None, y=None, percent=False):
    """One look for every chart."""
    fig.update_layout(height=height, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(5,7,11,.2)", font={"color": INK, "size": 13},
                      margin={"l": 10, "r": 10, "t": 30, "b": 10}, bargap=.3, bargroupgap=.06, barcornerradius=4,
                      legend={"orientation": "h", "y": 1.12, "x": 0, "title": None}, hoverlabel={"bgcolor": SURFACE, "font_color": INK})
    fig.update_xaxes(automargin=True, gridcolor=GRID, zeroline=False, tickfont_color=SOFT, title_font_color=SOFT)
    fig.update_yaxes(automargin=True, gridcolor=GRID, zeroline=False, tickfont_color=SOFT, title_font_color=SOFT)
    if x is not None:
        fig.update_xaxes(title=x)
    if y is not None:
        fig.update_yaxes(title=y)
    if percent:
        (fig.update_xaxes if percent == "x" else fig.update_yaxes)(tickformat=".0%" if percent is True else ".1%")
    st.plotly_chart(fig, key=key, theme=None, config={"displayModeBar": False})
