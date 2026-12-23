# Live path rehearsal, seen in Edge (2026-12-23)

Synthetic traffic only: reserved `.test` names, one made-up live source called `rehearsal`. Nothing was captured
and the real `data/live` was never used.

How these pictures were made:

1. `python -m src.live.rehearse <empty folder> --hold 60` wrote the questions (time, name, query type) chunk
   after chunk into a throw-away live log, through the same `src.live.log` the capture uses, and after each chunk
   let the real scorer (`src.live.watch.run_once`, frozen v3 / v6 / v14) decide.
2. The dashboard ran with `streamlit run dashboard/app.py -- --live-root <that folder>`, on the Live log source.
3. At each checkpoint, real Microsoft Edge (Playwright, channel `msedge`) waited until the page showed that
   moment, then took the pictures. `*_page.jpg` is the Live Monitor page as it is; `*_scene.jpg` is the same
   page with its content panels hidden for the picture, so that the background scene can be read;
   `alerts_*.jpg` is the first incident card on Alerts & Hosts.

`edge_results.json` holds what Edge read at each checkpoint: the scene state, the detectors the red path
crosses, the badge, the first incident card, and the text overlaps found over 30 frames (none).

| checkpoint | built for | scene in Edge | red path through | first incident card |
|---|---|---|---|---|
| 01 learning (1.5 h) | apprentissage en cours | ⏳ APPRENTISSAGE EN COURS | — | — |
| 02 normal (25.5 h) | baseline complete | ● NORMAL | — | — |
| 03 rapide (26.2 h) | Rapide alone | ▲ ATTAQUE (Rapide red, Patient amber) | Rapide | rehearsal · c2.test |
| 04 deguisement (30 h) | Déguisement alone | ▲ ATTAQUE (Déguisement red) | Déguisement | rehearsal · words.test |
| 05 patient-review (35.5 h) | Patient, first hours | ◆ À VÉRIFIER (Patient amber) | — | (the older words.test) |
| 06 patient (37.5 h) | Patient alone | ▲ ATTAQUE (Patient red) | Patient | rehearsal · slow.test |
| 07 all (51 h) | all three at once | ▲ ATTAQUE (all three red) | Rapide, Déguisement, Patient | rehearsal · slow.test |
| 08 after-all (55.5 h) | attack over | ● NORMAL | — | (kept in the 72 h list) |

After each attack (28.5 h, 31.5 h, 43.5 h, 55.5 h) the scene was back to NORMAL; the incidents stay listed on
Alerts & Hosts for 72 hours. The engine has the last word: in the Rapide step, Patient doubts the brand-new
names for one hour (amber) but does not alert.
