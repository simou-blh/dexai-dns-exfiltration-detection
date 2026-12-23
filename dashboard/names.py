"""The names a user sees, defined in ONE place.

The research keeps the version numbers (v3, v6, v13, v14); a non-specialist reading the
dashboard should not have to. Everywhere a user looks we use the plain names below; the
version numbers stay in technical expanders, the research pages, the code and the docs,
with the single mapping table MAPPING (shown once, in About).

  Rapide        = v3   (the shape of names, judged every minute; fast tunnels)
  Deguisement   = the query-type layer of v14 (the mix of record types; data hidden in ordinary words)
  Patient       = v6   (persistence over hours; slow tunnels)
  Gardien DEXAI = v14  (the three above together: the final system)

The three detectors are ordered by the time window they watch (minute, ten minutes, hours),
which is also the order of the animated scene.
"""

RAPIDE = "Rapide"
DEGUISEMENT = "Déguisement"
PATIENT = "Patient"
GARDIEN = "Gardien DEXAI"

# version number -> the name a user sees (the one mapping table, shown in About)
MAPPING = [
    (RAPIDE, "v3", "la forme des noms, chaque minute"),
    (DEGUISEMENT, "couche type-de-requête de v14", "le mélange des types de requête"),
    (PATIENT, "v6", "la persistance sur plusieurs heures"),
    (GARDIEN, "v14", "le système final : les trois réunis"),
]

# the frozen windows each detector watches, checked against the code:
#   Rapide      -> src/tunnel/windows.py WINDOW = 60 s          (v3, per-minute)
#   Déguisement -> src/v11/core.py LENGTH = 600 s = 10 min      (query-type windows)
#   Patient     -> src/v4/longwin.py HOUR, v6 persistence rule  (per hour, several hours)
WINDOWS = {
    RAPIDE: "chaque minute",
    DEGUISEMENT: "toutes les 10 minutes",
    PATIENT: "sur plusieurs heures",
}

# one-line plain-French job of each detector (non-specialist)
SUBTITLES = {
    RAPIDE: "vol rapide : noms à l'allure encodée, en forte quantité",
    DEGUISEMENT: "données cachées dans des mots ordinaires (le mélange des types de requête)",
    PATIENT: "vol lent : un domaine revu heure après heure",
}

# maps a technical detector/method key to the name shown to a user
DETECTOR_NAME = {"v3": RAPIDE, "v6": PATIENT, "qtype": DEGUISEMENT, "qtype layer": DEGUISEMENT, "v14": GARDIEN, "v13": GARDIEN}


def shown(key):
    """The user-facing name for a technical detector key, or the key unchanged."""
    return DETECTOR_NAME.get(key, key)
