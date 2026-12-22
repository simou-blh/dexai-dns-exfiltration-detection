# DEXAI — Synthèse pour le jury

**Prix du Président de la République pour le chercheur innovant — Défi 1, catégorie B**
Détection d'exfiltration de données par DNS, robuste au changement de trafic. 22 décembre 2026.

> Tous les chiffres viennent des tables de résultats du dépôt. « SYNTHÉTIQUE » = noms générés,
> jamais du trafic capturé. Aucune donnée tierce n'est redistribuée. Document d'une à deux pages ;
> le détail est dans `docs/prize/resume_10p.md` (dossier) et `docs/DEXAI_report.md` (rapport).

## Le problème

Le DNS sert à faire sortir discrètement des données d'un réseau (exfiltration par tunnel DNS). Les
détecteurs entraînés sur un jeu de données s'effondrent souvent sur un trafic différent. DEXAI
cherche un détecteur **honnête sous changement de trafic** : chaque test à l'aveugle est gelé et son
objectif écrit **avant** de voir les données, et le résultat est publié **quel qu'il soit**.

## Le système final : v14 (trois détecteurs qui se complètent)

Une alerte de l'une des couches suffit ; chaque couche voit ce que les autres ne voient pas.

- **v3 — la forme des noms, par minute.** Juge une fenêtre de 60 s (source, domaine, ≥ 5 requêtes) ;
  alerte seulement si une couche « forme des noms » **et** une couche « volume » sont d'accord.
- **v6 — la persistance, par heure.** N'alerte une paire source-domaine que si **plusieurs heures
  anormales persistent** ; une seule heure étrange vaut au plus REVIEW. Garde les fausses alertes basses.
- **Couche type-de-requête — le mélange des types.** Repère un tunnel au déséquilibre de ses types
  de requêtes (TXT, A, NULL…), avec un modèle gelé calibré **en laissant chaque outil hors de
  l'entraînement**. Elle a besoin du **type de requête** ; **sans lui, elle ne peut pas travailler**.

v14 = **v13 gelé avec un seul changement** (un REVIEW n'est levé que si deux fenêtres de 10 min
doutent). Trois décisions : **MALVEILLANT** (canal caché), **REVIEW** (incertain, jamais une alerte),
**BÉNIN** (rien trouvé, pas une preuve). Le système **recommande seulement** ; il ne bloque rien.

## Pourquoi v14 est adopté : quatre règles, chacune notée une fois

| Règle | Données | Résultat v14 | Verdict |
|---|---|---|---|
| 1. Fausses alertes MALVEILLANT < 1 % | Windows7full-3 (bénin réel réservé) | 0,0 % (0/455 ; 0/150 DNS réel) | **atteint** |
| 2. REVIEW < 5 par source et par jour | Windows7full-3 | 0 au maximum | **atteint** |
| 3. ≥ 80 % des tunnels mots-TXT MALVEILLANT | labo fermé v2 (mots SYNTHÉTIQUES) | 12/12 | **atteint** |
| 4. aucune détection MALVEILLANT de v3+v6 perdue | labo fermé v2 | 0 perdue sur 8 | **atteint** |

v14 est le **dixième** détecteur numéroté, adopté après **neuf tentatives non retenues** (v4, v5,
v7–v13).

## Les limites, dites franchement

- **v14 a été adopté malgré une porte de développement non satisfaite** : D1 (≤ 3 REVIEW/source/jour)
  échoue sur Windows7AD (7, issu de la couche gelée v6) ; v14 a été gelé et testé **comme déviation
  déclarée, non comme réussite**. v13 avait déjà échoué à son propre test d'adoption.
- **La preuve des règles 3–4 vient de notre propre laboratoire fermé, pas de trafic réel**, et chaque
  exécution est jugée sans trafic autour (cadre plus facile qu'un vrai réseau). Tunnels de mots =
  SYNTHÉTIQUES.
- **dns2tcp et OzymanDNS n'ont produit aucun trafic : NON MESURÉS** (6 exécutions sur 31). Le tunnel
  **mots en A seuls est détecté 0/4**.
- **Bénin de labo : 3/3 fausses alertes** sous v3+v6, v13 et v14 à l'identique (déviation : un seul
  domaine enregistré par client bénin) — preuve faible ; le vrai test de fausses alertes est la
  règle 1 (Windows7full-3, 0,0 %).
- **Preuve bénigne réelle mince** : 150 unités DNS réelles seulement sur Windows7full-3, appareil du
  même réseau que la calibration (domaine proche, non indépendant).
- **Charge REVIEW de v6 élevée sur GraphTunnel** (236/source/jour), non corrigée par v14.
- Une **analyse secondaire en flux continu** change quelques décisions de labo (rapportée, non
  décisive) ; les mots-TXT y restent MALVEILLANT via la couche type-de-requête.

## Ce qui est montré au jury

Un **tableau de bord** présente v14 comme système final, explique ses trois détecteurs, et indique
clairement **quand le type de requête manque** (la couche type-de-requête ne peut alors pas
fonctionner). Le code, les protocoles gelés et les tables de résultats sont versionnés et
reproductibles ; les données tierces ne sont jamais redistribuées.
