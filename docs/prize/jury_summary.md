# DexGuardDz — Synthèse pour le jury

**Prix du Président de la République pour le chercheur innovant — Défi 1, catégorie B.**
Détection d'exfiltration de données par DNS, robuste au changement de trafic. 23 décembre 2026.

> Tous les chiffres viennent des tables de résultats du dépôt. « SYNTHÉTIQUE » = noms générés, jamais
> du trafic capturé. Aucune donnée tierce n'est redistribuée. Le détail est dans `resume_10p.md`
> (dossier) et `dexguarddz_report.md` (rapport).

## Le problème

Le DNS sert à faire sortir discrètement des données d'un réseau (tunnel DNS). Les détecteurs entraînés
sur un jeu de données s'effondrent souvent sur un trafic différent. DexGuardDz cherche un détecteur **honnête
sous changement de trafic** : chaque test à l'aveugle est gelé et son objectif écrit **avant** de voir
les données, et le résultat est publié **quel qu'il soit**.

## Le système final : DexGuardDz (v14), trois détecteurs qui se complètent

Une alerte d'un seul détecteur suffit ; chacun voit ce que les autres ne voient pas.

- **Rapide (v3) — la forme des noms, chaque minute.** Juge une fenêtre de 60 s ; alerte si la *forme
  des noms* **et** le *volume* sont d'accord. Attrape les tunnels rapides.
- **Déguisement (couche type-de-requête) — le mélange des types** (TXT, A, NULL…). Modèle gelé, calibré
  en laissant chaque outil hors de l'entraînement. **Sans le type de requête, il ne peut pas travailler.**
- **Patient (v6) — la persistance, sur plusieurs heures.** N'alerte que si plusieurs heures anormales
  persistent ; une seule heure étrange vaut au plus REVIEW. Attrape les tunnels lents, fausses alertes basses.

DexGuardDz = **v13 gelé avec un seul changement** (un REVIEW n'est levé que si deux fenêtres de 10 min
doutent). Trois décisions : **MALVEILLANT** (canal caché), **REVIEW** (incertain, jamais une alerte),
**BÉNIN** (rien trouvé, pas une preuve). Le système **recommande seulement** ; il ne bloque rien.
C'est la **quatorzième version numérotée** du détecteur, adoptée après plusieurs tentatives non retenues
(v4, v5, v7–v13).

## Pourquoi il est adopté : quatre règles, chacune notée une fois

| Règle | Données | Résultat | Verdict |
|---|---|---|---|
| 1. Fausses alertes MALVEILLANT < 1 % | Windows7full-3 (bénin réel réservé) | 0,0 % (0/455 ; 0/150 DNS réel) | **atteint** |
| 2. REVIEW < 5 par source et par jour | Windows7full-3 | 0 au maximum | **atteint** |
| 3. ≥ 80 % des tunnels mots-TXT MALVEILLANT | labo fermé v2 (mots SYNTHÉTIQUES) | 12/12 | **atteint** |
| 4. aucune détection MALVEILLANT de v3+v6 perdue | labo fermé v2 | 0 perdue sur 8 | **atteint** |

## Les limites, dites franchement

DexGuardDz a été **adopté malgré une porte de développement non satisfaite** (D1 : ≤ 3 REVIEW/source/jour,
échouée à 7 sur Windows7AD par la couche Patient) et gelé comme **déviation déclarée** ; v13 avait déjà
échoué son propre test. Les **règles 3–4 reposent sur notre seul laboratoire fermé** (tunnels de mots
SYNTHÉTIQUES, chaque exécution jugée sans trafic autour), et deux outils (dns2tcp, OzymanDNS) n'ont rien
émis — **NON MESURÉS** ; les tunnels en A seuls sont détectés **0/4**. La **preuve bénigne réelle est mince** :
150 unités DNS réelles sur un seul appareil proche de la calibration, et le bénin de labo lève **3/3 fausses
alertes** (preuve faible ; le vrai test est la règle 1, à 0,0 %). Aucun tunnel testé ne vient d'une capture
réelle, et la charge REVIEW de Patient reste élevée sur GraphTunnel (236/source/jour).

## Ce qui est montré au jury

Un **tableau de bord** présente DexGuardDz comme système final et explique ses trois détecteurs en
français simple. Il montre clairement **quand le type de requête manque** (Déguisement devient alors
inactif) et offre une **simulation locale** qui fait juger un trafic fabriqué par le vrai moteur gelé.
Le code, les protocoles gelés et les tables de résultats sont versionnés et reproductibles ; les données
tierces ne sont jamais redistribuées.
