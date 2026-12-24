# DexGuardDz — Détection d'exfiltration de données par DNS, robuste au changement de trafic

**Prix du Président de la République pour le chercheur innovant — Défi 1, catégorie B**
Résumé scientifique et technique (≈ 10 pages)

> Tous les chiffres de ce document proviennent des tables de résultats du dépôt du projet.
> La mention SYNTHÉTIQUE signale des noms générés, jamais du trafic capturé. Le système
> final est désormais **v14** (v3 + v6 + une couche type-de-requête et un filtre), adopté le
> 22 décembre 2026 après avoir satisfait ses quatre règles d'adoption pré-enregistrées (§5.1).
> Son prédécesseur **v3+v6 n'avait pas réussi tous les tests à l'aveugle** : la section 6 liste,
> pour chaque test et pour **la version qui l'a produit**, l'objectif atteint **et** l'objectif
> manqué ; la section 11 rassemble les limites, y compris celles de v14.

---

## 1. Contexte et problème

Le DNS (Domain Name System) traduit les noms de domaine en adresses. C'est un service que
presque aucun réseau ne bloque. Un attaquant qui contrôle un serveur de noms peut donc
faire **sortir des données** d'un réseau en les cachant dans les noms interrogés : chaque
requête `donnees-encodees.domaine-attaquant.com` est un message, et les réponses peuvent
renvoyer des données. C'est l'**exfiltration par tunnel DNS**. Elle ressemble à une
navigation ordinaire et emprunte le seul port presque toujours ouvert.

Le problème scientifique n'est **pas** de séparer, dans un même laboratoire, un tunnel du
trafic normal : tous les modèles y réussissent à plus de 99,9 %. Le vrai problème est la
**généralisation sous changement de distribution** (*distribution shift*) : un détecteur
entraîné sur le trafic dont on dispose fonctionne-t-il encore sur un trafic jamais vu —
un autre outil, un autre réseau, un autre encodage ? C'est la question que DexGuardDz pose et
mesure honnêtement.

## 2. Objectifs

1. Construire un détecteur d'exfiltration DNS qui **conserve ses performances hors du
   laboratoire d'entraînement**.
2. Mesurer cette robustesse par des **tests à l'aveugle** : modèle gelé et objectif écrit
   **avant** de voir les données de test.
3. Rendre les décisions **explicables** et dotées d'une **option d'abstention** (REVIEW)
   pour l'analyste.
4. **Ne jamais surévaluer** : tout test non aveugle, toute donnée synthétique et toute
   limite sont déclarés.

## 3. Données et reconstruction des étiquettes

- **Entraînement :** CIC-Bell-DNS-EXF-2021 (outil : DNSExfiltrator). Les fichiers CSV de
  CIC **ne contiennent pas** les requêtes d'exfiltration ; les étiquettes ont été
  reconstruites à partir des captures de paquets (**251 568** requêtes de tunnel ; une
  règle paquet avec **0** correspondance dans le trafic bénin).
- **Tests indépendants et à l'aveugle :** UFU-Do53-EXF (dnscat2 ; **3 446 975** requêtes,
  portant **0** octet de données utiles), Korving-F (iodine, dns2tcp), Bubnov v2 (dnscapy,
  tuns), Tu et al. (cobaltstrike, det, dnsshell, ozymandns, sur trafic bénin de campus),
  GraphTunnel (dix outils, dont trois nouveaux).
- **DNSTunnel2026** avait été réservé comme test à l'aveugle mais n'a **pas pu être noté** :
  ses 77,7 millions d'enregistrements publiés contiennent des nombres masqués à la place
  des noms.

Deux jeux de données publics ne contiennent donc pas ce que leurs étiquettes annoncent :
un constat vérifié et documenté.

## 4. Méthode

**Deux familles de détecteurs.**

1. *Par requête* : classer un nom à la fois (Régression logistique, Forêt aléatoire,
   XGBoost). Utile mais fragile.
2. *Par fenêtre de trafic* — **le système final** (section 5).

**Règles d'honnêteté.** Un test ne compte comme réussi que si le modèle était gelé et
l'objectif écrit avant de voir les données. Les tests qui ont ensuite guidé une conception
sont marqués « non aveugle ». Aucun modèle entraîné ni aucune capture tierce n'est
redistribué. Modèles gelés depuis le **19 décembre 2026** ; v14 gelé le **22 décembre 2026**.

## 5. Le système final : v14 (v3 + v6 + couche type-de-requête)

Le détecteur final est **v14** : les couches gelées **v3** et **v6** (une seule alerte de l'un
des deux suffit), plus une **couche type-de-requête** et deux filtres (plancher d'unicité de v6,
filtre de portée sur les noms bruts). v14 est **v13 gelé avec un seul changement** : la couche
type-de-requête ne peut lever un REVIEW que si **au moins deux fenêtres de 10 min** d'une unité
atteignent le score de doute (règle c). **La décision MALVEILLANT de v14 est identique à celle de
v13** ; seules certaines unités que v13 classait REVIEW deviennent BÉNIGNES.

- **v3** juge des **fenêtres de 60 secondes**. Pour chaque fenêtre (une source, un domaine
  enregistré, au moins 5 requêtes), il combine une couche sur la **forme des noms** et une
  couche sur le **volume**, et n'alerte que si **les deux** sont d'accord (règle ET). Les
  seuils sont des percentiles des réseaux d'entraînement. Cinq graines ; alerte si au
  moins 3 sur 5 sont d'accord.
- **v6** travaille **sur des heures**. Il n'alerte une paire source-domaine que lorsque
  **plusieurs heures élevées persistent** ; une seule heure étrange vaut au plus REVIEW,
  jamais une alerte. C'est ce qui maintient son taux de fausses alertes très bas.
- **La couche type-de-requête** juge le *mélange des types* d'une unité (source, domaine
  enregistré, heure) à l'aide d'un modèle gelé, calibré **par outil en laissant cet outil hors
  de l'entraînement** (les tunnels de mots sont jugés par la variante qui n'a jamais vu de mots).
  Elle a besoin du **type de requête** ; **là où il manque, elle ne peut pas travailler** — ce qui
  est signalé explicitement dans le tableau de bord.

**Pourquoi les deux.** Sur GraphTunnel, la couche « noms » seule trouve 75 % des tunnels et
la couche « volume » seule lève 21 % de fausses alertes ; exiger l'accord des deux donne
**23 tunnels sur 24 à 0,38 % de fausses alertes**. v6 ajoute les tunnels lents et
persistants qu'une fenêtre de 60 s ne peut pas voir, sous 1 % de fausses alertes sur
chaque réseau de développement.

### 5.1 Adoption de v14 — quatre règles pré-enregistrées, chacune notée une fois

v14 a été **gelé puis testé**, à côté de v3+v6 et de v13, selon quatre règles écrites à l'avance
(`docs/blind_test_protocol_v14.md`). **Déviation déclarée** : la condition de développement D1
(≤ 3 REVIEW par source et par jour) a **échoué** sur Windows7AD (pire jour 7, issu de la couche
gelée v6) ; le porteur du projet a décidé, **après** avoir vu l'échec, de geler et tester v14
**comme une déviation déclarée, non comme une réussite**.

| Règle | Données | Résultat v14 | Verdict |
|---|---|---|---|
| 1. Fausses alertes MALVEILLANT < 1 % | Windows7full-3 (bénin réel, noté une fois) | 0/455 unités = 0,0 % (0/155 en portée, 0/150 DNS réel) | **atteint** |
| 2. REVIEW < 5 par source et par jour | Windows7full-3 | 0 au maximum | **atteint** |
| 3. ≥ 80 % des exécutions tunnel mots-TXT MALVEILLANT | labo v2 (mots SYNTHÉTIQUES) | 12/12 | **atteint** |
| 4. aucune détection MALVEILLANT de v3+v6 perdue par v14 | labo v2 | 0 perdue sur 8 | **atteint** |

Les quatre règles sont atteintes : **v14 est adopté comme système final.** Les fausses alertes CTU
en jours tenus à l'écart sont identiques pour v13 et v14 (Windows7AD 0,84 %, iPhone-Xs 0 %,
Windows7full-2 0 %, Nokia 0 %) ; v14 abaisse la charge REVIEW de v13 sur Windows7full-2 de 9 à 3
par source et par jour (Windows7AD reste à 7). La règle 4 n'a testé que des détections portées par
**v3** (aucune exécution de labo n'était MALVEILLANT par v6 seul), et le filtre hérité de v13 **peut**
abaisser une alerte v6 : ce chemin n'est donc pas mesuré ici. Méthode :
`docs/lab_v2_scoring_method_2026-12-22.md` ; limites en §11.

## 6. Résultats — tests à l'aveugle

### 6.0 Tous les tests à l'aveugle du système final, atteints et manqués

Le système final **v3+v6** a été exécuté une fois, gelé, sur chaque jeu indépendant ci-dessous.
Source : `results/tables/blind_tests_overview.csv` (chaque ligne cite sa table d'origine).
**Le système final ne réussit pas tous les objectifs** : il atteint la cible de fausses alertes
sur un téléphone et sur le trafic propre de l'auteur (les deux couches) ; sur un FAI réel, seule
sa couche **v6 l'atteint (0,48 %)**, sa couche **v3 y échouant (1,34 %)** — le système, dans son
ensemble, n'y a donc pas tenu la cible ; et il la manque sur un poste Windows d'entreprise.

| Test | Détecteur | Objectif | Résultat | Verdict |
|---|---|---|---|---|
| GraphTunnel (10 outils, 3 nouveaux) | v3 (ET) | détection ≥80 % | 23/24 tunnels (95,8 %) | **atteint** |
| GraphTunnel bénin (script) | v3 (ET) | FA <2 % | 0,38 % de 3 815 fenêtres | **atteint** |
| GraphTunnel sonde wildcard | v3 (ET) | non alertée | 5,83 % de 515 fenêtres alertées | **manqué** |
| FAI Belgrade bénin (réel) | v6 | FA <1 % | 0,48 % de 860 781 unités | **atteint** |
| FAI Belgrade bénin (réel) | v3 (ET) | FA <1 % | 1,34 % de 600 776 fenêtres | **manqué** |
| FAI Belgrade domaines attaquants | v6 | rappel (sans cible fixée) | 11,0–91,7 % MALVEILLANT | rapporté |
| Trafic propre bénin (réel) | v3 (ET) | FA <2 % | 0,00 % de 1 916 fenêtres | **atteint** |
| Trafic propre bénin (réel) | v6 | FA <1 % | 0,75 % de 1 070 unités | **atteint** |
| Trafic propre tunnels SYNTHÉTIQUES | v6 | rappel ≥80 % | 80,0 % (240/300) | **atteint** |
| Trafic propre tunnels SYNTHÉTIQUES | v3 (ET) | rappel ≥80 % | 0,0 % (0/300) | **manqué** |
| Labo test 1, rafales 5–10 min | v3+v6 | détection ≥80 % | 2/7 exécutions MALVEILLANT (3/7 avec REVIEW) | **manqué** |
| Labo test 1 bénin (script, n=2) | v3+v6 | FA <1 % | 2/2 unités MALVEILLANT (preuve faible) | **manqué** |
| CTU-SME-11 Windows7AD bénin (réel) | v3+v6 | FA <1 % | 1,63 % de 8 400 unités | **manqué** |
| CTU-SME-11 iPhone-Xs bénin (réel) | v3+v6 | FA <1 % | 0,00 % de 874 unités | **atteint** |
| CTU-SME-11 Windows7full-2 (adoption v13) | v3+v6 | FA <1 % | 16,08 % de 423 unités (0 % en DNS réel) | **manqué** |
| CTU-SME-11 Windows7full-2 (adoption v13) | v13 | FA <1 % ; REVIEW <5/src/j | 0,00 % mais 9 REVIEW/src/j | **manqué** (règle REVIEW) |
| CTU-SME-11 Nokia-TA1043-1 (adoption v13) | v3+v6 et v13 | FA <1 % ; REVIEW <5/src/j | 0,00 % et 0 REVIEW | **atteint** |

Le bénin du laboratoire est un script et n'a que n=2 unités, ce que le protocole déclare
explicitement comme **preuve faible** ; la vraie preuve de bénin vient du FAI, du téléphone et
de la capture propre.

### 6.1 Détail par test (familles de détecteurs)

Un détecteur ne gagne un titre qu'ici. Source : `results/tables/final_blind_tests.csv`.

| Test | Détecteur | Outils | Trouvé | Fausses alertes | Objectif | Verdict |
|---|---|---|---|---|---|---|
| GraphTunnel | **v3, deux couches (ET)** | 10 (3 nouveaux) | 23/24 tunnels | 0,38 % de 3 815 fenêtres | 80 % / <2 % | **atteint** |
| GraphTunnel | v5, comptage sur 24 h | idem | 24/24 tunnels | 1,11 % | <1 % | **manqué (de 0,11)** |
| Bubnov v2 | couche noms | dnscapy | 97,8 % des noms | 3,1 % | ≥90 % | **atteint** |
| Bubnov v2 | couche noms | tuns | 56,7 % des noms | 3,1 % | ≥90 % | **manqué** |
| Tu et al. | v2, deux couches | cobaltstrike, det, dnsshell, ozymandns | 10/11 tunnels | 11,4 % (campus) | <1 % | **manqué (fausses alertes)** |
| Korving-F | par requête | iodine | 20,8–20,9 % des noms | pas de bénin | — | **échec** |
| Korving-F | par requête | dns2tcp | 1,0–2,9 % des noms | pas de bénin | — | **échec** |
| DNSTunnel2026 | v3 | SmoothFlow | — | — | — | **non notable (noms masqués)** |
| FAI réel (Univ. de Belgrade) | **v6 (persistance)** | 3 domaines attaquants | dnsresearch.ml 91,7 % | **0,48 %** (860 781 unités) | <1 % | **atteint** |
| FAI réel (Univ. de Belgrade) | v3 (deux couches) | 3 domaines attaquants | dnsresearch.ml 93,6 % | **1,34 %** (600 776 fenêtres) | <1 % | **manqué (FA)** |

**Jeu de données d'un FAI réel (Université de Belgrade).** Le système final v3+v6 a été noté
une seule fois, à l'aveugle, sur un trafic réel d'un fournisseur d'accès : 35 074 151 requêtes
sur ≈26 heures, 35 989 clients, l'exfiltration confinée à trois domaines attaquants. Fausses
alertes bénignes (heures notées) : **v6 0,48 %** par source-domaine-heure (objectif <1 %,
atteint) ; **v3 1,34 %** par fenêtre de 60 s (manqué — les requêtes machine de listes de blocage
du FAI trompent la couche des noms). Rappel par domaine (MALVEILLANT, fenêtre v3 / unité v6) :
dnsresearch.ml 93,6 % / 91,7 % ; e5.sk 60,7 % / 13,8 % ; mcafee.com 53,1 % / 11,0 %. La variante
à faible entropie (fichier d'attaque seul) échappe en grande partie à la couche des noms
(v3 32,6 %) et n'est reprise que par le volume (v6 85,7 % MALVEILLANT-ou-REVIEW). *Provenance :*
DNS Exfiltration Dataset, University of Belgrade, Mendeley Data V3, 2023,
doi:10.17632/c4n7fckkz3.3, CC BY 4.0 ; article compagnon doi:10.1007/s10207-023-00723-w.
Jamais redistribué ; l'étiquette n'est pas déductible de l'IP, et v3+v6 n'utilisent ni le
domaine ni l'IP comme caractéristique.

**Lecture.** « Noms » et « tunnels » sont des unités différentes : on peut rater la plupart
des noms d'un tunnel et quand même le repérer. L'échec sur Korving-F s'explique par la
**longueur des noms** : 79 % des noms d'iodine et 99 % de ceux de dns2tcp sont de courts
messages de sondage (8 à 10 caractères avant le domaine), et le rappel suit la part de
noms longs. Les tunnels proviennent tous de laboratoires ; trois outils n'ont qu'un ou
deux tunnels (un tunnel = 50 ou 100 points).

**v3, un outil et un réseau retirés ensemble** (non aveugle ; objectif : 80 % des tunnels
dans chaque colonne, fausses alertes < 2 %). Source : `results/tables/final_v3_tools.csv`.

| Outil retiré (tunnels) | sans CIC | sans UFU | sans Tu | FA max | Objectif |
|---|---|---|---|---|---|
| DNSExfiltrator (13) | 100 % | 100 % | 100 % | 0,24 % | atteint |
| cobaltstrike (6) | 100 % | 100 % | 100 % | 0,18 % | atteint |
| det (1) | 100 % | 100 % | 100 % | 0,20 % | atteint |
| iodine (132) | 84,4 % | 100 % | 100 % | 0,19 % | atteint |
| dnscat2 (21) | 81,0 % | 100 % | 100 % | 0,24 % | atteint |
| dns2tcp (36) | 57,2 % | 100 % | 100 % | 1,01 % | **manqué** |
| dnsshell (2) | 50 % | 100 % | 100 % | 2,73 % | **manqué** |
| ozymandns (2) | 50 % | 100 % | 100 % | 0,77 % | **manqué** |

Tous les échecs surviennent lorsque CIC est le réseau retiré : les seuils viennent alors
de deux réseaux plus chargés. Cinq outils sur huit atteignent l'objectif dans chaque pli.

## 7. Capacité de l'attaquant

Combien un attaquant peut faire sortir **sans alerte**, sous le système final (v6), en
octets par jour. Source : `results/tables/v6_capacity.csv`.

| Stratégie | Ce que fait l'attaquant | Marge par jour (v6) |
|---|---|---|
| régulier, noms neufs | un nom neuf par intervalle | ≈ 13–39 Ko/jour (noms les plus longs) ; ≈ 4–5 Ko/jour avec des noms de la taille d'un mot |
| ensemble fixe ≤128 noms | réutiliser pour qu'aucun nom ne semble rare | jusqu'à ≈ 5 Ko/jour |
| rafales, 3 h sur 6 | ne parler que par courtes fenêtres | ≈ 396 Ko/jour — le plus grand trou |

v6 est économe en fausses alertes mais laisse un **trou de rafales** (≈ 396 Ko/jour pour un
rythme de 3 h sur 6). C'est précisément ce trou que les versions v7 à v10 ont tenté — et
échoué — de combler.

## 8. Échecs pré-enregistrés : v7 à v10

Chaque version avait un plan et un objectif écrits **avant** d'être construite, puis testée
sur les données de développement. **Aucune ne bat v3+v6** ; chacune est rapportée comme un
échec et conservée, gelée, pour information. Source : `docs/FINDINGS.md`, items 18 à 21.

| Version | Idée | Résultat (développement) | Pourquoi l'échec |
|---|---|---|---|
| **v7** | couche « rafale » 5–10 min, désaccords → REVIEW | 45 % des tunnels contre 60 % pour v3+v6 ; <1 % de FA sur un seul réseau (1,36 %) | les requêtes « wildcard » bénignes ont la même forme qu'une rafale |
| **v8** | ne compter que les noms qui **semblent encodés** | 64 % contre 60 %, mais 5,3 % de bénin de GraphTunnel jugé malveillant (limite 1 %) | les noms wildcard y sont longs et aléatoires, donc « encodés » aussi |
| **v9** | une rafale = REVIEW, une deuxième sous 24 h = MALVEILLANT | rafales d'outils MALVEILLANT : 34 % → 89 % sans presque aucune nouvelle FA (0,52 % → 0,53 %) ; mais échoue à la limite de 5 REVIEW par source et jour sur GraphTunnel | v3+v6 seuls dépassent déjà cette limite (v6 met ≈235 unités wildcard en REVIEW) |
| **v10** | couche sur **la façon dont est bâti l'ensemble** des noms d'une fenêtre | échec : FA GraphTunnel 0,99 % → 3,63 % ; ozymandns 76 % (objectif 80 %) | 6 des 8 attributs échouent aux contrôles de raccourci/fuite ; même avec tous, le gain plafonne à 62 % |

Une erreur de conception de v10 a été relevée et documentée honnêtement : ses limites
comparaient les scores bruts de modèles ajustés séparément, sans échelle commune — son
déclenchement était donc **accidentel**, non calibré. v3 évite ce piège en comparant des
percentiles (`docs/v10_error_analysis.md`).

**La leçon est constante :** le signal de rafale (une suite de noms neufs qui semblent
encodés en quelques minutes) est partagé par le trafic bénin wildcard/CDN ; toute couche
qui attrape plus de rafales lève aussi plus de fausses alertes. v3+v6 reste le système
final parce qu'il refuse ce prix.

## 9. Trafic propre, laboratoire, et extensions non retenues

**Trafic propre de l'auteur (réel, à l'aveugle).** Le système final a été exécuté une seule
fois sur 48 heures du trafic DNS réel de l'auteur (59 372 requêtes, 603 noms ; noms et
horodatages uniquement, aucune adresse ni charge utile). Fausses alertes bénignes : **v3
0,00 %** de 1 916 fenêtres (objectif <2 %, atteint) ; **v6 0,75 %** de 1 070 unités (objectif
<1 %, atteint). Rappel sur les tunnels SYNTHÉTIQUES injectés : **v6 80,0 %** (240/300, objectif
≥80 %, atteint) ; **v3 0,0 %** (0/300, manqué — les tunnels injectés sont lents, sous le seuil
de 5 requêtes/minute de v3). C'est la première preuve bénigne réelle, mais sur un seul PC.
Source : `results/tables/blind_own_summary*.csv`.

**Laboratoire fermé (lab test 1).** Un lab Docker isolé (réseau interne, aucun port publié,
zone `lab.test`) a fait tourner cinq outils de tunnel réels (iodine, dns2tcp, dnscat2,
OzymanDNS, DNS-Shell) plus un tunnel de mots pendant 3 heures. Le bénin est un script —
**preuve faible** déclarée par le protocole. Sur les rafales courtes de 5–10 min, **v3+v6
n'alerte que 2 des 7 exécutions mesurées — 5 sur 7 sont manquées** (3/7 atteignent au moins
REVIEW) : objectif ≥80 % **manqué**. Fausses alertes : 2/2 unités bénignes MALVEILLANT (n=2,
faible). Source :
`results/tables/lab_v11_detection.csv`, `lab_v11_fp.csv`.

**v11 (gelé et testé à l'aveugle, non retenu) ; v12 et v13 (développement seulement).**

- **v11** (v3+v6 + couche « type de requête ») a été **gelé et testé à l'aveugle deux fois** :
  sur le labo retenu (test 1) et sur le bénin réel CTU-SME-11 (test 2, §9.1). Il a **deux
  réussites** : la détection en labo — **7 exécutions mesurées sur 7** en MALVEILLANT (contre 2
  pour v3+v6) — et il **atteint la cible de fausses alertes sur l'iPhone CTU (0,11 %**, sous
  1 %). Mais il **manque ses autres objectifs, chacun consigné** : (1) **fausses alertes
  bénignes en labo** — 2 unités sur 2 en MALVEILLANT (objectif <1 % ; preuve faible, n=2,
  client scripté) ; (2) **l'objectif de la sonde wildcard n'a pas pu être testé** — aucune unité
  wildcard n'a été capturée (`lab_v11_fp.csv`, `wildcard_units` = 0) ; (3) **deux outils —
  dns2tcp et OzymanDNS — n'ont produit aucun trafic en 3 heures et n'ont pas pu être mesurés**,
  et les tunnels lents (1 requête/10 min) étaient trop rares pour former des unités ; (4)
  **fausses alertes bénignes réelles** — sur CTU-SME-11 Windows7AD (§9.1) son taux est **1,71 %**,
  pire que les 1,63 % de v3+v6 et au-dessus de l'objectif <1 %. v11 ajoute donc des fausses
  alertes sur un réseau réel sans gain de détection validé : **non retenu.**
- **v12 a échoué** à ses conditions de développement pré-enregistrées
  (`docs/v12_dev_pass_conditions.md`) et n'a pas été gelé. **v13** a ensuite reçu un protocole
  d'adoption conditionnelle (`docs/blind_test_protocol_v13_extension.md`) : gelé, puis exécuté
  **une seule fois** à côté de v3+v6 sur deux nouveaux appareils bénins CTU-SME-11 (archives dont
  le MD5 a d'abord été vérifié contre Zenodo), avec adoption seulement si chaque règle était
  respectée sur chaque appareil. Sur Windows7full-2, v13 atteint la cible de fausses alertes
  (0 % contre 16,08 % pour v3+v6) mais **manque la règle REVIEW (9 par source et jour, limite 5)** ;
  sur le téléphone Nokia les deux sont propres ; les deux règles de laboratoire dépendent d'un run
  qui n'a pas été construit. Le 0 % de v13 repose sur son filtre de portée qui met 73 % du trafic
  bénin de ce poste hors portée (preuve faible), et son échec REVIEW vient de sa couche type-de-requête
  réentraînée, pas de la désactivation des alertes v6. **v13 n'a pas été retenu. v3+v6 reste le
  système final.**

### 9.1 CTU-SME-11 — bénin réel (test à l'aveugle 2)

Le système final gelé a été exécuté une fois sur du trafic réel bénin jamais vu : deux appareils
CTU-SME-11 (DOI 10.5281/zenodo.7958259, CC BY 4.0), un poste Windows 7 Active Directory et un
iPhone Xs. Aucun tunnel dans ce trafic : seul l'objectif de fausses alertes est testable.

| Appareil | Détecteur | Unités bénignes | MALVEILLANT | Taux FA | Objectif | Verdict |
|---|---|---|---|---|---|---|
| Windows7AD | v3+v6 | 8 400 | 137 | **1,63 %** | <1 % | **manqué** |
| Windows7AD | v11 | 8 400 | 144 | **1,71 %** | <1 % | **manqué** |
| iPhone-Xs | v3+v6 | 874 | 0 | 0,00 % | <1 % | atteint |
| iPhone-Xs | v11 | 874 | 1 | 0,11 % | <1 % | atteint |

**v3+v6 et v11 manquent tous deux la cible <1 % sur le poste Windows7AD**, où les fausses alertes
viennent presque entièrement de la règle de rafale de v6 sur des requêtes bénignes à fort volume
vers des domaines de service Google et sur des requêtes NetBIOS. Sur l'iPhone, les deux atteignent
la cible. Source : `results/tables/ctu_v11_fp.csv`.

**Test d'adoption conditionnelle de v13 (deux appareils de plus, score une seule fois).**

| Appareil | Détecteur | Unités bénignes | MALVEILLANT | Taux FA | REVIEW/src/jour | Règle 1 (<1 %) | Règle 2 (<5) |
|---|---|---|---|---|---|---|---|
| Windows7full-2 | v3+v6 | 423 | 68 | **16,08 %** | 3 | **manqué** | atteint |
| Windows7full-2 | v13 | 423 | 0 | **0,00 %** | **9** | atteint | **manqué** |
| Nokia-TA1043-1 | v3+v6 | 333 | 0 | 0,00 % | 0 | atteint | atteint |
| Nokia-TA1043-1 | v13 | 333 | 0 | 0,00 % | 0 | atteint | atteint |

Les 16,08 % de v3+v6 sur Windows7full-2 sont **entièrement** du bruit de service de noms Windows
(66 requêtes mono-étiquette de type LLMNR + 2 NetBIOS, un seul hôte ; **0 en DNS réel** — taux DNS
réel 0,00 %, 0/72). v13 les ramène à 0 %, mais seulement 115 des 423 unités sont dans sa portée, et
il **manque la règle REVIEW** (9 par source et jour) à cause de sa couche type-de-requête. **v13 n'a
pas été retenu.** Sources : `v13_adopt_fp.csv`, `ctu_v2_review_audit.csv`, `ctu_v2_v6_fp_classes.csv`,
`ctu_v2_real_dns_fp.csv`, `ctu_v2_v13_review_origin.csv`.

## 10. Explicabilité, abstention et coût

- Les décisions par requête sont expliquées (contributions des attributs, type SHAP) ;
  l'option **REVIEW** (abstention) évite la plupart des oublis silencieux, mais à un coût :
  sous des seuils calés sur CIC seul, la Forêt aléatoire n'oublie aucun nom de tunnel UFU,
  mais **96 %** partent en REVIEW au lieu d'alerter (et 19,5 % du bénin).
- La garantie conforme (couverture 99,5 % promise) ne tient que sur un trafic inchangé :
  sur UFU, la couverture d'ensemble tombe à 37–56 %.

Ces résultats disent clairement **où le système aide et où il ne faut pas lui faire
confiance**.

## 11. Limites

- **Fausses alertes sur un réseau Windows d'entreprise.** Sur le poste CTU-SME-11 Windows7AD,
  v3+v6 lève 1,63 % d'unités bénignes en MALVEILLANT, et sur un second poste Windows
  (Windows7full-2) **16,08 %** (§9.1) — au-dessus de la cible <1 %. La règle de rafale de v6 se
  déclenche sur du trafic de service de noms Windows (domaines de service Google, NetBIOS,
  requêtes mono-étiquette de type LLMNR). Sur les seules unités DNS réelles le taux est bien plus
  bas (0,00 % sur Windows7full-2 et Nokia, 1,52 % sur Windows7AD) : c'est un artefact du service de
  noms Windows plutôt qu'un échec sur le DNS réel, mais il est sévère là où ce trafic est présent.
  La télémétrie Windows/Active Directory est une source connue de fausses alertes.
- **Volume de REVIEW élevé sur GraphTunnel.** v6 place ≈235 unités (source-domaine-heure) en
  REVIEW sur ce réseau, et le bénin retenu y atteint 236 REVIEW par source et par jour — bien
  au-dessus des 5/source/jour qu'un analyste peut absorber. REVIEW n'alerte jamais, mais la file
  a un coût.
- **Les rafales courtes de 5–10 min sont largement manquées** par le système final : v3+v6
  n'alerte que 2 des 7 exécutions mesurées en laboratoire, soit **5 manquées**. Le trou de
  rafales (≈ 396 Ko/jour sous v6) reste ouvert.
- **Le remplissage de requêtes (padding) contourne le comptage de noms rares.** 500 noms
  bénins de remplissage font tomber l'unicité d'une unité de 30 requêtes de 1,0 à 0,058
  (`v13_padding_evasion.csv`) ; un tunnel à la fois rempli *et* à base de mots échapperait aux
  deux couches.
- Tous les tunnels viennent de laboratoires ou sont SYNTHÉTIQUES ; les tunnels rapides de labo
  sont plus faciles qu'un vrai attaquant prudent.
- v3 ne voit pas un tunnel qui envoie **moins de 5 requêtes par minute** et dépend des réseaux
  qui fixent ses seuils. Le trafic bénin de test est souvent un script (GraphTunnel) ou un seul
  campus (Tu).
- Sept détecteurs (v7–v13) ont visé le trou de rafales ; aucun n'a été retenu **avant v14**,
  chacun pour une raison propre consignée dans son résultat : v7 et v8 lèvent des fausses alertes
  sur les requêtes wildcard de GraphTunnel, v9 et v13 dépassent une limite de REVIEW que les
  couches gelées v3/v6 dépassent déjà sur GraphTunnel, v10 lève des fausses alertes sur GraphTunnel
  (0,99 % → 3,63 %) et laisse la détection d'OzymanDNS sous la cible (76 %, objectif 80 %), v11
  ajoute des fausses alertes sur un réseau d'entreprise réel, et v12 échoue à ses conditions de
  développement. **v13** échoue ensuite à ses propres portes d'adoption (236 REVIEW/source/jour sur
  GraphTunnel ; porte CIC non testable).
- **v14 a été adopté comme système final malgré une porte de développement non satisfaite.** D1
  (≤ 3 REVIEW/source/jour) échoue sur Windows7AD (7, issu de la couche gelée v6) ; v14 — v13 gelé
  avec un seul changement (porte REVIEW) — a été **gelé et testé comme déviation déclarée**. v14
  est la **quatorzième version numérotée** du détecteur, après plusieurs tentatives non retenues (v4, v5, v7–v13).
- **La preuve d'adoption de laboratoire (règles 3–4) vient de notre propre générateur fermé, pas
  de trafic réel**, et chaque exécution est jugée **sans trafic autour** (cadre plus facile qu'un
  vrai réseau). **dns2tcp et OzymanDNS n'ont produit aucun trafic (NON MESURÉS, 6 exécutions sur
  31)** ; le tunnel **mots en A seuls est détecté 0/4** (REVIEW seulement) ; les clients bénins
  scriptés du labo lèvent **3/3 fausses alertes MALVEILLANT** sous v3+v6, v13 et v14 (déviation :
  un seul domaine enregistré par client bénin, cf. note de méthode §8) — preuve faible.
- **La preuve bénigne réelle de la règle 1 est mince en portée** : seulement **150 unités DNS
  réelles** sur Windows7full-3 (455 jugeables au total, 155 en portée), appareil du même réseau
  CTU-SME-11 chevauchant les dates de calibration — domaine proche, non indépendant.
- **Une analyse secondaire en flux continu modifie certaines décisions de labo** (rapportée, non
  décisive) : sans l'auto-référence par exécution, les tunnels mots-TXT perdent leur REVIEW v3+v6
  mais restent MALVEILLANT sous v13/v14 via la couche type-de-requête, tandis que les mots en A
  seuls et une exécution dnsshell/per_min deviennent BÉNIGNES.

## 12. Reproductibilité et éthique

- Code, protocoles gelés, tables de résultats et figures sont versionnés. Chaque détecteur
  **reproduit sa référence gelée** et s'arrête si un fichier gelé change.
- Les données tierces et le trafic propre ne sont **jamais redistribués** ; aucun modèle
  entraîné sur des captures sous licence incertaine n'est publié ; le trafic propre est lu
  en mode isolé et n'expose que des comptes et des taux.

## 13. Originalité et contribution

La contribution de DexGuardDz n'est pas un énième score de laboratoire, mais une **méthodologie
d'évaluation honnête de la robustesse** : tests à l'aveugle pré-enregistrés, distinction
stricte entre données réelles et synthétiques, mesure explicite de la **capacité
d'exfiltration résiduelle**, et publication intégrale des **échecs** (v2, v4, v5, v7–v10)
au même titre que des succès. Le système final v3+v6 est simple et explicable, **à faible taux
de fausses alertes sur du trafic grand public et un FAI, mais au-dessus de la cible sur un
réseau Windows d'entreprise**. Il **atteint sa cible de fausses alertes sur plusieurs tests à
l'aveugle**
(détection et bénin de GraphTunnel, bénin v6 du FAI de Belgrade, bénin et rappel du trafic
propre, iPhone CTU) et **la manque sur d'autres** (bénin v3 du FAI, poste Windows d'entreprise
CTU, rafales courtes en laboratoire), chaque résultat étant déclaré avec son objectif atteint ou
manqué (section 6). Sa valeur n'est pas un score parfait mais une **évaluation honnête** qui
nomme exactement ses angles morts — une base fiable et mesurée pour la détection d'exfiltration
DNS en conditions réelles.
