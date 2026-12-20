# DEXAI — Détection d'exfiltration de données par DNS, robuste au changement de trafic

**Prix du Président de la République pour le chercheur innovant — Défi 1, catégorie B**
Résumé scientifique et technique (≈ 10 pages)

> Tous les chiffres de ce document proviennent des tables de résultats du dépôt du projet.
> La mention SYNTHÉTIQUE signale des noms générés, jamais du trafic capturé. Deux résultats
> (trafic propre de l'auteur, laboratoire fermé) sont en cours et signalés comme tels.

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
un autre outil, un autre réseau, un autre encodage ? C'est la question que DEXAI pose et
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
redistribué. Modèles gelés depuis le **19 décembre 2026**.

## 5. Le système final : v3 et v6

Le détecteur final est **v3 et v6 ensemble** — une seule alerte de l'un des deux suffit.

- **v3** juge des **fenêtres de 60 secondes**. Pour chaque fenêtre (une source, un domaine
  enregistré, au moins 5 requêtes), il combine une couche sur la **forme des noms** et une
  couche sur le **volume**, et n'alerte que si **les deux** sont d'accord (règle ET). Les
  seuils sont des percentiles des réseaux d'entraînement. Cinq graines ; alerte si au
  moins 3 sur 5 sont d'accord.
- **v6** travaille **sur des heures**. Il n'alerte une paire source-domaine que lorsque
  **plusieurs heures élevées persistent** ; une seule heure étrange vaut au plus REVIEW,
  jamais une alerte. C'est ce qui maintient son taux de fausses alertes très bas.

**Pourquoi les deux.** Sur GraphTunnel, la couche « noms » seule trouve 75 % des tunnels et
la couche « volume » seule lève 21 % de fausses alertes ; exiger l'accord des deux donne
**23 tunnels sur 24 à 0,38 % de fausses alertes**. v6 ajoute les tunnels lents et
persistants qu'une fenêtre de 60 s ne peut pas voir, sous 1 % de fausses alertes sur
chaque réseau de développement.

## 6. Résultats — tests à l'aveugle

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
| régulier, noms neufs | un nom neuf par intervalle | ≈ 13–39 Ko/jour |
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

## 9. Tests en cours (à compléter)

- **Trafic propre de l'auteur** (jusqu'au lundi 22/12/2026, 15 h 20) : le système final est
  exécuté une seule fois, à l'aveugle, sur 48 heures du trafic DNS réel de l'auteur (noms
  et horodatages uniquement ; aucune adresse, charge utile ni réponse enregistrée).
  Protocole gelé avant la capture ; tunnels SYNTHÉTIQUES injectés à graine fixe pour
  mesurer aussi le rappel. Pipeline validé de bout en bout sur une
  **fixture synthétique** avant la vraie exécution (`scripts/score_own_capture.ps1`).
  *Seuls des comptes et des taux seront rapportés, jamais un nom réel.*
- **Laboratoire fermé** (construit, non lancé) : lab Docker isolé (réseau interne, aucun
  port publié, zone `lab.test`) faisant tourner six outils de tunnel réels contre un
  résolveur BIND, avec trafic bénin et wildcard, et un collecteur qui n'enregistre que
  horodatage, source, nom, type, code-réponse et taille (aucune charge utile). Protocole
  v11 gelé.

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

- Tous les tunnels viennent de laboratoires ; les tunnels rapides de labo sont plus faciles
  qu'un vrai attaquant prudent.
- v3 ne voit pas un tunnel qui envoie **moins de 5 requêtes par minute** et dépend des
  réseaux qui fixent ses seuils.
- Les noms faits de **mots ordinaires** battent tout modèle par requête (SYNTHÉTIQUE,
  hors-ligne, coupé à 41 caractères).
- Le trafic bénin de test est souvent un script (GraphTunnel) ou un seul campus (Tu) — d'où
  l'importance des tests sur trafic propre et en laboratoire encore en cours.
- Le trou de rafales (≈ 396 Ko/jour sous v6) reste ouvert ; quatre tentatives ont échoué
  sur les fausses alertes.

## 12. Reproductibilité et éthique

- Code, protocoles gelés, tables de résultats et figures sont versionnés. Chaque détecteur
  **reproduit sa référence gelée** et s'arrête si un fichier gelé change.
- Les données tierces et le trafic propre ne sont **jamais redistribués** ; aucun modèle
  entraîné sur des captures sous licence incertaine n'est publié ; le trafic propre est lu
  en mode isolé et n'expose que des comptes et des taux.

## 13. Originalité et contribution

La contribution de DEXAI n'est pas un énième score de laboratoire, mais une **méthodologie
d'évaluation honnête de la robustesse** : tests à l'aveugle pré-enregistrés, distinction
stricte entre données réelles et synthétiques, mesure explicite de la **capacité
d'exfiltration résiduelle**, et publication intégrale des **échecs** (v2, v4, v5, v7–v10)
au même titre que des succès. Le système final v3+v6 est simple, explicable, à très faible
taux de fausses alertes, et a **passé un test à l'aveugle** (GraphTunnel) tout en déclarant
exactement ses angles morts. C'est une base fiable pour la détection d'exfiltration DNS en
conditions réelles.
