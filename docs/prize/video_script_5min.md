# DexGuardDz — Script vidéo (5 minutes)

**Prix du Président de la République pour le chercheur innovant — Défi 1, catégorie B**

> Durée cible : 5 min (≈ 750 mots de narration). Tous les chiffres cités proviennent des
> tables de résultats du dépôt. SYNTHÉTIQUE = noms générés, jamais du trafic capturé.
> Colonne de gauche : ce qu'on voit à l'écran. Colonne de droite : la narration.

---

### Scène 1 — Accroche (0:00–0:35)

**À l'écran :** une requête DNS ordinaire qui part d'un ordinateur ; puis la même requête
dont le nom se remplit de caractères encodés et file vers un domaine inconnu.

**Narration :**
« Chaque fois que vous ouvrez un site, votre ordinateur pose une question au DNS : quelle
est l'adresse de ce nom ? C'est un service que presque aucun réseau ne bloque. Et c'est
exactement pour cela qu'un attaquant peut s'en servir pour faire *sortir* vos données :
il les cache dans les noms qu'il interroge. Cela s'appelle l'exfiltration par tunnel DNS.
Ça ressemble à une navigation normale — et c'est tout le problème. »

### Scène 2 — Le vrai problème (0:35–1:15)

**À l'écran :** un graphe « 99,9 % » qui s'effondre quand l'étiquette passe de « même
laboratoire » à « autre réseau / autre outil ».

**Narration :**
« On pourrait croire le problème résolu : dans un laboratoire, tous les modèles séparent un
tunnel du trafic normal à plus de 99,9 %. Mais ce chiffre ment. La vraie question n'est pas
“sait-il reconnaître ce qu'il a déjà vu”, c'est “tient-il face à un trafic jamais vu” — un
autre outil, un autre réseau, un autre encodage. C'est le changement de distribution. Et
c'est là que presque tous les détecteurs s'écroulent. DexGuardDz est construit autour de cette
question. »

### Scène 3 — La règle d'honnêteté (1:15–1:55)

**À l'écran :** un cadenas « modèle gelé » et une enveloppe scellée « objectif écrit
d'avance », puis les données de test qui arrivent *après*.

**Narration :**
« Notre règle est simple : un détecteur ne gagne un titre que par un test *à l'aveugle*.
Le modèle est gelé et l'objectif écrit **avant** de voir les données de test. Tout test qui
a guidé une conception est marqué “non aveugle”. Les noms générés sont marqués
SYNTHÉTIQUE. Et nous publions nos échecs aussi clairement que nos succès. »

### Scène 4 — Le système final v3 + v6 (1:55–2:45)

**À l'écran :** deux boîtes — « v3 : fenêtre de 60 secondes, forme des noms ET volume » et
« v6 : persistance sur plusieurs heures » — reliées par un « OU ».

**Narration :**
« Le système final combine deux détecteurs. v3 regarde des fenêtres de 60 secondes : il
n'alerte que si la forme des noms *et* le volume sont anormaux, les deux à la fois. v6, lui,
travaille sur des heures : il n'alerte que lorsque plusieurs heures suspectes persistent —
une seule heure étrange ne vaut qu'une mise en revue. Une alerte de l'un ou de l'autre
suffit. Pourquoi les deux ensemble ? Parce que, seule, la couche des noms ne trouve que
75 % des tunnels, et la couche du volume lève 21 % de fausses alertes. Ensemble, elles se
corrigent. »

### Scène 5 — La preuve à l'aveugle (2:45–3:35)

**À l'écran :** le tableau GraphTunnel : **23 tunnels sur 24**, **0,38 %** de fausses
alertes sur 3 815 fenêtres, badge « OBJECTIF ATTEINT ».

**Narration :**
« Voici le test qui compte. GraphTunnel : dix outils, dont trois que le système n'avait
jamais vus. Modèle gelé, objectif fixé d'avance. Résultat : vingt-trois tunnels sur
vingt-quatre détectés, pour seulement zéro virgule trente-huit pour cent de fausses
alertes. Objectif atteint — à l'aveugle. C'est, à notre connaissance, ce qui distingue
DexGuardDz : un détecteur qui tient encore quand le trafic change. »

**À l'écran :** un second test, sur trafic réel — « jeu de données d'un FAI réel (Université
de Belgrade) », 35 millions de requêtes, badge « FA v6 : 0,48 % ».

**Narration :**
« Et nous l'avons confirmé sur du vrai trafic : un jeu de données d'un FAI réel, l'Université
de Belgrade, trente-cinq millions de requêtes. À l'aveugle, la couche lente garde moins d'un
demi pour cent de fausses alertes et repère plus de neuf tunnels sur dix du principal outil.
Pas un laboratoire — un vrai réseau. »

### Scène 6 — Ce que nous ne cachons pas (3:35–4:20)

**À l'écran :** une liste honnête — Tu et al. : 10/11 tunnels mais 11,4 % de fausses
alertes ; Korving : noms trop courts ; v7 à v10 : « échecs pré-enregistrés ».

**Narration :**
« Nous disons aussi où le système échoue. Sur un campus réel, une version antérieure
trouvait dix tunnels sur onze, mais levait onze pour cent de fausses alertes : rejeté. Face
à des outils qui n'envoient que de courts messages, le rappel chute — et nous expliquons
pourquoi. Et quatre détecteurs successifs, v7 à v10, conçus pour combler le dernier trou —
les rafales courtes — ont tous échoué, parce que le trafic bénin des réseaux de diffusion a
exactement la même forme. Nous les publions comme des échecs. Un attaquant patient peut
encore faire passer environ 396 kilo-octets par jour : nous le mesurons, nous ne le
cachons pas. »

### Scène 7 — Conclusion (4:20–5:00)

**À l'écran :** logo DexGuardDz ; trois mots : « À l'aveugle · Explicable · Honnête » ; mention
« tests sur trafic réel et en laboratoire fermé en cours ».

**Narration :**
« La vraie contribution de DexGuardDz n'est pas un score de plus. C'est une manière honnête de
mesurer la robustesse : des tests à l'aveugle, une séparation stricte entre réel et
synthétique, la mesure de ce qu'un attaquant peut encore faire passer, et la publication
intégrale des échecs. Le système final est simple, explicable, à très faible taux de
fausses alertes — et il a passé un test à l'aveugle en déclarant exactement ses angles
morts. C'est une base fiable pour protéger un réseau réel. Merci. »

---

**Notes de production :** garder les chiffres à l'écran le temps qu'ils soient lus ;
n'afficher aucun nom de domaine réel ; indiquer « développement » ou « à l'aveugle » sur
chaque résultat, comme dans le dépôt.
