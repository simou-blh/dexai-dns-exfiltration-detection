# Installer DexGuardDz sur un serveur DNS central

Ce document explique comment DexGuardDz surveille **tous les postes d'un réseau** à partir du journal
d'un serveur DNS central. Il est écrit pour le responsable informatique du réseau.

**En une phrase :** DexGuardDz lit une **copie** du journal des requêtes du serveur DNS. Il juge chaque poste
séparément et affiche sur l'Accueil le poste touché. **Il ne bloque rien.**

---

## 1. Comment ça marche

```
 Postes du réseau ──requêtes DNS──▶ Serveur DNS central (BIND, dnsmasq ou Unbound)
                                          │
                                          │ journal des requêtes (activé par vous)
                                          ▼
                                 Copie du journal (lecture seule, sur la machine DexGuardDz)
                                          │
                                          ▼
   DexGuardDz : lecteur ──▶ un journal par poste ──▶ détecteur figé (Rapide, Déguisement, Patient
                                                               = DexGuardDz v14)
                                          │
                                          ▼
                    Tableau de bord : Accueil ▸ « Serveur DNS central » ▸ le poste touché
```

- DexGuardDz **ne parle jamais** au serveur DNS. Il lit seulement une copie du journal.
- Il **ne répond pas** aux requêtes, ne les modifie pas et **ne bloque rien**. Une personne décide.
- De chaque ligne du journal, il garde seulement **quatre choses** : l'heure, l'adresse du poste, le
  nom demandé et le type de requête (A, AAAA, TXT…). Il ne garde jamais les réponses, les codes de
  réponse ni aucun contenu.
- **Chaque poste est jugé seul**, avec le même détecteur figé que l'analyse d'un fichier (le mode
  « Ce poste »). Le détecteur n'est ni réentraîné ni réglé, et aucun seuil ne change.
- Un test le vérifie : sur les mêmes requêtes, le mode serveur et l'analyse d'un fichier donnent
  **exactement les mêmes décisions** pour chaque poste. Si l'on analyse un fichier qui contient
  **tous les postes d'un coup**, les heures sont comptées à partir de la première requête du fichier
  entier, et non à partir de celle de chaque poste. Le découpage en heures change un peu. Dans notre
  test, ce sont les mêmes postes qui ressortaient en attaque.
- L'adresse du poste sert **uniquement à regrouper** ses requêtes. Le détecteur ne la voit jamais. Il voit
  seulement un nom de dossier (`poste-001`, `poste-002`…). L'adresse est écrite à un seul endroit
  (`clients.json`), pour que le tableau de bord dise quel PC est touché.

### Le temps d'apprentissage

Chaque poste a son propre apprentissage :

- **Les 24 premières heures** de chaque poste : le détecteur **Rapide** surveille déjà, et l'Accueil
  affiche « Apprentissage en cours ».
- **Ensuite :** **Patient** et le verdict complet **DexGuardDz** décident aussi.

Un poste qui apparaît plus tard commence son propre apprentissage à ce moment-là.

---

## 2. Activer le journal des requêtes

Sur un serveur très chargé, le journal des requêtes coûte du processeur et de la place disque. Essayez
d'abord en dehors des heures de pointe.

### BIND 9 (recommandé)

Dans `named.conf` :

```
logging {
    channel dexguarddz_queries {
        file "/var/log/named/queries.log" versions 5 size 50m;   // 5 anciens fichiers de 50 Mo
        print-time yes;
        severity info;
    };
    category queries { dexguarddz_queries; };
};
```

Ensuite, lancez `rndc reconfig`. Pour tester sans modifier la configuration, `rndc querylog on`
active le journal jusqu'au prochain redémarrage.

L'heure est écrite **à l'heure locale du serveur**. Donnez son fuseau à DexGuardDz avec `--tz`, par exemple
`--tz Africa/Algiers`. DexGuardDz lit aussi le format `print-time iso8601`.

### dnsmasq

Dans `dnsmasq.conf` :

```
log-queries
log-facility=/var/log/dnsmasq.log
```

Ses lignes n'ont pas d'année. DexGuardDz prend l'année en cours, ou celle donnée avec `--year`.

### Unbound

Dans `unbound.conf`, section `server:` :

```
    log-queries: yes
    logfile: "/var/log/unbound/unbound.log"
    use-syslog: no
```

---

## 3. Copier le journal vers DexGuardDz

DexGuardDz lit une **copie**, jamais le fichier du serveur lui-même. Vous pouvez copier le journal de trois
façons :

- avec une tâche planifiée, par exemple chaque minute :
  `rsync -a dns:/var/log/named/queries.log /srv/dexguarddz/copie/queries.log`
- avec un compte **en lecture seule** sur le dossier du journal ;
- avec l'outil de collecte de journaux que vous utilisez déjà.

DexGuardDz suit la copie au fil du temps :

- Il lit seulement les nouvelles lignes.
- Il reprend où il s'était arrêté après un redémarrage.
- Il gère la **rotation** du journal : un fichier renommé (`queries.log.0`), vidé ou remplacé.
- Il gère aussi une nouvelle copie complète du même journal, sans lire deux fois les mêmes lignes.

Une ligne illisible (coupée, abîmée) n'arrête jamais DexGuardDz : elle est **comptée**, et le nombre est
affiché sur l'Accueil.

### Lancer DexGuardDz

```
python -m src.live.server /srv/dexguarddz/copie/queries.log --label dns-campus --kind bind --tz Africa/Algiers
streamlit run dashboard/app.py
```

Pour dnsmasq ou Unbound, remplacez `--kind bind` par `--kind dnsmasq` ou `--kind unbound`.

Dans le tableau de bord, choisissez **Accueil ▸ Regarder ▸ « Serveur DNS central »**. Vous y voyez
l'état de chaque poste et, en cas d'attaque, **quel poste** est touché, avec son adresse.

---

## 4. L'autorisation est obligatoire

Avant d'activer le journal des requêtes, il faut :

- **Une autorisation écrite** du responsable du réseau (direction, responsable informatique). DexGuardDz ne
  doit être utilisé que sur un réseau **que vous administrez**.
- **Informer les utilisateurs**, par exemple dans la charte informatique : les requêtes DNS du réseau
  sont surveillées pour la sécurité.
- **Vérifier le droit applicable** avec votre juriste ou votre délégué à la protection des données. Les
  noms demandés, liés à l'adresse d'un poste, peuvent révéler des informations sur une personne. Ce
  sont donc des **données personnelles**. En Algérie, la loi n° 18-07 du 10 juin 2018 encadre le
  traitement de ces données.

---

## 5. Vie privée et durée de conservation

DexGuardDz garde le moins de données possible.

| Ce qui est gardé | Où | Combien de temps |
|---|---|---|
| Heure, nom demandé, type de requête, pour chaque poste | `data/live/serveur/<nom>/postes/poste-NNN/` | Au plus environ 100 Mo par poste. Les plus anciens fichiers sont effacés automatiquement. |
| Adresse du poste ⇄ `poste-NNN` | `data/live/serveur/<nom>/clients.json` | Tant que le dossier existe |
| Décisions du détecteur | `decisions.json` de chaque poste | Les 72 dernières heures |
| La copie du journal du serveur | Choisie par vous | **À vous de la limiter**, par exemple 7 jours |

- **Rien n'est envoyé** hors de la machine DexGuardDz. Le dossier `data/live` n'est jamais versionné dans git.
- **Ne gardez pas** les copies du journal plus longtemps que nécessaire, et effacez-les régulièrement.
- **Pour tout effacer**, supprimez le dossier `data/live/serveur/<nom>/` et la copie du journal.
- **Limitez l'accès** à la machine DexGuardDz et au tableau de bord aux personnes chargées de la sécurité.

---

## 6. Les limites : ce que DexGuardDz ne voit pas

- **DNS chiffré (DoH, DoT) ou autre résolveur.** Un poste peut contourner le serveur central de trois
  façons :
  - il envoie ses requêtes en DNS chiffré, DoH (DNS sur HTTPS) ou DoT (DNS sur TLS), directement à un
    service extérieur ;
  - il utilise un autre résolveur, par exemple une adresse DNS écrite en dur ;
  - il utilise un VPN.

  Ses requêtes **ne passent alors pas par le serveur central**, et DexGuardDz ne les voit pas. Il faut bloquer
  ces contournements par d'autres moyens : pare-feu, politique des navigateurs.
- **Postes derrière un NAT ou un relais DNS.** Tous les postes derrière un même routeur NAT, ou derrière
  un second serveur DNS qui relaie vers le serveur central, **apparaissent comme un seul poste** :
  l'adresse du routeur ou du relais. DexGuardDz ne peut pas dire lequel de ces postes est touché.
- **Les adresses qui changent.** Si un poste change d'adresse (DHCP, adresses IPv6 temporaires), il
  apparaît comme un **nouveau poste** et recommence son apprentissage. Si deux postes utilisent la même
  adresse l'un après l'autre, leurs requêtes sont mélangées.
- **DexGuardDz ne bloque jamais.** Il prévient. Une personne vérifie le poste et décide quoi faire.
- **Le retard de la copie.** DexGuardDz voit une requête au plus tôt quand la copie du journal arrive.
- **Une rotation trop rapide.** Si le journal tourne et que l'ancien fichier n'est plus là, les
  dernières lignes de cet ancien fichier sont perdues. DexGuardDz le compte (`lost_rotation` dans
  `status.json`).
- **L'apprentissage.** Pendant les 24 premières heures de chaque poste, seul Rapide décide.
- **Il fait des erreurs.** Sur l'enregistrement « Démonstration » du tableau de bord, DexGuardDz a trouvé 5 vols ajoutés sur 6, et
  il a aussi donné l'alerte sur 5 postes où rien n'avait été ajouté (de fausses alertes). Une alerte se
  vérifie toujours.
- **Le laboratoire Docker du serveur central n'a pas encore été lancé.** Ses fichiers sont écrits
  (`lab/README_server.md`), mais il n'a donné aucun résultat.
- **La performance n'est pas mesurée** sur un très gros serveur. Chaque poste est rescoré quand il
  envoie de nouvelles requêtes.

---

## 7. Pour vérifier que tout fonctionne

`data/live/serveur/<nom>/status.json` donne, pour le journal lu :

- les lignes lues ;
- les requêtes gardées ;
- les autres lignes du serveur (réponses, messages de démarrage) ;
- les lignes **illisibles** ;
- les rotations ;
- la liste des postes.

L'Accueil affiche les mêmes nombres en une phrase.
