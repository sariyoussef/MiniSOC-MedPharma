# Plan de démonstration — Soutenance Mini-SOC MedPharma

**Youssef Sari — ISET Nabeul — 2026-2027**

Séquence préparée pour 10 minutes de démonstration (à ajuster selon le
temps accordé par le jury). **À répéter une fois la veille au soir**, sur
le PC qui servira en salle. Tout fonctionne hors ligne (aucun réseau
requis, sauf si vous activez Telegram).

---

## Avant la soutenance (préparation, 10 min la veille)

1. Sur le PC de démonstration : Python 3.8+ installé, dépôt
   `MiniSOC-MedPharma` décompressé, GNS3 installé (facultatif mais
   recommandé).
2. Importer la topologie : GNS3 → *File → Import portable project* →
   `gns3/medpharma-mini-soc.gns3project`. Vérifier qu'elle s'ouvre.
3. Lancer une fois `python3 run_scenarios.py` dans `lab/` pour vérifier.
4. Fermer toutes les applications inutiles le jour J (navigateur, IDE…).

---

## Séquence de démonstration (10 minutes)

### 1. Architecture GNS3 — 2 min

Ouvrir GNS3 avec le projet `MedPharma-MiniSOC` déjà chargé.

> **Ce que je montre :** l'architecture complète — pfSense au centre, les
> 4 zones VLAN 10/20/30/99, le WAN simulé, les 12 machines du laboratoire
> à leur adresse IP. C'est la transcription exacte du schéma de conception
> (figure 3.1 du rapport) : chaque zone est un réseau séparé, tous les
> flux inter-zones passent par le pare-feu.

**Si le jury demande pourquoi les VM ne tournent pas toutes :**

> « Le dimensionnement complet du laboratoire demande 22,5 Go de RAM et
> 24 vCPU (manager Wazuh 4 Go, AD 3 Go, poste 3 Go, Kali 3 Go, etc.).
> Aucun PC portable ne peut exécuter les douze machines simultanément
> sans crasher. J'ai donc construit un banc d'essai en deux couches :
> la topologie est intégralement représentée dans GNS3 — seuls pfSense
> nécessite une image — et le comportement de sécurité de chaque machine
> (pare-feu, sonde IDS, SIEM, réponse active) est porté par un banc
> d'essai Python qui rejoue les mêmes règles et les mêmes configurations.
> Le guide d'installation fourni documente le déploiement complet, machine
> par machine, pour un poste dimensionné. »

### 2. Banc d'essai — les 7 scénarios en direct — 3 min

Dans un terminal, dans `lab/` :

```bash
python3 run_scenarios.py --realtime
```

> **Ce que je montre / commente en direct :** chaque scénario S1–S7
> s'exécute en temps réel — Nmap sur le serveur web, force brute SSH de
> Hydra, échecs Windows 4625, porte dérobée vsftpd, injection SQL sur
> DVWA, modification de fichier surveillé, accès inter-VLAN interdit.
> À chaque attaque : la détection part des mêmes règles que la
> production (signatures Suricata, règles Wazuh XML), et je lis à voix
> haute le MTTD/MTTR mesuré.

Points à commenter au fil de l'eau :
- S2 : « huit échecs SSH en soixante secondes → alerte niveau 10 →
  l'IP de l'attaquant est bloquée automatiquement au pare-feu — et les
  trois tentatives suivantes sont rejetées, vous voyez "3/3 rejetées". »
- S4/S5 : « l'alerte de niveau 12, c'est la corrélation : la sonde
  réseau ET le journal de l'hôte décrivent la même attaque. »

### 3. Tableau de bord SOC — 3 min

```bash
python3 dashboard.py
```

Ouvrir http://localhost:8080 dans le navigateur.

> **Ce que je montre :** les KPI (31 alertes SIEM, 9 alertes IDS, 8
> réponses actives, 22 notifications, MTTD moyen 9,7 s, MTTR moyen 2,0 s,
> 0 faux positif), la table des alertes par niveau, la table de blocage
> pfSense avec expiration automatique, la vue des zones et des agents.
> C'est l'outil opérationnel de l'administrateur : il sait en un coup
> d'œil ce qui s'est passé et ce qui a été bloqué.

### 4. Preuves techniques (si le jury creuse) — 2 min

Dans un second terminal, dans `lab/` :

```bash
# alertes Wazuh générées (format production)
type logs\alerts.json        # Windows
tail -n 20 logs/alerts.json  # Linux

# réponses actives exécutées (blocages, expiration)
tail -n 8 logs/active-response.json

# les règles chargées par le banc = celles du déploiement réel
cat ../configs/wazuh/medpharma_rules.xml | head -30
cat ../configs/suricata/medpharma.rules
```

> **Ce que je montre :** les artefacts produits sont exactement ceux de
> la production (`eve.json`, `alerts.json`, `active-response.json`) et
> les configurations chargées sont les fichiers du dépôt — les mêmes
> que j'installerais sur pfSense, Suricata et le manager Wazuh.

### 5. Conclusion et questions — temps restant

Rappels chiffrés si le jury demande : **MTTD moyen 9,7 s** (objectif
60 s), **MTTR moyen 2,0 s** (objectif 120 s), **0 faux positif**,
7/7 scénarios validés, 100 % open source.

---

## Questions probables et réponses courtes

- **« Pourquoi un blocage de 600 s et pas définitif ? »** — « Compromis
  délibéré : on neutralise l'attaquant immédiatement tout en évitant de
  bloquer durablement un utilisateur légitime qui ferait des erreurs de
  mot de passe. L'administrateur, notifié, peut décider d'un blocage
  permanent. »
- **« Le banc d'essai, c'est du vrai ou de la simulation ? »** — « Les
  règles, décodeurs et configurations sont réels (fichiers du dépôt,
  syntaxe Suricata/Wazuh). Ce qui est simulé, c'est l'exécution des
  machines — avec des latences modélisées sur les ordres de grandeur
  réels (tampon EVE, remontée agents, exécution de la réponse). Le guide
  documente le déploiement complet sur VM pour confirmer en conditions
  réelles. »
- **« Pourquoi Wazuh plutôt qu'ELK ? »** — « ELK seul fournit
  l'indexation mais aucune logique de sécurité : il faudrait écrire les
  décodeurs, la corrélation, le FIM et la réponse active soi-même. Wazuh
  intègre tout, agents multi-OS compris, pour des ressources modérées —
  c'est le choix cohérent pour un Mini-SOC de PME. »
- **« Et la suite ? »** — « Déploiement complet sur poste dimensionné et
  mesure en conditions réelles, indexation OpenSearch pour l'historique,
  mapping MITRE ATT&CK, haute disponibilité du manager. »

---

## Filet de sécurité

- Si GNS3 pose problème en salle : la topologie est aussi dans le rapport
  (figure 3.1) et dans la diapositive 5 — passer directement au banc.
- Si le temps est compté : sauter l'étape 4 (preuves), garder 1–2–3.
- Les commandes Windows et Linux sont indiquées ; le banc fonctionne
  à l'identique sur les deux systèmes (`python` au lieu de `python3`
  sous Windows).
