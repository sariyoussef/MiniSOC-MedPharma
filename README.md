# Mini-SOC MedPharma — Infrastructure réseau sécurisée avec détection et réponse automatisée

**Projet de fin d'études** — Licence Réseaux et Systèmes Informatiques, ISET Nabeul
**Auteur :** Youssef Sari · **Année universitaire :** 2026-2027 · **Organisme :** MedPharma Distribution (entreprise fictive)

---

## Objectif

Concevoir, réaliser et valider une infrastructure réseau sécurisée intégrant un
**Mini-SOC** (cellule de supervision de sécurité pour PME) : segmentation en
VLAN, pare-feu pfSense, IDS Suricata, SIEM Wazuh, réponse active automatisée,
notifications et durcissement Ansible — **exclusivement avec des solutions open
source**.

## Contenu du dépôt

| Répertoire | Contenu |
|---|---|
| `lab/` | **Banc d'essai exécutable** (Python 3, aucune dépendance) : moteur Mini-SOC, scénarios S1–S7, tableau de bord web |
| `gns3/` | **Topologie GNS3 importable** (`.gns3project`) : pfSense, 4 zones VLAN, 12 machines — voir `gns3/README_GNS3.md` |
| `DEMO_SOUTENANCE.md` | Plan de démonstration minuté (GNS3 + banc d'essai + tableau de bord), questions/réponses du jury |
| `configs/pfsense/` | Politique de filtrage inter-VLAN (aliases + règles, refus par défaut) |
| `configs/suricata/` | `suricata.yaml` + signatures locales (`medpharma.rules`) |
| `configs/wazuh/` | Décodeurs, règles de corrélation, `ossec.conf` (réponse active, notifications), script AR `firewall-drop.sh` |
| `ansible/` | Inventaire + playbooks : déploiement des agents, durcissement CIS, FIM |
| `scripts/attacks/` | Scripts d'attaque pour le laboratoire virtuel (Nmap, Hydra, exploits) |
| `docs/` | Guide d'installation, résultats et captures du tableau de bord |
| `lab/results/` | Résultats mesurés des scénarios (CSV) |

## Démarrage rapide (démonstration)

```bash
cd lab
python3 check_install.py      # 1. vérification de l'installation
python3 run_scenarios.py      # 2. exécution des scénarios S1 à S7 (~15 s)
python3 dashboard.py          # 3. tableau de bord : http://localhost:8080
```

Ou en un clic (vérification + scénarios en temps réel + tableau de bord) :
```bash
demo_windows.bat    # Windows
demo_linux.sh       # Linux / macOS
```

Options utiles :

```bash
python3 run_scenarios.py --realtime   # déroulé en temps réel (présentation)
python3 run_scenarios.py --scale 0.1  # vitesse personnalisée
python3 run_scenarios.py --seed 7     # autre tirage aléatoire (latences)
python3 dashboard.py --port 9090      # autre port HTTP
```

## Résultats de la validation (exécution de référence)

| Scénario | Description | MTTD (s) | MTTR (s) | Réponse |
|---|---|---|---|---|
| S1 | Balayage de ports (Nmap) depuis le WAN | 6,5 | — | alerte IDS/SIEM |
| S2 | Force brute SSH (Hydra) | 30,0 | 2,0 | firewall-drop (600 s) |
| S3 | Échecs Windows 4625 | 18,9 | 2,0 | firewall-drop + host-block |
| S4 | Porte dérobée vsftpd 2.3.4 | 2,5 | 3,0 | firewall-drop (600 s) |
| S5 | Injection SQL DVWA (corrélation) | 5,0 | 3,0 | firewall-drop (600 s) |
| S6 | Modification fichier surveillé (FIM) | 2,1 | 2,0 | notification |
| S7 | Accès inter-VLAN interdit (LAN → SOC) | 3,1 | 0,0 | prévention pfSense |

**MTTD moyen : 9,7 s** (objectif < 60 s : atteint) · **MTTR moyen : 2,0 s**
(objectif < 120 s : atteint) · **Faux positifs : 0** (trafic bénin de référence).
Les chiffres exacts sont régénérés à chaque exécution dans `lab/logs/metrics.json`.

## Architecture (laboratoire virtualisé)

```
WAN simulé 10.0.0.0/24 (Kali, pfSense WAN)
        │
   pfSense CE — filtrage · NAT · VPN · routage inter-VLAN · table de blocage
        │
   ┌────┴─────────┬──────────────┬───────────────┐
 VLAN 10         VLAN 20        VLAN 30         VLAN 99
 LAN users       DMZ            Serveurs        Admin / SOC
 192.168.10.0/24 192.168.20.0/24 192.168.30.0/24 192.168.99.0/24
 postes Windows  web, DVWA,     AD/DNS, Samba,  Wazuh, Suricata,
                 Metasploitable  ERP             Ansible

Chaîne de détection : trafic → Suricata (EVE JSON) ┐
                hôtes → agents Wazuh (TLS) ─────────┼→ Wazuh (règles) →
                pfSense → syslog ───────────────────┘   réponse active + e-mail/Telegram
```

## Déploiement sur machines virtuelles (VirtualBox)

Le déploiement complet sur VirtualBox (pfSense, Windows Server 2019 + AD,
Ubuntu Server, Kali, Metasploitable 2) est décrit pas à pas dans
**`docs/GUIDE_INSTALLATION.pdf`** ; les configurations de ce dépôt sont
directement réutilisables (paquet Suricata de pfSense, `ossec.conf`,
règles et décodeurs Wazuh, playbooks Ansible).

## Avertissement

Les outils et scénarios d'attaque de ce dépôt sont destinés **exclusivement**
au laboratoire virtuel isolé du projet (usage pédagogique). Aucune donnée réelle
n'est utilisée ; l'entreprise MedPharma Distribution est fictive. Le projet
respecte la loi organique tunisienne n° 2004-63 relative à la protection des
données personnelles et les recommandations de l'ANSI.
