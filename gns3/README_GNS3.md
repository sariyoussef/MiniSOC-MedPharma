# Topologie GNS3 — MedPharma Mini-SOC

**Projet PFE — Youssef Sari — ISET Nabeul — 2026-2027**

Ce dossier contient la topologie GNS3 du projet, prête à importer. Elle
reproduit fidèlement l'architecture conçue : **pare-feu pfSense au centre,
quatre zones de sécurité (VLAN 10 / 20 / 30 / 99) + WAN simulé**, et les
douze machines du laboratoire à leur place exacte dans le plan d'adressage.

## Contenu du dossier

| Fichier | Rôle |
|---|---|
| `medpharma-mini-soc.gns3project` | **Archive à importer dans GNS3** (projet complet + disque QEMU) |
| `medpharma-mini-soc.gns3` | Projet brut (si vous préférez ouvrir le fichier directement) |
| `pfsense.gns3a` | Appliance officielle pfSense du registre GNS3 (versions 2.4.4 → 2.7.2) |
| `empty100G.qcow2` | Disque virtuel officiel (MD5 `1e6409a4…`, vérifié) |
| `README_GNS3.md` | Ce guide |

## Import en 2 minutes (GNS3 2.2)

1. **GNS3 → File → Import portable project** → choisir
   `medpharma-mini-soc.gns3project` → *Import* (décocher « Spawn GNS3 VM
   to import » si tout est en local).
2. Le projet `MedPharma-MiniSOC` s'ouvre : 5 commutateurs, 12 nœuds de
   services, un nœud `pfSense-CE` (QEMU) **éteint par défaut**.
3. **Pour activer pfSense** (facultatif pour la démonstration) :
   - si l'appliance n'est pas encore installée : `pfsense.gns3a` →
     télécharger l'ISO `pfSense-CE-2.7.2-RELEASE-amd64.iso` (875 Mo,
     MD5 `50c3e723…`) via le lien de l'appliance, puis importer ;
   - sinon : clic droit sur `pfSense-CE` → *Configure* → onglet *Advanced*
     → sélectionner l'ISO en `cdrom` ; puis *Start*.
   - Installation : réglages par défaut, console VNC ; assigner les
     interfaces — `em0 = WAN (10.0.0.1/24)`, `em1 = LAN (192.168.10.1/24)`,
     `em2 = DMZ (192.168.20.1/24)`, `em3 = SRV (192.168.30.1/24)`,
     `em4 = SOC (192.168.99.1/24)` — puis appliquer les règles du fichier
     `configs/pfsense/medpharma-firewall.conf` (annexe B du rapport).

## Que voit-on exactement dans GNS3 ?

La topologie est **volontairement hybride, en deux couches complémentaires** :

- **La couche visible (GNS3)** : l'architecture réseau complète — les
  commutateurs de zones, le pare-feu central pfSense, le plan d'adressage,
  les liaisons et les cadres de zone. pfSense est le seul nœud nécessitant
  une image QEMU ; tous les autres nœuds sont des *cloud nodes* **sans
  aucune ressource** : ils démarrent instantanément et ne consomment ni
  RAM ni CPU. La topologie s'ouvre et démarre donc **sur n'importe quel
  PC**, même modeste.
- **La couche exécutable (banc d'essai `lab/`)** : le comportement des
  machines (pare-feu, sonde Suricata, SIEM Wazuh, réponse active,
  notifications) est porté par le banc d'essai Python fourni dans le même
  dépôt — c'est lui qui rejoue les scénarios S1–S7, mesure MTTD/MTTR et
  alimente le tableau de bord. Les nœuds GNS3 représentent les services
  qu'il simule, aux mêmes adresses IP.

## Pourquoi pas douze machines virtuelles complètes ?

Le dimensionnement prévisionnel du cahier des charges additionne à
**22,5 Go de RAM et 24 vCPU** (pfSense 1 Go + manager Wazuh 4 Go + AD
3 Go + Ubuntu 1,5 Go + poste 3 Go + Kali 3 Go + Metasploitable 1 Go +
sonde/DVWA/ERP/contrôleur ≈ 6 Go). Aucun PC portable de travail — ni le
mien ni la salle de soutenance — ne peut exécuter cet ensemble
simultanément sans instabilité (swap, crash de l'hyperviseur). La
démarche retenue est donc celle d'un **banc d'essai** : l'architecture
est intégralement représentée et démontrable (GNS3 + banc Python), et le
guide `docs/GUIDE_INSTALLATION.pdf` documente le déploiement complet sur
un poste dimensionné, machine par machine.

## Démonstration type (10 minutes)

Voir `DEMO_SOUTENANCE.md` (à la racine du dépôt) : séquence complète,
 minutée, avec les commandes et les éléments de langage.
