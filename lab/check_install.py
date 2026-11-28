#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Vérification de l'installation du banc d'essai Mini-SOC MedPharma.

À exécuter avant la démonstration :
    python3 check_install.py
"""
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent

CHECKS = [
    ("lab/minisoc.py", "moteur Mini-SOC"),
    ("lab/run_scenarios.py", "exécuteur des scénarios"),
    ("lab/dashboard.py", "tableau de bord web"),
    ("configs/pfsense/medpharma-firewall.conf", "règles pfSense"),
    ("configs/suricata/suricata.yaml", "configuration Suricata"),
    ("configs/suricata/medpharma.rules", "signatures Suricata"),
    ("configs/wazuh/medpharma_rules.xml", "règles Wazuh"),
    ("configs/wazuh/decoders/medpharma_decoders.xml", "décodeurs Wazuh"),
    ("configs/wazuh/ossec.conf", "configuration Wazuh (AR/notifications)"),
    ("ansible/inventory.ini", "inventaire Ansible"),
    ("ansible/playbooks/hardening_linux.yml", "playbook durcissement"),
]

def main():
    print("Vérification de l'installation — Mini-SOC MedPharma")
    print("-" * 60)
    ok = True
    for rel, desc in CHECKS:
        path = BASE / rel
        state = "OK " if path.exists() else "MANQUANT"
        if not path.exists():
            ok = False
        print("  [{}] {} ({})".format(state, rel, desc))
    print("-" * 60)
    print("  Python : {}".format(sys.version.split()[0]))
    if sys.version_info < (3, 8):
        print("  [ERREUR] Python 3.8 ou supérieur est requis.")
        ok = False
    else:
        print("  [OK ] version de Python compatible (aucune dépendance externe)")
    if (BASE / "lab" / "logs" / "metrics.json").exists():
        print("  [OK ] résultats présents : run_scenarios.py déjà exécuté")
    else:
        print("  [INFO] aucun résultat : exécutez  python3 run_scenarios.py")
    print("-" * 60)
    print("Installation valide." if ok else "Installation INCOMPLÈTE.")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
