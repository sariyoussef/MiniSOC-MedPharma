#!/usr/bin/env bash
# ============================================================
#  Demo Mini-SOC MedPharma - lancement automatique (Linux/macOS)
#  1) verification de l'installation
#  2) campagne des 7 scenarios en temps reel
#  3) tableau de bord SOC (http://localhost:8080)
# ============================================================
set -e
cd "$(dirname "$0")/lab"

echo "============================================================"
echo "  Mini-SOC MedPharma — démonstration (projet PFE — ISET Nabeul)"
echo "============================================================"
echo

echo "[1/3] Vérification de l'installation..."
python3 check_install.py
echo

echo "[2/3] Exécution des scénarios S1 à S7 (temps réel, ~3 min)..."
echo
python3 run_scenarios.py --realtime
echo

echo "[3/3] Démarrage du tableau de bord (Ctrl+C pour arrêter)..."
( sleep 2; xdg-open http://localhost:8080 2>/dev/null || open http://localhost:8080 2>/dev/null || true ) &
python3 dashboard.py
