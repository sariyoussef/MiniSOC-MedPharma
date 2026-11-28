@echo off
rem ============================================================
rem  Demo Mini-SOC MedPharma - lancement automatique (Windows)
rem  1) verification de l'installation
rem  2) campagne des 7 scenarios en temps reel
rem  3) tableau de bord SOC (http://localhost:8080)
rem ============================================================
chcp 65001 >nul
cd /d "%~dp0lab"

echo ============================================================
echo   Mini-SOC MedPharma - demonstration (projet PFE - ISET Nabeul)
echo ============================================================
echo.

echo [1/3] Verification de l'installation...
python check_install.py
if errorlevel 1 (
    echo.
    echo ERREUR : installation incomplete - voir ci-dessus.
    pause
    exit /b 1
)
echo.

echo [2/3] Execution des scenarios S1 a S7 (temps reel, ~3 min)...
echo.
python run_scenarios.py --realtime
echo.

echo [3/3] Demarrage du tableau de bord...
echo Le tableau de bord va s'ouvrir dans votre navigateur.
echo Laissez cette fenetre ouverte ; Ctrl+C pour arreter.
start "" http://localhost:8080
python dashboard.py
pause
