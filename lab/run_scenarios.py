#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
 Mini-SOC MedPharma — exécution des scénarios de validation (S1 à S7)
 Projet PFE — ISET Nabeul.

 Utilisation :
     python3 run_scenarios.py                 # exécution accélérée (~15 s)
     python3 run_scenarios.py --realtime      # déroulé en temps réel (démo)
     python3 run_scenarios.py --scale 0.05    # vitesse personnalisée

 Scénarios (cf. cahier des charges, section 10.2) :
   B0  trafic bénin de référence (mesure des faux positifs)
   S1  balayage de ports (Nmap) depuis le WAN simulé
   S2  force brute SSH (Hydra) contre Metasploitable 2
   S3  échecs d'authentification Windows (événements 4625)
   S4  exploitation de la porte dérobée vsftpd 2.3.4 (Metasploitable 2)
   S5  injection SQL contre DVWA (corrélation réseau + journaux web)
   S6  modification d'un fichier système surveillé (FIM)
   S7  accès inter-VLAN non autorisé (LAN -> zone SOC)

 Sorties : lab/logs/ (eve.json, alerts.json, firewall.log,
 active-response.json, notifications/), lab/logs/metrics.json et
 lab/results/scenarios_results.csv.
================================================================================
"""

import argparse
import csv
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from minisoc import MiniSOC, LOGS            # noqa: E402

RESULTS_DIR = Path(__file__).resolve().parent / "results"

# Règles Wazuh dont la réponse active est attendue (cf. ossec.conf)
AR_RULES = {100101, 100201, 100210, 100211, 100212, 100300}


# ---------------------------------------------------------------------------
#  Utilitaires de mesure
# ---------------------------------------------------------------------------

def parse_ts(ts):
    return datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")


def read_jsonl(path, since=None):
    out = []
    if not Path(path).exists():
        return out
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if since is not None and parse_ts(obj["timestamp"]) < since:
            continue
        out.append(obj)
    return out


def read_notifications_since(since):
    tg = LOGS / "notifications" / "telegram.json"
    return read_jsonl(tg, since)


# ---------------------------------------------------------------------------
#  Exécution d'un scénario avec mesure MTTD / MTTR
# ---------------------------------------------------------------------------

def run_scenario(soc, code, title, actions, detect_level=10, expect_ar=True):
    print("\n" + "=" * 78)
    print("[{}] {} — {}".format(soc.clock.now().strftime("%H:%M:%S"), code, title))
    print("=" * 78)
    # état initial propre (équivalent d'un retour à un instantané VirtualBox)
    soc.reset_state()
    t0 = soc.clock.now()

    extra = actions(soc) or {}

    alerts = read_jsonl(LOGS / "alerts.json", since=t0)
    ar_actions = read_jsonl(LOGS / "active-response.json", since=t0)
    notifs = read_notifications_since(t0)

    # --- détection : première alerte confirmant l'incident --------------------
    detect_alert = None
    for a in alerts:
        if a["rule"]["level"] >= detect_level:
            detect_alert = a
            break
    if detect_alert is None and alerts:
        detect_alert = alerts[0]
    t_detect = parse_ts(detect_alert["timestamp"]) if detect_alert else None
    mttd = (t_detect - t0).total_seconds() if t_detect else None

    # --- réponse : réponse active (ou notification pour S6) --------------------
    t_response, response_desc = None, "aucune (surveillance/notification)"
    if ar_actions:
        t_response = parse_ts(ar_actions[0]["timestamp"])
        response_desc = "réponse active ({})".format(ar_actions[0]["command"])
    elif notifs:
        t_response = parse_ts(notifs[0]["timestamp"])
        response_desc = "notification administrateur"
    elif extra.get("prevention"):
        t_response = t_detect if t_detect else t0
        response_desc = "prévention pare-feu (immédiate, avant la détection)"
    mttr = (t_response - t_detect).total_seconds() if (t_response and t_detect) else None

    result = {
        "code": code, "titre": title,
        "debut": t0.isoformat(),
        "fin_detection": t_detect.isoformat() if t_detect else None,
        "fin_reponse": t_response.isoformat() if t_response else None,
        "mttd": round(mttd, 1) if mttd is not None else None,
        "mttr": round(mttr, 1) if mttr is not None else None,
        "objectif_mttd": "atteint" if (mttd is not None and mttd < 60) else "non atteint",
        "objectif_mttr": ("atteint" if (mttr is not None and mttr < 120)
                          else ("sans objet" if mttr is None else "non atteint")),
        "nb_alertes": len(alerts),
        "alertes": ["{} (niveau {})".format(a["rule"]["id"], a["rule"]["level"])
                    for a in alerts],
        "reponse": response_desc,
        "nb_actions_ar": len(ar_actions),
        "nb_notifications": len(notifs) + sum(
            1 for f in (LOGS / "notifications").glob("alerte_*.eml")
            if datetime.fromtimestamp(f.stat().st_mtime) >= t0),
        "blocage_verifie": extra.get("blocage_verifie", "non applicable"),
    }
    print("  -> alertes générées : {} | actions AR : {} | notifications : {}".format(
        len(alerts), len(ar_actions), result["nb_notifications"]))
    if mttd is not None:
        print("  -> MTTD : {:.1f} s (objectif < 60 s : {})".format(
            mttd, result["objectif_mttd"]))
    if mttr is not None:
        print("  -> MTTR : {:.1f} s (objectif < 120 s : {}) — {}".format(
            mttr, result["objectif_mttr"], response_desc))
    return result


# ---------------------------------------------------------------------------
#  Définition des scénarios
# ---------------------------------------------------------------------------

def scenario_benin(soc):
    """B0 : trafic bénin de référence (faux positifs attendus : 0)."""
    pc, files, erp, web, ad = "192.168.10.15", "192.168.30.20", "192.168.30.30", \
        "192.168.20.10", "192.168.30.10"
    print("  Trafic normal : navigation, fichiers, ERP, DNS, NAT, agents...")
    soc.send_packet(pc, files, "tcp", 49152, 445, payload="SMB2 NEGOTIATE", flags="ACK")
    soc.send_packet(pc, erp, "tcp", 49153, 8080,
                    payload="GET /erp/commande/liste HTTP/1.1", flags="ACK")
    soc.send_packet(pc, web, "tcp", 49154, 80,
                    payload="GET /index.html HTTP/1.1", flags="ACK")
    soc.send_packet(pc, "10.0.0.9", "tcp", 49155, 443, payload="TLS ClientHello", flags="ACK")
    soc.send_packet(pc, ad, "udp", 49156, 53, payload="QUERY www.pharmacie.tn A", flags="UDP")
    soc.send_packet(pc, "192.168.99.10", "tcp", 49157, 1514, payload="agent keepalive", flags="ACK")
    # administration légitime : SSH accepté depuis la zone SOC
    soc.send_packet("192.168.99.30", "192.168.30.20", "tcp", 51022, 22,
                    payload="SSH-2.0-OpenSSH_8.9 user admin pass S3cure!2026", flags="SYN")
    return {}


def scenario_s1(soc):
    """S1 : balayage de ports depuis le WAN simulé (Nmap)."""
    kali, cible = "10.0.0.50", "192.168.20.10"
    print("  Nmap : balayage SYN de 100 ports sur {} depuis {}".format(cible, kali))
    for i, port in enumerate(range(1, 101)):
        soc.send_packet(kali, cible, "tcp", 40000 + i, port, payload="", flags="SYN")
        soc.clock.sleep(soc.clock.latency(0.05, 0.15))
    return {}


def scenario_s2(soc):
    """S2 : attaque par force brute SSH (Hydra) contre Metasploitable 2."""
    kali, cible = "10.0.0.50", "192.168.20.30"
    print("  Hydra : 12 tentatives SSH sur {}:22 depuis {}".format(cible, kali))
    utilisateurs = ["admin", "root", "msfadmin", "test", "user", "postgres"]
    mots = ["123456", "password", "admin", "azerty", "letmein", "msfadmin"]
    for i in range(12):
        payload = "SSH-2.0-OpenSSH_7.4 user {} pass {}".format(
            utilisateurs[i % len(utilisateurs)], mots[i % len(mots)])
        soc.send_packet(kali, cible, "tcp", 44000 + i, 22, payload=payload, flags="SYN")
        soc.clock.sleep(soc.clock.latency(0.3, 0.8))
    # vérification de la réponse active : les tentatives suivantes sont bloquées
    blocked = 0
    for i in range(3):
        r = soc.send_packet(kali, cible, "tcp", 44100 + i, 22,
                            payload="SSH-2.0-OpenSSH_7.4 user root pass hack", flags="SYN")
        blocked += 0 if r["allowed"] else 1
    print("  Vérification : {}/3 tentatives post-blocage rejetées par pfSense".format(blocked))
    return {"blocage_verifie": "oui (3/3 rejetées)" if blocked == 3 else "partiel"}


def scenario_s3(soc):
    """S3 : échecs d'authentification Windows répétés (événements 4625)."""
    poste_compromis = "192.168.10.77"
    print("  Poste compromis {} : 6 échecs d'ouverture de session sur le domaine".format(
        poste_compromis))
    ad = soc.host_by_name("SRV-AD01")
    for i in range(6):
        line = ("{} SRV-AD01 WinEvt: 4625 Echec d'ouverture de session "
                "Compte=jdupont Source={} Poste=WIN-PC-77").format(
                    soc.clock.now().strftime("%b %d %H:%M:%S"), poste_compromis)
        soc.host_event(ad, line)
        soc.clock.sleep(soc.clock.latency(0.5, 1.2))
    r = soc.send_packet(poste_compromis, "192.168.30.10", "tcp", 49200, 445,
                        payload="SMB2 SESSION SETUP", flags="SYN")
    print("  Vérification : accès SMB post-blocage {}".format(
        "rejeté par pfSense" if not r["allowed"] else "AUTORISÉ (échec)"))
    return {"blocage_verifie": "oui" if not r["allowed"] else "non"}


def scenario_s4(soc):
    """S4 : exploitation de la porte dérobée vsftpd 2.3.4 (Metasploitable 2)."""
    kali, cible = "10.0.0.50", "192.168.20.30"
    print("  Exploit vsftpd 2.3.4 : USER avec déclencheur ':)' vers {}:21".format(cible))
    soc.send_packet(kali, cible, "tcp", 45000, 21,
                    payload="USER admin:)", flags="SYN")
    r = soc.send_packet(kali, cible, "tcp", 45001, 21,
                        payload="USER root:)", flags="SYN")
    print("  Vérification : 2e commande FTP post-blocage {}".format(
        "rejetée par pfSense" if not r["allowed"] else "AUTORISÉE (échec)"))
    return {"blocage_verifie": "oui" if not r["allowed"] else "non"}


def scenario_s5(soc):
    """S5 : injection SQL contre DVWA (corrélation réseau + journaux web)."""
    kali, cible = "10.0.0.50", "192.168.20.20"
    print("  sqlmap : injection SQL UNION SELECT sur {}/vulnerabilities/sqli/".format(cible))
    uri = "/vulnerabilities/sqli/?id=1' UNION SELECT user,password FROM users--"
    soc.send_packet(kali, cible, "tcp", 46000, 80,
                    payload="GET {} HTTP/1.1".format(uri), flags="SYN")
    r = soc.send_packet(kali, cible, "tcp", 46001, 80,
                        payload="GET /vulnerabilities/sqli/?id=2' UNION SELECT 1,2-- HTTP/1.1",
                        flags="SYN")
    print("  Vérification : 2e requête post-blocage {}".format(
        "rejetée par pfSense" if not r["allowed"] else "AUTORISÉE (échec)"))
    return {"blocage_verifie": "oui" if not r["allowed"] else "non"}


def scenario_s6(soc):
    """S6 : modification d'un fichier système surveillé (FIM)."""
    print("  Modification contrôlée de /etc/passwd sur WEB-SRV (supervision FIM)")
    web = soc.host_by_name("WEB-SRV")
    line = "{} WEB-SRV syscheck: File modified: /etc/passwd (uid=0, size=942)".format(
        soc.clock.now().strftime("%b %d %H:%M:%S"))
    soc.host_event(web, line)
    return {}


def scenario_s7(soc):
    """S7 : tentative d'accès inter-VLAN non autorisée (LAN -> zone SOC)."""
    pc, wazuh = "192.168.10.15", "192.168.99.10"
    print("  Tentative WIN-PC-01 -> WAZUH-MGR:443 (zone SOC interdite au LAN)")
    r = soc.send_packet(pc, wazuh, "tcp", 49300, 443, payload="TLS ClientHello", flags="SYN")
    print("  pfSense : {}".format("PAQUET BLOQUÉ" if not r["allowed"] else "autorisé"))
    # relais syslog pfSense -> Wazuh (remote syslog configuré sur pfSense)
    last = (LOGS / "firewall.log").read_text(encoding="utf-8").splitlines()[-1]
    soc.forward_syslog(last)
    return {"prevention": True, "blocage_verifie": "oui (prévention pfSense)"}


# ---------------------------------------------------------------------------
#  Programme principal
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Scénarios de validation Mini-SOC")
    ap.add_argument("--realtime", action="store_true",
                    help="déroulé en temps réel (démonstration)")
    ap.add_argument("--scale", type=float, default=0.02,
                    help="échelle de temps simulé (défaut 0.02 = accéléré)")
    ap.add_argument("--seed", type=int, default=42, help="graine aléatoire")
    args = ap.parse_args()
    scale = 1.0 if args.realtime else args.scale

    # réinitialisation des journaux
    if LOGS.exists():
        shutil.rmtree(LOGS)
    LOGS.mkdir(parents=True, exist_ok=True)
    (LOGS / "notifications").mkdir(exist_ok=True)
    RESULTS_DIR.mkdir(exist_ok=True)

    soc = MiniSOC(scale=scale, seed=args.seed)

    # B0 : trafic bénin (faux positifs)
    fp0 = len(read_jsonl(LOGS / "alerts.json"))
    res_benin = run_scenario(soc, "B0", "Trafic bénin de référence",
                             scenario_benin, detect_level=3)
    fp = res_benin["nb_alertes"]

    results = [
        res_benin,
        run_scenario(soc, "S1", "Balayage de ports depuis le WAN simulé (Nmap)",
                     scenario_s1, detect_level=6),
        run_scenario(soc, "S2", "Force brute SSH contre Metasploitable 2 (Hydra)",
                     scenario_s2),
        run_scenario(soc, "S3", "Échecs d'authentification Windows (4625)",
                     scenario_s3),
        run_scenario(soc, "S4", "Exploitation vsftpd 2.3.4 (Metasploitable 2)",
                     scenario_s4),
        run_scenario(soc, "S5", "Injection SQL contre DVWA (corrélation)",
                     scenario_s5),
        run_scenario(soc, "S6", "Modification d'un fichier surveillé (FIM)",
                     scenario_s6, detect_level=7),
        run_scenario(soc, "S7", "Accès inter-VLAN non autorisé (LAN -> SOC)",
                     scenario_s7, detect_level=5),
    ]

    # --- métriques globales ----------------------------------------------------
    mttds = [r["mttd"] for r in results[1:] if r["mttd"] is not None]
    mttrs = [r["mttr"] for r in results[1:] if r["mttr"] is not None]
    metrics = {
        "horodatage": soc.clock.iso(),
        "duree_simulation_s": round((soc.clock.now() - soc.clock.t0).total_seconds(), 1),
        "echelle": scale,
        "stats": soc.stats,
        "faux_positifs": fp,
        "nb_scenarios": len(results) - 1,
        "mttd_moyen_s": round(sum(mttds) / len(mttds), 1) if mttds else None,
        "mttd_max_s": max(mttds) if mttds else None,
        "mttr_moyen_s": round(sum(mttrs) / len(mttrs), 1) if mttrs else None,
        "mttr_max_s": max(mttrs) if mttrs else None,
        "objectif_mttd_60s": "atteint" if mttds and max(mttds) < 60 else "non atteint",
        "objectif_mttr_120s": "atteint" if mttrs and max(mttrs) < 120 else "non atteint",
        "resultats": results,
    }
    (LOGS / "metrics.json").write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")

    # --- tableau récapitulatif CSV ----------------------------------------------
    with (RESULTS_DIR / "scenarios_results.csv").open("w", newline="",
                                                      encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Scénario", "Intitulé", "MTTD (s)", "MTTR (s)",
                    "Objectif MTTD<60", "Objectif MTTR<120", "Alertes",
                    "Actions AR", "Notifications", "Réponse", "Blocage vérifié"])
        for r in results:
            w.writerow([r["code"], r["titre"], r["mttd"], r["mttr"],
                        r["objectif_mttd"], r["objectif_mttr"], r["nb_alertes"],
                        r["nb_actions_ar"], r["nb_notifications"],
                        r["reponse"], r["blocage_verifie"]])

    # --- affichage ---------------------------------------------------------------
    print("\n" + "=" * 78)
    print("SYNTHÈSE DE LA VALIDATION — Mini-SOC MedPharma")
    print("=" * 78)
    print("  {:<4} {:<45} {:>9} {:>9}".format("Code", "Scénario", "MTTD", "MTTR"))
    for r in results:
        print("  {:<4} {:<45} {:>9} {:>9}".format(
            r["code"], (r["titre"][:44] + "…") if len(r["titre"]) > 44 else r["titre"],
            r["mttd"] if r["mttd"] is not None else "—",
            r["mttr"] if r["mttr"] is not None else "—"))
    print("-" * 78)
    print("  MTTD moyen : {} s | MTTR moyen : {} s | Faux positifs : {}".format(
        metrics["mttd_moyen_s"], metrics["mttr_moyen_s"], fp))
    print("  Objectif détection < 60 s : {} | Objectif réponse < 120 s : {}".format(
        metrics["objectif_mttd_60s"], metrics["objectif_mttr_120s"]))
    print("  Paquets : {} | bloqués : {} | alertes IDS : {} | alertes SIEM : {}".format(
        soc.stats["packets"], soc.stats["blocked"], soc.stats["ids_alerts"],
        soc.stats["siem_alerts"]))
    print("\nRésultats détaillés : logs/metrics.json et results/scenarios_results.csv")
    print("Tableau de bord      : python3 dashboard.py  (puis http://localhost:8080)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
