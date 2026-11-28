#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
 Mini-SOC MedPharma — Moteur du banc d'essai (projet PFE, ISET Nabeul)
 Conception et mise en place d'une infrastructure réseau sécurisée avec un
 système de détection et de réponse automatisée aux incidents (Mini-SOC).

 Ce module implémente, en Python 3 standard (aucune dépendance externe), les
 briques logicielles du laboratoire :

   * Firewall   : pare-feu pfSense CE (routage inter-VLAN, filtrage, NAT,
                  table de blocage dynamique) — règles chargées depuis
                  configs/pfsense/medpharma-firewall.conf
   * Suricata   : sonde IDS/IPS réseau — signatures chargées depuis
                  configs/suricata/medpharma.rules (syntaxe Suricata),
                  alertes au format EVE JSON
   * Wazuh      : SIEM (manager + agents) — décodeurs et règles chargés depuis
                  configs/wazuh/ (format XML Wazuh), corrélation, réponse
                  active et notifications (ossec.conf)
   * ActiveResp: réponse active (firewall-drop / host-block)
   * Notifier   : notifications e-mail (SMTP) et Telegram

 Le banc d'essai reproduit fidèlement la chaîne de détection décrite dans le
 cahier des charges : trafic -> pare-feu -> sonde -> SIEM -> réponse active ->
 notification. Les latences de chaque étage sont modélisées (buffers agents,
 rétention EVE, exécution des commandes) afin de mesurer MTTD et MTTR de
 manière reproductible.

 Exécution : voir run_scenarios.py et dashboard.py.
================================================================================
"""

import ipaddress
import json
import os
import random
import re
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent          # .../MiniSOC-MedPharma/lab
BASE = ROOT.parent                              # .../MiniSOC-MedPharma
CONF = BASE / "configs"
LOGS = ROOT / "logs"

# ---------------------------------------------------------------------------
#  Horloge virtuelle (temps simulé, échelle configurable)
# ---------------------------------------------------------------------------

class Clock:
    """Horloge virtuelle du laboratoire.

    scale = 1.0  : temps réel (démonstration en direct)
    scale < 1.0  : temps accéléré (exécution rapide des scénarios)
    Le temps virtuel n'avance que par les attentes modélisées (latences) :
    les mesures MTTD/MTTR sont ainsi strictement reproductibles pour une
    graine donnée, quelle que soit la charge de la machine hôte.
    """

    def __init__(self, scale=1.0, start=None, seed=42):
        self.scale = max(scale, 0.001)
        self.rng = random.Random(seed)
        if start is None:
            start = datetime.now().replace(microsecond=0)
        self.t0 = start
        self._elapsed = 0.0

    def now(self):
        """Date/heure virtuelle courante."""
        return self.t0 + timedelta(seconds=self._elapsed)

    def iso(self):
        return self.now().strftime("%Y-%m-%dT%H:%M:%S.000+0100")

    def syslog_prefix(self):
        return self.now().strftime("%b %d %H:%M:%S")

    def sleep(self, seconds):
        """Avance le temps virtuel du délai indiqué (et attend en réel)."""
        if seconds > 0:
            self._elapsed += seconds
            time.sleep(seconds * self.scale)

    def latency(self, lo, hi):
        """Latence modélisée (secondes simulées) tirée aléatoirement."""
        return self.rng.uniform(lo, hi)


# ---------------------------------------------------------------------------
#  Réseau : zones / VLAN / hôtes
# ---------------------------------------------------------------------------

ZONES = {
    "WAN":      {"vlan": None, "net": "10.0.0.0/24",      "desc": "WAN simulé (Internet)"},
    "USERS":    {"vlan": 10,   "net": "192.168.10.0/24",  "desc": "LAN utilisateurs"},
    "DMZ":      {"vlan": 20,   "net": "192.168.20.0/24",  "desc": "DMZ (serveur web, cibles de test)"},
    "SERVERS":  {"vlan": 30,   "net": "192.168.30.0/24",  "desc": "Serveurs internes (AD, fichiers, ERP)"},
    "SOC":      {"vlan": 99,   "net": "192.168.99.0/24",  "desc": "Administration / SOC"},
}

class Net:
    def __init__(self):
        self._nets = {name: ipaddress.ip_network(z["net"]) for name, z in ZONES.items()}

    def zone_of(self, ip):
        for name, net in self._nets.items():
            if ipaddress.ip_address(ip) in net:
                return name
        return "INTERNET"

    def in_net(self, ip, net_or_alias):
        """Appartenance à un CIDR ou alias (utilisé par le pare-feu/IDS)."""
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(net_or_alias)
        except ValueError:
            return False


class Host:
    """Machine virtuelle simulée du laboratoire."""

    def __init__(self, name, ip, os_type, role, open_ports, agent=True,
                 accounts=None, fim_files=None):
        self.name = name
        self.ip = ip
        self.os_type = os_type        # "linux" | "windows" | "freebsd"
        self.role = role
        self.open_ports = open_ports  # {port: service}
        self.agent = agent            # agent Wazuh installé ?
        self.accounts = accounts or {}
        self.fim_files = fim_files or []
        self.blocked_ips = set()      # blocage local (réponse active côté hôte)

    def service(self, port):
        return self.open_ports.get(port)


# ---------------------------------------------------------------------------
#  pfSense — filtrage, NAT, table de blocage dynamique
# ---------------------------------------------------------------------------

class Firewall:
    """Pare-feu pfSense CE simulé : politiques par interface, NAT sortant,
    journalisation filterlog et table de blocage dynamique (pfBlockerNG-like)
    alimentée par la réponse active Wazuh."""

    def __init__(self, clock, net, conf_path):
        self.clock = clock
        self.net = net
        self.aliases = {}
        self.rules = []
        self.banned = {}          # ip -> (expire_ts, raison)
        self.log_path = LOGS / "firewall.log"
        self._lock = threading.Lock()
        self._parse_conf(conf_path)

    # ---- analyse du fichier de configuration -------------------------------
    def _parse_conf(self, path):
        text = Path(path).read_text(encoding="utf-8")
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            key = parts[0].lower()
            if key == "alias":
                self.aliases[parts[1]] = parts[2]
            elif key == "rule":
                action, src, dst, proto, ports = parts[1:6]
                desc = " ".join(parts[6:-1]).strip('"')
                log_flag = parts[-1].lower()
                self.rules.append({
                    "action": action, "src": src, "dst": dst,
                    "proto": proto, "ports": ports,
                    "desc": desc, "log": log_flag == "log",
                })

    def _expand(self, name):
        if name in ("any", "all"):
            return None            # None = joker
        if name in self.aliases:
            return self.aliases[name]
        if name in ZONES:
            return ZONES[name]["net"]
        return name                # CIDR ou IP littérale

    def _port_match(self, rule_ports, dport):
        if rule_ports in ("any", "-"):
            return True
        for p in rule_ports.split(","):
            if p.isdigit() and int(p) == dport:
                return True
        return False

    # ---- API runtime --------------------------------------------------------
    def add_ban(self, ip, ttl, reason="reponse active Wazuh"):
        expire = self.clock.now() + timedelta(seconds=ttl)
        with self._lock:
            self.banned[ip] = (expire, reason)

    def is_banned(self, ip):
        with self._lock:
            if ip not in self.banned:
                return False
            expire, _ = self.banned[ip]
            if self.clock.now() > expire:
                del self.banned[ip]
                return False
            return True

    def filter_packet(self, pkt):
        """Renvoie (autorise, info_règle) ; refus implicite par défaut."""
        src, dst = pkt["src"], pkt["dst"]
        # 1) table de blocage dynamique (réponse active) — prioritaire
        if self.is_banned(src):
            self._filterlog(pkt, "deny", "TABLE_BLOCAGE (reponse active)")
            return False, "TABLE_BLOCAGE"
        # 2) règles statiques, première correspondance gagnante
        for rule in self.rules:
            src_net, dst_net = self._expand(rule["src"]), self._expand(rule["dst"])
            if src_net and not self.net.in_net(src, src_net):
                continue
            if dst_net and not self.net.in_net(dst, dst_net):
                continue
            if rule["proto"] not in ("any", pkt["proto"]):
                continue
            if not self._port_match(rule["ports"], pkt["dport"]):
                continue
            allowed = rule["action"] == "allow"
            if rule["log"]:
                self._filterlog(pkt, rule["action"], rule["desc"])
            return allowed, rule["desc"]
        # 3) refus implicite (default deny)
        self._filterlog(pkt, "deny", "REGLE_IMPLICITE (refus par defaut)")
        return False, "REGLE_IMPLICITE"

    def _filterlog(self, pkt, action, rule):
        tag = re.sub(r'[^A-Za-z0-9_]+', "_", rule).strip("_")
        verb = "BLOCK" if action == "deny" else "PASS"
        line = "{} pfSense filterlog[{}]: {} {} {} {}:{} -> {}:{} {}".format(
            self.clock.syslog_prefix(), self.clock.rng.randint(200, 999),
            verb, tag, pkt["proto"].upper(), pkt["src"], pkt["sport"],
            pkt["dst"], pkt["dport"], pkt.get("flags", ""))
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")


# ---------------------------------------------------------------------------
#  Suricata — sonde IDS (signatures, seuils, détection de scan)
# ---------------------------------------------------------------------------

class SuricataSensor:
    """Sonde IDS Suricata simulée : signatures au format Suricata, suivi des
    seuils (threshold track by_src) et détection des balayages de ports."""

    def __init__(self, clock, net, yaml_path, rules_path):
        self.clock = clock
        self.net = net
        self.vars = {"HOME_NET": "192.168.0.0/16", "EXTERNAL_NET": "10.0.0.0/24"}
        self.rules = []
        self.eve_path = LOGS / "eve.json"
        self._parse_yaml(yaml_path)
        self._parse_rules(rules_path)
        # états internes
        self._threshold = {}   # (sid, src) -> [horodatages]
        self._pscan = {}       # src -> {port: datetime}
        self._lock = threading.Lock()
        self.flow_id = 100000

    def _parse_yaml(self, path):
        """Extrait les variables d'adresses de suricata.yaml."""
        text = Path(path).read_text(encoding="utf-8")
        for line in text.splitlines():
            m = re.match(r'\s*([A-Z][A-Z0-9_]*):\s*"([^"]*)"', line)
            if m:
                self.vars[m.group(1)] = m.group(2).strip()

    def _parse_rules(self, path):
        """Analyse un sous-ensemble réaliste de la syntaxe des règles Suricata :
        en-tête (action proto src sport -> dst dport) + options msg/content/
        nocase/threshold/pscan/sid/rev."""
        for raw in Path(path).read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(
                r"alert\s+(tcp|udp|ip)\s+(\S+)\s+(\S+)\s*->\s*(\S+)\s+(\S+)\s*\((.+)\)",
                line)
            if not m:
                continue
            proto, src, sport, dst, dport, opts = m.groups()
            # variables $VAR -> valeur
            def sub_var(v):
                if v.startswith("$"):
                    return self.vars.get(v[1:], v)
                return v
            contents, msg, sid, rev, nocase = [], "", 0, 1, False
            threshold, pscan = None, None
            for om in re.finditer(r'(\w[\w-]*)\s*:\s*("[^"]*"|[^;]+);', opts):
                k, v = om.group(1), om.group(2).strip().strip('"')
                if k == "msg":
                    msg = v
                elif k == "content":
                    contents.append(v)
                elif k == "sid":
                    sid = int(v)
                elif k == "rev":
                    rev = int(v)
                elif k == "threshold":
                    th = {}
                    for item in v.split(","):
                        kv = item.split()
                        if len(kv) >= 2:
                            th[kv[0]] = kv[1]
                    threshold = {"type": th.get("type", "both"),
                                 "track": th.get("track", "by_src"),
                                 "count": int(th.get("count", 5)),
                                 "seconds": int(th.get("seconds", 60))}
                elif k == "pscan":
                    ps = {}
                    for item in v.split(","):
                        kv = item.split()
                        if len(kv) >= 2:
                            ps[kv[0]] = kv[1]
                    pscan = {"count": int(ps.get("count", 25)),
                             "seconds": int(ps.get("seconds", 10))}
            # options sans valeur (indicateurs) : nocase
            if re.search(r'\bnocase\b', opts):
                nocase = True
            self.rules.append({
                "proto": proto, "src": sub_var(src), "sport": sport,
                "dst": sub_var(dst), "dport": dport, "contents": contents,
                "nocase": nocase, "msg": msg, "sid": sid, "rev": rev,
                "threshold": threshold, "pscan": pscan,
            })

    def _addr_match(self, ip, pattern):
        if pattern in ("any", "[*any:*]"):
            return True
        if "/" in pattern:
            return self.net.in_net(ip, pattern)
        return ip == pattern

    def _port_match(self, port, pattern):
        if pattern in ("any", "[*any:*]"):
            return True
        if pattern.startswith("!"):
            return str(port) != pattern[1:]
        return str(port) == pattern

    def observe(self, pkt, payload=""):
        """Observation d'un paquet au moment de son émission sur le câble
        (mode SPAN, sans latence) : met à jour les états internes et renvoie
        la liste des règles déclenchées. Les alertes EVE sont ensuite écrites
        par emit() après la latence de mise en tampon."""
        out = []
        with self._lock:
            now = self.clock.now()
            # --- détection de balayage de ports (état interne de la sonde) ---
            if pkt.get("flags") == "SYN":
                ports = self._pscan.setdefault(pkt["src"], {})
                ports[pkt["dport"]] = now
                for p in list(ports):
                    if (now - ports[p]).total_seconds() > 60:
                        del ports[p]
                recent = [p for p, t in ports.items()
                          if (now - t).total_seconds() <= 10]
                for rule in self.rules:
                    if rule["pscan"] and len(recent) >= rule["pscan"]["count"]:
                        if self._addr_match(pkt["src"], rule["src"]) and \
                           self._addr_match(pkt["dst"], rule["dst"]):
                            out.append((rule, pkt, "ECARTYPE: Balayage de ports"))
                            # remise à zéro du suivi pour éviter le spam d'alertes
                            self._pscan[pkt["src"]] = {}
                            break
            # --- signatures classiques ---
            for rule in self.rules:
                if rule["pscan"]:
                    continue
                if rule["proto"] != "ip" and rule["proto"] != pkt["proto"]:
                    continue
                if not self._addr_match(pkt["src"], rule["src"]):
                    continue
                if not self._addr_match(pkt["dst"], rule["dst"]):
                    continue
                if not self._port_match(pkt["dport"], rule["dport"]):
                    continue
                # contents : tous présents dans la charge utile (ET logique)
                ok = True
                for c in rule["contents"]:
                    if rule["nocase"]:
                        if c.lower() not in payload.lower():
                            ok = False
                            break
                    elif c not in payload:
                        ok = False
                        break
                if not ok:
                    continue
                # seuil (threshold type both, track by_src)
                if rule["threshold"]:
                    key = (rule["sid"], pkt["src"])
                    hits = self._threshold.setdefault(key, [])
                    hits.append(now)
                    self._threshold[key] = [
                        t for t in hits
                        if (now - t).total_seconds() <= rule["threshold"]["seconds"]]
                    if len(self._threshold[key]) < rule["threshold"]["count"]:
                        continue
                    self._threshold[key] = []
                out.append((rule, pkt, "ATTAQUE_CIBLEE"))
        return out

    def emit(self, triggered):
        """Écrit les alertes EVE JSON (après latence de mise en tampon) et les
        renvoie pour transmission au SIEM."""
        eves = [self._make_eve(pkt, rule, category) for rule, pkt, category in triggered]
        if eves:
            with self.eve_path.open("a", encoding="utf-8") as f:
                for eve in eves:
                    f.write(json.dumps(eve, ensure_ascii=False) + "\n")
        return eves

    def _make_eve(self, pkt, rule, category="ATTAQUE_CIBLEE"):
        self.flow_id += 7
        return {
            "timestamp": self.clock.iso(),
            "event_type": "alert",
            "src_ip": pkt["src"], "src_port": pkt["sport"],
            "dest_ip": pkt["dst"], "dest_port": pkt["dport"],
            "proto": pkt["proto"].upper(),
            "alert": {
                "action": "allowed",
                "gid": 1, "signature_id": rule["sid"], "rev": rule["rev"],
                "signature": rule["msg"],
                "category": category,
                "severity": 1 if (rule["threshold"] is None and rule["pscan"] is None) else 2,
            },
            "flow_id": self.flow_id,
            "engine": "MedPharma banc d'essai (Suricata simulé)",
        }


# ---------------------------------------------------------------------------
#  Wazuh — manager SIEM : décodeurs, règles, corrélation, réponse active
# ---------------------------------------------------------------------------

class WazuhManager:
    """Manager Wazuh simulé : décodeurs et règles XML, corrélation par
    fréquence (same_srcip) et par recoupement multi-sources, réponse active
    et notifications, configuration lue dans ossec.conf."""

    def __init__(self, clock, soc):
        self.clock = clock
        self.soc = soc                 # référence vers MiniSOC (AR, notifier)
        self.decoders = []
        self.rules = []
        self.ar_blocks = []            # réponse active : {command, rules_id, timeout, level}
        self.alert_level = 3           # seuil minimal d'alerte
        self.email_level = 7
        self.telegram_level = 7
        self.alerts_path = LOGS / "alerts.json"
        self._alert_history = []       # (ts, sid, srcip)
        self._freq_counters = {}       # (base_sid, srcip) -> [dates]
        self._lock = threading.Lock()
        self._load_configs()

    # ---- chargement des fichiers de configuration ---------------------------
    def _load_configs(self):
        wz = CONF / "wazuh"
        self._load_decoders(wz / "decoders" / "medpharma_decoders.xml")
        self._load_rules(wz / "medpharma_rules.xml")
        self._load_ossec(wz / "ossec.conf")

    def _load_decoders(self, path):
        tree = ET.parse(path)
        for d in tree.getroot().findall("decoder"):
            dec = {"name": d.get("name")}
            for child in d:
                if child.tag in ("program_name", "parent", "regex", "order", "prematch"):
                    dec[child.tag] = (child.text or "").strip()
            self.decoders.append(dec)

    def _load_rules(self, path):
        tree = ET.parse(path)
        for group in tree.getroot().findall("group"):
            gname = group.get("name", "")
            for r in group.findall("rule"):
                rule = {"id": int(r.get("id")), "level": int(r.get("level", 0)),
                        "groups": gname, "freq": None, "timeframe": 60,
                        "if_matched_sid": [], "same_srcip": False,
                        "conditions": {}, "description": ""}
                if r.get("frequency"):
                    rule["freq"] = int(r.get("frequency"))
                for child in r:
                    tag = child.tag
                    txt = (child.text or "").strip()
                    if tag == "description":
                        rule["description"] = txt
                    elif tag == "match":
                        rule["conditions"]["match"] = txt
                    elif tag == "regex":
                        rule["conditions"]["regex"] = txt
                    elif tag == "decoded_as":
                        rule["conditions"]["decoded_as"] = txt
                    elif tag == "location":
                        rule["conditions"]["location"] = txt
                    elif tag == "field":
                        rule["conditions"]["field"] = (child.get("name"), txt)
                    elif tag == "if_matched_sid":
                        rule["if_matched_sid"] = [int(x) for x in txt.split(",")]
                    elif tag == "same_srcip":
                        rule["same_srcip"] = True
                    elif tag == "timeframe":
                        rule["timeframe"] = int(txt)
                self.rules.append(rule)

    def _load_ossec(self, path):
        tree = ET.parse(path)
        root = tree.getroot()
        for ar in root.iter("active-response"):
            cmd = ar.findtext("command", default="firewall-drop")
            loc = ar.findtext("location", default="all")
            rules_id = [int(x) for x in
                        (ar.findtext("rules_id", default="") or "").split(",") if x]
            timeout = int(ar.findtext("timeout", default="600"))
            self.ar_blocks.append({"command": cmd, "location": loc,
                                   "rules_id": rules_id, "timeout": timeout})
        for ea in root.iter("alerts"):
            self.email_level = int(ea.findtext("email_alert_level",
                                               default=str(self.email_level)))
        for tg in root.iter("integration"):
            self.telegram_level = int(tg.findtext("level", default="7"))

    # ---- décodage -------------------------------------------------------------
    def decode(self, event):
        """Chaîne de décodeurs : renvoie (decoder_name, champs extraits)."""
        if event.get("format") == "json":        # événements EVE Suricata
            j = event["data"]
            return "suricata-eve", {
                "sid": str(j["alert"]["signature_id"]),
                "signature": j["alert"]["signature"],
                "srcip": j["src_ip"],
                "dstip": j["dest_ip"],
            }
        log = event["data"]
        # 1) décodeur par nom de programme : "Nov 25 .. host sshd[..]: ..."
        m = re.match(r"^\w{3}\s+\d+\s[\d:]+\s(\S+)\s([\w\-.]+)(\[\d+\])?:\s(.*)$", log)
        if m:
            host, prog, message = m.group(1), m.group(2), m.group(4)
            for d in self.decoders:
                if d.get("program_name") == prog:
                    # décodeur enfant éventuel (parent + regex)
                    for child in self.decoders:
                        if child.get("parent") == d["name"] and child.get("regex") \
                                and re.search(child["regex"], message):
                            fields = self._apply_regex(child, message)
                            fields.setdefault("hostname", host)
                            return child["name"], fields
                    fields = self._apply_regex(d, message)
                    fields.setdefault("hostname", host)
                    return d["name"], fields
        # 2) décodeurs sans program_name (formats propres)
        for d in self.decoders:
            if "program_name" in d:
                continue
            if "prematch" in d and d["prematch"] and d["prematch"] in log:
                return d["name"], self._apply_regex(d, log)
            if "regex" in d and re.search(d["regex"], log):
                return d["name"], self._apply_regex(d, log)
        return None, {}

    @staticmethod
    def _apply_regex(decoder, text):
        fields = {}
        if "regex" in decoder and "order" in decoder:
            m = re.search(decoder["regex"], text)
            if m:
                for key, val in zip(decoder["order"].split(","), m.groups()):
                    fields[key.strip()] = val
        return fields

    # ---- correspondance des règles -------------------------------------------
    def _rule_matches(self, rule, event, decoder, fields):
        cond = rule["conditions"]
        if "decoded_as" in cond and cond["decoded_as"] != decoder:
            return False
        if "location" in cond and not re.search(cond["location"], event.get("location", "")):
            return False
        if "match" in cond and not re.search(cond["match"], event["data"], re.I):
            return False
        if "regex" in cond and not re.search(cond["regex"], event["data"]):
            return False
        if "field" in cond:
            name, pattern = cond["field"]
            if name not in fields or not re.fullmatch(pattern, fields[name]):
                return False
        return True

    # ---- point d'entrée principal ---------------------------------------------
    def process_event(self, event):
        """Traite un événement brut (journal d'hôte / syslog pfSense / EVE).
        Latence de remontée agent modélisée par l'appelant."""
        decoder, fields = self.decode(event)
        if decoder is None:
            return []
        fired = []
        now = self.clock.now()
        with self._lock:
            for rule in self.rules:
                if not rule["if_matched_sid"]:
                    if self._rule_matches(rule, event, decoder, fields):
                        fired.append((rule, dict(fields)))
                        self._alert_history.append((now, rule["id"], fields.get("srcip")))
                else:
                    # règle de corrélation : fréquence / recoupement
                    fired_here = self._check_correlation(rule, fields, now)
                    if fired_here:
                        fired.append((rule, dict(fields)))
        alerts = []
        for rule, fields in fired:
            alert = self._make_alert(rule, event, decoder, fields)
            if rule["level"] >= self.alert_level:
                self._write_alert(alert)
            alerts.append(alert)
            self._dispatch(alert)
        return alerts

    def _check_correlation(self, rule, fields, now):
        srcip = fields.get("srcip")
        sids = rule["if_matched_sid"]
        timeframe = rule["timeframe"]
        recent = [(t, sid, ip) for (t, sid, ip) in self._alert_history
                  if sid in sids and (now - t).total_seconds() <= timeframe
                  and (not rule["same_srcip"] or ip == srcip or ip is None)]
        if rule["freq"]:
            # fréquence : même règle de base déclenchée N fois (même IP source)
            counts = {}
            for t, sid, ip in recent:
                counts[(sid, ip)] = counts.get((sid, ip), 0) + 1
            for (sid, ip), n in counts.items():
                if n >= rule["freq"] and (not rule["same_srcip"] or ip == srcip):
                    # remise à zéro du compteur après déclenchement
                    self._alert_history = [
                        h for h in self._alert_history if h[1] != sid or h[2] != ip]
                    return True
            return False
        # recoupement multi-sources : chaque SID présent au moins une fois
        present = {sid for (_, sid, _) in recent}
        if all(sid in present for sid in sids):
            # évite les déclenchements répétés : purge des entrées concernées
            self._alert_history = [
                h for h in self._alert_history if h[1] not in sids]
            return True
        return False

    def _make_alert(self, rule, event, decoder, fields):
        data = event["data"]
        full_log = data[:400] if isinstance(data, str) else \
            json.dumps(data, ensure_ascii=False)[:400]
        return {
            "timestamp": self.clock.iso(),
            "rule": {
                "id": rule["id"], "level": rule["level"],
                "description": rule["description"],
                "frequency": rule["freq"], "groups": rule["groups"],
                "firedtimes": 1, "mail": rule["level"] >= self.email_level,
            },
            "agent": {"id": event.get("agent_id", "000"),
                      "name": event.get("agent_name", "pfSense")},
            "decoder": {"name": decoder},
            "location": event.get("location", ""),
            "full_log": full_log,
            "srcip": fields.get("srcip"), "user": fields.get("user"),
            "fields": {k: v for k, v in fields.items() if k not in ("srcip", "user")},
        }

    def _write_alert(self, alert):
        with self._lock:
            with self.alerts_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(alert, ensure_ascii=False) + "\n")

    # ---- réponse active + notifications ---------------------------------------
    def _dispatch(self, alert):
        for block in self.ar_blocks:
            ids = block["rules_id"]
            if (alert["rule"]["id"] in ids) or \
               (not ids and alert["rule"]["level"] >= 10):
                self.clock.sleep(self.clock.latency(1.2, 2.6))
                self.soc.active_response.execute(block["command"], alert,
                                                 block["timeout"])
        lvl = alert["rule"]["level"]
        if lvl >= self.email_level:
            self.clock.sleep(self.clock.latency(1.0, 2.2))
            self.soc.notifier.email(alert)
            self.soc.increment("notifications")
        if lvl >= self.telegram_level:
            self.soc.notifier.telegram(alert)
            self.soc.increment("notifications")
        if lvl >= self.alert_level:
            self.soc.increment("siem_alerts")


# ---------------------------------------------------------------------------
#  Réponse active et notifications
# ---------------------------------------------------------------------------

class ActiveResponse:
    def __init__(self, clock, soc):
        self.clock = clock
        self.soc = soc
        self.log_path = LOGS / "active-response.json"

    def execute(self, command, alert, timeout):
        srcip = alert.get("srcip") or "0.0.0.0"
        entry = {
            "timestamp": self.clock.iso(), "command": command,
            "srcip": srcip, "rule": alert["rule"]["id"],
            "description": alert["rule"]["description"], "timeout": timeout,
        }
        if command == "firewall-drop":
            self.soc.firewall.add_ban(srcip, timeout, "Reponse active Wazuh")
            entry["action"] = ("Ajout de {} a la table de blocage pfSense "
                               "(expiration apres {} s)".format(srcip, timeout))
        elif command == "host-block":
            agent = self.soc.host_by_name(alert["agent"]["name"])
            if agent:
                agent.blocked_ips.add(srcip)
                entry["action"] = ("Blocage de {} au niveau de l'hote {} "
                                   "(pare-feu Windows)".format(srcip, agent.name))
        entry["status"] = "succes"
        self.soc.increment("ar_actions")
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")


class Notifier:
    """Notifications : courriels SMTP (boîte d'envoi) et Telegram.
    En production : renseigner SMTP_/TELEGRAM_* (cf. configs/wazuh/ossec.conf).
    Sans configuration, les messages sont archivés dans logs/notifications/."""

    def __init__(self, clock, outdir=LOGS / "notifications"):
        self.clock = clock
        self.outdir = outdir
        self.outdir.mkdir(parents=True, exist_ok=True)

    def _subject(self, alert):
        return ("[Mini-SOC MedPharma] Alerte niveau {} — {}").format(
            alert["rule"]["level"], alert["rule"]["description"])

    def _body(self, alert):
        return ("Alerte Wazuh\nNiveau : {level}\nRegle : {rid}\n"
                "Description : {desc}\nSource : {src}\nAgent : {agent}\n"
                "Horodatage : {ts}\n\n--\nMini-SOC MedPharma (projet PFE)"
                ).format(level=alert["rule"]["level"], rid=alert["rule"]["id"],
                         desc=alert["rule"]["description"],
                         src=alert.get("srcip"), agent=alert["agent"]["name"],
                         ts=alert["timestamp"])

    def email(self, alert):
        name = "alerte_{}_{}.eml".format(alert["rule"]["id"],
                                         self.clock.now().strftime("%H%M%S"))
        content = ("From: minisoc@medpharma.local\n"
                   "To: admin@medpharma.local\n"
                   "Subject: {}\nDate: {}\n\n{}").format(
                       self._subject(alert), self.clock.iso(), self._body(alert))
        (self.outdir / name).write_text(content, encoding="utf-8")

    def telegram(self, alert):
        token = os.environ.get("TELEGRAM_BOT_TOKEN")
        chat = os.environ.get("TELEGRAM_CHAT_ID")
        text = "*{}*\n{}".format(self._subject(alert), self._body(alert))
        if token and chat:
            import urllib.request
            import urllib.parse
            url = "https://api.telegram.org/bot{}/sendMessage".format(token)
            data = urllib.parse.urlencode({"chat_id": chat, "text": text,
                                           "parse_mode": "Markdown"}).encode()
            try:
                urllib.request.urlopen(urllib.request.Request(url, data), timeout=10)
                return
            except Exception:
                pass  # repli sur l'archivage local
        entry = {"timestamp": self.clock.iso(),
                 "chat_id": chat or "@medpharma_soc (non configure)",
                 "text": text}
        with (self.outdir / "telegram.json").open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------------------
#  Orchestrateur du laboratoire
# ---------------------------------------------------------------------------

class MiniSOC:
    def __init__(self, scale=1.0, seed=42, start=None):
        self.clock = Clock(scale=scale, start=start, seed=seed)
        self.net = Net()
        LOGS.mkdir(parents=True, exist_ok=True)
        self.firewall = Firewall(self.clock, self.net,
                                 CONF / "pfsense" / "medpharma-firewall.conf")
        self.suricata = SuricataSensor(self.clock, self.net,
                                       CONF / "suricata" / "suricata.yaml",
                                       CONF / "suricata" / "medpharma.rules")
        self.notifier = Notifier(self.clock)
        self.active_response = ActiveResponse(self.clock, self)
        self.wazuh = WazuhManager(self.clock, self)
        self.hosts = {}
        self.stats = {"packets": 0, "blocked": 0, "ids_alerts": 0,
                      "siem_alerts": 0, "ar_actions": 0, "notifications": 0,
                      "benign_alerts": 0}
        self._define_hosts()
        print("[{}] Laboratoire Mini-SOC MedPharma initialise (echelle de temps x{})"
              .format(self.clock.now().strftime("%H:%M:%S"), scale))

    # ---- inventaire des machines virtuelles ----------------------------------
    def _define_hosts(self):
        add = lambda h: self.hosts.update({h.name: h})
        add(Host("kali",          "10.0.0.50",     "linux",   "Machine d'attaque (Kali)", {}, agent=False))
        add(Host("pfSense",       "10.0.0.1",      "freebsd", "Pare-feu pfSense CE",      {80: "https-gui", 22: "ssh"}, agent=False))
        add(Host("WIN-PC-01",     "192.168.10.15", "windows", "Poste utilisateur",        {3389: "rdp"},
                 accounts={"jdupont": "P@ssw0rd!2026"}, fim_files=["C:\\Windows\\System32\\config\\SAM"]))
        add(Host("WEB-SRV",       "192.168.20.10", "linux",   "Serveur web vitrine (Ubuntu)", {80: "http"},
                 accounts={"www": "wwwdata"}, fim_files=["/etc/passwd", "/var/www/html/index.html"]))
        add(Host("DVWA",          "192.168.20.20", "linux",   "DVWA (cible web de test)",  {80: "http"},
                 accounts={"admin": "password"}, fim_files=["/var/www/html/config.php"]))
        add(Host("META2",         "192.168.20.30", "linux",   "Metasploitable 2 (cible)",  {21: "ftp", 22: "ssh", 23: "telnet", 445: "smb"},
                 accounts={"msfadmin": "msfadmin", "user": "user"},
                 fim_files=["/etc/passwd"]))
        add(Host("SRV-AD01",      "192.168.30.10", "windows", "AD DS / DNS (Windows Server 2019)", {53: "dns", 88: "kerberos", 389: "ldap", 445: "smb"},
                 accounts={"administrateur": "Adm!n2026"}))
        add(Host("SRV-FILES",     "192.168.30.20", "linux",   "Serveur de fichiers (Samba)", {445: "smb", 22: "ssh"},
                 accounts={"admin": "S3cure!2026"}, fim_files=["/etc/samba/smb.conf"]))
        add(Host("SRV-ERP",       "192.168.30.30", "linux",   "ERP (gestion commerciale)",  {8080: "http-tomcat"}, agent=False))
        add(Host("WAZUH-MGR",     "192.168.99.10", "linux",   "Wazuh manager (SIEM)",      {1514: "agent-tls", 1515: "agent-enr", 443: "dashboard"}))
        add(Host("ANSIBLE-CTL",   "192.168.99.30", "linux",   "Contrôleur Ansible",        {22: "ssh"}))
        add(Host("SURICATA-PROBE","192.168.99.20", "linux",   "Sonde Suricata (SPAN)",     {}, agent=False))

    def host_by_name(self, name):
        return self.hosts.get(name)

    def host_by_ip(self, ip):
        for h in self.hosts.values():
            if h.ip == ip:
                return h
        return None

    def reset_state(self):
        """Réinitialisation contrôlée de l'état dynamique du laboratoire entre
        deux scénarios (équivalent du retour à un instantané VirtualBox) :
        table de blocage, états de la sonde, compteurs de corrélation."""
        self.firewall.banned.clear()
        self.suricata._threshold.clear()
        self.suricata._pscan.clear()
        self.wazuh._alert_history.clear()
        for h in self.hosts.values():
            h.blocked_ips.clear()

    # ---- trafic réseau ---------------------------------------------------------
    def send_packet(self, src, dst, proto, sport, dport, payload="", flags="ACK"):
        """Injecte un paquet dans le laboratoire. Ordre réaliste : la sonde
        Suricata observe le paquet en mode SPAN (instantané), pfSense applique
        la politique, le paquet est livré au service de destination (vitesse
        du câble), puis les alertes EVE parviennent au SIEM après la latence
        de mise en tampon."""
        pkt = {"src": src, "dst": dst, "proto": proto, "sport": sport,
               "dport": dport, "flags": flags}
        self.stats["packets"] += 1
        # 1) observation IDS (SPAN, instantanée)
        triggered = self.suricata.observe(pkt, payload)
        # 2) filtrage pfSense
        allowed, rule = self.firewall.filter_packet(pkt)
        if not allowed:
            self.stats["blocked"] += 1
            self._forward_ids(triggered)
            return {"allowed": False, "rule": rule, "ids_alerts": triggered}
        # 3) livraison au service de destination (avant remontée des alertes)
        self._deliver(pkt, payload)
        # 4) tampon EVE + transmission au SIEM
        self._forward_ids(triggered)
        return {"allowed": True, "rule": rule, "ids_alerts": triggered}

    def _forward_ids(self, triggered):
        if triggered:
            self.clock.sleep(self.clock.latency(0.5, 2.0))
            for eve in self.suricata.emit(triggered):
                self.stats["ids_alerts"] += 1
                self.forward_eve(eve)

    def _deliver(self, pkt, payload):
        host = self.host_by_ip(pkt["dst"])
        if not host:
            return
        service = host.service(pkt["dport"])
        if service is None:
            return
        if service == "ssh":
            m = re.search(r"SSH-.*user (\S+) pass (\S+)", payload)
            if m:
                user, pwd = m.group(1), m.group(2)
                ok = host.accounts.get(user) == pwd
                line = "{} {} sshd[{}]: {} password for {} from {} port {} ssh2".format(
                    self.clock.syslog_prefix(), host.name,
                    self.clock.rng.randint(2000, 9000),
                    "Accepted" if ok else "Failed", user, pkt["src"], pkt["sport"])
                self.host_log(host, line)
        elif service == "ftp":
            m = re.search(r"USER (.+)", payload)
            if m:
                line = "{} {} vsftpd[{}]: USER {} (client {})".format(
                    self.clock.syslog_prefix(), host.name,
                    self.clock.rng.randint(2000, 9000), m.group(1), pkt["src"])
                self.host_log(host, line)
        elif service in ("http", "http-tomcat"):
            m = re.search(r"GET (.+?) HTTP", payload)
            uri = m.group(1) if m else "/"
            line = '{} {} apache: {} - - "GET {}" 200 512'.format(
                self.clock.syslog_prefix(), host.name, pkt["src"], uri)
            self.host_log(host, line)
        elif service == "rdp":
            pass

    # ---- journaux d'hôtes (agents Wazuh) ----------------------------------------
    def host_log(self, host, line):
        """Un hôte supervisé émet une ligne de journal ; l'agent la transmet
        au manager (latence de remontée 2 à 5 s)."""
        event = {"data": line, "location": host.name,
                 "agent_id": self._agent_id(host), "agent_name": host.name}
        if host.agent:
            self.clock.sleep(self.clock.latency(2.0, 5.0))
        self.wazuh.process_event(event)

    def host_event(self, host, line, latency=(2.0, 5.0)):
        event = {"data": line, "location": host.name,
                 "agent_id": self._agent_id(host), "agent_name": host.name}
        self.clock.sleep(self.clock.latency(*latency))
        return self.wazuh.process_event(event)

    def _agent_id(self, host):
        ids = {"WIN-PC-01": "001", "WEB-SRV": "002", "META2": "003",
               "SRV-AD01": "004", "SRV-FILES": "005", "WAZUH-MGR": "000",
               "pfSense": "000"}
        return ids.get(host.name, "009")

    # ---- intégrations pfSense / Suricata -> Wazuh --------------------------------
    def forward_eve(self, eve):
        """Le forwarder EVE transmet l'alerte Suricata au manager Wazuh."""
        event = {"format": "json", "data": eve,
                 "location": "suricata-eve", "agent_id": "000",
                 "agent_name": "SURICATA-PROBE"}
        self.clock.sleep(self.clock.latency(1.0, 3.0))
        self.wazuh.process_event(event)

    def forward_syslog(self, line, location="pfSense"):
        event = {"data": line, "location": location, "agent_id": "000",
                 "agent_name": "pfSense"}
        self.clock.sleep(self.clock.latency(1.5, 3.5))
        self.wazuh.process_event(event)

    def increment(self, key):
        self.stats[key] = self.stats.get(key, 0) + 1
