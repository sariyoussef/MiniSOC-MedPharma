#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
 Mini-SOC MedPharma — tableauau de bord web (BF10)
 Projet PFE — ISET Nabeul.

 Utilisation :
     python3 dashboard.py                # http://localhost:8080
     python3 dashboard.py --port 9090

 Affiche en temps quasi réel (rafraîchissement 2 s) : indicateurs (KPI),
 dernières alertes Wazuh, alertes Suricata, réponses actives, adresses
 bloquées, notifications et résultats des scénarios, à partir des journaux
 produits par run_scenarios.py dans lab/logs/.
 Aucune dépendance externe : bibliothèque standard uniquement.
================================================================================
"""

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys_path_hack = Path(__file__).resolve().parent
LOGS = sys_path_hack / "logs"

try:
    import sys
    sys.path.insert(0, str(sys_path_hack))
    from minisoc import ZONES
except Exception:            # repli si minisoc indisponible
    ZONES = {}

# ---------------------------------------------------------------------------
#  Construction de l'état (lecture des journaux)
# ---------------------------------------------------------------------------

def read_jsonl(path, limit=None):
    out = []
    if not path.exists():
        return out
    lines = path.read_text(encoding="utf-8").splitlines()
    for line in (lines if limit is None else lines[-limit:]):
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return out


def build_state():
    alerts = read_jsonl(LOGS / "alerts.json")
    eves = read_jsonl(LOGS / "eve.json")
    ars = read_jsonl(LOGS / "active-response.json")
    teleg = read_jsonl(LOGS / "notifications" / "telegram.json")
    emails = list((LOGS / "notifications").glob("alerte_*.eml"))
    metrics = {}
    mp = LOGS / "metrics.json"
    if mp.exists():
        try:
            metrics = json.loads(mp.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass

    dist = {}
    for a in alerts:
        lvl = str(a["rule"]["level"])
        dist[lvl] = dist.get(lvl, 0) + 1
    sigs = {}
    for e in eves:
        s = e["alert"]["signature"]
        sigs[s] = sigs.get(s, 0) + 1

    bans = []
    for ar in ars:
        if ar["command"] == "firewall-drop":
            bans.append({"ip": ar["srcip"], "horodatage": ar["timestamp"],
                         "expire_apres_s": ar["timeout"], "regle": ar["rule"]})

    hosts = [
        {"nom": "kali", "ip": "10.0.0.50", "zone": "WAN", "role": "Machine d'attaque (Kali)", "agent": False},
        {"nom": "pfSense", "ip": "10.0.0.1", "zone": "WAN", "role": "Pare-feu pfSense CE", "agent": False},
        {"nom": "WIN-PC-01", "ip": "192.168.10.15", "zone": "USERS", "role": "Poste utilisateur", "agent": True},
        {"nom": "WEB-SRV", "ip": "192.168.20.10", "zone": "DMZ", "role": "Serveur web vitrine", "agent": True},
        {"nom": "DVWA", "ip": "192.168.20.20", "zone": "DMZ", "role": "DVWA (cible de test)", "agent": True},
        {"nom": "META2", "ip": "192.168.20.30", "zone": "DMZ", "role": "Metasploitable 2", "agent": True},
        {"nom": "SRV-AD01", "ip": "192.168.30.10", "zone": "SERVERS", "role": "AD DS / DNS", "agent": True},
        {"nom": "SRV-FILES", "ip": "192.168.30.20", "zone": "SERVERS", "role": "Serveur de fichiers", "agent": True},
        {"nom": "SRV-ERP", "ip": "192.168.30.30", "zone": "SERVERS", "role": "ERP", "agent": False},
        {"nom": "WAZUH-MGR", "ip": "192.168.99.10", "zone": "SOC", "role": "Wazuh manager (SIEM)", "agent": True},
        {"nom": "ANSIBLE-CTL", "ip": "192.168.99.30", "zone": "SOC", "role": "Contrôleur Ansible", "agent": True},
        {"nom": "SURICATA-PROBE", "ip": "192.168.99.20", "zone": "SOC", "role": "Sonde Suricata (SPAN)", "agent": False},
    ]

    return {
        "horodatage": alerts[-1]["timestamp"] if alerts else None,
        "kpi": {
            "alertes_siem": len(alerts),
            "alertes_ids": len(eves),
            "reponses_actives": len(ars),
            "notifications": len(teleg) + len(emails),
            "adresses_bloquees": len(bans),
            "faux_positifs": metrics.get("faux_positifs"),
            "mttd_moyen": metrics.get("mttd_moyen_s"),
            "mttr_moyen": metrics.get("mttr_moyen_s"),
            "objectif_mttd": metrics.get("objectif_mttd_60s"),
            "objectif_mttr": metrics.get("objectif_mttr_120s"),
            "paquets": metrics.get("stats", {}).get("packets"),
            "bloques": metrics.get("stats", {}).get("blocked"),
        },
        "zones": {name: {"vlan": z["vlan"], "reseau": z["net"], "desc": z["desc"]}
                  for name, z in ZONES.items()},
        "hotes": hosts,
        "alertes": [
            {"horodatage": a["timestamp"], "niveau": a["rule"]["level"],
             "regle": a["rule"]["id"], "description": a["rule"]["description"],
             "source": a.get("srcip"), "agent": a["agent"]["name"],
             "journal": (a.get("full_log") or "")[:120]}
            for a in reversed(alerts[-40:])
        ],
        "repartition_niveaux": dist,
        "signatures_ids": dict(sorted(sigs.items(), key=lambda kv: -kv[1])[:8]),
        "reponses_actives": [
            {"horodatage": r["timestamp"], "commande": r["command"],
             "ip": r["srcip"], "action": r.get("action", ""), "regle": r["rule"]}
            for r in reversed(ars[-15:])
        ],
        "blocages": bans[-10:],
        "notifications": [
            {"horodatage": t["timestamp"], "canal": "Telegram",
             "texte": (t.get("text") or "")[:160]} for t in teleg[-6:]
        ],
        "scenarios": metrics.get("resultats", []),
    }


# ---------------------------------------------------------------------------
#  Page HTML (embarquée, responsive, sans dépendance externe)
# ---------------------------------------------------------------------------

PAGE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mini-SOC MedPharma — Supervision</title>
<style>
:root{
  --bg:#0f172a; --panel:#1e293b; --panel2:#162032; --line:#334155;
  --txt:#f1f5f9; --muted:#94a3b8; --accent:#4da8da; --ok:#10b981;
  --warn:#f59e0b; --crit:#ef4444; --mono:Consolas,Menlo,monospace;
}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--txt);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  line-height:1.55;padding:16px}
header{display:flex;flex-wrap:wrap;gap:8px;align-items:baseline;
  border-bottom:1px solid var(--line);padding-bottom:10px;margin-bottom:16px}
header h1{font-size:clamp(1.1rem,3.5vw,1.6rem)}
header .dot{width:10px;height:10px;border-radius:50%;background:var(--ok);
  display:inline-block;margin-right:6px;animation:pulse 2s infinite}
header .meta{color:var(--muted);font-size:.8rem;margin-left:auto}
@keyframes pulse{50%{opacity:.4}}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
  gap:10px;margin-bottom:16px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:10px;
  padding:12px}
.kpi .v{font-size:1.6rem;font-weight:700;font-variant-numeric:tabular-nums}
.kpi .l{color:var(--muted);font-size:.75rem;text-transform:uppercase;
  letter-spacing:.5px}
.kpi.c .v{color:var(--crit)} .kpi.a .v{color:var(--accent)}
.kpi.w .v{color:var(--warn)} .kpi.g .v{color:var(--ok)}
.grid{display:grid;grid-template-columns:2fr 1fr;gap:12px}
.grid>div{min-width:0}
@media(max-width:900px){.grid{grid-template-columns:1fr}}
.panel{background:var(--panel);border:1px solid var(--line);
  border-radius:10px;padding:12px;margin-bottom:12px;overflow:auto;min-width:0}
.panel h2{font-size:.9rem;text-transform:uppercase;letter-spacing:.5px;
  color:var(--accent);margin-bottom:8px}
table{width:100%;border-collapse:collapse;font-size:.8rem}
th{color:var(--muted);text-align:left;font-weight:600;
  border-bottom:1px solid var(--line);padding:4px 6px;white-space:nowrap}
td{padding:4px 6px;border-bottom:1px solid #263247;vertical-align:top}
td.mono{font-family:var(--mono);font-size:.72rem;color:var(--muted)}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;
  font-size:.7rem;font-weight:700}
.lvl{background:#3f1d1d;color:#fca5a5} .lvl10,.lvl12{background:#4c1d1d;color:#fecaca}
.lvl8{background:#422006;color:#fdba74} .lvl7{background:#3b2f06;color:#fde047}
.lvl6{background:#0c3b2e;color:#6ee7b7} .lvl5{background:#0e2a3a;color:#7dd3fc}
.tag{background:#0e2a3a;color:#93c5fd;border-radius:4px;padding:1px 6px;
  font-size:.7rem;font-family:var(--mono)}
.zone{margin-bottom:8px}
.zone .zt{display:flex;gap:8px;align-items:baseline;margin-bottom:4px}
.zone .zt b{font-size:.85rem}
.zone .zt span{color:var(--muted);font-size:.72rem;font-family:var(--mono)}
.host{display:flex;justify-content:space-between;gap:8px;padding:3px 8px;
  background:var(--panel2);border-radius:6px;margin-bottom:3px;font-size:.78rem}
.host .ip{font-family:var(--mono);color:var(--muted);font-size:.7rem}
.host .ag{color:var(--ok);font-size:.65rem}
.small{font-size:.72rem;color:var(--muted)}
.empty{color:var(--muted);font-size:.8rem;padding:14px;text-align:center}
footer{color:var(--muted);font-size:.72rem;text-align:center;margin-top:14px}
</style>
</head>
<body>
<header>
  <h1><span class="dot"></span>Mini-SOC MedPharma — Supervision de sécurité</h1>
  <span class="meta">Dernier événement : <span id="ts">—</span></span>
</header>

<section class="kpis" id="kpis"></section>

<div class="grid">
  <div>
    <div class="panel">
      <h2>Dernières alertes Wazuh (SIEM)</h2>
      <div id="alerts" class="empty">Chargement…</div>
    </div>
    <div class="panel">
      <h2>Résultats des scénarios de validation (MTTD / MTTR)</h2>
      <div id="scen"></div>
    </div>
  </div>
  <div>
    <div class="panel">
      <h2>Top signatures Suricata (IDS)</h2>
      <div id="sigs"></div>
    </div>
    <div class="panel">
      <h2>Réponses actives &amp; adresses bloquées</h2>
      <div id="ar"></div>
    </div>
    <div class="panel">
      <h2>Zones &amp; hôtes supervisés</h2>
      <div id="zones"></div>
    </div>
    <div class="panel">
      <h2>Notifications</h2>
      <div id="notif"></div>
    </div>
  </div>
</div>
<footer>Projet de fin d'études — Youssef Sari — ISET Nabeul · MedPharma Distribution (entreprise fictive)
 · pfSense + Suricata + Wazuh + Ansible (banc d'essai Python)</footer>

<script>
async function refresh(){
  try{
    const s = await (await fetch('/api/state')).json();
    document.getElementById('ts').textContent = s.horodatage || '—';
    // KPI
    const k = s.kpi;
    const kpiDefs = [
      ['Alertes SIEM', k.alertes_siem, 'a'], ['Alertes IDS', k.alertes_ids, 'a'],
      ['Réponses actives', k.reponses_actives, 'c'],
      ['Adresses bloquées', k.adresses_bloquees, 'c'],
      ['Notifications', k.notifications, 'g'],
      ['Faux positifs', (k.faux_positifs===null||k.faux_positifs===undefined)?'—':k.faux_positifs, 'g'],
      ['MTTD moyen (s)', k.mttd_moyen??'—', k.objectif_mttd==='atteint'?'g':'w'],
      ['MTTR moyen (s)', k.mttr_moyen??'—', k.objectif_mttr==='atteint'?'g':'w'],
      ['Paquets simulés', k.paquets??'—', ''],
      ['Bloqués pfSense', k.bloques??'—', 'a'],
    ];
    document.getElementById('kpis').innerHTML = kpiDefs.map(d =>
      `<div class="kpi ${d[2]}"><div class="v">${d[1]}</div><div class="l">${d[0]}</div></div>`).join('');
    // alertes
    if(s.alertes.length){
      document.getElementById('alerts').innerHTML =
      '<table><tr><th>Horodatage</th><th>Niv.</th><th>Règle</th><th>Description</th><th>Source</th><th>Agent</th></tr>' +
      s.alertes.map(a =>
        `<tr><td class="mono">${a.horodatage.replace('T',' ').slice(0,19)}</td>`+
        `<td><span class="badge lvl${a.niveau}">${a.niveau}</span></td>`+
        `<td><span class="tag">${a.regle}</span></td><td>${a.description}</td>`+
        `<td class="mono">${a.source||'—'}</td><td class="mono">${a.agent}</td></tr>`).join('') +
      '</table>';
    } else {
      document.getElementById('alerts').innerHTML =
      '<div class="empty">Aucune donnée — lancez d\\'abord : python3 run_scenarios.py</div>';
    }
    // signatures
    const sigEntries = Object.entries(s.signatures_ids||{});
    document.getElementById('sigs').innerHTML = sigEntries.length ?
      '<table><tr><th>Signature</th><th>Alertes</th></tr>' +
      sigEntries.map(x=>`<tr><td>${x[0]}</td><td class="mono">${x[1]}</td></tr>`).join('') + '</table>'
      : '<div class="empty">—</div>';
    // réponses actives
    const ar = s.reponses_actives||[];
    let html = ar.length ? '<table><tr><th>Heure</th><th>Commande</th><th>IP bloquée</th><th>Règle</th></tr>' +
      ar.map(r=>`<tr><td class="mono">${r.horodatage.slice(11,19)}</td><td><span class="tag">${r.commande}</span></td>`+
      `<td class="mono">${r.ip}</td><td class="mono">${r.regle}</td></tr>`).join('') + '</table>'
      : '<div class="empty">Aucune réponse active</div>';
    if((s.blocages||[]).length){
      html += '<p class="small" style="margin-top:8px">Table de blocage pfSense (expiration automatique) : ' +
        s.blocages.map(b=>`<span class="tag">${b.ip} (${b.expire_apres_s}s)</span>`).join(' ') + '</p>';
    }
    document.getElementById('ar').innerHTML = html;
    // zones
    document.getElementById('zones').innerHTML = Object.entries(s.zones).map(([name,z])=>{
      const hosts = (s.hotes||[]).filter(h=>h.zone===name);
      return `<div class="zone"><div class="zt"><b>${z.desc}</b>`+
        `<span>${z.vlan!==null?('VLAN '+z.vlan):'—'} · ${z.reseau}</span></div>`+
        hosts.map(h=>`<div class="host"><span>${h.nom} ${h.agent?'<span class="ag">● agent</span>':''}</span>`+
          `<span class="ip">${h.ip}</span></div>`).join('') + '</div>';
    }).join('');
    // scénarios
    const sc = s.scenarios||[];
    document.getElementById('scen').innerHTML = sc.length ?
      '<table><tr><th>Code</th><th>Scénario</th><th>MTTD (s)</th><th>MTTR (s)</th><th>Réponse</th></tr>' +
      sc.map(r=>`<tr><td><span class="tag">${r.code}</span></td><td>${r.titre}</td>`+
      `<td class="mono">${r.mttd??'—'}</td><td class="mono">${r.mttr??'—'}</td>`+
      `<td>${r.reponse}</td></tr>`).join('') + '</table>'
      : '<div class="empty">—</div>';
    // notifications
    const nt = s.notifications||[];
    document.getElementById('notif').innerHTML = nt.length ?
      nt.map(n=>`<p class="small"><span class="mono">${n.horodatage.slice(11,19)}</span> · ${n.texte.slice(0,120)}…</p>`).join('')
      : '<div class="empty">Aucune notification</div>';
  }catch(e){
    document.getElementById('ts').textContent = 'erreur de connexion';
  }
}
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/index"):
            self._send(200, "text/html; charset=utf-8",
                       PAGE.encode("utf-8"))
        elif self.path == "/api/state":
            try:
                state = build_state()
                self._send(200, "application/json; charset=utf-8",
                           json.dumps(state, ensure_ascii=False).encode("utf-8"))
            except Exception as exc:
                self._send(500, "application/json; charset=utf-8",
                           json.dumps({"erreur": str(exc)}).encode("utf-8"))
        else:
            self._send(404, "text/plain; charset=utf-8", b"404")


def main():
    ap = argparse.ArgumentParser(description="Tableau de bord Mini-SOC")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    if not (LOGS / "metrics.json").exists():
        print("Aucun résultat trouvé : lancez d'abord  python3 run_scenarios.py")
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print("Tableau de bord Mini-SOC : http://{}:{}/  (Ctrl+C pour arrêter)".format(
        args.host, args.port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du tableau de bord.")


if __name__ == "__main__":
    main()
