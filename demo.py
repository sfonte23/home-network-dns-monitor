#!/usr/bin/env python3
"""Gera dados FICTICIOS (3 dias, 6 aparelhos inventados) e monta o dashboard, para voce ver o projeto
funcionando sem instalar o AdGuard nem expor nada da sua rede.

    python demo.py            # cria dnslog.db de demonstracao e dashboard.html
    python demo.py --force    # sobrescreve um dnslog.db existente (cuidado: apaga seus dados reais)
"""
import random
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import dnslog

if dnslog.DB_PATH.exists() and "--force" not in sys.argv:
    sys.exit(f"{dnslog.DB_PATH.name} ja existe. Use --force para sobrescrever (apaga os dados atuais).")
if dnslog.DB_PATH.exists():
    dnslog.DB_PATH.unlink()

random.seed(7)
con = dnslog.connect()
now = datetime.now(timezone.utc)

# (nome, tipo, ip, mac [fabricado], mac aleatorio?, fabricante, dominios com peso, horas ativas)
DEVICES = [
    ("Notebook", "pc", "192.168.1.10", "AA-00-00-00-00-01", 1, None,
     {"github.com": 6, "slack.com": 8, "www.google.com": 6, "notion.so": 3, "update.code.visualstudio.com": 1,
      "q8x7k2m9vb3z.top": 1, "ocsp.digicert.com": 2}, range(9, 19)),
    ("Celular", "celular", "192.168.1.11", "AA-00-00-00-00-02", 1, None,
     {"www.instagram.com": 7, "g.whatsapp.net": 6, "www.youtube.com": 4, "i.ytimg.com": 3,
      "connectivitycheck.gstatic.com": 3, "www.mercadolivre.com.br": 2}, list(range(7, 9)) + list(range(18, 24))),
    ("Console", "console", "192.168.1.12", "00-00-00-00-00-03", 0, "Fabricante Exemplo",
     {"store.playstation.com": 4, "event.wbinsights.com": 8, "update.layer.ea.com": 2}, range(19, 24)),
    ("TV Sala", "tv", "192.168.1.13", "00-00-00-00-00-04", 0, "Fabricante Exemplo",
     {"www.netflix.com": 5, "nflxvideo.net": 5, "eu-acr118.alphonso.tv": 6, "prov-lg.alphonso.tv": 4,
      "lgtvonline.lge.com": 2}, range(19, 24)),
    ("Tablet", "celular", "192.168.1.14", "AA-00-00-00-00-05", 1, None,
     {"www.youtube.com": 6, "googlevideo.com": 6, "www.globo.com": 2}, range(14, 22)),
]
AD = {"securepubads.g.doubleclick.net", "eu-acr118.alphonso.tv", "prov-lg.alphonso.tv"}

rows = []
for name, kind, ip, mac, rnd, vendor, doms, hours in DEVICES:
    hours = list(hours)
    for day in range(3):
        for _ in range(random.randint(120, 260)):
            hour = random.choice(hours)
            ts = (now - timedelta(days=day)).replace(hour=hour, minute=random.randint(0, 59),
                                                     second=random.randint(0, 59), microsecond=random.randint(0, 999999))
            dom = random.choices(list(doms), weights=doms.values())[0]
            if random.random() < 0.15:
                dom = "securepubads.g.doubleclick.net"
            blocked = int(dom in AD)
            for qt in ("A", "AAAA"):
                rows.append((ts.isoformat(timespec="milliseconds"), ip, dom, dnslog.base_domain(dom), qt, blocked,
                             "FilteredBlackList" if blocked else "NotFilteredNotFound", "NOERROR",
                             round(random.uniform(2, 60), 1), 0, "https://dns.exemplo/dns-query", "",
                             "203.0.113.%d" % random.randint(1, 250)))
dnslog.insert_rows(con, rows)

stamp = now.isoformat(timespec="seconds")
for name, kind, ip, mac, rnd, vendor, _, _ in DEVICES:
    con.execute("INSERT OR REPLACE INTO hosts VALUES (?,?,?,?,?,?)", (mac, ip, vendor, rnd, stamp, stamp))
    con.execute("INSERT OR REPLACE INTO device_names VALUES (?,?,?)", (mac, name, kind))
con.execute("INSERT OR REPLACE INTO hosts VALUES (?,?,?,?,?,?)",
            ("00-00-00-00-00-FF", "192.168.1.1", "Roteador (exemplo)", 0, stamp, stamp))
con.commit()
dnslog.backfill_macs(con)
print(f"{len(rows)} consultas ficticias, {len(DEVICES)} aparelhos.")
subprocess.run([sys.executable, str(dnslog.ROOT / "dashboard.py")], check=True)
