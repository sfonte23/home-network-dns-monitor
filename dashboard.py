#!/usr/bin/env python3
"""Gera dashboard.html (pagina local, sem enviar nada para fora) a partir do dnslog.db."""
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).parent
DB = ROOT / "dnslog.db"
OUT = ROOT / "dashboard.html"
EMBED_DAYS = 90  # quanto historico vai para a pagina (o filtro "90 dias" do dashboard e o teto)


def embed(obj) -> str:
    """JSON para dentro de <script>: escapa '<' para que um nome DNS como '</script>' nao feche a tag."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")


con = sqlite3.connect(DB)
since_embed = (datetime.now(timezone.utc) - timedelta(days=EMBED_DAYS)).isoformat(timespec="milliseconds")
rows = con.execute(
    """SELECT ts, device, client_ip, domain, app, category, background, blocked, qtype,
              elapsed_ms, answer_ips, cname, reason
       FROM v_queries WHERE qtype = 'A' AND client_ip != '127.0.0.1' AND ts >= ? ORDER BY ts""",
    (since_embed,),
).fetchall()  # so 'A': o template ignora os outros tipos, embutir AAAA dobrava o tamanho da pagina

data = [
    [int(datetime.fromisoformat(r[0]).timestamp() * 1000), r[1], r[2], r[3], r[4], r[5],
     r[6], r[7], r[8], round(r[9] or 0, 1), r[10] or "", r[11] or "", r[12] or ""]
    for r in rows
]
try:
    hosts = con.execute(
        """SELECT h.mac, h.ip, COALESCE(n.name, d.name, ''), COALESCE(n.kind, d.kind, ''), COALESCE(h.vendor,''),
                  h.randomized, h.first_seen, h.last_seen,
                  (SELECT COUNT(*) FROM dns_queries q WHERE q.client_mac = h.mac OR q.client_ip = h.ip) AS dns_n
           FROM hosts h LEFT JOIN device_names n ON n.mac = h.mac LEFT JOIN devices d ON d.ip = h.ip"""
    ).fetchall()
except sqlite3.OperationalError:  # netscan ainda nao rodou
    hosts = []
hosts = [[h[0], h[1], h[2], h[3], h[4], h[5],
          int(datetime.fromisoformat(h[6]).timestamp() * 1000),
          int(datetime.fromisoformat(h[7]).timestamp() * 1000), h[8]] for h in hosts]
hosts.sort(key=lambda h: int(h[1].split(".")[-1]))

# ----------------------------------------------------------------- alertas
# Sao SINAIS PARA INVESTIGAR a partir do DNS, nao um veredito de malware.
import math
import re
from collections import defaultdict
from datetime import timedelta, timezone

now = datetime.now(timezone.utc)
since7 = (now - timedelta(days=7)).isoformat(timespec="milliseconds")
since24 = (now - timedelta(days=1)).isoformat(timespec="milliseconds")
alerts = []


def add(sev, device, title, detail):
    alerts.append({"sev": sev, "device": device, "title": title, "detail": detail})


def entropy(s):
    return -sum(c / len(s) * math.log2(c / len(s)) for c in (s.count(x) for x in set(s)))


q7 = con.execute(
    """SELECT ts, device, client_ip, domain, site, category, status, qtype, blocked, background
       FROM v_queries WHERE ts >= ? AND client_ip != '127.0.0.1'""", (since7,)).fetchall()

# 1) nomes com cara de gerados por robo (dominio base longo e aleatorio, fora da lista de servicos conhecidos)
seen = set()
for ts, dev, ip, dom, site, cat, status, qt, blk, bg in q7:
    label = site.split(".")[0]
    if cat == "outros" and (dev, site) not in seen and len(label) >= 12 and entropy(label) >= 3.3 \
            and re.search(r"\d", label) and re.search(r"[a-z]", label):
        seen.add((dev, site))
        add("media", dev, "Domínio com nome aleatório", f"{dom} — nome com aparência de gerado por programa; confira se você reconhece o serviço.")

# 2) consultas em intervalo regular (beaconing)
series = defaultdict(list)
meta = {}
for ts, dev, ip, dom, site, cat, status, qt, blk, bg in q7:
    if qt == "A":
        series[(dev, dom)].append(datetime.fromisoformat(ts).timestamp())
        meta[(dev, dom)] = cat
for (dev, dom), t in series.items():
    t.sort()
    diffs = [b - a for a, b in zip(t, t[1:]) if b - a >= 1]
    if len(diffs) >= 8:
        mean = sum(diffs) / len(diffs)
        sd = (sum((d - mean) ** 2 for d in diffs) / len(diffs)) ** 0.5
        if 20 <= mean <= 3600 and sd / mean < 0.25:
            known = meta[(dev, dom)] != "outros"
            add("info" if known else "media", dev, "Consulta em intervalo regular" + (" (serviço conhecido)" if known else ""),
                f"{dom} a cada ~{mean:.0f}s ({len(t)} vezes). Serviços legítimos fazem isso; malware também.")

# 3) muita falha de resolucao
tot, nx = defaultdict(int), defaultdict(int)
for ts, dev, ip, dom, site, cat, status, qt, blk, bg in q7:
    tot[dev] += 1
    nx[dev] += status == "NXDOMAIN"
for dev, n in tot.items():
    if n >= 30 and nx[dev] / n >= 0.3:
        add("media", dev, "Muitas consultas falhando", f"{nx[dev]} de {n} consultas ({100 * nx[dev] // n}%) retornaram domínio inexistente.")

# 4) dominios desconhecidos vistos pela primeira vez nas ultimas 24h
first = con.execute(
    """SELECT device, site, MIN(ts), COUNT(*) FROM v_queries
       WHERE qtype='A' AND category='outros' AND blocked=0 GROUP BY device, site""").fetchall()  # por dominio-base
new = [(d, dom, n) for d, dom, f, n in first if f >= since24]
bydev = defaultdict(list)
for d, dom, n in new:
    bydev[d].append((n, dom))
for d, items in bydev.items():
    items.sort(reverse=True)
    add("info", d, f"{len(items)} domínio(s) novo(s) nas últimas 24h",
        ", ".join(dom for _, dom in items[:8]) + (" ..." if len(items) > 8 else ""))

# 5) atividade de madrugada (01h-05h, horario local)
local = datetime.now().astimezone().tzinfo
night = defaultdict(int)
for ts, dev, ip, dom, site, cat, status, qt, blk, bg in q7:
    if qt == "A" and not bg and not blk and 1 <= datetime.fromisoformat(ts).astimezone(local).hour < 5:
        night[dev] += 1
for dev, n in night.items():
    if n >= 20:
        add("info", dev, "Atividade de madrugada", f"{n} consultas (não automáticas) entre 01h e 05h nos últimos 7 dias.")

# 5b) TVs/aparelhos tentando reconhecer o que esta na tela (ACR) e telemetria de fabricante
ACR_SITES = ("alphonso.tv", "samba.tv", "tvinteractive.tv", "samsungacr.com")
trk = defaultdict(lambda: {"n": 0, "b": 0, "acr": False, "sites": defaultdict(int)})
for ts, dev, ip, dom, site, cat, status, qt, blk, bg in q7:
    if qt == "A" and cat == "rastreamento":
        t = trk[dev]
        t["n"] += 1
        t["b"] += blk
        t["acr"] |= site in ACR_SITES
        t["sites"][site] += 1
for dev, t in trk.items():
    n, b = t["n"], t["b"]
    det = (f"Todas as {n} tentativas foram bloqueadas pelo AdGuard." if b == n
           else f"{n} tentativas, {b} bloqueadas ({n - b} chegaram ao destino).")
    det += " Destinos: " + ", ".join(s for s, _ in sorted(t["sites"].items(), key=lambda x: -x[1])[:3]) + "."
    if t["acr"]:
        title = "Reconhecimento de conteúdo da TV (ACR)"
        det += " O ACR identifica o que passa na tela e envia a terceiros; dá para desligar no menu de privacidade da TV."
    else:
        title = "Telemetria do fabricante / do jogo"
    add("info", dev, title, det)

# 5c) nomes que nao existem consultados varias vezes (link quebrado, erro de app, ou malware tentando um servidor)
nxd = defaultdict(lambda: defaultdict(int))
for ts, dev, ip, dom, site, cat, status, qt, blk, bg in q7:
    if status == "NXDOMAIN" and qt == "A":
        nxd[dev][dom] += 1
for dev, doms in nxd.items():
    top = [(d, n) for d, n in sorted(doms.items(), key=lambda x: -x[1]) if n >= 8 and not re.fullmatch(r"[a-z]{7,15}", d)]
    if top:
        add("info", dev, "Nome que não existe consultado várias vezes",
            ", ".join(f"{d} ({n}x)" for d, n in top[:4]) + ". Costuma ser link quebrado ou erro de app; só preocupa se for um nome aleatório e constante.")

# 6) bloqueios por lista (anuncios, rastreadores, malware)
blocked = defaultdict(lambda: defaultdict(int))
for ts, dev, ip, dom, site, cat, status, qt, blk, bg in q7:
    if blk and qt == "A":
        blocked[dev][dom] += 1
for dev, doms in blocked.items():
    top = sorted(doms.items(), key=lambda x: -x[1])[:4]
    add("info", dev, f"{sum(doms.values())} consulta(s) bloqueada(s) pelas listas", ", ".join(f"{d} ({n})" for d, n in top))

# 7) pontos cegos: aparelho online na rede, sem consultas ao AdGuard nas ultimas 24h
for mac, ip, name, kind, vendor, rnd, fs, ls, dns_n in hosts:
    if ip.endswith(".1") or now.timestamp() * 1000 - ls > 20 * 60e3:
        continue
    n24 = con.execute("SELECT COUNT(*) FROM dns_queries WHERE (client_mac=? OR client_ip=?) AND ts >= ?",
                      (mac, ip, since24)).fetchone()[0]
    if n24 == 0:
        label = name or vendor or ("MAC aleatório" if rnd else mac)
        add("media", f"{ip} ({label})", "Ponto cego: online sem passar pelo AdGuard",
            "Está na rede mas não fez consultas ao seu DNS em 24h: provável DNS privado ou fixo. O que ele acessa não é visível.")

order = {"media": 0, "info": 1}
alerts.sort(key=lambda a: (order[a["sev"]], a["device"]))

html = (ROOT / "dashboard.template.html").read_text(encoding="utf-8")
html = html.replace("__ALERTS__", embed(alerts))
html = html.replace("__HOSTS__", embed(hosts))
html = html.replace("__DATA__", embed(data))
html = html.replace("__GENERATED__", datetime.now().strftime("%d/%m/%Y %H:%M"))
OUT.write_text(html, encoding="utf-8")
print(f"dashboard.html gerado com {len(data)} consultas.")
