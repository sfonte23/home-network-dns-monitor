#!/usr/bin/env python3
"""Registra consultas DNS da rede (AdGuard Home) em SQLite e mostra os sites/apps mais acessados.

Uso:
  python dnslog.py sync                       # puxa o historico novo da API local do AdGuard
  python dnslog.py top [--days 7] [--limit 20] [--by app|site|domain] [--device IP|NOME]
                       [--human] [--with-blocked]
  python dnslog.py devices                    # dispositivos, nomes e volume de consultas
  python dnslog.py name <ip> <nome> [--kind celular|tv|console|pc|outro]
  python dnslog.py hours [--device IP|NOME] [--days 7]   # consultas por hora do dia
  python dnslog.py import <querylog.json>     # alternativa: importa o arquivo do AdGuard
"""
import argparse
import base64
import json
import os
import re
import sqlite3
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).parent
DB_PATH = ROOT / "dnslog.db"
PASSWORD_FILE = ROOT / "adguard-admin-password.txt"  # ou a variavel de ambiente ADGUARD_PASSWORD
API = os.environ.get("ADGUARD_URL", "http://127.0.0.1:3000")
USER = os.environ.get("ADGUARD_USER", "admin")

SCHEMA = """
CREATE TABLE IF NOT EXISTS dns_queries (
    id         INTEGER PRIMARY KEY,
    ts         TEXT NOT NULL,            -- UTC, ISO 8601 (ms)
    client_ip  TEXT NOT NULL,
    domain     TEXT NOT NULL,            -- como foi consultado (www.google.com)
    site       TEXT NOT NULL,            -- dominio base (google.com)
    qtype      TEXT NOT NULL,            -- A, AAAA, HTTPS...
    blocked    INTEGER NOT NULL DEFAULT 0,
    reason     TEXT,                     -- motivo do AdGuard (NotFilteredNotFound, FilteredBlackList...)
    status     TEXT,                     -- NOERROR, NXDOMAIN...
    elapsed_ms REAL,
    cached     INTEGER,
    upstream   TEXT,
    cname      TEXT,                     -- cadeia de CNAMEs (ajuda a achar o app por tras do CDN)
    answer_ips TEXT,                     -- IPs de destino
    UNIQUE (ts, client_ip, domain, qtype)
);
CREATE INDEX IF NOT EXISTS idx_q_ts   ON dns_queries (ts);
CREATE INDEX IF NOT EXISTS idx_q_site ON dns_queries (site);
CREATE INDEX IF NOT EXISTS idx_q_ip   ON dns_queries (client_ip);

CREATE TABLE IF NOT EXISTS devices (
    ip     TEXT PRIMARY KEY,
    mac    TEXT,
    name   TEXT,
    kind   TEXT,
    notes  TEXT
);

-- nomes por MAC: acompanham o aparelho quando o roteador troca o IP dele
CREATE TABLE IF NOT EXISTS device_names (
    mac   TEXT PRIMARY KEY,
    name  TEXT NOT NULL,
    kind  TEXT
);

-- inventario da rede (preenchido por netscan.py): estado atual por MAC e historico de cada varredura
CREATE TABLE IF NOT EXISTS hosts (
    mac        TEXT PRIMARY KEY,
    ip         TEXT,
    vendor     TEXT,
    randomized INTEGER,
    first_seen TEXT,
    last_seen  TEXT
);
CREATE TABLE IF NOT EXISTS sightings (ts TEXT, mac TEXT, ip TEXT);
CREATE INDEX IF NOT EXISTS idx_s_ts ON sightings (ts);

-- dominio (ou sufixo) -> app, categoria e se e trafego automatico (1) ou acesso humano (0)
CREATE TABLE IF NOT EXISTS services (
    pattern    TEXT PRIMARY KEY,
    app        TEXT NOT NULL,
    category   TEXT NOT NULL,
    background INTEGER NOT NULL DEFAULT 0
);

"""

# Palavras que, como parte do nome (separadas por ponto), indicam trafego automatico mesmo em dominios
# desconhecidos: verificacao de certificado, telemetria, atualizacao, DNS, configuracao, push, etc.
BG_LABELS = [
    "ocsp", "crl", "pki", "ntp", "telemetry", "metrics", "analytics", "tracking", "beacon",
    "collector", "stats", "events", "event", "sdkconfig", "clientconfig", "config", "settings",
    "update", "updates", "push", "mtalk", "epdg", "dns", "doh", "heartbeat", "log", "logs",
    "diagnostics", "crash", "sentry", "licensing", "checkin", "captive", "connectivitycheck",
    "gateway", "api-telemetry", "msftncsi", "telemetry-in", "remoteconfig", "firebaseinstallations",
]
BG_PREFIXES = ["pin-", "x1.c.", "ocsp", "crl", "telemetry", "metrics"]


def view_sql() -> str:
    d = "('.' || q.domain || '.')"
    kw = " OR ".join(
        [f"{d} LIKE '%.{l}.%'" for l in BG_LABELS] + [f"('.' || q.domain) LIKE '%.{p}%'" for p in BG_PREFIXES])
    return f"""
DROP VIEW IF EXISTS v_queries;
CREATE VIEW v_queries AS
SELECT q.*,
       COALESCE(n.name, d.name, q.client_ip)                 AS device,
       COALESCE(s.app, q.site)                               AS app,
       COALESCE(s.category, 'outros')                        AS category,
       CASE WHEN s.pattern IS NOT NULL THEN s.background
            WHEN {kw} THEN 1 ELSE 0 END                      AS background
FROM dns_queries q
LEFT JOIN device_names n ON n.mac = q.client_mac
LEFT JOIN devices d  ON d.ip = q.client_ip
LEFT JOIN services s ON s.pattern = (
    SELECT pattern FROM services
    WHERE q.domain = pattern OR q.domain LIKE '%.' || pattern
    ORDER BY length(pattern) DESC LIMIT 1);
"""

# (pattern, app, category, background)
SEED = [
    ("google.com", "Google", "busca", 0), ("gstatic.com", "Google", "infra", 1),
    ("googleapis.com", "Google", "infra", 1), ("googleusercontent.com", "Google", "infra", 1),
    ("googlevideo.com", "YouTube", "streaming", 0), ("youtube.com", "YouTube", "streaming", 0),
    ("ytimg.com", "YouTube", "streaming", 0), ("doubleclick.net", "Google Ads", "anuncios", 1),
    ("googlesyndication.com", "Google Ads", "anuncios", 1), ("google-analytics.com", "Google Analytics", "anuncios", 1),
    ("googletagmanager.com", "Google Analytics", "anuncios", 1),
    ("instagram.com", "Instagram", "redes sociais", 0), ("cdninstagram.com", "Instagram", "redes sociais", 0),
    ("facebook.com", "Facebook", "redes sociais", 0), ("fbcdn.net", "Facebook", "redes sociais", 0),
    ("facebook.net", "Facebook", "anuncios", 1), ("whatsapp.com", "WhatsApp", "mensagens", 0),
    ("whatsapp.net", "WhatsApp", "mensagens", 0), ("tiktok.com", "TikTok", "redes sociais", 0),
    ("tiktokcdn.com", "TikTok", "redes sociais", 0), ("byteoversea.com", "TikTok", "redes sociais", 0),
    ("twitter.com", "X/Twitter", "redes sociais", 0), ("x.com", "X/Twitter", "redes sociais", 0),
    ("twimg.com", "X/Twitter", "redes sociais", 0), ("linkedin.com", "LinkedIn", "trabalho", 0),
    ("reddit.com", "Reddit", "redes sociais", 0), ("redd.it", "Reddit", "redes sociais", 0),
    ("telegram.org", "Telegram", "mensagens", 0), ("discord.com", "Discord", "mensagens", 0),
    ("netflix.com", "Netflix", "streaming", 0), ("nflxvideo.net", "Netflix", "streaming", 0),
    ("nflximg.net", "Netflix", "streaming", 0), ("primevideo.com", "Prime Video", "streaming", 0),
    ("aiv-cdn.net", "Prime Video", "streaming", 0), ("disneyplus.com", "Disney+", "streaming", 0),
    ("hbomax.com", "Max", "streaming", 0), ("max.com", "Max", "streaming", 0),
    ("globo.com", "Globo", "noticias", 0), ("globoplay.com", "Globoplay", "streaming", 0),
    ("spotify.com", "Spotify", "musica", 0), ("scdn.co", "Spotify", "musica", 0),
    ("twitch.tv", "Twitch", "streaming", 0), ("ttvnw.net", "Twitch", "streaming", 0),
    ("playstation.net", "PlayStation", "jogos", 1), ("playstation.com", "PlayStation", "jogos", 1),
    ("sonyentertainmentnetwork.com", "PlayStation", "jogos", 1), ("xboxlive.com", "Xbox", "jogos", 1),
    ("steampowered.com", "Steam", "jogos", 0), ("steamcontent.com", "Steam", "jogos", 0),
    ("epicgames.com", "Epic Games", "jogos", 0), ("riotgames.com", "Riot", "jogos", 0),
    ("microsoft.com", "Microsoft", "infra", 1), ("windowsupdate.com", "Windows Update", "infra", 1),
    ("live.com", "Microsoft", "trabalho", 0), ("office.com", "Microsoft 365", "trabalho", 0),
    ("office365.com", "Microsoft 365", "trabalho", 0), ("msftconnecttest.com", "Windows", "infra", 1),
    ("apple.com", "Apple", "infra", 1), ("icloud.com", "iCloud", "infra", 1),
    ("mzstatic.com", "Apple", "infra", 1), ("amazon.com", "Amazon", "compras", 0),
    ("amazon.com.br", "Amazon", "compras", 0), ("amazonaws.com", "AWS", "infra", 1),
    ("mercadolivre.com.br", "Mercado Livre", "compras", 0), ("mlstatic.com", "Mercado Livre", "compras", 0),
    ("shopee.com.br", "Shopee", "compras", 0), ("magazineluiza.com.br", "Magalu", "compras", 0),
    ("github.com", "GitHub", "trabalho", 0), ("githubusercontent.com", "GitHub", "trabalho", 0),
    ("slack.com", "Slack", "trabalho", 0), ("notion.so", "Notion", "trabalho", 0),
    ("linear.app", "Linear", "trabalho", 0), ("zoom.us", "Zoom", "trabalho", 0),
    ("anthropic.com", "Claude", "trabalho", 0), ("claude.ai", "Claude", "trabalho", 0),
    ("openai.com", "OpenAI", "trabalho", 0),
    ("cloudflare.com", "Cloudflare", "infra", 1), ("akamaiedge.net", "Akamai (CDN)", "infra", 1),
    ("akamai.net", "Akamai (CDN)", "infra", 1), ("cloudfront.net", "CloudFront (CDN)", "infra", 1),
    ("ntp.org", "Relogio (NTP)", "infra", 1), ("digicert.com", "Certificados", "infra", 1),
    # DNS, certificados e verificacoes de conectividade (automatico)
    ("dns.google", "DNS (Google)", "infra", 1), ("adguard.com", "DNS (AdGuard)", "infra", 1),
    ("cloudflare-dns.com", "DNS (Cloudflare)", "infra", 1), ("quad9.net", "DNS (Quad9)", "infra", 1),
    ("pki.goog", "Certificados", "infra", 1), ("globalsign.com", "Certificados", "infra", 1),
    ("lencr.org", "Certificados", "infra", 1), ("letsencrypt.org", "Certificados", "infra", 1),
    ("msftncsi.com", "Windows", "infra", 1), ("gstatic.com", "Google", "infra", 1),
    ("ieee.org", "IEEE", "infra", 1),
    # operadora (chamada por Wi-Fi / VoWiFi)
    ("3gppnetwork.org", "Operadora (VoWiFi)", "infra", 1),
    # Microsoft, VS Code, Dell, Skype
    ("vscode-cdn.net", "VS Code", "trabalho", 1), ("visualstudio.com", "VS Code", "trabalho", 1),
    ("vsassets.io", "VS Code", "trabalho", 1), ("skype.com", "Microsoft", "infra", 1),
    ("microsoftonline.com", "Microsoft 365", "trabalho", 0), ("cloud.microsoft", "Microsoft 365", "trabalho", 0),
    ("bing.com", "Bing", "busca", 0), ("dell.com", "Dell (suporte)", "infra", 1),
    ("msedge.net", "Edge", "infra", 1), ("microsoftapp.net", "Microsoft", "infra", 1),
    # servicos de trabalho
    ("slack-edge.com", "Slack", "trabalho", 0), ("slackb.com", "Slack", "trabalho", 1),
    ("claude.com", "Claude", "trabalho", 0),
    # jogos: telemetria e servicos de fundo x acesso (EA, PlayStation)
    ("data.ea.com", "EA (telemetria)", "jogos", 1), ("tnt-ea.com", "EA (telemetria)", "jogos", 1),
    ("ea.com", "EA", "jogos", 0), ("easports.com", "EA Sports", "jogos", 0),
    ("wwsga.me", "Servicos de jogos", "jogos", 1), ("spotifycdn.com", "Spotify", "musica", 0),
    # Steam, Notion, Microsoft, Lenovo e outros vistos na rede
    ("steamserver.net", "Steam", "jogos", 0), ("steamconnecttest.com", "Steam", "jogos", 1),
    ("steamstatic.com", "Steam", "jogos", 0), ("notion.com", "Notion", "trabalho", 0),
    ("splunkcloud.com", "Telemetria (Splunk)", "infra", 1), ("newrelic.com", "Telemetria (New Relic)", "infra", 1),
    ("nr-data.net", "Telemetria (New Relic)", "infra", 1), ("sentry.io", "Telemetria (Sentry)", "infra", 1),
    ("msn.com", "Microsoft (MSN)", "infra", 1), ("windows.com", "Windows", "infra", 1),
    ("windows.net", "Windows/Azure", "infra", 1), ("static.microsoft", "Microsoft", "infra", 1),
    ("office.net", "Microsoft 365", "infra", 1), ("sharepoint.com", "SharePoint", "trabalho", 0),
    ("onedrive.com", "OneDrive", "trabalho", 0), ("microsoftpersonalcontent.com", "OneDrive", "trabalho", 0),
    ("live.net", "OneDrive", "trabalho", 0), ("gamepass.com", "Xbox Game Pass", "jogos", 0),
    ("xbox.com", "Xbox", "jogos", 0), ("azure-devices.net", "Azure IoT", "infra", 1),
    ("azureedge.net", "Azure CDN", "infra", 1), ("trafficmanager.net", "Azure", "infra", 1),
    ("lenovo.com", "Lenovo (suporte)", "infra", 1), ("lenovomm.com", "Lenovo (suporte)", "infra", 1),
    ("adobe.com", "Adobe", "infra", 1), ("adobe.io", "Adobe", "infra", 1), ("godaddy.com", "Certificados", "infra", 1),
    ("googlezip.net", "Chrome (proxy)", "infra", 1), ("fastly-edge.com", "Fastly (CDN)", "infra", 1),
    ("fastly.net", "Fastly (CDN)", "infra", 1), ("adblockplus.org", "Adblock Plus", "infra", 1),
    ("bardeen.ai", "Bardeen", "trabalho", 1), ("gist.build", "Gist (mensagens in-app)", "infra", 1),
    ("globoi.com", "Globo", "noticias", 1),
    # LG TV, Xiaomi, Samsung, Apple e fabricantes de aparelhos de casa
    ("lge.com", "LG TV", "infra", 1), ("lgtvsdp.com", "LG TV", "infra", 1), ("lgsmartad.com", "LG TV (anuncios)", "anuncios", 1),
    ("lgappstv.com", "LG TV", "infra", 1), ("xiaomi.com", "Xiaomi", "infra", 1), ("miui.com", "Xiaomi", "infra", 1),
    ("mi.com", "Xiaomi", "infra", 1), ("xiaomiuii.com", "Xiaomi", "infra", 1),
    ("samsung.com", "Samsung", "infra", 1), ("samsungcloudsolution.com", "Samsung", "infra", 1),
    ("samsungosp.com", "Samsung", "infra", 1), ("samsungqbe.com", "Samsung", "infra", 1),
    ("samsungcloudsolution.net", "Samsung", "infra", 1), ("roku.com", "Roku", "streaming", 0),
    ("tuya.com", "Tuya (casa inteligente)", "iot", 1), ("tuyaus.com", "Tuya (casa inteligente)", "iot", 1),
    ("tplinkcloud.com", "TP-Link (nuvem)", "iot", 1), ("tp-link.com", "TP-Link", "iot", 1),
    ("ezvizlife.com", "EZVIZ (camera)", "iot", 1), ("hik-connect.com", "Hikvision (camera)", "iot", 1),
    ("hikvision.com", "Hikvision (camera)", "iot", 1), ("dahuasecurity.com", "Dahua (camera)", "iot", 1),
    ("easy4ip.com", "Dahua (camera)", "iot", 1), ("imoucloud.com", "Imou (camera)", "iot", 1),
    ("reolink.com", "Reolink (camera)", "iot", 1), ("wyze.com", "Wyze (camera)", "iot", 1),
    ("ring.com", "Ring (camera)", "iot", 1), ("intelbras.com", "Intelbras", "iot", 1),
    ("intelbras.com.br", "Intelbras", "iot", 1), ("amazonalexa.com", "Alexa", "iot", 1),
    ("alexa.com", "Alexa", "iot", 1), ("a2z.com", "Amazon (dispositivos)", "iot", 1),
    ("googleapis.cn", "Google", "infra", 1), ("nest.com", "Google Nest", "iot", 1),
    ("apple-dns.net", "Apple", "infra", 1), ("aaplimg.com", "Apple", "infra", 1),
    ("itunes.apple.com", "Apple", "infra", 1),
    # bancos, delivery e apps brasileiros comuns
    ("nubank.com.br", "Nubank", "financas", 0), ("itau.com.br", "Itau", "financas", 0),
    ("bradesco.com.br", "Bradesco", "financas", 0), ("bb.com.br", "Banco do Brasil", "financas", 0),
    ("caixa.gov.br", "Caixa", "financas", 0), ("santander.com.br", "Santander", "financas", 0),
    ("inter.co", "Inter", "financas", 0), ("picpay.com", "PicPay", "financas", 0),
    ("mercadopago.com.br", "Mercado Pago", "financas", 0), ("ifood.com.br", "iFood", "delivery", 0),
    ("uber.com", "Uber", "transporte", 0), ("99app.com", "99", "transporte", 0),
    ("waze.com", "Waze", "mapas", 0), ("kwai.com", "Kwai", "redes sociais", 0),
    ("pinterest.com", "Pinterest", "redes sociais", 0), ("snapchat.com", "Snapchat", "redes sociais", 0),
    ("uol.com.br", "UOL", "noticias", 0), ("g1.globo.com", "G1", "noticias", 0),
    ("wikipedia.org", "Wikipedia", "pesquisa", 0), ("stackoverflow.com", "Stack Overflow", "trabalho", 0),
    # reconhecimento de conteudo de TV (ACR): identifica o que passa na tela e envia a terceiros
    ("alphonso.tv", "Reconhecimento de conteudo (ACR)", "rastreamento", 1),
    ("samba.tv", "Reconhecimento de conteudo (ACR)", "rastreamento", 1),
    ("tvinteractive.tv", "Reconhecimento de conteudo (ACR)", "rastreamento", 1),
    ("samsungacr.com", "Reconhecimento de conteudo (ACR)", "rastreamento", 1),
    ("lgtvcommon.com", "LG TV", "infra", 1), ("cdpbeacon.lgtvcommon.com", "LG TV (telemetria)", "rastreamento", 1),
    # Roku
    ("logs.roku.com", "Roku (telemetria)", "rastreamento", 1), ("rokutime.com", "Roku", "infra", 1),
    ("ravm.tv", "Roku (anuncios)", "anuncios", 1), ("ggpht.com", "YouTube", "streaming", 0),
    ("discomax.com", "Max", "streaming", 0),
    # jogos e servicos de fundo vistos
    ("wbinsights.com", "Telemetria (WB Games)", "rastreamento", 1), ("gran-turismo.com", "Gran Turismo", "jogos", 0),
    ("nvidia.com", "NVIDIA", "infra", 1), ("geforce.com", "NVIDIA", "infra", 1), ("mcafee.com", "McAfee", "infra", 1),
    ("gvt1.com", "Google", "infra", 1), ("google.internal", "Google", "infra", 1), ("cdn-apple.com", "Apple", "infra", 1),
    ("android.com", "Android", "infra", 1), ("akamaized.net", "Akamai (CDN)", "infra", 1),
    ("awswaf.com", "AWS", "infra", 1), ("sfx.ms", "Microsoft", "infra", 1), ("appcenter.ms", "Microsoft", "infra", 1),
    ("exp-tas.com", "Microsoft", "infra", 1), ("iana.org", "Internet (infra)", "infra", 1),
    ("publicsuffix.org", "Internet (infra)", "infra", 1), ("ssl.com", "Certificados", "infra", 1),
    ("sectigo.com", "Certificados", "infra", 1), ("usertrust.com", "Certificados", "infra", 1),
    ("slack-imgs.com", "Slack", "trabalho", 0), ("media-amazon.com", "Amazon", "compras", 0),
    ("ssl-images-amazon.com", "Amazon", "compras", 0), ("investing.com", "Investing.com", "noticias", 0),
    # publicidade e rastreamento (ad tech) que aparecem ao navegar
    ("adobedtm.com", "Publicidade e rastreamento", "anuncios", 1), ("criteo.com", "Publicidade e rastreamento", "anuncios", 1),
    ("amazon-adsystem.com", "Publicidade e rastreamento", "anuncios", 1), ("outbrain.com", "Publicidade e rastreamento", "anuncios", 1),
    ("omnitagjs.com", "Publicidade e rastreamento", "anuncios", 1), ("1rx.io", "Publicidade e rastreamento", "anuncios", 1),
    ("360yield.com", "Publicidade e rastreamento", "anuncios", 1), ("admanmedia.com", "Publicidade e rastreamento", "anuncios", 1),
    ("dotomi.com", "Publicidade e rastreamento", "anuncios", 1), ("extend.tv", "Publicidade e rastreamento", "anuncios", 1),
    ("ingage.tech", "Publicidade e rastreamento", "anuncios", 1), ("mgid.com", "Publicidade e rastreamento", "anuncios", 1),
    ("mmvideocdn.com", "Publicidade e rastreamento", "anuncios", 1), ("primis.tech", "Publicidade e rastreamento", "anuncios", 1),
    ("pubmatic.com", "Publicidade e rastreamento", "anuncios", 1), ("rubiconproject.com", "Publicidade e rastreamento", "anuncios", 1),
    ("smilewanted.com", "Publicidade e rastreamento", "anuncios", 1), ("spotxchange.com", "Publicidade e rastreamento", "anuncios", 1),
    ("technoratimedia.com", "Publicidade e rastreamento", "anuncios", 1), ("trustedstack.com", "Publicidade e rastreamento", "anuncios", 1),
    ("scorecardresearch.com", "Publicidade e rastreamento", "anuncios", 1), ("cookielaw.org", "Consentimento de cookies", "anuncios", 1),
    ("privacymanager.io", "Consentimento de cookies", "anuncios", 1), ("eyeo.com", "Adblock (telemetria)", "infra", 1),
    ("getadblock.com", "Adblock (telemetria)", "infra", 1),
    # adicione aqui as suas proprias categorias: (dominio, app, categoria, 1=automatico|0=acesso humano)
]

TWO_LEVEL = {"com.br", "org.br", "net.br", "gov.br", "edu.br", "co.uk", "org.uk", "com.ar", "com.pt"}


def base_domain(domain: str) -> str:
    parts = domain.lower().rstrip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    if "client_mac" not in [r[1] for r in con.execute("PRAGMA table_info(dns_queries)")]:
        con.execute("ALTER TABLE dns_queries ADD COLUMN client_mac TEXT")  # migracao
    con.execute("CREATE INDEX IF NOT EXISTS idx_q_mac ON dns_queries (client_mac)")
    con.executemany("INSERT OR REPLACE INTO services VALUES (?,?,?,?)", SEED)
    con.executescript(view_sql())
    con.commit()
    return con


def backfill_macs(con):
    """Associa cada consulta ao MAC que usava aquele IP no ultimo inventario (so onde ainda esta vazio)."""
    con.execute("""UPDATE dns_queries SET client_mac =
                   (SELECT mac FROM hosts WHERE hosts.ip = dns_queries.client_ip)
                   WHERE client_mac IS NULL""")
    con.commit()


def parse_ts(s: str) -> str:
    # o AdGuard devolve 7 casas decimais (ex.: 2026-12-22T22:06:40.3133058-03:00)
    dt = datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    return dt.isoformat(timespec="milliseconds")


def insert_rows(con, rows):
    before = con.total_changes
    con.executemany(
        """INSERT OR IGNORE INTO dns_queries
           (ts, client_ip, domain, site, qtype, blocked, reason, status, elapsed_ms, cached, upstream, cname, answer_ips)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows)
    con.commit()
    return con.total_changes - before


def api_row(e):
    """Linha da API /control/querylog -> tupla do banco."""
    q = e["question"]
    domain = q["name"].lower().rstrip(".")
    ans = e.get("answer") or []
    cnames = [a["value"].rstrip(".") for a in ans if a.get("type") == "CNAME"]
    ips = [a["value"] for a in ans if a.get("type") in ("A", "AAAA")]
    reason = e.get("reason") or ""
    return (parse_ts(e["time"]), e["client"], domain, base_domain(domain), q.get("type", "A"),
            int(reason.startswith("Filtered") or reason.startswith("FilteredBlack")),
            reason, e.get("status"), float(e.get("elapsedMs") or 0), int(bool(e.get("cached"))),
            e.get("upstream") or "", " > ".join(cnames), ",".join(ips))


def api_get(path, params=None):
    pw = os.environ.get("ADGUARD_PASSWORD") or PASSWORD_FILE.read_text().strip()
    url = API + path + ("?" + urllib.parse.urlencode(params) if params else "")
    req = urllib.request.Request(url)
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{USER}:{pw}".encode()).decode())
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def cmd_sync(_):
    con = connect()
    last = con.execute("SELECT MAX(ts) FROM dns_queries").fetchone()[0] or "0000"
    total_read = total_new = 0
    older = None
    for _page in range(500):
        params = {"limit": 500}
        if older:
            params["older_than"] = older
        d = api_get("/control/querylog", params)
        data = d.get("data") or []
        if not data:
            break
        rows = [api_row(e) for e in data]
        total_read += len(rows)
        total_new += insert_rows(con, rows)
        older = data[-1]["time"]
        if parse_ts(older) <= last:  # ja chegamos no que tinhamos
            break
    backfill_macs(con)
    print(f"{total_read} linhas lidas da API, {total_new} novas.")


def cmd_import(args):
    """Importa o arquivo querylog.json (formato antigo, campos curtos)."""
    con = connect()
    rows, bad = [], 0
    with open(args.file, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                e = json.loads(line)
                domain = e["QH"].lower().rstrip(".")
                blocked = int(bool((e.get("Result") or {}).get("IsFiltered")))
                rows.append((parse_ts(e["T"]), e["IP"], domain, base_domain(domain), e.get("QT", "A"),
                             blocked, "", "", float(e.get("Elapsed", 0)) / 1e6, 0, e.get("Upstream", ""), "", ""))
            except (KeyError, ValueError, json.JSONDecodeError):
                bad += 1
    print(f"{len(rows)} lidas, {insert_rows(con, rows)} novas, {bad} ignoradas.")


def device_filter(ident):
    """Trecho SQL + parametros para filtrar por nome, IP ou MAC de um aparelho."""
    if not ident:
        return "", []
    return " AND (lower(device) = lower(?) OR client_ip = ? OR upper(client_mac) = upper(?))", [ident, ident, ident]


def cmd_top(args):
    con = connect()
    col = {"app": "app", "site": "site", "domain": "domain"}[args.by]
    since = (datetime.now(timezone.utc) - timedelta(days=args.days)).isoformat(timespec="milliseconds")
    sql = f"SELECT {col}, category, COUNT(*) FROM v_queries WHERE ts >= ? AND qtype = 'A'"
    params = [since]
    extra, p = device_filter(args.device)
    sql += extra; params += p
    if not args.with_blocked:
        sql += " AND blocked = 0"
    if args.human:
        sql += " AND background = 0"
    sql += f" GROUP BY {col} ORDER BY 3 DESC LIMIT ?"
    params.append(args.limit)
    res = con.execute(sql, params).fetchall()
    print(f"Top {args.limit} por {args.by} nos ultimos {args.days} dias"
          f"{' (so acesso humano)' if args.human else ''}{f' - {args.device}' if args.device else ''}:\n")
    for i, (name, cat, n) in enumerate(res, 1):
        print(f"{i:>3}. {name:<38} {cat:<14} {n:>6}")
    if not res:
        print("(sem dados)")


def cmd_devices(_):
    con = connect()
    print(f"{'IP atual':<16}{'Nome':<20}{'MAC':<19}{'Consultas':>10}  Apps mais usados")
    for key, ip, name, mac, n in con.execute(
        """SELECT COALESCE(client_mac, client_ip) AS k, MAX(client_ip), MAX(device), MAX(client_mac), COUNT(*)
           FROM v_queries WHERE qtype='A' GROUP BY k ORDER BY 5 DESC"""):
        apps = [r[0] for r in con.execute(
            "SELECT app FROM v_queries WHERE COALESCE(client_mac, client_ip)=? AND qtype='A' AND blocked=0 "
            "GROUP BY app ORDER BY COUNT(*) DESC LIMIT 3", (key,))]
        print(f"{ip:<16}{name:<20}{(mac or '-'):<19}{n:>10}  {', '.join(apps)}")


def cmd_ip(args):
    """Descobre a que dominio(s) um IP de destino corresponde, pelas respostas de DNS ja registradas."""
    con = connect()
    like = f"%{args.address}%"
    rows = con.execute(
        """SELECT domain, app, category, COUNT(*), MIN(ts), MAX(ts), GROUP_CONCAT(DISTINCT device)
           FROM v_queries WHERE (',' || answer_ips || ',') LIKE ? GROUP BY domain ORDER BY 4 DESC LIMIT 20""",
        (f"%,{args.address},%",)).fetchall()
    if not rows:
        print(f"{args.address}: nao apareceu em nenhuma resposta de DNS registrada.")
        print("Pode ser conexao direta por IP, DNS privado ou servidor sem nome. Dica: tente `nslookup -type=ptr`.")
        return
    for dom, app, cat, n, first, last, devs in rows:
        print(f"{dom:<45} {app:<18} {cat:<12} {n:>4}x  ({devs})")


def cmd_name(args):
    """Nomeia por MAC (acompanha o aparelho). Se der um IP, usa o MAC que ele tem agora no inventario."""
    con = connect()
    ident = args.alvo.strip().upper().replace(":", "-")
    if re.fullmatch(r"([0-9A-F]{2}-){5}[0-9A-F]{2}", ident):
        mac = ident
    else:
        r = con.execute("SELECT mac FROM hosts WHERE ip = ?", (args.alvo,)).fetchone()
        if not r:
            # IP sem MAC conhecido (aparelho nunca visto na varredura): cai no nome por IP
            con.execute(
                "INSERT INTO devices (ip, name, kind) VALUES (?,?,?) "
                "ON CONFLICT(ip) DO UPDATE SET name=excluded.name, kind=COALESCE(excluded.kind, kind)",
                (args.alvo, args.nome, args.kind))
            con.commit()
            print(f"{args.alvo} -> {args.nome} (por IP: o MAC ainda nao foi visto; rode netscan.py)")
            return
        mac = r[0]
    con.execute(
        "INSERT INTO device_names (mac, name, kind) VALUES (?,?,?) "
        "ON CONFLICT(mac) DO UPDATE SET name=excluded.name, kind=COALESCE(excluded.kind, kind)",
        (mac, args.nome, args.kind))
    # historico: consultas dos IPs que esse MAC usou e que ainda nao tem MAC
    con.execute("UPDATE dns_queries SET client_mac=? WHERE client_mac IS NULL AND client_ip="
                "(SELECT ip FROM hosts WHERE mac=?)", (mac, mac))
    con.commit()
    print(f"{mac} -> {args.nome}")


def cmd_hours(args):
    con = connect()
    since = (datetime.now(timezone.utc) - timedelta(days=args.days)).isoformat(timespec="milliseconds")
    sql = "SELECT ts FROM v_queries WHERE ts >= ? AND qtype='A' AND blocked=0 AND background=0"
    params = [since]
    extra, p = device_filter(args.device)
    sql += extra; params += p
    local = datetime.now().astimezone().tzinfo
    counts = [0] * 24
    for (ts,) in con.execute(sql, params):
        counts[datetime.fromisoformat(ts).astimezone(local).hour] += 1
    top = max(counts) or 1
    for h, n in enumerate(counts):
        print(f"{h:02d}h {'#' * round(40 * n / top):<40} {n}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="cmd", required=True)
    sp.add_parser("sync").set_defaults(fn=cmd_sync)
    i = sp.add_parser("import"); i.add_argument("file"); i.set_defaults(fn=cmd_import)
    t = sp.add_parser("top")
    t.add_argument("--days", type=int, default=7)
    t.add_argument("--limit", type=int, default=20)
    t.add_argument("--by", choices=["app", "site", "domain"], default="app")
    t.add_argument("--device")
    t.add_argument("--human", action="store_true", help="esconde trafego automatico (telemetria, updates, CDN)")
    t.add_argument("--with-blocked", action="store_true")
    t.set_defaults(fn=cmd_top)
    sp.add_parser("devices").set_defaults(fn=cmd_devices)
    ip = sp.add_parser("ip"); ip.add_argument("address"); ip.set_defaults(fn=cmd_ip)
    n = sp.add_parser("name"); n.add_argument("alvo", help="MAC (recomendado) ou IP"); n.add_argument("nome"); n.add_argument("--kind"); n.set_defaults(fn=cmd_name)
    h = sp.add_parser("hours"); h.add_argument("--device"); h.add_argument("--days", type=int, default=7); h.set_defaults(fn=cmd_hours)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
