#!/usr/bin/env python3
"""Inventario de aparelhos na rede local: ping sweep + tabela ARP -> SQLite (tabelas hosts e sightings).

Funciona para TODOS os aparelhos, inclusive os que usam DNS privado (nao depende do DNS).
Mostra presenca (IP, MAC, fabricante, primeiro/ultimo visto), nao o que o aparelho acessa.
"""
import json
import re
import socket
import sqlite3
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).parent
DB = ROOT / "dnslog.db"
NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW

SCHEMA = """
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
"""


def local_prefix():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))  # UDP: nao envia nada, so descobre a interface de saida
        ip = s.getsockname()[0]
    finally:
        s.close()
    return ip, ".".join(ip.split(".")[:3])


def ping(ip):
    subprocess.run(["ping", "-n", "1", "-w", "500", ip], capture_output=True, creationflags=NO_WINDOW)


def arp_table(prefix):
    out = subprocess.run(["arp", "-a"], capture_output=True, creationflags=NO_WINDOW).stdout.decode("cp850", "replace")
    res = {}
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})", out, re.I):
        mac = mac.upper()
        last = int(ip.split(".")[-1])
        if ip.startswith(prefix + ".") and last not in (0, 255) and not mac.startswith(("FF-FF", "01-00-5E")):
            res[mac] = ip
    return res


def own_mac(ip):
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"(Get-NetIPAddress -IPAddress {ip} | ForEach-Object {{ (Get-NetAdapter -InterfaceIndex $_.InterfaceIndex).MacAddress }})"],
        capture_output=True, creationflags=NO_WINDOW).stdout.decode(errors="replace").strip()
    return out.upper() if re.fullmatch(r"([0-9A-F]{2}-){5}[0-9A-F]{2}", out.upper()) else None


def main():
    my_ip, prefix = local_prefix()
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(ping, [f"{prefix}.{i}" for i in range(1, 255)]))
    found = arp_table(prefix)
    mine = own_mac(my_ip)
    if mine:
        found[mine] = my_ip

    oui = json.loads((ROOT / "oui.json").read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    con = sqlite3.connect(DB)
    con.executescript(SCHEMA)
    try:  # antes de atualizar os IPs, associa as consultas recentes ao MAC que tinha cada IP ate agora
        con.execute("""UPDATE dns_queries SET client_mac =
                       (SELECT mac FROM hosts WHERE hosts.ip = dns_queries.client_ip)
                       WHERE client_mac IS NULL""")
    except sqlite3.OperationalError:  # coluna ainda nao existe (dnslog.py ainda nao migrou)
        pass
    for mac, ip in found.items():
        randomized = int(bool(int(mac[:2], 16) & 2))  # bit "localmente administrado" = MAC aleatorio
        vendor = None if randomized else oui.get(mac[:8].replace("-", ""), None)
        con.execute(
            """INSERT INTO hosts (mac, ip, vendor, randomized, first_seen, last_seen) VALUES (?,?,?,?,?,?)
               ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, last_seen=excluded.last_seen,
                                              vendor=COALESCE(excluded.vendor, vendor)""",
            (mac, ip, vendor, randomized, now, now))
        con.execute("INSERT INTO sightings VALUES (?,?,?)", (now, mac, ip))
    con.commit()
    print(f"{len(found)} aparelhos na rede.")


if __name__ == "__main__":
    main()
