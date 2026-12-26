#!/usr/bin/env python3
"""Baixa a lista publica de fabricantes (OUI) do IEEE e gera oui.json, usada pelo netscan.py
para mostrar o fabricante de cada aparelho a partir do MAC. Rode uma vez (e de vez em quando)."""
import csv
import io
import json
import urllib.request
from pathlib import Path

URL = "https://standards-oui.ieee.org/oui/oui.csv"
OUT = Path(__file__).with_name("oui.json")

req = urllib.request.Request(URL, headers={"User-Agent": "home-network-dns-monitor/1.0"})  # o IEEE recusa o agente padrao do Python
with urllib.request.urlopen(req, timeout=60) as r:
    text = r.read().decode("utf-8")
mapa = {row[1].upper(): row[2] for row in csv.reader(io.StringIO(text)) if row and row[0] == "MA-L"}
OUT.write_text(json.dumps(mapa, ensure_ascii=False), encoding="utf-8")
print(f"{len(mapa)} fabricantes gravados em {OUT.name}")
