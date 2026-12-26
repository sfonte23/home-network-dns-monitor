"""Testes das funcoes puras de dnslog.py e do fluxo de insercao/classificacao em um banco temporario."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
import dnslog  # noqa: E402


class BaseDomainTest(unittest.TestCase):
    def test_simple_and_subdomains(self):
        self.assertEqual(dnslog.base_domain("www.google.com"), "google.com")
        self.assertEqual(dnslog.base_domain("a.b.c.youtube.com"), "youtube.com")

    def test_two_level_suffixes(self):
        self.assertEqual(dnslog.base_domain("api.mercadolivre.com.br"), "mercadolivre.com.br")
        self.assertEqual(dnslog.base_domain("a.b.c.co.uk"), "c.co.uk")

    def test_edge_cases(self):
        self.assertEqual(dnslog.base_domain("localhost"), "localhost")
        self.assertEqual(dnslog.base_domain("Google.COM."), "google.com")


class ParseTsTest(unittest.TestCase):
    def test_adguard_timestamp_with_7_fraction_digits_to_utc_ms(self):
        self.assertEqual(dnslog.parse_ts("2026-12-22T22:06:40.3133058-03:00"), "2026-12-23T01:06:40.313+00:00")

    def test_zulu_suffix(self):
        self.assertEqual(dnslog.parse_ts("2026-12-22T10:00:00.123Z"), "2026-12-22T10:00:00.123+00:00")


class ApiRowTest(unittest.TestCase):
    ENTRY = {
        "time": "2026-12-22T22:06:40.3133058-03:00", "client": "192.168.1.13",
        "question": {"name": "ps5.np.playstation.net.", "type": "A"},
        "answer": [{"type": "CNAME", "value": "x.edgekey.net."}, {"type": "A", "value": "2.17.167.90"},
                   {"type": "A", "value": "2.17.167.78"}],
        "reason": "NotFilteredNotFound", "status": "NOERROR", "elapsedMs": "15.6", "cached": False,
        "upstream": "https://dns.example/dns-query",
    }

    def test_maps_fields(self):
        ts, ip, domain, site, qtype, blocked, reason, status, ms, cached, upstream, cname, ips = dnslog.api_row(self.ENTRY)
        self.assertEqual((ts, ip, domain, site, qtype), ("2026-12-23T01:06:40.313+00:00", "192.168.1.13",
                                                         "ps5.np.playstation.net", "playstation.net", "A"))
        self.assertEqual((blocked, reason, status, ms, cached), (0, "NotFilteredNotFound", "NOERROR", 15.6, 0))
        self.assertEqual(cname, "x.edgekey.net")
        self.assertEqual(ips, "2.17.167.90,2.17.167.78")

    def test_filtered_reasons_count_as_blocked(self):
        for reason in ("FilteredBlackList", "FilteredSafeBrowsing", "FilteredParental"):
            e = {**self.ENTRY, "reason": reason}
            self.assertEqual(dnslog.api_row(e)[5], 1, reason)


class DatabaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self._orig = dnslog.DB_PATH
        dnslog.DB_PATH = self.tmp / "t.db"
        self.con = dnslog.connect()

    def tearDown(self):
        self.con.close()
        dnslog.DB_PATH = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)

    def row(self, domain, ts="2026-12-23T01:00:00.000+00:00", ip="192.168.1.11", qtype="A"):
        return (ts, ip, domain, dnslog.base_domain(domain), qtype, 0, "", "NOERROR", 1.0, 0, "", "", "")

    def test_insert_is_idempotent(self):
        rows = [self.row("www.youtube.com"), self.row("www.youtube.com", qtype="AAAA")]
        self.assertEqual(dnslog.insert_rows(self.con, rows), 2)
        self.assertEqual(dnslog.insert_rows(self.con, rows), 0)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM dns_queries").fetchone()[0], 2)

    def test_classification_in_view(self):
        dnslog.insert_rows(self.con, [self.row("www.youtube.com"), self.row("ocsp.exemplo-desconhecido.org"),
                                      self.row("app.exemplo-desconhecido.org")])
        got = {d: (a, c, b) for d, a, c, b in self.con.execute(
            "SELECT domain, app, category, background FROM v_queries")}
        self.assertEqual(got["www.youtube.com"], ("YouTube", "streaming", 0))
        # desconhecido com rotulo de infraestrutura (ocsp) -> automatico; sem rotulo -> acesso humano
        self.assertEqual(got["ocsp.exemplo-desconhecido.org"], ("exemplo-desconhecido.org", "outros", 1))
        self.assertEqual(got["app.exemplo-desconhecido.org"], ("exemplo-desconhecido.org", "outros", 0))

    def test_device_filter_matches_name_ip_or_mac(self):
        sql, params = dnslog.device_filter("Celular")
        self.assertIn("lower(device)", sql)
        self.assertEqual(params, ["Celular"] * 3)
        self.assertEqual(dnslog.device_filter(None), ("", []))


class DemoEndToEndTest(unittest.TestCase):
    def test_demo_generates_dashboard(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            for f in ("dnslog.py", "dashboard.py", "dashboard.template.html", "demo.py"):
                shutil.copy(REPO / f, tmp / f)
            r = subprocess.run([sys.executable, "demo.py"], cwd=tmp, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            html = (tmp / "dashboard.html").read_text(encoding="utf-8")
            self.assertIn("const D = [", html)
            self.assertIn("const A = [", html)
            self.assertGreater(len(html), 10_000)
            # demo nao sobrescreve um banco existente sem --force
            r2 = subprocess.run([sys.executable, "demo.py"], cwd=tmp, capture_output=True, text=True)
            self.assertNotEqual(r2.returncode, 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
