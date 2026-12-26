"""Regressao: dados vindos da rede (nomes DNS) nao podem escapar do <script> do dashboard."""
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FILES = ["dnslog.py", "dashboard.py", "dashboard.template.html", "demo.py"]


class DashboardEmbedTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        for f in FILES:
            shutil.copy(REPO / f, self.tmp / f)
        self.env = {**os.environ, "PYTHONIOENCODING": "utf-8"}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_py(self, *args):
        return subprocess.run([sys.executable, *args], cwd=self.tmp, capture_output=True, text=True,
                              env=self.env, check=True)

    def test_dns_name_with_script_tag_is_escaped(self):
        self.run_py("demo.py")
        con = sqlite3.connect(self.tmp / "dnslog.db")
        con.execute(
            "INSERT INTO dns_queries (ts, client_ip, domain, site, qtype) VALUES (?,?,?,?,?)",
            ("2099-01-01T00:00:00.000+00:00", "192.168.1.11", "</script><script>alert(1)//.exemplo", "exemplo", "A"),
        )
        con.commit()
        con.close()
        self.run_py("dashboard.py")
        html = (self.tmp / "dashboard.html").read_text(encoding="utf-8")
        script = html[html.index("<script>") + len("<script>"):]
        # dentro do bloco de dados nao pode haver '</script>' nem '<' literal vindo dos dados
        self.assertNotIn("</script><script>alert", html)
        self.assertIn("\\u003c/script>", html)
        self.assertEqual(script.count("</script>"), 1, "o <script> do template deve ser o unico a fechar")

    def test_embeds_only_a_records_and_recent_window(self):
        self.run_py("demo.py")
        con = sqlite3.connect(self.tmp / "dnslog.db")
        con.execute(
            "INSERT INTO dns_queries (ts, client_ip, domain, site, qtype) VALUES (?,?,?,?,?)",
            ("2000-01-01T00:00:00.000+00:00", "192.168.1.11", "muito-antigo.exemplo", "exemplo", "A"),
        )
        con.commit()
        aaaa = con.execute("SELECT COUNT(*) FROM dns_queries WHERE qtype='AAAA'").fetchone()[0]
        con.close()
        self.assertGreater(aaaa, 0, "o demo deve gerar AAAA para o teste fazer sentido")
        self.run_py("dashboard.py")
        html = (self.tmp / "dashboard.html").read_text(encoding="utf-8")
        self.assertNotIn('"AAAA"', html)
        self.assertNotIn("muito-antigo.exemplo", html)


if __name__ == "__main__":
    unittest.main()
