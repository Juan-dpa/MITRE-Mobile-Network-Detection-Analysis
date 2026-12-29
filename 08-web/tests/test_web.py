"""Comprueba la consulta real del catálogo sin depender del Excel abierto."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mobile_results.importer import (  # noqa: E402
    DEFAULT_CAPTURE_HASHES, DEFAULT_DENOMINATOR, DEFAULT_INVENTORY,
    DEFAULT_MAP, DEFAULT_RULESETS, RunImporter,
)
from mobile_results.web import create_app  # noqa: E402


class WebCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.database = Path(cls.temp.name) / "results.sqlite"
        cls.run_id = RunImporter(
            cls.database, DEFAULT_INVENTORY, DEFAULT_MAP, DEFAULT_DENOMINATOR,
            DEFAULT_RULESETS, DEFAULT_CAPTURE_HASHES,
            Path(__file__).resolve().parents[1] / "data/catalogo_mobile.json",
        ).import_run("Catálogo de prueba")
        cls.client = create_app(cls.database).test_client()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_all_views_render_and_pending_is_not_zero(self):
        for path in ("/", "/ataques", "/legitimo", "/rulesets", "/rendimiento",
                     "/poda", "/evidencia", "/metricas"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
        body = self.client.get("/").get_data(as_text=True)
        self.assertIn("101.441", body)
        self.assertIn("Pendiente", body)
        self.assertNotIn("0,00 %", body)

    def test_capture_filter_and_detail(self):
        response = self.client.get("/ataques?technique=T1660")
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(body.count('href="/ataques/attacks/pcaps/new/T1660-Phishing-HTTPS'), 4)
        self.assertNotIn("T1407-Download_New_Code", body)
        detail = self.client.get("/ataques/attacks/pcaps/new/T1660-Phishing-HTTPS1")
        self.assertEqual(detail.status_code, 200)
        self.assertIn("Validación del PCAP", detail.get_data(as_text=True))

    def test_invalid_motor_and_priority_are_rejected(self):
        self.assertEqual(self.client.get("/?motor=suricata").status_code, 400)
        self.assertEqual(self.client.get("/?priority=5").status_code, 400)


if __name__ == "__main__":
    unittest.main()
