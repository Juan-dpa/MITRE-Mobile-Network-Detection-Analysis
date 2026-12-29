"""Comprueba la extracción editorial real sin modificar el libro de origen."""

import hashlib
import json
import sys
import unittest
from pathlib import Path


WEB_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB_ROOT))
from mobile_results.catalog import DEFAULT_OUTPUT, DEFAULT_WORKBOOK, export_catalog, load_catalog


class CatalogTests(unittest.TestCase):
    def test_export_matches_versioned_catalog(self):
        exported = export_catalog()
        versioned = load_catalog(DEFAULT_OUTPUT)
        self.assertEqual(exported, versioned)
        self.assertEqual(len(exported["captures"]), 33)
        self.assertEqual(
            len({capture["pcap_name"] for capture in exported["captures"]}), 33
        )
        self.assertEqual(
            {capture["attack_level"] for capture in exported["captures"]},
            {"LV1", "LV2"},
        )
        self.assertTrue(all(capture["pcap_validation"] for capture in exported["captures"]))
        self.assertTrue(all(capture["ids_suitable"] for capture in exported["captures"]))
        self.assertEqual(
            exported["source"]["workbook_sha256"],
            hashlib.sha256(DEFAULT_WORKBOOK.read_bytes()).hexdigest(),
        )

    def test_catalog_has_semantic_names_only(self):
        payload = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
        capture = payload["captures"][0]
        self.assertIn("main_technique", capture)
        self.assertIn("firewall_suitable", capture)
        self.assertNotIn("AK", capture)
        self.assertNotIn("AP", capture)


if __name__ == "__main__":
    unittest.main()
