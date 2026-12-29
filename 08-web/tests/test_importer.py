"""Pruebas del contrato de importación sin Excel ni motores instalados."""

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mobile_results.importer import RunImporter, sha256  # noqa: E402
from mobile_results.storage import Database  # noqa: E402


def write_csv(path, columns, rows):
    with path.open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def empty_metric():
    return {"alertas": 0, "sids": [], "numero_sids": 0,
            "flujos_alertados": 0, "alertas_distintas_por_flujo": 0}


def levels():
    return ({key: empty_metric() for key in ("any", "1", "2", "3", "4")},
            {key: empty_metric() for key in ("1", "2", "3", "4")})


class ImporterTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = Database(self.root / "results.sqlite")
        self.inventory = self.root / "pcaps.csv"
        self.mapping = self.root / "map.csv"
        self.denominator = self.root / "denominator.json"
        self.rulesets = self.root / "rulesets.json"
        self.hashes = self.root / "hashes.csv"
        self.editorial = self.root / "editorial.json"
        self.attack = "T1234-Ataque.pcapng"
        self.rows = [
            {"tipo": "ataque", "categoria": "T1234", "pcap_id": "attacks/pcaps/new/T1234-Ataque",
             "ruta_relativa": f"attacks/pcaps/new/{self.attack}", "bytes": "20"},
            {"tipo": "benigno", "categoria": "Benigno", "pcap_id": "clear/pcaps/a",
             "ruta_relativa": "clear/pcaps/a.pcap", "bytes": "30"},
            {"tipo": "benigno", "categoria": "Benigno", "pcap_id": "clear/pcaps/b",
             "ruta_relativa": "clear/pcaps/b.pcap", "bytes": "40"},
        ]
        write_csv(self.inventory, self.rows[0].keys(), self.rows)
        write_csv(self.mapping, ["pcap", "tecnica", "tecnica_efectiva"],
                  [{"pcap": self.attack, "tecnica": "T1234", "tecnica_efectiva": "T1234"}])
        self.denominator.write_text(json.dumps({"pcaps_benignos": 2, "flujos_benignos": 7}))
        self.rulesets.write_text(json.dumps({f"RS{i}": ["talos"] for i in range(1, 10)}))
        write_csv(self.hashes, ["nombre_final", "sha256_final"],
                  [{"nombre_final": self.attack, "sha256_final": "a" * 64}])
        self.editorial.write_text(json.dumps({
            "schema_version": 1,
            "captures": [{"pcap_name": self.attack, "main_technique": "T1234",
                          "collateral_techniques": ["T5678"], "attack_level": "LV1"}],
            "techniques": [{"id": "T1234", "name": "Principal"}],
            "rulesets": [{"engine": "snort", "name": "Talos",
                          "rs_membership_historical": ["RS1", "RS3"]}],
        }))

    def importer(self):
        return RunImporter(self.database, self.inventory, self.mapping,
                           self.denominator, self.rulesets, self.hashes, self.editorial)

    def test_catalog_mode_has_pending_metrics_and_is_idempotent(self):
        importer = self.importer()
        run_id = importer.import_run("Actual")
        self.assertEqual(importer.import_run("Repeated"), run_id)
        self.assertEqual(len(self.database.runs()), 1)
        self.assertEqual(self.database.run(run_id)["status"], "catalog")
        self.assertEqual(self.database.run(run_id)["benign_count"], 2)
        self.assertEqual(self.database.motors(run_id), [])
        self.assertIsNone(self.database.benign_results(run_id, "snort", "RS1"))
        self.assertEqual(self.database.attack_results(run_id, "snort", "RS1"), [])
        attack = self.database.captures(run_id, "ataque")[0]
        self.assertEqual(attack["sha256"], "a" * 64)
        self.assertEqual({x["role"] for x in attack["techniques"]}, {"principal", "colateral"})
        self.assertEqual(len(self.database.rulesets(run_id)), 9)
        self.assertEqual(self.database.techniques(run_id)[0]["editorial"]["name"], "Principal")
        self.assertEqual(self.database.rulesets(run_id)[0]["editorial"][0]["name"], "Talos")

    def test_rejects_mismatched_denominator(self):
        self.denominator.write_text(json.dumps({"pcaps_benignos": 3, "flujos_benignos": 7}))
        with self.assertRaisesRegex(ValueError, "denominador benigno"):
            self.importer().import_run("Invalid")
        self.assertEqual(self.database.runs(), [])

    def test_imports_one_motor_without_treating_missing_motor_as_zero(self):
        results = self.root / "run"
        for rs in (f"RS{i}" for i in range(1, 10)):
            for kind, stem in (("Ataques", "T1234-Ataque"), ("Legitimo", "a"),
                               ("Legitimo", "b")):
                path = results / "snort" / "logs" / rs / kind / f"{stem}.log"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("", encoding="utf-8")
        motors = {}
        for rs in (f"RS{i}" for i in range(1, 10)):
            attack_exact, attack_cumulative = levels()
            benign_exact, benign_cumulative = levels()
            motors[rs] = {
                "ataques": {"T1234-Ataque": {"exactos": attack_exact,
                                               "acumulados": attack_cumulative}},
                "benigno": benign_exact, "benigno_acumulado": benign_cumulative,
                "capturas_ataque_con_alertas": 0,
            }
        report = self.root / "report.json"
        report.write_text(json.dumps({
            "fuente": {"inventario_sha256": sha256(self.inventory),
                       "mapa_sha256": sha256(self.mapping),
                       "resultados": str(results), "flujos_benignos": 7},
            "motores": {"snort": motors},
        }))
        run_id = self.importer().import_run("Snort", report=report, audit_source=False)
        self.assertEqual(self.database.motors(run_id), ["snort"])
        self.assertEqual(len(self.database.replays(run_id, "snort")), 27)
        self.assertEqual(len(self.database.attack_results(run_id, "snort", "RS1")), 1)
        benign = self.database.benign_results(run_id, "snort", "RS1")
        self.assertEqual(benign["total_flows"], 7)
        self.assertEqual(benign["alerts"], 0)
        self.assertIsNone(self.database.benign_results(run_id, "suricata", "RS1"))


if __name__ == "__main__":
    unittest.main()
