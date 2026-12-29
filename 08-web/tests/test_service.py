"""Controles de agregación científica para la capa de consulta."""

import unittest

from mobile_results.service import Selection, StudyService


class ExampleDatabase:
    def runs(self):
        return [{"id": "run", "motors": ["snort"], "status": "report_validated"}]

    def run(self, run_id):
        return self.runs()[0] if run_id == "run" else None

    def rulesets(self, run_id):
        return [{"code": "RS1"}]

    def replays(self, run_id, motor, rs):
        return [{"pcap_id": "one", "status": "processed"},
                {"pcap_id": "two", "status": "processed"}]

    def captures(self, run_id, kind=None):
        return [
            {"pcap_id": "one", "techniques": [
                {"technique_id": "T1", "role": "principal"},
                {"technique_id": "T2", "role": "colateral"}]},
            {"pcap_id": "two", "techniques": [
                {"technique_id": "T1", "role": "principal"}]},
        ]

    def attack_results(self, run_id, motor, rs, priority):
        return [{"pcap_id": "one", "alerts": 3, "distinct_alerts_per_flow": 2,
                 "sid_counts": [["1:2", 3]]},
                {"pcap_id": "two", "alerts": 0, "distinct_alerts_per_flow": 0,
                 "sid_counts": []}]

    def benign_results(self, run_id, motor, rs, priority):
        return {"alerts": 4, "alerted_flows": 2, "total_flows": 100,
                "distinct_alerts_per_flow": 3, "unique_signatures": 2}


class StudyServiceTests(unittest.TestCase):
    def test_snapshot_uses_one_benign_population(self):
        snapshot = StudyService(ExampleDatabase()).snapshot(Selection("run", "Snort", "RS1"))
        self.assertEqual(snapshot["pcap_detection"], .5)
        self.assertEqual(snapshot["fpr"], .02)
        self.assertEqual(snapshot["benign_alerts"], 4)
        self.assertEqual(snapshot["fttar"], 1.5)
        self.assertEqual(snapshot["attack_signatures"], 1)

    def test_collateral_capture_is_not_a_second_pcap(self):
        coverage = StudyService(ExampleDatabase()).technique_coverage(
            Selection("run", "Snort", "RS1"))
        self.assertEqual(coverage[0]["captures"], 2)
        self.assertEqual(coverage[1]["captures"], 1)
        self.assertEqual(coverage[1]["collateral"], 1)

    def test_filter_must_belong_to_selected_run(self):
        service = StudyService(ExampleDatabase())
        with self.assertRaises(ValueError):
            service.selections("run", "suricata", "RS1")
        with self.assertRaises(ValueError):
            service.selections("run", "snort", "RS1", 5)


if __name__ == "__main__":
    unittest.main()
