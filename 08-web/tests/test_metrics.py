"""Casos científicos que separan recuentos observados de datos ausentes."""

import math
import sys
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mobile_results.metrics import METRIC_DEFINITIONS, MetricCalculator


class MetricCalculatorTest(unittest.TestCase):
    def test_denominador_y_cero_observado(self):
        self.assertEqual(MetricCalculator.detection_by_pcap(0, 33), 0)
        self.assertIsNone(MetricCalculator.detection_by_pcap(None, 33))
        self.assertIsNone(MetricCalculator.detection_by_pcap(0, 0))
        with self.assertRaises(ValueError):
            MetricCalculator.detection_by_pcap(1, 0)

    def test_benigno_fragmentado_es_una_poblacion(self):
        # El mismo flow ID en dos ficheros pertenece a dos flujos distintos.
        keys = [('captura-a', 'tcp:0'), ('captura-a', 'tcp:0'), ('captura-b', 'tcp:0')]
        self.assertEqual(MetricCalculator.alerted_benign_flows(keys), 2)
        self.assertEqual(MetricCalculator.false_positive_rate(2, 100), 0.02)
        self.assertEqual(MetricCalculator.true_negative_flows(2, 100), 98)
        self.assertEqual(MetricCalculator.true_negative_rate(2, 100), 0.98)
        self.assertIsNone(MetricCalculator.false_positive_rate(None, 100))

    def test_union_de_firmas_y_umbrales(self):
        self.assertEqual(MetricCalculator.unique_gid_sid(['1:100', '1:100', '119:100']), 2)
        self.assertEqual(MetricCalculator.cumulative_alerts_by_priority([4, 2, 2, 1]),
                         {1: 1, 2: 3, 3: 3, 4: 4})
        with self.assertRaises(ValueError):
            MetricCalculator.cumulative_alerts_by_priority([5])
        with self.assertRaises(ValueError):
            MetricCalculator.unique_gid_sid(['100'])

    def test_gm_fttar_y_poda(self):
        self.assertAlmostEqual(MetricCalculator.geometric_mean(0.75, 0.8), math.sqrt(0.6))
        self.assertEqual(MetricCalculator.correlated_false_to_true_alerts(0, 2), 0)
        self.assertIsNone(MetricCalculator.correlated_false_to_true_alerts(4, 0))
        snapshot = MetricCalculator.pruning_snapshot(3, 4, 2, 10, 4, 8)
        self.assertEqual(snapshot['pcap_detection'], 0.75)
        self.assertEqual(snapshot['fpr'], 0.2)
        self.assertEqual(snapshot['tnr'], 0.8)
        self.assertEqual(snapshot['fttar'], 0.5)
        self.assertAlmostEqual(snapshot['gm'], math.sqrt(0.6))

    def test_log_ausente_no_es_deteccion_cero(self):
        self.assertEqual(MetricCalculator.detected_pcaps({'a': 0, 'b': 1}), 1)
        self.assertIsNone(MetricCalculator.detected_pcaps({'a': None, 'b': 1}))
        self.assertIn('fttar', METRIC_DEFINITIONS)
        self.assertNotIn('flow_tpr_estimated', METRIC_DEFINITIONS)


if __name__ == '__main__':
    unittest.main()
