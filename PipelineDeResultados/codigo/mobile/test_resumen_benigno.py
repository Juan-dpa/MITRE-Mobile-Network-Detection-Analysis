import tempfile
import unittest
from pathlib import Path

from resumen_benigno import resumir


ALERTA = (
    '11/28-12:00:00.000000  [**] [1:12345:1] Ejemplo [**] '
    '[Priority: 2] {TCP} 10.0.0.2:1234 -> 10.0.0.3:443\n'
)


class ResumenBenignoTests(unittest.TestCase):
    @staticmethod
    def directorio_temporal():
        base = Path(__file__).resolve().parents[2] / "tmp"
        base.mkdir(exist_ok=True)
        return tempfile.TemporaryDirectory(dir=base)

    def test_varios_pcaps_producen_un_resumen_por_ruleset(self):
        with self.directorio_temporal() as tmp:
            rs = Path(tmp) / "RS1"
            leg = rs / "Legitimo"
            leg.mkdir(parents=True)
            (leg / "uno.log").write_text(ALERTA * 2, encoding="utf-8")
            (leg / "dos.log").write_text(ALERTA, encoding="utf-8")
            (leg / "sin_alertas.log").write_text("", encoding="utf-8")

            resultado = resumir(rs)

            self.assertEqual(resultado["pcaps_procesados"], 3)
            self.assertEqual(resultado["alertas"], 3)
            self.assertEqual(resultado["sids_unicos"], 1)
            self.assertEqual(resultado["flujos_alertados"], 2)
            self.assertEqual(resultado["alertas_distintas_por_flujo"], 2)

    def test_sin_logs_es_error_y_no_cero_alertas(self):
        with self.directorio_temporal() as tmp:
            with self.assertRaises(ValueError):
                resumir(Path(tmp) / "RS1")

    def test_un_pcap_benigno_omitido_es_error(self):
        with self.directorio_temporal() as tmp:
            rs = Path(tmp) / "RS1"
            (rs / "Legitimo").mkdir(parents=True)
            (rs / "Legitimo/uno.log").write_text("", encoding="utf-8")
            with self.assertRaises(ValueError):
                resumir(rs, {"uno.log", "dos.log"})


if __name__ == "__main__":
    unittest.main()
