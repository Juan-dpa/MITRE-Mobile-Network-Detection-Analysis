import csv
import tempfile
import unittest
from pathlib import Path

from parametros_mobile import validar_logs_completos
from procesar_logs_mobile import procesar
from resumen_ataques_mobile import resumir


ALERTA = (
    '12/05-12:00:00.000000  [**] [1:12345:1] Prueba [**] '
    '[Priority: 2] {TCP} 10.0.0.2:1234 -> 10.0.0.3:443\n'
)


class PostprocesoMobileTests(unittest.TestCase):
    def test_csv_y_tecnicas_con_pcap_compartido(self):
        with tempfile.TemporaryDirectory() as temporal:
            raiz = Path(temporal)
            inventario = raiz / "pcaps.csv"
            with inventario.open("w", newline="", encoding="utf-8") as archivo:
                escritor = csv.DictWriter(archivo, fieldnames=["tipo", "ruta_relativa"])
                escritor.writeheader()
                escritor.writerows([
                    {"tipo": "ataque", "ruta_relativa": "Ataques/ataque.pcap"},
                    {"tipo": "benigno", "ruta_relativa": "Benigno/uno.pcap"},
                    {"tipo": "benigno", "ruta_relativa": "Benigno/dos.pcap"},
                ])
            mapa = raiz / "mapa.csv"
            with mapa.open("w", newline="", encoding="utf-8") as archivo:
                escritor = csv.DictWriter(archivo, fieldnames=["fila_excel", "pcap", "tecnica", "tecnica_efectiva"])
                escritor.writeheader()
                escritor.writerows([
                    {"fila_excel": 3, "pcap": "ataque.pcap", "tecnica": "T1407", "tecnica_efectiva": "T1407"},
                    {"fila_excel": 4, "pcap": "ataque.pcap", "tecnica": "T1509", "tecnica_efectiva": "T1509"},
                ])
            logs = raiz / "logs"
            for numero in range(1, 10):
                ataques = logs / f"RS{numero}" / "Ataques"
                benignos = logs / f"RS{numero}" / "Legitimo"
                ataques.mkdir(parents=True)
                benignos.mkdir(parents=True)
                (ataques / "ataque.log").write_text(ALERTA * 2, encoding="utf-8")
                (benignos / "uno.log").write_text(ALERTA, encoding="utf-8")
                (benignos / "dos.log").write_text("", encoding="utf-8")
            procesar(logs, raiz / "intermedios", inventario)
            salida = raiz / "ataques.csv"
            resumir(logs, mapa, "suricata", salida, inventario)
            with (raiz / "intermedios/RS1/Legitimo/CSV_RS1.csv").open(newline="", encoding="utf-8") as archivo:
                self.assertEqual(list(csv.DictReader(archivo)), [
                    {"Nombre_PCAP": "dos", "Alertas_Totales": "0"},
                    {"Nombre_PCAP": "uno", "Alertas_Totales": "1"},
                ])
            with salida.open(newline="", encoding="utf-8") as archivo:
                filas = list(csv.DictReader(archivo))
            self.assertEqual(len(filas), 9 * 4 * 2)
            prioridad_2 = [f for f in filas if f["ruleset"] == "RS1" and f["prioridad_max"] == "2"]
            self.assertEqual({f["pcap_compartido"] for f in prioridad_2}, {"1"})
            self.assertEqual({f["alertas"] for f in prioridad_2}, {"2"})
            self.assertEqual({f["alertas_distintas_por_flujo"] for f in prioridad_2}, {"1"})
            prioridad_1 = [f for f in filas if f["ruleset"] == "RS1" and f["prioridad_max"] == "1"]
            self.assertEqual({f["pcap_con_alerta"] for f in prioridad_1}, {"0"})
            (logs / "RS9/Legitimo/dos.log").unlink()
            with self.assertRaises(ValueError):
                validar_logs_completos(logs, inventario)


if __name__ == "__main__":
    unittest.main()
