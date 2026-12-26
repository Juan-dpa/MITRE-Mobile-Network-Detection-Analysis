import csv
import json
import os
import tempfile
import unittest
from pathlib import Path

from matriz_wsl import BASES, validar_ejecuciones


class MatrizWslTests(unittest.TestCase):
    def test_postproceso_rechaza_pcap_cambiado(self):
        with tempfile.TemporaryDirectory() as temporal:
            raiz = Path(temporal)
            pcaps = raiz / "pcaps"
            pcaps.mkdir()
            pcap = pcaps / "ataque.pcap"
            pcap.write_bytes(b"abc")
            inventario = raiz / "inventario.csv"
            with inventario.open("w", newline="", encoding="utf-8") as archivo:
                escritor = csv.DictWriter(archivo, fieldnames=["pcap_id", "ruta_relativa"])
                escritor.writeheader()
                escritor.writerow({"pcap_id": "ataque", "ruta_relativa": "ataque.pcap"})
            estadistica = pcap.stat()
            estado = [{"pcap_id": "ataque", "exit_code": 0, "pcap_bytes": 3,
                       "pcap_mtime_ns": estadistica.st_mtime_ns}]
            for base in BASES:
                carpeta = raiz / "resultados/snort/ejecuciones" / base
                carpeta.mkdir(parents=True)
                (carpeta / "manifest.json").write_text("{}", encoding="utf-8")
                (carpeta / "resumen.json").write_text(json.dumps(estado), encoding="utf-8")
            validar_ejecuciones(raiz / "resultados", "snort", inventario, pcaps)
            os.utime(pcap, ns=(estadistica.st_atime_ns, estadistica.st_mtime_ns + 1_000_000_000))
            with self.assertRaisesRegex(ValueError, "PCAP modificado"):
                validar_ejecuciones(raiz / "resultados", "snort", inventario, pcaps)


if __name__ == "__main__":
    unittest.main()
