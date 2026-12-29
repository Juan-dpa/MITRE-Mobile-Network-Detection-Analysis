"""Comprueba la integración de 36 resúmenes de poda sin editar el Excel real."""

import json
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

from actualizar_excel_mobile import hoja, rutas_hojas
from volcar_resultados_excel_integrado import cadenas_compartidas, texto_celda
from volcar_podas_t5 import volcar


EXCEL = Path(__file__).resolve().parents[2] / "Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx"
BLOQUE = """[{nombre}]
Removed GID:SID: 1:10
Detection Rate (PCAPs): 0.500000
Raw Alerts (Attacks): 10
Diff Alerts/Flow (Attacks): 4
Raw Alerts (Legitimate): 8
Diff Alerts/Flow (Legitimate): 2
Raw Alerts (Total): 18
Usability correlated (FP_Diff/Flow / TP_Diff/Flow): 0.5000
G-Mean: 0.800000
"""


class PodasT5Test(unittest.TestCase):
    def test_importa_resumenes_completos(self):
        with tempfile.TemporaryDirectory() as temporal:
            raiz = Path(temporal)
            entrada = raiz / "base.xlsx"
            shutil.copyfile(EXCEL, entrada)
            entrada.with_suffix(".procedencia.json").write_text(
                json.dumps({"motores_actualizados": ["snort", "suricata"]}), encoding="utf-8"
            )
            podas = raiz / "Resultados_snort_GM"
            contenido = (BLOQUE.format(nombre="CONSERVATIVE PRUNING") + "\n" +
                         BLOQUE.format(nombre="AGRESIVE PRUNING"))
            contenido_nuevo = contenido.replace("Usability correlated", "FTTAR")
            for prioridad in (4, 3, 2, 1):
                for numero in range(1, 10):
                    carpeta = podas / f"RS{numero}" / f"Pri_{prioridad}"
                    carpeta.mkdir(parents=True)
                    (carpeta / "3_Optimization_Summary.txt").write_text(
                        contenido if prioridad == 4 and numero == 1 else contenido_nuevo,
                        encoding="utf-8")
            salida = raiz / "podas.xlsx"
            resultado = volcar(entrada, salida, podas, "snort")
            self.assertEqual(resultado["resumenes"], 36)
            with zipfile.ZipFile(salida) as z:
                rutas = rutas_hojas(z)
                root = hoja(z, rutas["T5 (Pru) S<=4,FG>=1"])
                cadenas = cadenas_compartidas(z)
                self.assertEqual(texto_celda(root, "B15", cadenas), "0.8")
                self.assertEqual(texto_celda(root, "B26", cadenas), "0.5")
                self.assertEqual(texto_celda(root, "B18", cadenas), "1")
                self.assertEqual(texto_celda(root, "B51", cadenas), "2")
                self.assertIsNone(texto_celda(root, "B52", cadenas))
            salida_dos = raiz / "podas_ambos.xlsx"
            volcar(salida, salida_dos, podas, "suricata")
            with zipfile.ZipFile(salida_dos) as z:
                root = hoja(z, rutas_hojas(z)["T5 (Pru) S<=4,FG>=1"])
                self.assertEqual(texto_celda(root, "K15", cadenas_compartidas(z)), "0.8")


if __name__ == "__main__":
    unittest.main()
