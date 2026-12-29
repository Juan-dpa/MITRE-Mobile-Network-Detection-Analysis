"""Prueba de estructura del importador con cifras sintéticas, sin tocar el libro real."""

import csv
import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from actualizar_excel_mobile import hoja, rutas_hojas
from volcar_resultados_excel_integrado import volcar, texto_celda, cadenas_compartidas


RAIZ = Path(__file__).resolve().parents[2]
EXCEL = RAIZ / "Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx"
MAPA = RAIZ / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.csv"
INVENTARIO = RAIZ / "02-analysis/metadata/inventario/pcaps.csv"


class VolcadoIntegradoTest(unittest.TestCase):
    def test_copia_con_33_capturas_y_un_motor(self):
        with MAPA.open(encoding="utf-8-sig", newline="") as archivo:
            nombres = [Path(fila["pcap"]).stem for fila in csv.DictReader(archivo)]
        medida = {"alertas": 0, "sids": [], "alertas_distintas_por_flujo": 0,
                  "numero_sids": 0, "flujos_alertados": 0}
        rs = {
            "benigno": {str(k): medida for k in ("any", 1, 2, 3, 4)},
            "benigno_acumulado": {str(k): medida for k in (1, 2, 3, 4)},
            "ataques": {nombre: {"exactos": {str(k): medida for k in ("any", 1, 2, 3, 4)},
                                  "acumulados": {str(k): medida for k in (1, 2, 3, 4)}}
                        for nombre in nombres},
        }
        # Dos PCAP de la misma técnica comparten 1:100; 119:100 es otra firma.
        rs["ataques"][nombres[0]]["acumulados"]["4"] = {
            **medida, "alertas": 3, "sids": [["1:100", 2], ["119:100", 1]], "numero_sids": 2
        }
        rs["ataques"][nombres[3]]["acumulados"]["4"] = {
            **medida, "alertas": 1, "sids": [["1:100", 1]], "numero_sids": 1
        }
        informe = {"fuente": {"inventario_sha256": hashlib.sha256(INVENTARIO.read_bytes()).hexdigest(),
                              "mapa_sha256": hashlib.sha256(MAPA.read_bytes()).hexdigest(),
                              "flujos_benignos": 101441},
                   "motores": {"snort": {f"RS{n}": rs for n in range(1, 10)}}}
        original = hashlib.sha256(EXCEL.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta)
            json_path = ruta / "sintetico.json"
            json_path.write_text(json.dumps(informe), encoding="utf-8")
            salida = ruta / "copia.xlsx"
            resultado = volcar(EXCEL, salida, json_path, MAPA, INVENTARIO)
            self.assertEqual(resultado["motores_actualizados"], ("snort",))
            with zipfile.ZipFile(salida) as z:
                for nombre in z.namelist():
                    if nombre.endswith((".xml", ".rels")):
                        ET.fromstring(z.read(nombre))
                rutas = rutas_hojas(z)
                cadenas = cadenas_compartidas(z)
                ataques = hoja(z, rutas["(A) Ataques"])
                self.assertEqual(texto_celda(ataques, "BB3", cadenas), "0")
                self.assertIsNone(texto_celda(ataques, "JS3", cadenas))
                tabla = hoja(z, rutas["T2 (At) S<=3, FG>=2"])
                self.assertEqual(texto_celda(tabla, "G3", cadenas), "0")
                tabla_todas = hoja(z, rutas["T2 (At) S<=4, FG>=1"])
                self.assertEqual(texto_celda(tabla_todas, "I3", cadenas), "2")
                self.assertEqual(texto_celda(tabla_todas, "I28", cadenas), "2")
                self.assertIsNone(texto_celda(tabla, "K3", cadenas))
                rendimiento = hoja(z, rutas["T4 (Rend) S<=3, FG>=2"])
                self.assertIsNone(texto_celda(rendimiento, "B6", cadenas))
                self.assertIsNone(texto_celda(rendimiento, "B15", cadenas))
            informe["motores"]["suricata"] = {f"RS{n}": rs for n in range(1, 10)}
            json_path.write_text(json.dumps(informe), encoding="utf-8")
            salida_dos = ruta / "copia_dos_motores.xlsx"
            resultado_dos = volcar(EXCEL, salida_dos, json_path, MAPA, INVENTARIO)
            self.assertEqual(set(resultado_dos["motores_actualizados"]), {"snort", "suricata"})
        self.assertEqual(hashlib.sha256(EXCEL.read_bytes()).hexdigest(), original)

if __name__ == "__main__":
    unittest.main()
