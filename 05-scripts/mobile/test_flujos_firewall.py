"""Evita unir capturas distintas que reutilizan el mismo sessionid."""

import importlib
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path


try:
    import openpyxl
except ModuleNotFoundError:
    # El lector se puede probar sin instalar el componente que escribe el Excel.
    sys.modules['openpyxl'] = types.ModuleType('openpyxl')
    estilos = types.ModuleType('openpyxl.styles')
    for nombre in ('Font', 'Alignment', 'PatternFill', 'Border', 'Side'):
        setattr(estilos, nombre, object)
    sys.modules['openpyxl.styles'] = estilos
    utilidades = types.ModuleType('openpyxl.utils')
    utilidades.get_column_letter = lambda numero: str(numero)
    sys.modules['openpyxl.utils'] = utilidades


leer = importlib.import_module('genera_tablas_intermedias_legitimo').parse_fw_raw


class FlujosFirewallTest(unittest.TestCase):
    def test_sessionid_reutilizado_en_dos_capturas(self):
        anterior = Path.cwd()
        with tempfile.TemporaryDirectory() as temporal:
            try:
                os.chdir(temporal)
                casos = {
                    'FG': 'type=utm sessionid=7 attackid=123 severity=high',
                    'PA': 'log_type=THREAT sessionid=7 threat_id="Amenaza(123)" severity_number=4',
                }
                for motor, linea in casos.items():
                    carpeta = Path(motor, 'Legitimo')
                    carpeta.mkdir(parents=True)
                    for nombre in ('captura_a.log', 'captura_b.log'):
                        (carpeta / nombre).write_text(linea + '\n', encoding='utf-8')
                    datos = leer(motor, {'captura_a', 'captura_b'})
                    self.assertEqual(len(datos), 2)
                    self.assertEqual({clave[1] for clave in datos}, {'7'})
                    self.assertEqual({clave[0] for clave in datos}, {'captura_a.log', 'captura_b.log'})
                    self.assertEqual(sum(bool(eventos) for eventos in datos.values()), 2)
            finally:
                os.chdir(anterior)

    def test_sin_log_o_cero_sin_prueba_no_es_negativo_real(self):
        anterior = Path.cwd()
        with tempfile.TemporaryDirectory() as temporal:
            try:
                os.chdir(temporal)
                self.assertIsNone(leer('FG', {'captura_a'}))
                carpeta = Path('FG', 'Legitimo')
                carpeta.mkdir(parents=True)
                with self.assertRaises(ValueError):
                    leer('FG', {'captura_a'})
                log = carpeta / 'captura_a.log'
                log.write_text('', encoding='utf-8')
                with self.assertRaises(ValueError):
                    leer('FG', {'captura_a'})
                estado = carpeta / 'captura_a.log.estado.json'
                estado.write_text('{"exit_code": 0, "packets_processed": 12}', encoding='utf-8')
                self.assertEqual(leer('FG', {'captura_a'}), {})
            finally:
                os.chdir(anterior)


if __name__ == '__main__':
    unittest.main()
