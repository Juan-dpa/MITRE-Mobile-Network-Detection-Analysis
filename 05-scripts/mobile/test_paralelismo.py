import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import ejecutar_ids


class ParalelismoTests(unittest.TestCase):
    def test_resumen_respeta_orden_del_inventario(self):
        with tempfile.TemporaryDirectory() as temporal:
            raiz = Path(temporal)
            entradas = []
            for indice in range(4):
                pcap = raiz / f"p{indice}.pcap"
                pcap.write_bytes(bytes([indice]))
                entradas.append(({"pcap_id": f"p{indice}", "tipo": "benigno"}, pcap))
            args = SimpleNamespace(ruleset="etopen", motor="snort", config=raiz / "config",
                                   binario=raiz / "snort", reglas=raiz / "reglas", inventario=raiz / "inventario",
                                   pcaps=raiz, resultados=raiz / "resultados", solo_validar=False,
                                   reanudar=False, mapa_echap=None, procesos=3)
            args.config.write_text("x")
            (args.resultados / "snort/ejecuciones/etopen").mkdir(parents=True)

            def falso(_args, _raiz, _mapa, fila, pcap):
                time.sleep((3 - int(pcap.stem[1:])) * 0.01)
                return {"pcap_id": fila["pcap_id"], "exit_code": 0}

            with patch.object(ejecutar_ids, "validar"), patch.object(ejecutar_ids, "preparar_ejecucion"), \
                 patch.object(ejecutar_ids, "leer_inventario", return_value=iter(entradas)), \
                 patch.object(ejecutar_ids, "ejecutar_pcap", side_effect=falso):
                ejecutar_ids.ejecutar(args)
            resumen = json.loads((args.resultados / "snort/ejecuciones/etopen/resumen.json").read_text())
            self.assertEqual([fila["pcap_id"] for fila in resumen], [f"p{i}" for i in range(4)])

    def test_fallo_detiene_nuevos_pcaps(self):
        with tempfile.TemporaryDirectory() as temporal:
            raiz = Path(temporal)
            entradas = []
            for indice in range(4):
                pcap = raiz / f"p{indice}.pcap"
                pcap.write_bytes(bytes([indice]))
                entradas.append(({"pcap_id": f"p{indice}", "tipo": "benigno"}, pcap))
            args = SimpleNamespace(ruleset="etopen", motor="snort", config=raiz / "config",
                                   binario=raiz / "snort", reglas=raiz / "reglas", inventario=raiz / "inventario",
                                   pcaps=raiz, resultados=raiz / "resultados", solo_validar=False,
                                   reanudar=False, mapa_echap=None, procesos=2)
            args.config.write_text("x")
            (args.resultados / "snort/ejecuciones/etopen").mkdir(parents=True)
            llamados = []

            def falso(_args, _raiz, _mapa, fila, _pcap):
                llamados.append(fila["pcap_id"])
                if fila["pcap_id"] == "p1":
                    time.sleep(0.03)
                return {"pcap_id": fila["pcap_id"], "exit_code": int(fila["pcap_id"] == "p0")}

            with patch.object(ejecutar_ids, "validar"), patch.object(ejecutar_ids, "preparar_ejecucion"), \
                 patch.object(ejecutar_ids, "leer_inventario", return_value=iter(entradas)), \
                 patch.object(ejecutar_ids, "ejecutar_pcap", side_effect=falso):
                with self.assertRaises(RuntimeError):
                    ejecutar_ids.ejecutar(args)
            self.assertEqual(sorted(llamados), ["p0", "p1"])

    def test_reanudar_no_reprocesa_pcap_terminado(self):
        with tempfile.TemporaryDirectory() as temporal:
            raiz = Path(temporal)
            entradas = []
            for indice in range(2):
                pcap = raiz / f"p{indice}.pcap"
                pcap.write_bytes(bytes([indice]))
                entradas.append(({"pcap_id": f"p{indice}", "tipo": "benigno"}, pcap))
            args = SimpleNamespace(ruleset="etopen", motor="snort", config=raiz / "config",
                                   binario=raiz / "snort", reglas=raiz / "reglas", inventario=raiz / "inventario",
                                   pcaps=raiz, resultados=raiz / "resultados", solo_validar=False,
                                   reanudar=True, mapa_echap=None, procesos=2)
            args.config.write_text("x")
            base = args.resultados / "snort"
            salida = base / "ejecuciones/etopen/Legitimo/p0"
            salida.mkdir(parents=True)
            estado = {"pcap_id": "p0", "exit_code": 0, "pcap_bytes": 1,
                      "pcap_mtime_ns": entradas[0][1].stat().st_mtime_ns}
            (salida / "estado.json").write_text(json.dumps(estado))
            for carpeta in ("bases/etopen", "RS2"):
                log = base / "logs" / carpeta / "Legitimo/p0.log"
                log.parent.mkdir(parents=True)
                log.write_text("")
            llamados = []

            def falso(_args, _raiz, _mapa, fila, _pcap):
                llamados.append(fila["pcap_id"])
                return {"pcap_id": fila["pcap_id"], "exit_code": 0}

            with patch.object(ejecutar_ids, "validar"), patch.object(ejecutar_ids, "preparar_ejecucion"), \
                 patch.object(ejecutar_ids, "leer_inventario", return_value=iter(entradas)), \
                 patch.object(ejecutar_ids, "ejecutar_pcap", side_effect=falso):
                ejecutar_ids.ejecutar(args)
            self.assertEqual(llamados, ["p1"])
            resumen = json.loads((base / "ejecuciones/etopen/resumen.json").read_text())
            self.assertEqual([x["pcap_id"] for x in resumen], ["p0", "p1"])


if __name__ == "__main__":
    unittest.main()
