import json
import tempfile
import unittest
from pathlib import Path

from convertir_echap_snort import qname, traducir
from eventos import convertir_eve, normalizar_snort
from fusionar import fusionar


class AdaptadoresTests(unittest.TestCase):
    @staticmethod
    def temporal():
        base = Path(__file__).resolve().parents[2] / "tmp"
        base.mkdir(exist_ok=True)
        return tempfile.TemporaryDirectory(dir=base)

    def test_echap_dns_y_mapa_tcp(self):
        origen = ('alert dns $HOME_NET any -> any any (msg:"Ejemplo"; '
                  'dns.query; content:"copy9.com"; depth:9; nocase; endswith; fast_pattern; '
                  'reference:url,example.org; classtype:targeted-activity; sid:3600001; rev:1;)')
        reglas = traducir(origen)
        self.assertEqual([x[2] for x in reglas], ["udp", "tcp"])
        self.assertEqual(qname("copy9.com"), "|05|copy9|03|com|00|")
        self.assertIn("sid:13600001;", reglas[1][0])
        self.assertIn("offset:12; depth:11;", reglas[0][0])
        self.assertIn("offset:14; depth:11;", reglas[1][0])

    def test_eve_se_reutiliza_en_parser_fast(self):
        with self.temporal() as tmp:
            ruta = Path(tmp)
            eve = ruta / "eve.json"
            fast = ruta / "alert.log"
            eve.write_text(json.dumps({"timestamp": "2026-11-28T12:00:00Z", "event_type": "alert",
                                       "src_ip": "10.0.0.1", "src_port": 1234, "dest_ip": "10.0.0.2",
                                       "dest_port": 53, "proto": "UDP",
                                       "alert": {"signature_id": 3600001, "rev": 1,
                                                 "signature": "Echap", "severity": 2}}) + "\n", encoding="utf-8")
            self.assertEqual(convertir_eve(eve, fast), 1)
            self.assertIn("[**] [1:3600001:1]", fast.read_text(encoding="utf-8"))
            self.assertIn("{UDP} 10.0.0.1:1234 -> 10.0.0.2:53", fast.read_text(encoding="utf-8"))

    def test_snort_tcp_recupera_sid_echap(self):
        with self.temporal() as tmp:
            ruta = Path(tmp)
            raw = ruta / "raw.log"
            out = ruta / "out.log"
            raw.write_text("[**] [1:13600001:1] Ejemplo [**]\n", encoding="utf-8")
            normalizar_snort(raw, out, {"13600001": "3600001"})
            self.assertIn("[1:3600001:1]", out.read_text(encoding="utf-8"))

    def test_fusion_exige_todos_los_pcaps(self):
        with self.temporal() as tmp:
            raiz = Path(tmp)
            for base in ("talos", "etopen"):
                for tipo in ("Ataques", "Legitimo"):
                    d = raiz / "bases" / base / tipo
                    d.mkdir(parents=True)
                    (d / "a.log").write_text(f"{base}\n", encoding="utf-8")
            fusionar(raiz, {"descripcion": "Metadatos Mobile", "RS3": ["talos", "etopen"]})
            self.assertIn("talos\n# INICIO etopen\netopen", (raiz / "RS3" / "Legitimo" / "a.log").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
