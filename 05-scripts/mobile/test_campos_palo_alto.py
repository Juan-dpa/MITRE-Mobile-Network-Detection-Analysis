import unittest

from campos_palo_alto import alerta, campo


class CamposPaloAltoTest(unittest.TestCase):
    def test_firmas_y_aplicaciones_distintas(self):
        primera = alerta('log_type="THREAT" sessionid=7 threat_id="Microsoft exploit one(101)" severity_number=4 app=ssl risk_of_app=2')
        segunda = alerta('log_type="THREAT" sessionid=7 threat_id="Microsoft exploit two(102)" severity_number=4 app=web-browsing risk_of_app=3')
        self.assertEqual(primera['threat_id'], 'Microsoft exploit one(101)')
        self.assertEqual(segunda['threat_id'], 'Microsoft exploit two(102)')
        self.assertNotEqual(primera['threat_id'], segunda['threat_id'])
        self.assertEqual(primera['app'], 'ssl')
        self.assertEqual(segunda['app'], 'web-browsing')

    def test_tipo_y_nombre_exacto(self):
        self.assertIsNone(alerta('log_type="TRAFFIC" sessionid=7 threat_id="$threatid" app=ssl risk_of_app=2'))
        self.assertIsNone(campo('log_type=THREAT risk_of_app=3 category_of_app=x', 'app'))
        self.assertEqual(campo('log_type=THREAT threat_id=Suspicious TLS Evasion Found(14978) severity_number=3', 'threat_id'), 'Suspicious TLS Evasion Found(14978)')


if __name__ == '__main__':
    unittest.main()
