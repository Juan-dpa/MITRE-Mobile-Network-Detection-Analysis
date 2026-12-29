"""Lectura de campos con nombre de los logs exportados por Palo Alto."""

import re


def campo(linea, nombre):
    patron = re.compile(
        rf'(?<![A-Za-z0-9_]){re.escape(nombre)}\s*=\s*'
        r'(?:(?:"([^"]*)")|(?:\'([^\']*)\')|'
        r'(.+?)(?=(?:\s+|,)\s*[A-Za-z_][A-Za-z_0-9]*\s*=|$))',
        re.IGNORECASE,
    )
    coincidencia = patron.search(linea)
    if not coincidencia:
        return None
    return next(valor.strip() for valor in coincidencia.groups() if valor is not None)


def alerta(linea):
    """Devuelve los campos de THREAT; omite TRAFFIC y otros tipos."""
    if (campo(linea, 'log_type') or '').upper() != 'THREAT':
        return None
    return {
        'sessionid': campo(linea, 'sessionid'),
        'threat_id': campo(linea, 'threat_id'),
        'severity_number': campo(linea, 'severity_number'),
        'app': campo(linea, 'app'),
        'risk_of_app': campo(linea, 'risk_of_app'),
    }
