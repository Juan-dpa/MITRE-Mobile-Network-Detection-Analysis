"""Definiciones compartidas de las métricas de poda Mobile."""


def usabilidad_correlada(alertas_fp_correladas, alertas_tp_correladas):
    """Alertas benignas correladas / alertas de ataque correladas.

    Devuelve None cuando el denominador es cero: el cociente no está definido.
    """
    if alertas_fp_correladas < 0 or alertas_tp_correladas < 0:
        raise ValueError("Los recuentos de alertas no pueden ser negativos")
    if alertas_tp_correladas == 0:
        return None
    return alertas_fp_correladas / alertas_tp_correladas


def ordenar_candidatos_agresivos(ids, flujos_benignos_por_id):
    """Orden estable: más flujos benignos primero; empates por GID y SID."""
    return sorted(
        ids,
        key=lambda identificador: (
            -flujos_benignos_por_id[identificador],
            *map(int, identificador.split(':')),
        ),
    )
