> **Direcciones remapeadas; resultados pendientes:** 15 PCAP de ataque cambiaron después de esta ejecución. Sus alertas y métricas aún corresponden a versiones anteriores. Ver `02-analysis/metadata/inventario/REMAPEO_IPS_PUBLICAS_20261227.md`.

> **SS7 pendiente de recálculo:** las tres capturas se reescribieron para eliminar `127.0.0.1` y MAC a cero. Sus alertas publicadas proceden de las versiones originales. Ver `02-analysis/metadata/inventario/SS7_REESCRITURA_DIRECCIONES_20261227.md`.

> **T1660 pendiente de recálculo:** las cuatro capturas de phishing se depuraron después de producir estos CSV. Sus alertas y métricas no corresponden a los PCAP actuales. Ver `02-analysis/metadata/inventario/T1660_LIMPIEZA_FONDO_20261227.md`.

# Recuentos de alertas

`number/attacks|clear/<motor>/csv_rs1.csv` a `csv_rs9.csv` contienen alertas por PCAP. `IDs/attacks|clear/<motor>/` contiene las apariciones de SID. `resumen/<motor>/` conserva los agregados de ataques por técnica y de benigno. Son los 76 CSV históricos de Snort y Suricata; se cambiaron solo sus rutas y nombres de fichero al esquema del tutor, no sus contenidos.

Los CSV de SID de esta corrida no incorporan GID. Su interpretación y las correcciones metodológicas pendientes constan en [AUDITORIA.md](../AUDITORIA.md).

El CSV histórico `resumen_ataques_por_tecnica.csv` conserva 36 filas por RS: XLoader, RedAlert2.0 y GPlayed aparecen dos veces, una por T1407 y otra por T1509. El Excel vigente registra una sola fila principal por cada uno de los 33 PCAP; por tanto, ese resumen histórico no es un agregado corregido de 33 capturas. Las alertas por PCAP de `number/` permanecen sin duplicación.
