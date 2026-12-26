# Recuentos de alertas

`number/attacks|clear/<motor>/csv_rs1.csv` a `csv_rs9.csv` contienen alertas por PCAP. `IDs/attacks|clear/<motor>/` contiene las apariciones de SID. `resumen/<motor>/` conserva los agregados de ataques por técnica y de benigno. Son los 76 CSV históricos de Snort y Suricata; se cambiaron solo sus rutas y nombres de fichero al esquema del tutor, no sus contenidos.

Los CSV de SID de esta corrida no incorporan GID. Su interpretación y las correcciones metodológicas pendientes constan en `../../PLAN_REVISION_TUTOR_MOBILE.md`.

El CSV histórico `resumen_ataques_por_tecnica.csv` conserva 36 filas por RS: XLoader, RedAlert2.0 y GPlayed aparecen dos veces, una por T1407 y otra por T1509. El Excel vigente registra una sola fila principal por cada uno de los 33 PCAP; por tanto, ese resumen histórico no es un agregado corregido de 33 capturas. Las alertas por PCAP de `number/` permanecen sin duplicación.
