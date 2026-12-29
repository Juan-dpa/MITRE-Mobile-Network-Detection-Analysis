# Logs de detección de Snort y Suricata

Los **10.260 logs RS** de la corrida de diciembre se presentan como archivos individuales en `attacks/<motor>/RS1` a `RS9` y `clear/<motor>/RS1` a `RS9`, con el nombre base del PCAP y extensión `.txt`. Hay 33 logs de ataque y 537 benignos por RS y motor. Incluyen ficheros de cero bytes: su presencia acredita que se creó la salida, pero por sí sola no prueba una reproducción correcta; los estados y manifiestos permiten contrastarlo.

`sha256_logs.csv` registra ruta, tamaño y SHA-256 de cada log visible. Se comprobó que sus bytes coinciden con los logs `.log` de la copia original. `matriz-original.tar.gz` es la copia histórica íntegra en Git LFS: incluye también logs de las cinco bases, estados de cada PCAP y manifiestos de ejecución. Tras clonar, ejecutar `git lfs pull` antes de abrirla.

Revisión T1660 (diciembre de 2026): los logs individuales de dos capturas sustituidas corresponden a `netfli.redi773.com` y `digitalwe.com.br`. `matriz-original.tar.gz` sigue siendo el archivo íntegro de la ejecución anterior; no se modificó. La procedencia y el alcance de la sustitución están en `02-analysis/metadata/inventario/T1660_SUSTITUCION_20261227.md`.
