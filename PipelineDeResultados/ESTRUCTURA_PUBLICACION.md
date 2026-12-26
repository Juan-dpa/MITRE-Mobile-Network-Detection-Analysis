# Estructura de publicación Mobile

La referencia para este mapa es `Estructura_del_repositorio.docx`, facilitado por el tutor, y el índice de `https://ait18.us.es/enterprise/`, consultado el 25 de diciembre de 2026 con `curl -k` porque el certificado del servidor no supera la validación TLS de Windows. El índice web muestra `01-traffic/`, `02-analysis/` (con `01-logs/`, `02-alerts/` y `03-pruning/`) y `03-snort/`. El DOCX menciona además `04-scripts/`, que no figura en el índice web actual. Se conservan las rutas del pipeline Mobile para no romper el ejecutor, el inventario ni el Excel. Los nombres de PCAP permanecen estables en inventario, logs y CSV; las 36 filas académicas del Excel se relacionan con 33 PCAP únicos mediante `inventario/mapa_ataques_tecnicas.csv`.

| Función de la estructura de referencia | Ruta Mobile publicada | Estado |
| --- | --- | --- |
| `01-traffic/attacks`, `01-traffic/clear` | `../PCAPs/`, `inventario/pcaps.csv`, `inventario/mapa_ataques_tecnicas.csv` | Se publicaron 33 PCAP de ataque. Los 537 PCAP benignos constan en el inventario, pero están excluidos de Git por tamaño y deben obtenerse del dataset de origen. Falta `Attack_pcaps.csv` con los campos del modelo y falta un CSV de marcado manual por cada captura de ataque. No se renombran las capturas para simular que existen esos ficheros. |
| `02-analysis/01-logs/attacks`, `clear` | `resultados/matriz-20261206T134649Z/matriz-original.tar.gz`, dentro de `resultados/<motor>/logs/` y `ejecuciones/` | Evidencia histórica íntegra en Git LFS: logs, estados y manifiestos de Snort y Suricata, segregados por motor. FG/PA aún no ejecutados. |
| `02-analysis/02-alerts/IDs`, `number` | `resultados/matriz-20261206T134649Z/resultados/<motor>/intermedios/` | 76 CSV de firmas, alertas por PCAP y resúmenes. Los CSV históricos de SID no incorporan GID. |
| `02-analysis/03-pruning` | Código de optimización en `codigo/mobile/` | La poda Mobile requiere corregir los hallazgos del plan y una corrida nueva; no se publican tablas de poda como si estuvieran validadas. |
| `03-snort/config`, `03-snort/rules` | `config/`, `config/historica/<corrida>/`, `rulesets/snort/` | Configuraciones exactas e históricas; ET Open y Echap publicados. Talos Registered se identifica por versión y SHA-256, pero el paquete y sus derivados no se redistribuyen públicamente. |
| `04-scripts` | `codigo/mobile/` | Ejecución, generación de reglas, agregación, validación e integración histórica del Excel. |
| Suricata, ausente en la referencia ICS | `rulesets/suricata/`, `config/historica/<corrida>/suricata_mobile.yaml`, `resultados/<corrida>/resultados/suricata/` | Mismas funciones y separación que Snort. |

Las pruebas preliminares y de carga `-T` se entregan aparte en `validacion/evidencia_validacion_2026.tar.gz`; no forman parte de los recuentos de la matriz principal.

## Obtención y verificación

Tras clonar, ejecutar `git lfs pull` para obtener los ficheros grandes. El índice `inventario/artefactos_publicacion.csv` contiene ruta, bytes y SHA-256. `inventario/rulesets.json` registra URLs y hashes de los paquetes fuente. El usuario con acceso legítimo a Talos Registered debe descargar el paquete exacto y verificar su huella antes de generar sus variantes locales con los scripts de `codigo/mobile/`. Nunca se necesita incluir el Oinkcode en el repositorio.

Las configuraciones de `config/historica/<corrida>/` son una fotografía de la corrida y contienen las rutas de aquella instalación WSL; sus hashes se comparan con los manifiestos de ejecución. Para repetirla en otra máquina se adaptan esas rutas y se vuelve a registrar el nuevo hash, sin sobrescribir la fotografía. `config/ejecucion_wsl.local.json` contiene rutas de máquina y permanece ignorado. La nueva configuración no puede reclamar identidad binaria con la corrida histórica si cambian Snort, Suricata, reglas o dependencias.

El libro Excel está en `../Excel/`, fuera de las entradas del replay. La versión publicada es histórica y sigue sometida a las correcciones metodológicas de `../PLAN_REVISION_TUTOR_MOBILE.md`.

La correspondencia de esta tabla es funcional y no constituye una réplica literal de la jerarquía web. La revisión de resultados IDS puede comenzar con Excel, CSV y logs publicados; la revisión plena de capturas, flujos marcados y reproducción autónoma permanece incompleta por los elementos indicados arriba y por la licencia de Talos Registered.
