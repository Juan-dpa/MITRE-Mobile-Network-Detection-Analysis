# Estructura Mobile basada en el repositorio de Ignacio

La referencia es `Estructura_del_repositorio.docx` del tutor y el índice de `https://ait18.us.es/enterprise/`, consultado con `curl -k` por el certificado TLS del servidor. La web coloca `01-traffic/`, `02-analysis/` y `03-snort/` en la raíz. El GitHub original de Ignacio incluye scripts de replay y análisis, pero no código de generación de los PCAP ni capturas PCAP; la web revisada publica PCAP y logs individuales. Mobile añade `04-suricata/` y desplaza sus scripts IDS a `05-scripts/`.

| Ruta | Contenido Mobile | Relación con la referencia |
| --- | --- | --- |
| `01-traffic/attacks/pcaps/new/` | 33 PCAP finales de ataque, con sus nombres originales de la matriz. | Equivale a los PCAP finales `new/` de Ignacio. Los siete tratados por tamaño permanecen aquí: Mobile los preparó antes del estudio; no se usa `zFragmented/`. |
| `01-traffic/attacks/pcaps/old/` | 16 PCAP anteriores, solo capturas. | Conserva las versiones previas sin publicar código ad hoc de laboratorio. No son entradas de la corrida de diciembre. |
| `01-traffic/attacks/flows/` | Carpeta preparada; el marcado manual aún falta. | Ignacio publica un CSV de flujos por captura. `Attack_pcaps.csv` con su esquema completo también queda pendiente. |
| `01-traffic/clear/` | Procedencia del benigno y ruta prevista para los PCAP externos. | Los 537 PCAP usados constan en inventario, pero no se suben por volumen; el propio tutor publicó solo ejemplos benignos en su repositorio. |
| `02-analysis/01-logs/` | 10.260 logs RS individuales por `attacks|clear/<motor>/RS*`, manifiesto SHA-256 y archivo original en LFS. | Los logs visibles siguen la jerarquía individual de Ignacio. El archivo original conserva además los logs de bases, estados y manifiestos de ejecución. |
| `02-analysis/02-alerts/` | 76 CSV de recuentos por PCAP, SID y resúmenes separados por motor y tráfico. | Equivale a `number/` e `IDs/` de la web. Sus bytes históricos no se reescribieron. |
| `02-analysis/03-pruning/` | Directorio documentado, sin resultados validados. | La poda se publicará tras las correcciones y una corrida nueva. |
| `02-analysis/metadata/` y `validacion/` | Inventarios históricos y vigentes, reglas/versiones, hashes y pruebas previas. | Extensiones Mobile para preservar procedencia y distinguir prueba de resultado. |
| `03-snort/` y `04-suricata/` | Configuración histórica y firmas de cada motor. | Suricata replica el papel de `03-snort/`. Talos Registered permanece local por su licencia; su fuente y SHA-256 están documentados. |
| `05-scripts/` | Código de ejecución y análisis IDS, sin laboratorios de generación. | Corresponde a los scripts analíticos de Ignacio, con el motor Suricata añadido. |

El libro principal `Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx` está en la raíz. `Excel/` conserva solo ficheros auxiliares MITRE. Los nombres de PCAP permanecen estables en el Excel, logs y CSV. El inventario original de diciembre, con hash `98957978aa1934fdb1d5f976b3c4f8edbe3e5110a9a9544a4b0721153c65e025`, se guarda en `02-analysis/metadata/inventario/pcaps_historico_20261206.csv`; el inventario vigente `pcaps.csv` contiene las rutas nuevas y solo se usa para ejecuciones futuras.

Tras clonar, ejecutar `git lfs pull` para obtener el archivo original y las reglas ET Open grandes. Las configuraciones históricas mantienen sus rutas WSL y hashes originales. Para una nueva instalación, adaptar las rutas locales, obtener Talos Registered legítimamente y volver a validar con `-T`; no se presenta esa instalación como idéntica a la corrida histórica. El código y las copias de laboratorio se retiraron del árbol actual de Git sin borrarse del disco local; los commits anteriores no se han reescrito.

**Límites actuales:** faltan `Attack_pcaps.csv`, los CSV de marcado manual, la poda Mobile y los resultados FG/PA. La matriz Snort/Suricata de diciembre sigue siendo histórica y preliminar; las correcciones científicas están en `PLAN_REVISION_TUTOR_MOBILE.md`.
