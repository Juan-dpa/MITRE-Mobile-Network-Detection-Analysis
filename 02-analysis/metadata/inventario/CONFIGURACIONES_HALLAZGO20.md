# Hallazgo 20: configuraciones y pruebas de carga

## Corrida histórica del 6–7 de diciembre de 2026

Las configuraciones exactas están publicadas en `03-snort/config/historica/matriz-20261206T134649Z/` (cinco archivos `snort_*.conf`) y en `04-suricata/config/historica/matriz-20261206T134649Z/suricata_mobile.yaml` (un YAML común; Suricata selecciona cada conjunto de reglas con `-S`). Los diez comandos, sus salidas completas y sus estados `-T` están en `02-analysis/01-logs/matriz-original.tar.gz`, bajo `resultados/<motor>/validacion/<base>/`. El archivo se distribuye con Git LFS. Los manifiestos de `resultados/<motor>/ejecuciones/<base>/manifest.json` contienen hashes SHA-256 del binario, la configuración, las reglas y el inventario.

Se leyeron los diez `estado.json` directamente del archivo original y se comparó el hash `config` de cada manifiesto con la configuración histórica publicada. Todos tienen salida 0, reglas cargadas iguales a las esperadas, cero fallidas u omitidas y **hash de configuración coincidente**.

| Base física | Snort cargadas | Suricata cargadas |
| --- | ---: | ---: |
| Talos | 16.042 | 10.719 |
| ET Open | 51.368 | 51.826 |
| Talos CD | 54.693 | 48.872 |
| ET Open CD | 67.519 | 68.011 |
| Echap | 1.923 | 994 |

RS1, RS2, RS4, RS5 y RS7 son esas cinco bases. RS3, RS6, RS8 y RS9 son **uniones de los logs**, según `05-scripts/config/rulesets.json` y `05-scripts/mobile/fusionar.py`: no hubo un motor cargando todas las firmas juntas ni un `-T` adicional para esas uniones. Por tanto, las diez pruebas anteriores cubren todas las ejecuciones físicas de la corrida, pero no prueban una configuración combinada que no se ejecutó.

## Configuración corregida para el próximo replay

El hallazgo 16 retiró 443 y 8443 de HTTP Inspect en Snort: `03-snort/config/validacion-hallazgo16/` conserva las cinco configuraciones regeneradas y sus cinco pruebas `-T`. Después, el hallazgo 18 retiró 136 firmas `GPL DELETED` de ET Open CD: `03-snort/config/validacion-hallazgo18/` valida la configuración Snort CD corregida con **67.383** reglas y `04-suricata/config/validacion-hallazgo18/` valida Suricata CD con **67.875**, cero fallidas y cero omitidas. `04-suricata/config/validacion-hallazgo19/` confirma la base ET Open sin cambios con **51.826**. Talos y Echap no cambiaron de contenido en los hallazgos 17–19; su carga histórica y, para Snort, la nueva plantilla del hallazgo 16 están comprobadas.

**Límite:** los `-T` nuevos verifican carga, no sustituyen los resultados IDS anteriores. Al repetir la matriz, el ejecutor debe guardar nuevos manifiestos, configuraciones y validaciones junto con la nueva corrida. Talos Registered es local por licencia; su paquete y SHA-256 están documentados, pero no se redistribuye en Git.
