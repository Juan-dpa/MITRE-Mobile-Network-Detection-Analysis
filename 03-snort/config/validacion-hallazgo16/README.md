# Hallazgo 16: puertos TLS fuera de HTTP Inspect

La plantilla activa `../snort_mobile_base.conf` excluye `443` y `8443` de `HTTP_PORTS` y de `http_inspect_server`. Ambos puertos permanecen en `stream5_tcp` y en `preprocessor ssl`: Snort sigue reconstruyendo esas sesiones y tratándolas como TLS. `FILE_DATA_PORTS` deriva de `HTTP_PORTS` y hereda la exclusión. Las cinco configuraciones de `../historica/matriz-20261206T134649Z/` se conservan sin cambios.

Los cinco `snort_*.conf` de este directorio se generaron con `05-scripts/mobile/generar_snort_conf.py` a partir de la nueva plantilla y los mismos rulesets locales de WSL. Al compararlos con las configuraciones históricas, **solo cambian las dos líneas de puertos HTTP**. Las rutas absolutas que contienen corresponden a esa instalación WSL; en otro equipo se regeneran con el mismo script y las rutas de su instalación.

Se validó cada configuración con `/home/juadelavi/snort2-mobile-validation/install/bin/snort` (Snort 2.9.20), mediante `-T -c <config> -l <directorio-de-log>`. Los ficheros `validacion_*.log` son la salida completa de esas pruebas; las cinco terminaron con código cero y `Snort successfully validated the configuration!`.

| Configuración | Reglas leídas |
| --- | ---: |
| Talos Registered | 16.042 |
| Talos Registered CD | 54.693 |
| ET Open | 51.368 |
| ET Open CD | 67.519 |
| Echap | 1.923 |

Los recuentos son los mismos que en la carga anterior. No hay errores fatales en estos cinco logs. Los avisos son sobre normalización desactivada fuera del modo inline, `flowbits` sin pareja y, en ET Open, una opción `threshold` obsoleta. No indican rechazo de reglas en esta validación.

SHA-256 de la plantilla anterior: `e65665711911f22c9255f7f707f3329f10377b1404dc6a2b63c06933b2464c1a`. SHA-256 de la corregida: `d5112e7ce133312465c988bc3750f5756c44b1a67f7c5965b3ec41df4d47e4a3`.

**Pendiente:** repetir Snort sobre los PCAP de la matriz tras completar los demás hallazgos que cambian reglas y capturas. La plantilla común alimenta las nueve combinaciones RS de Snort, por lo que todas son potencialmente afectadas; Suricata no usa esta configuración. `-T` prueba carga, no mide cómo cambian las alertas. Los logs de la corrida anterior siguen siendo históricos; no se han sobrescrito.
