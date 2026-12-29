# Hallazgo 18: firmas `GPL DELETED` en ET Open CD

El preparador de ET Open CD ya excluía los mensajes `DELETED` y `ET DELETED`, pero dejaba pasar `GPL DELETED`. En el paquete fuente de la corrida histórica hay 136 reglas comentadas con esa marca en cada versión, Snort y Suricata. La variante CD las activó. El paquete fuente y los logs de la corrida anterior se conservan sin cambios.

`05-scripts/mobile/preparar_etopen_cd.py` excluye ahora las tres marcas. Se regeneraron los archivos CD a partir de sus fuentes originales. En Suricata se mantuvieron además las nueve exclusiones por incompatibilidad ya documentadas en `etopen_suricata_cd_exclusiones.json`. Se comprobó que cada archivo nuevo es exactamente el anterior menos las 136 reglas marcadas, sin otras diferencias de firmas. Los hashes anteriores y nuevos están en `etopen_cd_hallazgo18.json`.

| Motor | Candidatas CD antes | Candidatas CD después | Cargadas después |
| --- | ---: | ---: | ---: |
| Snort 2.9.20 | 67.519 | 67.383 | 67.383 |
| Suricata 8.0.8 | 68.020 | 67.884 | 67.875 |

La prueba `snort -T` de `03-snort/config/validacion-hallazgo18/snort_T.log` terminó con 67.383 reglas leídas y configuración validada. La prueba `suricata -T --init-errors-fatal` de `04-suricata/config/validacion-hallazgo18/suricata.log` terminó con 67.875 reglas cargadas, cero fallidas y cero omitidas. Estas pruebas solo verifican carga; no reproducen PCAP.

La firma retirada **SID 2100542**, «GPL DELETED IRC nick change», sí alertó en el PCAP histórico BusyGasper T1481.002: una vez en Snort y dos en Suricata por RS5. RS6 y RS9 incorporan la misma base y muestran esas alertas también; no son nueve detecciones independientes. No se halló ese SID ni otro de los 136 en los CSV agregados de alertas benignas de esas combinaciones. En el mismo PCAP hay alertas de firmas IRC vigentes, como SID 2002024. Las cifras definitivas de RS5, RS6 y RS9 requieren un nuevo replay con las reglas corregidas, junto con los demás cambios pendientes en capturas y configuración. Las tablas históricas no se han recalculado a mano.
