# Hallazgo 24: qué compara Snort frente a Suricata

**Decisión del autor:** Suricata queda fuera de la comparación final. Se había incorporado para aprovechar Echap en su formato nativo; Echap no aportó alertas en la corrida revisada. El objetivo principal vuelve a ser Snort frente a FortiGate y Palo Alto. Los resultados Suricata se conservan como exploración histórica y el código sigue disponible si otro ruleset justifica reabrir la decisión.

| Fuente | Snort 2.9 | Suricata 8 | Diferencia relevante |
| --- | ---: | ---: | --- |
| Talos base | 16.042 | 10.719 | Snort incluye 10.764 reglas de texto, 4.830 SO y 448 de preprocesador; Suricata conserva 10.719 de texto tras excluir 45 incompatibles. |
| Talos CD | 54.693 | 48.872 | Snort incluye 49.414 de texto, 4.830 SO y 449 de preprocesador; Suricata conserva 48.872 de texto tras excluir 542. |
| ET Open base | 51.368 | 51.826 | Son ediciones nativas distintas del proveedor; Suricata excluye nueve incompatibles. |
| ET Open CD corregido | 67.383 | 67.875 | También son ediciones distintas; se retiraron las 136 `GPL DELETED` de cada una. Los números históricos eran 67.519 y 68.011. |
| Echap | 1.923 | 994 | Las 994 reglas Suricata dieron lugar a 1.923 reglas Snort por la adaptación de DNS TCP/UDP; se probó equivalencia solo para los patrones ensayados. |

Las alertas Snort de preprocesador conservan **GID:SID** en los logs y deben analizarse como tales. Por ejemplo, en una prueba histórica con Talos CD sobre un benigno grande, Snort emitió 267 alertas de preprocesador y Suricata ninguna; ese caso estuvo además afectado por la inspección HTTP indebida de 443, corregida en el hallazgo 16. No prueba por sí solo mayor capacidad de detección de Snort. Tampoco se debe dividir la detección por el número de reglas: firmas distintas pueden cubrir el mismo tráfico y una firma puede producir muchas alertas.

El profesor había planteado comparar solo firmas de texto comunes o explicar las diferencias entre conjuntos nativos. **Ninguna de esas dos opciones se adopta ahora para la comparación principal**, porque Suricata se retira de su alcance. Si se reabre, habrá que formular de nuevo la pregunta experimental y elegir entonces el criterio de comparación.

Las cifras de esta nota explican la exploración ya ejecutada; no deben trasladarse como comparación de motores a las conclusiones finales. El Excel integrado aún contiene columnas Suricata históricas. Antes de cerrar las tablas definitivas habrá que presentarlas fuera del análisis principal, conservando el archivo de evidencia y sin interpretar sus cifras como resultados Snort/NGFW.
