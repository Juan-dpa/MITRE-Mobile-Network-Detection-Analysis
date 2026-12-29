# Análisis IDS Mobile

La evidencia de la corrida `matriz-20261206T134649Z` se organiza como en el repositorio de referencia:

La corrida incluye Suricata como exploración histórica. La comparación principal vigente del TFG se limita a Snort frente a FortiGate y Palo Alto; se conservan los datos Suricata para trazabilidad y posible reutilización.

| Etapa | Contenido |
| --- | --- |
| [01-logs](01-logs/) | Logs individuales RS por tráfico y motor, hashes y archivo original con estados, manifiestos y logs de base. |
| [02-alerts](02-alerts/) | Recuentos CSV por PCAP, SID y resúmenes para Snort y Suricata. |
| [03-pruning](03-pruning/) | Reservado para resultados de poda validados. |
| [metadata](metadata/) | Inventarios, versiones, hashes, criterios y documentación histórica de la corrida. |
| [validacion](validacion/) | Pruebas previas de carga y compatibilidad, separadas del resultado experimental. |

El libro de resultados está en la raíz: [Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx](<../Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx>). El ejecutor de `../05-scripts/mobile/` usa un runtime separado (`02-analysis/runtime/` o el directorio WSL indicado en la configuración local) y no reescribe estos resultados históricos. Los límites de la corrida y las correcciones pendientes se describen en [AUDITORIA.md](AUDITORIA.md).
