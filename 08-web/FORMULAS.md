# Cálculos vigentes de la aplicación

La referencia de migración es la hoja `T4 (Rend) S<=4, FG>=1` del libro Mobile. El importador conserva para cada corrida los recuentos por motor, RS y prioridad; `metrics.py` calcula las tasas sin referencias a celdas.

| Cálculo | Origen vigente | Implementación |
| --- | --- | --- |
| PCAP de ataque con alerta | T4, fila 7 | Recuento de capturas con al menos una alerta para la selección. |
| PCAP sin alerta | T4, fila 9 | Capturas evaluadas menos capturas con alerta. |
| Detección por PCAP | T4, fila 17 | PCAP con alerta / PCAP de ataque evaluados. |
| FPR Detection y FPR | T4, filas 18–19 | Flujos benignos alertados distintos / todos los flujos benignos. Son la misma tasa en el modelo actual. |
| GM | T4, fila 20 | `sqrt(detección por PCAP × (1 − FPR))`. |
| FTTAR | T4, fila 26 | Alertas benignas distintas por firma y flujo / alertas de ataque distintas por firma y flujo; sin valor si el denominador es cero. |

Las filas 29–35 explican términos como precisión, F1 y recall; sus celdas de resultados están vacías tras retirar las estimaciones por flujo. No generan cifras nuevas. La poda de Tabla 5 usa las mismas definiciones para las dos configuraciones comparadas; queda pendiente hasta importar salidas de poda válidas. Las alertas brutas en un PCAP pueden incluir tráfico de fondo: la web las identifica como tales y no las atribuye automáticamente a una técnica. Una captura que incluye una técnica principal y otra colateral sigue siendo una sola captura.
