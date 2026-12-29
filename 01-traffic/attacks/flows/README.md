# Marcado manual de flujos

Esta carpeta contiene un CSV por cada uno de los 33 PCAPNG finales de `../pcaps/new/`, con el mismo nombre base. Las etiquetas provienen del análisis de las capturas y de los recuentos documentados en `02-analysis/metadata/inventario/`, no de alertas IDS.

## Formato

Se conservan las 14 columnas definidas para el marcado de Ignacio, en este orden: `Flow Number`, `Seq`, `Start TimeStamp`, `Finish TimeStamp`, `Protocol`, `Src IP`, `Src Port`, `Dst IP`, `Dst Port`, `ICMP ID`, `Type`, `ID Sub/Technique`, `#Attack Messages` y `#Attack Instances`. Cada dirección del tráfico tiene una fila; las dos direcciones de una conversación comparten `Flow Number`. La clasificación y los recuentos se anotan una vez por conversación. `Type` es `P` para la técnica principal, `C` para una técnica colateral sin principal en ese flujo y `L` para tráfico no atribuido al ataque estudiado.

Se añade al final `Collateral technique IDs` para registrar las técnicas colaterales que compartan un flujo `P` con la principal. Así, un flujo compartido aparece una sola vez en el recuento total y conserva ambas etiquetas. No se duplican filas ni se supone que compartir una conversación equivale a compartir una instancia. Si no hay colateral en el flujo, esta columna queda vacía. Esta ampliación no es una particularidad exclusiva de Mobile.

`#Attack Messages` cuenta los paquetes de datos de ataque asignados a esa conversación. `#Attack Instances` suma las instancias principales y colaterales atribuidas a ella; si una acción recorre varios flujos, su instancia se asigna a un solo flujo, aunque sus mensajes se repartan. En un flujo `P` con colateral, ambos recuentos son **totales del flujo**, sin duplicar mensajes. Las filas `L` y las direcciones de retorno no repiten etiquetas ni recuentos. Aquí `L` designa tráfico de contexto que no se atribuye a las técnicas estudiadas; no afirma que su origen sea benigno fuera de este experimento.

En el escenario SS7 `intercept:sms`, la secuencia colateral no tiene un ID ATT&CK Mobile independiente declarado en el estudio. Se registra con ese nombre y la aclaración `sin ID ATT&CK`, en lugar de asignarle una técnica inventada. Incluye la secuencia de `UpdateLocation` y entrega de SMS; la técnica principal T1430.002 sigue referida a las consultas SRI-SM.

Las IP, los puertos, el protocolo, las direcciones y los tiempos se extraen con TShark de cada PCAPNG. La identidad bidireccional de la conversación se define en `05-scripts/mobile/definicion_flujo.py` y es la misma que se usa para contar los PCAP benignos: par IP:puerto para TCP, UDP y SCTP; ICMP por clase e identificador; IGMP por tipo. Los ID `tcp.stream` y los pares de puertos SCTP permiten relacionar los flujos con el marcado previo; se comprobó que los 33 PCAP finales no reutilizan una tupla TCP entre varios `tcp.stream`. La selección de flujos de ataque y la asignación de instancias proceden de `recuentos_flujos_ataque.csv`, `recuentos_ataques_pcap.csv` y las notas de las muestras. Los mensajes con tramas numeradas se asignan a su flujo real; los grandes canales TeleRAT y LightSpy usan el desglose por `tcp.stream` documentado en `README_RECUENTOS_ATAQUES.md`. No se incluyen tramas sin IP. Los CSV marcan flujos, no todas las tramas individualmente.

Para regenerar los CSV desde los PCAP y los recuentos revisados: `python 05-scripts/mobile/marcar_flujos_ataque.py --tshark <ruta-a-tshark>`. El script verifica el SHA-256 de cada PCAP y que las sumas de mensajes e instancias coincidan con el inventario.

Los CSV son una referencia de verdad terreno para revisión manual. Los scripts actuales del pipeline no los leen para calcular las métricas publicadas. Cualquier cálculo futuro que pase a consumirlos deberá indicarse expresamente.
