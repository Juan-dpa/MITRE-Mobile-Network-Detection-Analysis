# Hallazgo 15: criterio común de flujos

El estudio cuenta **una conversación bidireccional por PCAP**, sin unir conversaciones de archivos distintos. TShark 4.6.5 extrae las cabeceras; `05-scripts/mobile/definicion_flujo.py` fija la identidad común. El identificador de método guardado en el JSON es `ip-bidireccional-v3`:

- TCP, UDP y SCTP: protocolo y par no dirigido de extremos IP:puerto.
- ICMP e ICMPv6: par de IP, clase de mensaje e identificador cuando existe. Solicitud y respuesta de eco comparten clase.
- IGMP: par de IP y tipo de mensaje.
- Otros protocolos IP: número de protocolo y par de IP. Un fragmento sin puertos TCP/UDP/SCTP no crea un flujo adicional.

El marcado de ataque conserva `tcp.stream` para relacionar sus etiquetas con la captura. Se comprobó que, en los 33 PCAP finales, dos streams TCP distintos no comparten la misma tupla bidireccional. Por ello, el criterio común produce los mismos **297 flujos totales** que los 33 CSV publicados en `01-traffic/attacks/flows/`. De ellos, 91 son la unión de flujos principales y colaterales; los recuentos separados son 85 y 33, con solapamientos que se cuentan una sola vez en la unión.

Los 537 PCAP benignos se recontaron con TShark y la misma definición. El resultado es **101.441 flujos**, igual al total agregado anterior, y 34.873.508 paquetes IP. `recuento_flujos_benignos_por_pcap.csv` permite comprobar la suma por captura. Los 537 nombres y tamaños coinciden con `pcaps.csv`. Las capturas benignas se conservan fuera de Git por su volumen; `denominador_benigno_historico_20261206.json` preserva la definición previa.

En `(A) Ataques` del Excel, el total de flujos de bienlinea seguía en **78** y el de onlinemen en **36**, cifras anteriores a la limpieza de sus PCAP. Los PCAP finales tienen **13** y **3**. Se corrigieron esas dos entradas y Excel recalculó sus fórmulas: la suma de flujos de los 33 PCAP pasa de **395** a **297**. El denominador benigno del libro sigue en **101.441**. Se guardó el libro con Microsoft Excel; el archivo ZIP abre correctamente y conserva sus 18.569 fórmulas. En `Resumen IDS` se añadió una nota visible: las tasas de ataque que todavía combinan flujos de PCAP corregidos con alertas IDS anteriores son **provisionales** hasta repetir Snort y Suricata. No se modificaron capturas, alertas ni logs históricos.

Para reproducir el recuento benigno: ejecutar `05-scripts/mobile/contar_flujos_benignos.py` con `--pcaps` apuntando a los 537 PCAP locales, `--tshark`, `--checkpoint`, `--salida` y `--desglose`. El checkpoint incluye la versión del criterio e impide reutilizar resultados de otro método.
