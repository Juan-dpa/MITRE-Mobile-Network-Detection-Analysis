# Puertos SOCKS de DressCode y FluBot

Las capturas originales de laboratorio en `01-traffic/attacks/pcaps/old/` usaban SOCKS sobre TCP/9002 en DressCode y TCP/4444 en FluBot. Las versiones finales anteriores usaban TCP/1080, el puerto registrado para SOCKS. Las versiones con 1080 se conservaron en `old/` con el sufijo `-port1080-before-restore-20261227`. Los nombres de los PCAP finales no cambiaron.

| PCAP | Puerto SOCKS final | Corrección en la orden de control | Cabeceras TCP corregidas |
| --- | ---: | --- | ---: |
| `S0300-DressCode-T1604-proxy.pcap` | 9002 | `CREATE,11.230.30.20,9002` | 13 |
| `S1067-FluBot-T1604-proxy.pcap` | 4444 | El C2 envía `0x115c` en vez de `0x0438` | 9 |

El número, tamaño y tiempo de los paquetes y las secuencias TCP permanecen iguales. Se recalcularon los checksums TCP de los paquetes cambiados. Los hashes de ambas versiones están en `restauracion_puertos_proxy_sha256.csv`. Los PCAP separados de explotación T1428 no se modificaron por este hallazgo.

T1604 sigue siendo la técnica principal de ambas capturas de proxy. Con el puerto de SOCKS distinto de 1080, T1509 aparece como técnica colateral en la misma conexión. Cada captura contiene una conexión SOCKS de este tipo; no se añade una fila nueva al Excel. Los puertos 9002 y 4444 son elecciones del laboratorio permitidas por el funcionamiento del malware, no indicadores históricos de esas familias.

Se mantienen los nombres `T1604-proxy`: identifican la técnica principal y ya enlazan el inventario, el Excel y los logs históricos. T1509 queda identificado en la columna de ataques colaterales y en este documento. Cambiar solo el nombre del PCAP rompería esas referencias sin aportar una captura nueva.

**Resultados IDS:** los logs y CSV existentes pertenecen a los PCAP anteriores con 1080. La regla 2100615 de ET Open alerta por un SYN hacia TCP/1080, sin inspeccionar el intercambio SOCKS. Por ello, su alerta histórica en DressCode no se puede atribuir a los PCAP finales con 9002. No se repitió el pipeline; esas cifras permanecen marcadas como obsoletas hasta cerrar los demás hallazgos.
