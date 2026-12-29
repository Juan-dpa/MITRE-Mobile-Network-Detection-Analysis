# Depuración de las cuatro capturas T1660

Se conservaron únicamente las consultas y respuestas DNS del dominio de phishing y los flujos TCP hacia su IP resuelta. Los flujos de otros servicios se retiraron. No se suprimieron paquetes del sitio atacado. Las versiones previas están en `01-traffic/attacks/pcaps/old/`.

| PCAP actual | Dominio / IP web | Tratamiento | SHA-256 previo | SHA-256 depurado |
| --- | --- | --- | --- | --- |
| `T1660_netfli.redi773.com-preparado.pcapng` | `netfli.redi773.com` / `104.21.36.210` | DNS y una sesión TCP; 2 tramas TCP resegmentadas | `3ea257a655562bb727d8f76a94a4e400a3a2e25cc2703616d66f495f4424d1f9` | `267a026d031c24eb6e8ca8186756d3aa5d688910ab10e7181515737a1b4df475` |
| `T1660_digitalwe.com.br-preparado.pcapng` | `digitalwe.com.br` / `50.116.87.74` | DNS y una sesión TCP; 5 tramas TCP resegmentadas | `af3a57b11d066a2d5176e2e3af82f89510d8a69ddb872794f2937eeb14417aeb` | `6ab9105895d956c8b7601eb0f3c32678581229824e5deec69c218d1ba35149b1` |
| `T1660_bienlinea.puntosbi.com-preparado.pcapng` | `bienlinea.puntosbi.com` / `89.163.155.33` | DNS y siete sesiones TCP; ninguna trama restante necesita resegmentación | `51f45dc706977fc8862ed368e1ca3279099d89dae3f4fb492fc35a6eb60ca066` | `903ffbb6e4bc20814f422673e915d99c459342150804523a9f73260508c66e14` |
| `T1660_onlinemenubasvurulari.sbs-preparado.pcapng` | `onlinemenubasvurulari.sbs` / `51.254.136.105` | DNS y dos sesiones TCP; 29 tramas TCP resegmentadas | `3f444e30280f1eebe6dbe7100ecf018dacdd12f1bf0c6461c0725e4f12b646e5` | `25140f801202808c8feb98b250e833779c073ed367cb2e8f37a7171fca7814f4` |

El filtrado incluyó `ip.addr == IP_DEL_SITIO` y los paquetes DNS UDP cuya consulta contiene el dominio del sitio. En `bienlinea` se descartaron también consultas DoH de fondo, pues la consulta y respuesta DNS UDP del sitio ya están presentes. En las otras dos capturas nuevas el tráfico de fondo se había retirado al prepararlas; aquí se resegmentaron sus tramas grandes.

El PCAP final de `bienlinea` conserva cuatro tramas TCP de cierre añadidas durante una preparación anterior (238–241). No proceden de la captura original ni representan el ataque.

Las tramas TCP de más de 1514 bytes se dividieron en segmentos consecutivos. Se ajustaron número de secuencia, longitud IP y checksums, y se conservaron los bytes originales de la carga TCP y los bloques de secretos TLS del PCAPNG. **No se usó fragmentación IP.** No se modificaron los SYN ni las direcciones. La comparación de bytes TCP antes/después fue idéntica en cada dirección.

Comprobación de las versiones finales: Netflix, 35 paquetes, 1 SYN, máximo 1514 B; Qantas Money, 62 paquetes, 1 SYN, máximo 1514 B; bienlinea, 241 paquetes, 7 SYN, máximo 1384 B; onlinemenubasvurulari, 1317 paquetes, 2 SYN, máximo 1514 B. TShark descifra al menos una respuesta HTTP 200 en cada PCAP y muestra DNS del dominio correspondiente. No se ejecutó Snort ni Suricata tras esta depuración.

**Estado de resultados:** los logs, CSV y cifras IDS del Excel se obtuvieron con versiones anteriores de estos cuatro PCAP y están obsoletos para T1660. También deben revisarse los recuentos de tramas y flujos del Excel/CSV. Se recalcularán cuando se hayan resuelto los demás problemas del documento del tutor. Hasta entonces no deben interpretarse como resultados de las capturas depuradas.
