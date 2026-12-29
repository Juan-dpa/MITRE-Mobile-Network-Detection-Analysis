# Remapeo de direcciones de servicios emulados

Para evaluar los SID 2002752 y 13249 sin confundir la topología privada del laboratorio con la técnica Mobile, se reescribieron los extremos de servicios remotos emulados en 15 PCAP. Las capturas anteriores se guardaron en `01-traffic/attacks/pcaps/old/` con el sufijo `-private-before-public-20261227`. Los 33 nombres finales de `new/` no cambian.

El mapa completo y los hashes constan en `remapeo_ips_publicas.csv` y `pcaps_remapeados_sha256.csv`. Se usaron direcciones del espacio global `11/8` y `193/8`, asignado a terceros según el [registro IPv4 de IANA](https://www.iana.org/assignments/ipv4-address-space). **No son direcciones propias ni una atribución de los servicios reales**: solo sustitutos deterministas para estos PCAP de laboratorio. Su replay debe permanecer aislado de Internet.

Después de este remapeo, los PCAP de proxy de DressCode y FluBot recuperaron los puertos SOCKS 9002 y 4444 del escenario original. `pcaps_remapeados_sha256.csv` contiene sus hashes finales vigentes; los hashes de la versión intermedia con 1080 constan en `restauracion_puertos_proxy_sha256.csv`.

Se mantuvieron privadas las direcciones de víctimas, clientes y gateways locales. La red Wi-Fi controlada de Skygofree (`10.32.7.1`) sigue privada porque es un AP local; sus alertas de política se interpretarán por separado. En SS7, el extremo de puerto menor de cada asociación se representa con `11.77.*.1` y el otro con `10.77.*.2`. Es una elección de transporte, no una atribución de papel SS7.

Se modificaron IPv4 de cabecera y, cuando aparecían, los mismos literales dentro de DNS, SOCKS o HTTP. Los cambios conservan longitud de cada trama, número de paquetes, timestamps y secuencias TCP. Se recalcularon checksums IPv4, TCP y UDP. El CRC32C SCTP sigue siendo válido porque no cambió la carga SCTP. En XLoader y RedAlert, las respuestas DNS que antes devolvían `10/8` devuelven ahora las direcciones públicas del mapa.

**No se ejecutó el pipeline IDS/IPS.** Los logs, CSV y cifras del Excel de estos PCAP proceden de versiones anteriores y son provisionales. El SID 2002749 de Snort puede seguir alertando por el comportamiento aislado de `0.0.0.0/8`; este remapeo no pretende corregirlo. Las métricas finales deben incluir resultados brutos y sensibilidad excluyendo 2002749, 2002752 y 13249, tras resolver los demás hallazgos.
