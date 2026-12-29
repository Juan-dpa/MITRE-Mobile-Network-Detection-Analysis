# Resegmentación TCP de Drinik one-way

El PCAP final `S1054-Drinik-T1481.003-one-way.pcap` tenía ocho tramas TLS mayores de 1514 B (máximo 2719 B). Se dividió la carga TCP de esas tramas en segmentos Ethernet de hasta 1514 B, sin fragmentación IP. La versión anterior está en `01-traffic/attacks/pcaps/old/` con el sufijo `-before-resegment-20261227`.

- Paquetes: 136 antes; 144 después.
- SYN, FIN, RST, direcciones y puertos: sin cambios.
- Bytes de la carga TCP por flujo y dirección: idénticos antes y después.
- Las tramas resegmentadas conservan su instante de captura; los tiempos siguen en orden.
- Checksums IPv4/TCP de las nuevas tramas: recalculados y comprobados.
- SHA-256 anterior: `9d5ad81f8fb8f74b819c3ca0826f8cf764cdd0d4e6ab5049c02ac02f4cfaacd1`.
- SHA-256 final: `a44e88024326984a9b9748373151c82e1324eb47de5f97b2e101ce4c405fc5fe`.

**Resultados pendientes:** los logs y CSV IDS existentes corresponden al PCAP anterior. La cifra de mensajes de ataque del Excel debe contrastarse con el marcado final; dividir paquetes TCP no crea una nueva instancia de la técnica.
