# Corrección de direcciones en tres capturas SS7

> Esta es la etapa intermedia que sustituyó las direcciones de bucle local por `10.77.*`. Esas capturas intermedias están ahora en `01-traffic/attacks/pcaps/old/` con el sufijo `-private-before-public-20261227`. Los PCAP finales de `new/` usan `11.77.*.1` para el extremo de puerto menor. Véanse mapa y hashes finales en `REMAPEO_IPS_PUBLICAS_20261227.md`.

Las capturas originales de JSS7 Attack Simulator usaban `127.0.0.1` como origen y destino, MAC `00:00:00:00:00:00` en ambos extremos y CRC32C SCTP a cero. Se conservan sin cambios en `01-traffic/attacks/pcaps/old/` con el sufijo `-loopback-original`.

La reescritura distingue cada asociación SCTP por su par de puertos. Para cada par, el puerto menor se representa como el extremo `.1` y el mayor como `.2`. Es una identidad de transporte para hacer reproducible el PCAP; **no atribuye esos extremos a HLR, MSC, atacante u otro papel SS7**. Los identificadores y mensajes MAP originales permanecen en la carga.

| Par SCTP | Extremo puerto menor | Extremo puerto mayor |
| --- | --- | --- |
| `8015-8016` | `10.77.1.1`, `02:77:00:01:00:01` | `10.77.1.2`, `02:77:00:01:00:02` |
| `8019-8020` | `10.77.2.1`, `02:77:00:02:00:01` | `10.77.2.2`, `02:77:00:02:00:02` |
| `8021-8022` | `10.77.3.1`, `02:77:00:03:00:01` | `10.77.3.2`, `02:77:00:03:00:02` |
| `8049-8050` | `10.77.4.1`, `02:77:00:04:00:01` | `10.77.4.2`, `02:77:00:04:00:02` |
| `8051-8052` | `10.77.5.1`, `02:77:00:05:00:01` | `10.77.5.2`, `02:77:00:05:00:02` |
| `8053-8054` | `10.77.6.1`, `02:77:00:06:00:01` | `10.77.6.2`, `02:77:00:06:00:02` |

| PCAP final | Paquetes | Máxima trama | SHA-256 original | SHA-256 reescrito |
| --- | ---: | ---: | --- | --- |
| `T1430.002_SS7_ATI.pcap` | 34 | 306 B | `7fadc50a0a39935a3944771e087f7ea15d6b09f845980dfff1fa8680612f8095` | `596eb82d14ecb8ba539a65f8ee3efaba6c994dcfeb5a0715f5174f54d68e476b` |
| `T1430.002_SS7_PSI.pcap` | 34 | 306 B | `1af8356177c7feae19b7e159e917312f0d023041dbf41d662054b0a5f20e4845` | `fe79e2f795f2a8f6299916817915d8582f874cdb11e7af4c9df6c5bf950a5205` |
| `T1430.002_SS7_SMS.pcap` | 95 | 306 B | `441bdcd191d7855488e5928a7f506fc1bcad9a46a6c2e710192415fb07d55b3b` | `518d13827c04993845ec162a7e59a753343e02efde27352a3282eab869f8d2e2` |

En cada trama se modificaron solamente las MAC, las IP, el checksum de la cabecera IPv4 y el CRC32C SCTP. Se calculó CRC32C sobre el segmento SCTP completo con su campo de checksum a cero y se escribió en el orden de bytes requerido por SCTP; Wireshark validó después cada checksum. El código local verificó el vector estándar `123456789 → e3069283`, los checksums resultantes, el mismo número y orden de tramas, las mismas marcas de tiempo y la igualdad byte a byte de los chunks SCTP/MAP. No se modificaron puertos, etiquetas de verificación, secuencias, fragmentación ni contenido de ataque.

**Resultados:** los logs y CSV IDS/IPS publicados para SS7 corresponden a los PCAP de bucle local y no describen estas versiones. No se ha repetido el pipeline. Deben volver a calcularse al cerrar los demás hallazgos del tutor; las alertas disparadas por `127.0.0.1` no se trasladarán a estas capturas.
