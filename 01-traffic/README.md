# Tráfico del estudio Mobile

- `attacks/pcaps/new/`: 33 PCAPNG finales de ataque, con nombres únicos. Algunas capturas se corrigieron después de la matriz IDS histórica; véase `../02-analysis/metadata/inventario/REMAPEO_IPS_PUBLICAS_20261227.md`.
- `attacks/pcaps/old/`: versiones anteriores conservadas para comparación, incluidas las previas al remapeo de IP. No son entradas de la próxima matriz IDS.
- `attacks/pcap_rutas_originales.csv` y `attacks/pcap_rutas_antiguas.csv`: ruta anterior, ruta actual y SHA-256 de cada traslado. No describen el etiquetado de flujos.
- `attacks/mapa_nombres_pcapng.csv`: correspondencia entre los nombres de la última etapa previa y los 33 nombres actuales, con hashes. Los cuatro PCAPNG de phishing se copiaron sin alterar sus secretos TLS integrados; en los demás no se añadieron keylogs de otras sesiones.
- `attacks/flows/`: 33 CSV de marcado, uno por PCAP final, con los flujos principales, colaterales y de contexto.
- `clear/`: procedencia del dataset benigno. Los 537 PCAP externos usados en la corrida constan en el inventario, pero no se publican por su volumen.

El inventario vigente para una **nueva** ejecución está en `../02-analysis/metadata/inventario/pcaps.csv` y espera los benignos bajo `clear/pcaps/`. El inventario con las rutas originales de la corrida histórica se preserva, sin alterar sus bytes, en `../02-analysis/metadata/inventario/pcaps_historico_20261206.csv`. Sus resultados siguen identificados por el manifiesto original de la corrida.

La conversión de los 29 PCAP clásicos a PCAPNG conservó todas las tramas y sus tiempos. La corrida IDS anterior no se recalculó: sus logs y CSV conservan los nombres y el contenido de aquella ejecución. El mapa de nombres permite relacionarlos, pero sus cifras no representan necesariamente las capturas finales corregidas.

Los PCAP finales de proxy de DressCode y FluBot usan los puertos SOCKS 9002 y 4444 del escenario original. Las versiones intermedias con 1080 y los hashes de ambas etapas se documentan en `../02-analysis/metadata/inventario/RESTAURACION_PUERTOS_PROXY_20261227.md`.

Retoques TCP declarados: bienlinea, cuatro tramas de cierre añadidas (238–241); DressCode proxy, ACK añadido (43); XLoader proxy, cierre ajustado al derivar la captura (FIN 8 y RST 11). No son mensajes del ataque. Los originales se conservan en `attacks/pcaps/old/`.

Drinik T1481.003 se resegmentó para que sus tramas no superen 1514 B. La versión anterior y los hashes figuran en `../02-analysis/metadata/inventario/DRINIK_RESEGMENTACION_MTU_20261227.md`.

La clasificación de qué PCAP requirió resegmentación por tamaño se conserva fuera del repositorio para revisar la columna FG/PA. La resegmentación TCP documentada no equivale a fragmentación IP.
