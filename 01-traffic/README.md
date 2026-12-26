# Tráfico del estudio Mobile

- `attacks/pcaps/new/`: 33 PCAP finales de ataque, con nombres únicos y los mismos bytes que las capturas usadas en la matriz histórica.
- `attacks/pcaps/old/`: 16 PCAP anteriores conservados para comparación. No se usaron como entradas de la matriz IDS de diciembre.
- `attacks/pcap_rutas_originales.csv` y `attacks/pcap_rutas_antiguas.csv`: ruta anterior, ruta actual y SHA-256 de cada traslado. No describen el etiquetado de flujos.
- `attacks/flows/`: reservado para el marcado manual de cada captura; aún no se ha completado.
- `clear/`: procedencia del dataset benigno. Los 537 PCAP externos usados en la corrida constan en el inventario, pero no se publican por su volumen.

El inventario vigente para una **nueva** ejecución está en `../02-analysis/metadata/inventario/pcaps.csv` y espera los benignos bajo `clear/pcaps/`. El inventario con las rutas originales de la corrida histórica se preserva, sin alterar sus bytes, en `../02-analysis/metadata/inventario/pcaps_historico_20261206.csv`. Sus resultados siguen identificados por el manifiesto original de la corrida.

La clasificación de qué PCAP requirió resegmentación por tamaño se conserva fuera del repositorio para revisar la columna FG/PA. La resegmentación TCP documentada no equivale a fragmentación IP.
