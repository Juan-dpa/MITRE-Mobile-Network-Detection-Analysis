# CSV intermedios de la matriz IDS de diciembre de 2026

Estos 76 CSV son la salida histórica de la corrida `matriz-20261206T134649Z`: 38 de Snort y 38 de Suricata. Se publican para revisar los resultados obtenidos, **no como una matriz definitiva**. El plan de revisión `../../../PLAN_REVISION_TUTOR_MOBILE.md` recoge las observaciones metodológicas pendientes.

## Organización y significado

- `resultados/<motor>/intermedios/RS1` a `RS9`: cada combinación tiene `Ataques/CSV_RS*.csv` y `Legitimo/CSV_RS*.csv` con columnas `Nombre_PCAP,Alertas_Totales`, y los respectivos `SIDs_*.csv` con `SID,Apariciones_Totales`.
- `resultados/<motor>/intermedios/resumen_ataques_por_tecnica.csv` y `resumen_benigno.csv`: resúmenes para la integración posterior en el Excel Mobile de `../../../Excel/`.
- Los 33 PCAP de ataque y los 537 PCAP benignos se procesaron por cada motor y RS. El benigno se agrega como una sola población experimental; los CSV por PCAP permiten auditar el recuento.

Los CSV de capturas contienen 33 y 537 filas de datos respectivamente (más cabecera). Los ficheros `SIDs_*.csv` son resúmenes de firmas, por lo que su número de filas varía. El campo `SID` histórico no distingue GID; no debe interpretarse como identificador completo de una firma. Las reglas RS3, RS6, RS8 y RS9 combinan alertas de bases ejecutadas por separado, según `../../config/rulesets.json`.

## Procedencia y límites

El inventario `../../inventario/copia_resultados_matriz_20261206.json` identifica la copia local de la matriz original. Su archivo `matriz-original.tar.gz` tiene SHA-256 `03450e23ca88f24fd39347c861cf76404caea8dab79d0cfbafd507422e4ce669` y 191.215.606 bytes. Los logs, estados y manifiestos extraídos siguen conservados localmente y están fuera de este commit; su publicación requiere un paquete revisado y Git LFS u otro medio identificado por hash. Los CSV solos permiten revisar las cifras, pero no verificar de extremo a extremo cada alerta.

El ejecutor y los agregadores están en `../../codigo/mobile/`; el inventario de PCAP y denominador benigno, en `../../inventario/`; la configuración de combinaciones, en `../../config/rulesets.json`. `../../AUDITORIA.md` documenta el vínculo entre las salidas y el libro `../../../Excel/Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx`. El libro no es entrada del replay. La integración histórica del Excel requiere seguir las instrucciones de `../../README.md` y no volver a importar sobre las celdas que ya contienen resultados.
