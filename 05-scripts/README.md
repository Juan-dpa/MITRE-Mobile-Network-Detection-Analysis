# Scripts IDS Mobile

`mobile/` reúne el ejecutor de Snort/Suricata, conversión y validación de reglas, agregación de logs y preparación histórica del Excel. No contiene código de generación de los laboratorios de ataque.

Las combinaciones RS1–RS9 están en `config/rulesets.json`. Copie `config/ejecucion_wsl.example.json` como `config/ejecucion_wsl.local.json` y adapte las rutas absolutas; este último fichero se ignora en Git. `mobile/preparar_wsl_local.sh` instala en un directorio de runtime los artefactos obtenidos legítimamente y genera las configuraciones Snort; requiere los binarios y dependencias indicados en `../02-analysis/metadata/README_PIPELINE_HISTORICO.md`. Antes de reproducir tráfico, ejecutar `mobile/matriz_wsl.py --fase validar` con la configuración local correspondiente y revisar las advertencias de carga.

La corrida histórica de diciembre ya está archivada en `../02-analysis/`; no se debe sobrescribir. El inventario vigente para una nueva corrida está en `../02-analysis/metadata/inventario/pcaps.csv`. El archivo `pcaps_historico_20261206.csv` conserva las rutas y el hash de la corrida anterior. El benigno externo debe estar disponible en las rutas indicadas por el inventario antes de lanzar una matriz nueva.

Para generar tablas benignas FG/PA, `mobile/genera_tablas_intermedias_legitimo.py` espera un log `.log` o `.txt` por cada PCAP benigno, con el mismo nombre base, bajo `FG/Legitimo/` o `PA/Legitimo/`. La ausencia completa de un motor figura como **Pendiente**. Una carpeta parcial detiene el cálculo. Si una captura no produce alertas interpretables, junto al log debe existir `<nombre>.log.estado.json` (o `.txt.estado.json`) con `{"exit_code": 0, "packets_processed": N}` y `N > 0`; así se acredita el cero antes de incorporarlo a las métricas. Los logs y estados deben proceder de la ejecución real en la VM.

El criterio publicable de cortafuegos es **FG: IPS o aplicación** y **PA: IPS solo**. En Tabla 3 y T2–T5, las columnas de FG IPS solo y PA IPS o aplicación se conservan vacías y rotuladas «Fuera del estudio» para mantener las referencias del libro. Los eventos originales permanecen en `(A)` y `(B)` para auditoría; esas columnas auxiliares no aportan cifras al análisis.

## Reconstrucción del Excel tras una nueva corrida

Con la matriz ya ejecutada y sus CSV intermedios generados mediante `mobile/matriz_wsl.py --fase postprocesar --motor snort`, ejecutar desde la raíz del repositorio:

```bash
python3 05-scripts/mobile/reconstruir_excel_mobile.py \
  --config 05-scripts/config/ejecucion_wsl.local.json \
  --excel 'Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx' \
  --informe /ruta/nueva/metricas_snort.json \
  --salida /ruta/nueva/mobile_snort_base.xlsx \
  --motor snort
```

El comando audita manifiestos, estados, logs y CSV de los 33 PCAP de ataque y todos los benignos del inventario. Si cambia el dataset benigno, hay que recalcular `denominador_benigno.json` antes del volcado. Comprueba los hashes del inventario y del mapa de técnicas antes de escribir en una **copia** del libro integrado. Actualiza `(A) Ataques`, `(B) Legitimo`, Tabla 3 y T2 con métricas de los logs. Comprueba que las alertas por prioridad suman el total y que los niveles estrictos no superan a los amplios; las filas de control de T2 y Tabla 3 muestran `OK` o `REVISAR`. En T2 cuenta parejas `GID:SID` distintas por técnica y en el total general; el libro histórico conserva las antiguas sumas por PCAP con ese rótulo explícito. Las fórmulas válidas de T4 se recalculan al abrir el libro en Excel. La estimación `#Detected_Flows` y las tasas por flujo de ataque derivadas se han retirado del estudio: el pipeline no cruza alertas con los CSV de marcado. Se conservan las métricas por PCAP y los falsos positivos medidos en benigno. Si se ejecutó solo Snort, la copia deja vacíos los resultados históricos Suricata y lo indica en `Resumen IDS`; el original permanece intacto. También se genera `mobile_snort_base.procedencia.json` con el alcance del resultado.

Para integrar la poda GM después de ejecutar `mobile/optimo_Snort_GM_v4.py --motor snort --logs /ruta/resultados/snort/logs`:

```bash
python3 05-scripts/mobile/volcar_podas_t5.py \
  --entrada /ruta/nueva/mobile_snort_base.xlsx \
  --salida /ruta/nueva/mobile_snort_podas.xlsx \
  --podas /ruta/resultados/snort/logs/Resultados_snort_GM \
  --motor snort
```

El importador exige los 36 resúmenes RS × prioridad y actualiza las métricas que esos resúmenes aportan en las secciones Conservative y Aggressive de T5. FTTAR significa alertas benignas distintas por flujo divididas por alertas de ataque distintas por flujo; queda vacío si el denominador es cero. El importador admite el rótulo antiguo «Usability correlated» de resúmenes previos y el nuevo «FTTAR». Las filas de F1 y del bloque «GM máximo» que no tienen un dato equivalente en esos resúmenes permanecen pendientes; no se rellenan por suposición. Ambos comandos aceptan Suricata en código (`--motor suricata`), para una eventual nueva decisión sobre su alcance. Las copias creadas son **de trabajo**: antes de publicar resultados hay que completar los hallazgos pendientes, verificar el recálculo de Excel y la atribución de alertas a los flujos marcados como ataque.
