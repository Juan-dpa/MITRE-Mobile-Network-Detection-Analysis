# Scripts IDS Mobile

`mobile/` reúne el ejecutor de Snort/Suricata, conversión y validación de reglas, agregación de logs y preparación histórica del Excel. No contiene código de generación de los laboratorios de ataque.

Las combinaciones RS1–RS9 están en `config/rulesets.json`. Copie `config/ejecucion_wsl.example.json` como `config/ejecucion_wsl.local.json` y adapte las rutas absolutas; este último fichero se ignora en Git. `mobile/preparar_wsl_local.sh` instala en un directorio de runtime los artefactos obtenidos legítimamente y genera las configuraciones Snort; requiere los binarios y dependencias indicados en `../02-analysis/metadata/README_PIPELINE_HISTORICO.md`. Antes de reproducir tráfico, ejecutar `mobile/matriz_wsl.py --fase validar` con la configuración local correspondiente y revisar las advertencias de carga.

La corrida histórica de diciembre ya está archivada en `../02-analysis/`; no se debe sobrescribir. El inventario vigente para una nueva corrida está en `../02-analysis/metadata/inventario/pcaps.csv`. El archivo `pcaps_historico_20261206.csv` conserva las rutas y el hash de la corrida anterior. El benigno externo debe estar disponible en las rutas indicadas por el inventario antes de lanzar una matriz nueva.
