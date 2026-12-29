# Consulta local de resultados Mobile

La aplicación de esta rama sustituye las consultas y cálculos vigentes del Excel por una base SQLite y una web de solo lectura. El Excel sirve únicamente para exportar una vez los textos editoriales. Las corridas se importan de forma inmutable; cada una conserva hashes y referencias a los archivos originales. La base generada `data/results.sqlite` queda fuera de Git.

## Preparación en WSL

Desde la raíz del repositorio:

```bash
python3 -m venv 08-web/.venv
08-web/.venv/bin/pip install -r 08-web/requirements.txt
```

El catálogo editorial versionado está en `08-web/data/catalogo_mobile.json`. Para proponer una actualización tras revisar el Excel, exporta a un archivo nuevo, compara su contenido y sustituye el versionado solo después de validarlo:

```bash
python3 08-web/mobile_results/catalog.py --output /tmp/catalogo_mobile_nuevo.json
```

El inventario actual permite crear una corrida de catálogo mientras no existan resultados nuevos validados:

```bash
python3 08-web/mobile_results/importer.py \
  --database 08-web/data/results.sqlite \
  --label 'Catálogo Mobile actual' --catalog-only \
  --editorial 08-web/data/catalogo_mobile.json
```

Una corrida completa usa el `metricas.json` producido por `05-scripts/mobile/preparar_metricas_excel.py`:

```bash
python3 05-scripts/mobile/preparar_metricas_excel.py \
  --config 05-scripts/config/ejecucion_wsl.local.json \
  --salida /ruta/a/metricas.json --motor snort
python3 08-web/mobile_results/importer.py \
  --database 08-web/data/results.sqlite \
  --label 'Corrida Snort' --report /ruta/a/metricas.json \
  --editorial 08-web/data/catalogo_mobile.json
```

El importador comprueba inventario, mapa, denominador, prioridades, logs y auditoría de la corrida. Si los PCAP cambiaron después del replay, hay que ejecutar de nuevo los detectores: los metadatos de un informe antiguo no prueban por sí solos que todos los bytes de los PCAP actuales sean idénticos. Puede importarse Snort solo, Suricata solo o ambos, según el informe. La ausencia de resultados se muestra como pendiente, nunca como cero. Los 537 PCAP benignos se evalúan como una población agregada.

## Abrir la web

```bash
PYTHONPATH=08-web 08-web/.venv/bin/python -m mobile_results.web
```

Abre `http://127.0.0.1:8765/` en Windows. El servidor escucha solo en la propia máquina. Para otra base local, define `MOBILE_RESULTS_DB=/ruta/a/results.sqlite`; para otro puerto, `MOBILE_RESULTS_PORT=8766`.

## Desarrollo

```bash
PYTHONPATH=08-web python3 -m unittest discover -s 08-web/tests -v
```

La web no modifica los archivos de origen. Actualiza datos mediante scripts e importa una corrida nueva.

El panel usa HTML y CSS local con Flask. BoardUI y EvilCharts se instalaron como skills de referencia en Codex, pero sus componentes requieren React, Tailwind y, en el caso de EvilCharts, Recharts; introducir ese stack solo para esta web rompería la sencillez acordada.
