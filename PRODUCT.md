# Product

<!-- impeccable:product-schema 1 -->

## Platform
web

## Stack
Delegado: Python, Flask y SQLite, conforme al plan aprobado para reutilizar los scripts de análisis y servir la aplicación local desde WSL.

## Users
El autor del TFG consulta y contrasta resultados de detectores de tráfico Mobile. Su tutor necesita poder revisar cifras, fuentes y decisiones metodológicas sin recorrer un Excel extenso.

## Product Purpose
Sustituir el uso operativo del libro Mobile por una base de datos reproducible y una web sencilla de consulta. Cada resultado debe explicar qué mide, cómo se calculó y de qué ejecución y evidencia procede.

## Operating Context
El servidor se ejecuta en WSL y se abre desde el navegador de Windows, solo en esta máquina. Recibe inventarios, reglas, manifiestos, estados, logs y CSV del pipeline existente. Los PCAP benignos no se publican en Git. La selección de una corrida permite consultar sus resultados; los datos editoriales se corrigen en archivos versionados y scripts, no en la web.

## Capabilities and Constraints
- Mostrar una corrida cada vez, con filtros por motor, RS, prioridad, técnica y tipo de tráfico.
- Importar ejecuciones compatibles con el formato vigente; rechazar formatos antiguos incompatibles.
- Mantener Snort como comparación principal, Suricata como exploratorio y FG/PA pendientes hasta disponer de su ejecución.
- Agregar todas las capturas benignas como una sola población para las métricas; permitir investigar capturas concretas sin cambiar el denominador.
- Calcular en código solo las métricas científicamente vigentes. Distinguir cero observado, ausente, no aplicable y pendiente.
- Mantener el Excel como referencia mientras se evalúa esta rama; su destino final no está decidido.

## Evidence on Hand
`Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx`, `01-traffic/`, `02-analysis/`, `05-scripts/mobile/` y `06-docs/PLAN_APLICACION_RESULTADOS_MOBILE.md`. El libro contiene 24 hojas, 16 000 fórmulas y 8 gráficas; parte de sus cifras históricas están identificadas como incoherentes.

## Product Principles
- Cada cifra tiene una definición y una procedencia verificable.
- La interfaz muestra solo resultados soportados por datos y separa lo exploratorio de la comparación principal.
- El análisis se reconstruye desde entradas versionadas sin depender de letras de columna.
- La visualización ayuda a revisar el estudio sin ocultar el detalle de PCAP, flujo, regla o alerta.

## Brand Commitment

El usuario eligió «Panel clásico» en la selección de Impeccable: navegación lateral, filtros visibles, tablas y gráficas sobrias. Mantener este patrón familiar y la paleta azul oscuro, blanco y azul de acción.
