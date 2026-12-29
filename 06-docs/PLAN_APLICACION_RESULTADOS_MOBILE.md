# Plan de migración del Excel Mobile a una aplicación local

## Objetivo y límites

Construir, en la rama `codex/migracion-excel-web`, una base de datos reproducible y una web **de consulta** para explorar capturas, técnicas, reglas, alertas, tráfico legítimo y métricas. El servidor se ejecutará en WSL y se abrirá desde el navegador de Windows. Las correcciones de datos se harán en archivos versionados y scripts, no mediante formularios web. La aplicación aceptará varias ejecuciones con el formato vigente del pipeline; rechazará formatos antiguos incompatibles sin interpretarlos por aproximación.

El libro actual queda como referencia durante el desarrollo. Su futuro se decidirá cuando la web esté validada. La implementación vive en `08-web/` de la rama `codex/migracion-excel-web`: ya existe un catálogo editorial versionado, importador SQLite, cálculos, servidor Flask y pruebas. Los resultados nuevos siguen pendientes de una corrida del pipeline sobre los PCAP finales.

## Inventario que hay que trasladar

El libro tiene **24 hojas, 16 000 fórmulas y 8 gráficas**. No contiene proyecto VBA. Las 8 gráficas muestran detección por PCAP y tasa de flujos benignos alertados para los cuatro umbrales de prioridad. Las 16 000 fórmulas no son 16 000 métricas distintas: hay patrones repetidos para reglas, motores y umbrales. Antes de programar se inventariará cada patrón y su dependencia, con referencia a la hoja y fórmula original para poder auditar la equivalencia.

| Origen en el Excel | Destino propuesto |
| --- | --- |
| `Rulesets`, `Techniques`, `Técnicas Detectables Red` | Catálogos de reglas y técnicas, con datos de origen versionados. |
| `(A) Ataques`, `(B) Legitimo` | Capturas, marcado de flujos, eventos y agregados benignos por ejecución. |
| Tabla 2 intermedia y Tabla 3 | Consultas por captura, técnica, motor, RS y umbral; Tabla 3 agrega **todos** los PCAP benignos como una población. |
| T2 y T4, incluidos niveles FG/PA | Cobertura y rendimiento calculados por funciones con nombres semánticos. |
| T5 | Comparación de podas cuando existan salidas Mobile válidas; hasta entonces, estado «Pendiente». |
| `Resumen IDS` y gráficas | Inicio de la web con filtros y visualizaciones. `Separador` no contiene datos de estudio. |

Solo se migran las métricas vigentes. No volverán las estimaciones retiradas de TP/TPR por flujo ni los criterios descartados FG IPS solo y PA IPS o aplicación. Suricata podrá consultarse como exploración separada; la comparación principal sigue siendo Snort y, cuando se ejecuten, FG/PA. No se copiarán cifras antiguas incoherentes: el resumen del libro aún menciona 36 filas y siete totales Snort de prioridad ≤3 superan a los de ≤4.

## Flujo y modelo de datos

```mermaid
flowchart LR
  A[Inventario, marcado, reglas, manifiestos, estados, logs y CSV] --> B[Importación y validación]
  B --> C[(SQLite: ejecuciones y evidencia)]
  C --> D[Cálculos de métricas en Python]
  D --> E[Web local: tablas, gráficas y definiciones]
```

Una `corrida` identificará el inventario, fecha, conjunto de reglas, configuraciones y manifiesto completos. Cada `replay` pertenecerá a esa corrida y tendrá motor, RS, PCAP, estado y hashes propios. Así, varios motores y RS no duplicarán el denominador benigno ni se mezclarán. Las entidades principales serán `corrida`, `replay`, `captura`, `técnica`, `captura_técnica` (principal o colateral), `ruleset`, `alerta`, `flujo_marcado`, `fuente` y `resultado_de_métrica`. El archivo de SQLite será generado y local; no contendrá los PCAP ni logs completos, solo datos consultables y referencias con SHA-256 a la evidencia conservada. Una importación será transaccional e inmutable: una corrida nueva no sobrescribirá otra.

Los campos editoriales del Excel —LV1/LV2, justificación, validación del PCAP, aptitud IDS/FG/PA, técnica principal y colaterales, notas de reglas— se extraerán **una vez** a archivos tipados y versionados. El inventario y los CSV de marcado no contienen todos esos campos. Después de esa extracción, los archivos serán su fuente de verdad y la web los mostrará sin permitir editarlos.

El importador reutilizará parsers y validaciones actuales siempre que su salida sea correcta. Exigirá manifiesto, estados, inventario, mapa de técnicas y denominador benigno compatibles. La completitud se exigirá **por motor declarado**: una corrida completa de Snort no dependerá de que FG/PA se hayan ejecutado. Distinguirá «cero observado», «pendiente», «no aplicable» y «dato ausente». Una alerta de tráfico de fondo no se atribuirá al ataque sin una correspondencia reproducible entre la clave de flujo del log y el marcado; `Flow Number` y la tupla de red no se equipararán por suposición. Hasta resolver ese cruce, las alertas brutas y las atribuibles aparecerán separadas, y la detección atribuible no se presentará como definitiva. La población benigna se agregará por corrida sin presentar 537 PCAP como 537 estudios independientes.

## Fórmulas y validez científica

Cada métrica tendrá un identificador estable, nombre, sigla, unidad, numerador, denominador, filtros, fuentes y regla para datos ausentes. Ejemplos: **detección por PCAP**, **tasa de falsos positivos (FPR)**, **media geométrica (GM)** y **relación de alertas correladas falsas/verdaderas (FTTAR)**. El resultado conservará el valor sin redondear; la interfaz aplicará formato solo al mostrarlo. Las firmas distintas se contarán por `GID:SID`, y las uniones de flujos o firmas se calcularán sobre identificadores, nunca sumando subtotales que puedan solaparse.

La migración se comprobará por familias de fórmulas: entradas → Tabla 2/3 → T2 → T4 → T5 → resumen. Para cada familia habrá una definición en código y casos contrastados con el Excel **solo donde el Excel sea válido**, por motor, RS, prioridad, técnica y denominador. Los casos de borde incluirán `GID:SID` repetido, flujo compartido entre técnica principal y colateral, cero observado frente a log ausente y benigno fragmentado en muchos PCAP. Los controles exigirán, entre otros, 33 capturas de ataque únicas en la matriz vigente, hashes correctos, suma de alertas por prioridad, monotonía de umbrales y `flujos FP + TN = flujos benignos`. Una discrepancia bloqueará la publicación de esa corrida en la web; no se sustituirá por cero. Las podas conservarán parámetros y listas de firmas eliminadas para poder repetirlas.

## Diseño de la web

Propongo Python con **Flask**, plantillas HTML, **SQLite** y gráficas con **Chart.js** servido localmente. Así se aprovecha el código Python existente y se evita un proceso de compilación de frontend. La web escuchará solo en `localhost`; la importación será un comando separado. El diseño será claro y sobrio, inspirado en la estructura visual del estudio: datos y gráficas como foco, navegación discreta, una sola escala de color para estados y controles accesibles.

La implementación usará clases pequeñas con responsabilidades explícitas: importación de una ejecución, acceso a SQLite, cálculo de métricas y preparación de vistas. Cada fórmula tendrá una función reutilizable y una explicación breve en comentario o docstring que indique su criterio científico, sus unidades y el tratamiento de ausencias. Se reutilizarán los validadores, parsers y definiciones de flujo ya publicados (`auditar_corrida.py`, `preparar_metricas_excel.py`, `definicion_flujo.py`, `metricas_poda.py`) después de revisar su alcance; no se copiará su lógica en otra capa. Para la interfaz se preferirán bibliotecas mantenidas y componentes accesibles existentes antes de crear controles especiales. Las skills instaladas **Unslop** e **Impeccable** servirán como guía de revisión visual, sin sustituir el criterio de legibilidad del estudio.

La barra superior tendrá un selector de corrida y su estado; **solo se verá una corrida cada vez**. Las vistas serán **Resumen**, **Ataques y técnicas**, **Rulesets**, **Tráfico legítimo**, **Rendimiento**, **Poda** y **Evidencia**. Los filtros de motor, RS, prioridad y técnica se mantendrán al navegar. El resumen mostrará detección, FPR, cobertura por técnica y alertas atribuibles cuando su cruce con el marcado esté validado; las tablas permitirán llegar al PCAP, flujo, firma y archivo de origen. Cada métrica mostrará su nombre y sigla juntos y un botón «¿Qué mide?» con fórmula en palabras, numerador, denominador, unidad e interpretación. Las gráficas tendrán tabla de datos equivalente y explicarán el estado pendiente o no aplicable. La vista de poda aparecerá vacía con una explicación hasta disponer de resultados válidos.

El **Resumen** tendrá primero el estado y la procedencia de la corrida, luego pocas cifras clave, dos gráficas de detección y FPR y una tabla RS1–RS9. **Ataques y técnicas** mostrará una fila por PCAP con técnica principal y colaterales; al abrir una captura se verán su hash, flujos marcados y alertas. **Tráfico legítimo** mostrará el agregado de la población, con desglose por captura solo para investigar un resultado. El mismo patrón de filtros, estados y explicación de métricas se repetirá en todas las vistas. Se usará una interfaz clara de lectura densa, con azul moderado para navegación y color de estado reservado para `Pendiente`, `REVISAR` y validación; las gráficas, no los adornos, serán el foco visual.

## Orden de implementación y revisión

1. Catalogar patrones de las 16 000 fórmulas, sus entradas y las excepciones retiradas; extraer los campos editoriales vigentes del Excel a archivos versionados y fijar un contrato de CSV/logs con casos de referencia.
2. Crear esquema SQLite e importador reproducible, con hashes, estados, detección de duplicados y rechazo de formatos incompatibles.
3. Pasar las fórmulas vigentes a funciones Python, con pruebas de equivalencia y controles científicos; no depender de letras de columna.
4. Construir primero la navegación y tablas de evidencia; después resumen y gráficas. Revisar visualmente en Windows y comprobar teclado, contraste, tamaños de pantalla y estados vacíos.
5. Ejecutar una importación completa de prueba y contrastar cada familia de métricas con fuentes y Excel válido. Documentar diferencias justificadas, rendimiento y modo de arranque en WSL.

Durante la implementación se repartirán revisiones acotadas entre subagentes: auditoría de fórmulas, contrato de datos y revisión visual/accesibilidad. Cada aportación se integrará tras revisar sus fuentes y pruebas; no habrá cambios simultáneos sobre el mismo archivo del Excel o sobre la base de datos.

**Criterio de aceptación:** desde una corrida compatible se puede reconstruir todo resultado vigente sin abrir el Excel; cada cifra permite ver qué mide y de qué evidencia procede; repetir una importación no cambia resultados ni mezcla corridas. Hasta validar una corrida nueva, la web muestra el catálogo y estados pendientes. No se hará push ni se retirará el libro en esta rama sin decidirlo con el usuario.
