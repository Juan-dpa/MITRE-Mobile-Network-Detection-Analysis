---
mode: operate
world: canon-dashboard
decision: panel-clasico
---

# Panel clásico para Resultados Mobile

## Dirección

La interfaz sigue el panel de análisis convencional que eligió el usuario: barra lateral oscura, contenido claro, filtros persistentes y tablas por debajo de un resumen breve. El propósito es leer cifras y seguir su procedencia sin los problemas de navegación del Excel.

## Sistema visual

- Fondo `#f4f7fb`, superficies blancas, texto `#18263b`, navegación `#18263b` y acción `#2563eb`.
- Navegación lateral de 240 px en escritorio; navegación horizontal compacta en móvil.
- Filas de tabla con divisores suaves y números tabulares. El azul indica selección y los colores de estado tienen texto explícito.
- Tipografía de interfaz sencilla. Evitar adornos, iconos vacíos, tarjetas anidadas y datos de muestra presentados como reales.

## Primera pantalla

Cabecera con nombre de vista y corrida; selectores de motor, RS y prioridad; estado de datos; cifras de detección y tráfico legítimo; visualización y tabla equivalente. Más abajo, acceso a cada captura, técnica, ruleset y fuente.

## Comportamiento

Cada métrica muestra su sigla y una definición desplegable. Las cifras ausentes se presentan como «Pendiente» y los ceros observados como `0`. Los filtros conservan la corrida seleccionada. No se comparan dos corridas en la misma vista. La interfaz es de solo lectura y puede usarse con teclado y en pantallas estrechas.

## Referencias de uso

El selector único que afecta a todas las vistas sigue la lógica de [variables de Grafana](https://grafana.com/docs/grafana/latest/visualizations/dashboards/variables/). La mezcla de filtros, gráficas y tablas con navegación al detalle toma como referencia los [paneles de Metabase](https://www.metabase.com/docs/latest/dashboards/introduction). Son referencias de interacción, no dependencias del servidor. BoardUI y EvilCharts se instalaron como skills; sus componentes React no se incorporan al stack Flask acordado.
