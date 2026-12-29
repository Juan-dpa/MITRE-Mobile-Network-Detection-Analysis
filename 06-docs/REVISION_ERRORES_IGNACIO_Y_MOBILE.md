# Errores que hay que revisar en el estudio Mobile

Este documento reúne dos fuentes entregadas por el tutor:

- `Revision_scripts.docx`: explica los fallos de los scripts del estudio anterior de Ignacio y las correcciones que preparó el tutor.
- `Revision_estudio_Mobile.docx`, dentro de `Revision_inicial_Mobile.zip`, adjunto a `Re_ TFG Mobile.eml`: contiene 47 hallazgos de una primera revisión del estudio Mobile, fechada el **24 de diciembre de 2026**. El ZIP también trae `Diferencias_Excel_Mobile.xlsx`, con referencias concretas de fórmulas.

El correo menciona `Errores_del_proceso_y_prevencion.docx`, pero ese archivo **no venía adjunto**. Por tanto, este listado no pretende sustituirlo. Los números entre paréntesis remiten a los 47 hallazgos del ZIP. **«Detectado» significa que el tutor lo encontró en la copia que revisó; no significa que siga presente en el repositorio actual.** Antes de corregir o repetir resultados, hay que comprobar cada punto contra los archivos vigentes y dejar constancia de la versión examinada.

## 1. Errores heredados de los scripts de Ignacio

El tutor preparó versiones corregidas de estos scripts para Enterprise. Si se reutiliza su lógica en Mobile, hay que adoptar la corrección y probarla con datos Mobile. Cambiar solo el Excel no arregla un cálculo hecho con logs mal interpretados.

### Lectura de logs de FortiGate y Palo Alto

| Problema que tenían los scripts | Efecto | Solución descrita por el tutor |
| --- | --- | --- |
| FortiGate ordenaba mal el riesgo de las aplicaciones y no contaba `critical`. | Alertas asignadas al nivel equivocado o perdidas. | Usar `low=1`, `elevated=2`, `medium=3`, `high=4`, `critical=5`; rechazar valores desconocidos. |
| Se buscaba un log por el comienzo de su nombre. | Una captura podía recibir el log de otra con nombre parecido. | Emparejar el nombre completo del PCAP y del log. |
| Se tomaba `sessionid` como identificador único del flujo. | Sesiones con el mismo número en ficheros distintos se mezclaban. | Identificar el flujo por **fichero + sessionid**. No contar sesiones sin identificador. |
| Una línea de aplicación sin `apprisk` quedaba fuera de todos los niveles. | La alerta figuraba en el total, pero no en su nivel. | Recuperar el riesgo conocido de ese `appid` y señalar los casos que no puedan resolverse. |
| En Palo Alto se leía `threatid` o la primera palabra del nombre, en lugar de `threat_id` completo. | Firmas distintas se agrupaban o no se contaban. | Leer el campo correcto y conservar el identificador completo, incluido el número final cuando exista. |
| Se leía `risk_of_app` como si fuera el identificador de aplicación. | IDs y recuentos de aplicaciones falsos. | Leer cada campo por su nombre exacto. |
| Se mezclaban registros de tráfico con alertas. | Recuentos de IPS y aplicaciones inflados. | Filtrar por el tipo real de registro (`THREAT` en Palo Alto; tipos de alerta en FortiGate). |
| En el resumen de logs se usaban campos de dirección incorrectos para Palo Alto. | Flujos marcados como desconocidos. | Leer `src_ip`, `dst_ip` y `dst_port` del formato de Palo Alto. |
| Los logs vacíos se interpretaban como cero alertas. | Una captura no analizada parecía un negativo real. | Exigir prueba de que el motor procesó paquetes; avisar o detenerse ante logs vacíos sin esa prueba. |

Estos fallos afectaban a los procesadores de ataques y legítimo, al generador de tablas y a los optimizadores de FortiGate/Palo Alto. En Mobile, estos motores siguen pendientes de ejecución; la comprobación debe hacerse **antes** de usar sus futuras salidas.

### Snort, tablas y podas

| Problema que tenían los scripts | Efecto | Solución descrita por el tutor |
| --- | --- | --- |
| Se identificaba una regla solo por SID, sin GID. | Reglas distintas podían parecer la misma; se alteraban recuentos y podas. | Usar la pareja **GID:SID** de principio a fin: logs, CSV, Excel y poda. |
| Un log de Snort vacío se tomaba como cero alertas sin comprobar la ejecución. | Se ocultaban PCAP no procesados. | Contrastar el log con la salida de Snort: paquetes analizados, código de salida y alertas. |
| Los optimizadores llevaban fijados los totales del dataset de Ignacio. | TPR, FPR y media geométrica incorrectas con otros PCAP. | Leer totales del inventario del experimento y fallar si faltan o no cuadran. |
| Se procesaban todos los logs presentes, incluso los sobrantes. | Una captura extra cambiaba métricas y podas. | Exigir correspondencia exacta entre inventario y logs; avisar de faltantes y sobrantes. |
| La métrica de usabilidad usaba alertas brutas en vez de alertas correladas por flujo. | La cifra publicada no representaba la definición acordada. | Calcularla con alertas correladas y rotularla de forma inequívoca. |
| Los empates en la poda agresiva no tenían orden fijo. | Dos ejecuciones podían quitar reglas distintas. | Ordenar primero por el criterio de la poda y después por GID y SID. |
| La poda generalizada se obtenía de otro bloque de poda. | El CSV no representaba la estrategia anunciada. | Quitar realmente todas las reglas con alguna alerta benigna. |
| Faltaban CSV por prioridad; si faltaba uno, se dejaban todas las reglas. | Las podas de prioridad estricta incluían reglas de otros niveles. | Generar los CSV de prioridad y exigirlos; filtrar incluso si están vacíos. |
| Se escribían porcentajes como texto. | Excel no podía calcular correctamente con ellos. | Guardar números y aplicar formato de porcentaje. |
| Existían copias antiguas de scripts corregidos. | Se podía lanzar por error la versión defectuosa. | Mantener una sola versión ejecutable y documentar su procedencia. |

En `Revision_scripts.docx` figuran los nombres y cambios por script: `procesa_ataques_FG_v4.py`, `procesa_legitimo_FG_v2.py`, `procesa_ataques_PA.py`, los procesadores Snort, `genera_tablas_intermedias_v2.py`, los generadores de Tabla 3, los optimizadores y los generadores de CSV de poda. **No se debe copiar un script Enterprise sin adaptar entradas, motores, reglas y denominadores Mobile.**

## 2. Hallazgos sobre los PCAP y sus metadatos Mobile

1. **Dos PCAP T1660 muestran un bloqueo de Cloudflare, no la página falsa (1).** Contar la visita como intento es una decisión ya tomada, pero ese PCAP no demuestra que la víctima recibiera el contenido. Separar «visita intentada» de «página de phishing entregada»; si se quiere medir entrega de contenido, obtener otra captura.
2. **Se contaron alertas del tráfico de fondo como detección del ataque (2).** En los cuatro PCAP de phishing hay muchos flujos de terceros. Marcar los flujos del ataque y contar como detección atribuible solo las alertas que caigan en ellos; conservar el recuento bruto por separado.
3. **Los tres PCAP SS7 usan direcciones de bucle local (3).** Algunas reglas alertan por `127.0.0.1`, y un cortafuegos puede no aceptar ese tráfico. Capturar entre equipos o reescribir direcciones y MAC de forma documentada; después repetir detectores.
4. **Direcciones privadas del laboratorio disparan reglas generales (4).** Confirmar en los `.rules` qué detectan los SID 2002749, 2002752 y 13249. Medir y publicar resultados con y sin esas firmas; si se cambia la red emulada, conservar los PCAP originales y explicar el cambio.
5. **Se cambiaron puertos en DressCode y FluBot (5).** Una firma podría alertar por el puerto elegido, no por el comportamiento real. Restaurar el puerto original o justificarlo y comparar ambas versiones.
6. **Algunos flujos TCP de phishing no empiezan con SYN (6).** Pueden generar alertas de preprocesador y fallar en FG/PA. Separar o retirar los flujos de terceros sin inicio de sesión; no eliminar paquetes del ataque sin justificarlo.
7. **Hay paquetes añadidos o movidos y cuatro marcas de tiempo invertidas (7).** Documentar cada retoque y ordenar los tiempos antes de reproducir el PCAP.
8. **Cinco capturas tienen tramas superiores a 1514 bytes (8).** Verificar que la interfaz de replay admite su tamaño; si no, resegmentar y guardar la relación con el original.
9. **Los nombres no siguen el patrón de Ignacio (9).** No afecta por sí solo a la detección. Si se renombran, cambiar juntos inventario, logs y Excel mediante un mapa; evitar renombrados parciales.
10. **La copia revisada tenía 36 filas para 33 PCAP (10).** Una misma captura contaba dos veces por su técnica colateral. Usar una fila por PCAP y anotar las técnicas colaterales en esa fila. **El libro actual ya muestra 33 filas de PCAP; verificar que todas las fórmulas usan ese denominador.**
11. **Faltaban flujos y mensajes de ataque en el Excel revisado (11).** Marcar qué paquetes y flujos pertenecen a la técnica, y derivar de ese marcado los recuentos. **Las columnas actuales están rellenas; falta contrastarlas con el marcado publicado.**
12. **Había textos provisionales y rutas antiguas en Ataques (12).** Poner la táctica y técnica oficiales, justificar LV1/LV2 y enlazar la ruta vigente del PCAP.
13. **Dos subtécnicas figuraban como «N/A» (13).** Marcar «Sí» cuando el ID de la técnica incluye subtécnica y revisar el resto por coherencia.
14. **No había CSV de marcado de flujos (14).** Crear uno por PCAP con identificadores de paquete/flujo y clase principal, colateral o legítima; publicar el método de generación y revisión. Una alerta fuera de los flujos marcados no debe contarse automáticamente como detección del ataque.
15. **Ataque y legítimo usan criterios distintos para contar flujos (15).** Unificar herramienta y definición de flujo; corregir el tratamiento de ICMP, IGMP y SCTP. Recalcular los dos denominadores y las tasas que dependen de ellos.

## 3. Reglas, configuración y ejecución Mobile

16. **Snort analiza puertos TLS como HTTP claro (16).** `443` y `8443` están en `HTTP_PORTS` y `http_inspect`. Quitar esos puertos donde corresponda, validar la configuración y repetir los análisis afectados; conservar la corrida anterior para comparar.
17. **Talos CD puede activar reglas retiradas (17).** Excluir tanto `deleted.rules` como reglas con mensaje `DELETED` en otros archivos. Regenerar, contar las diferencias, validar la carga y revisar RS4, RS6 y RS9 en ambos motores según sus reglas efectivas.
18. **ET Open CD deja pasar `GPL DELETED` (18).** Ampliar el filtro, regenerar, validar y revisar RS5, RS6 y RS9.
19. **ET Open base Mobile muestra un 40 % más de reglas que Enterprise (19).** Comparar los archivos y sus fechas, además de contar reglas activas y cargadas. La auditoría encontró que Enterprise/ICS usan una base archivada sin firmas actualizadas después de 2024-06-28, mientras Mobile usa un paquete de 2026-11; la cifra Mobile y su Excel son correctos, pero no son conjuntos equivalentes para comparar estudios. La variante CD previa incluye firmas hasta 2026-03-31 y tampoco parece ser del mismo snapshot que su base.
20. **La revisión no tenía configuraciones finales ni pruebas de carga (20).** Guardar la configuración exacta de cada motor y el resultado de `snort -T` o `suricata -T` usado en la corrida. Revisar si lo ya publicado cubre cada combinación.
21. **Echap no produjo alertas en la corrida revisada (21).** Mantener ese resultado explícito y explicar que RS8 y RS9 pueden repetir los resultados de RS3 y RS6. No presentar esa coincidencia como mejora de detección.
22. **FG y PA aún no se habían ejecutado (22).** Dejar las celdas como pendientes, no como cero. Ejecutar cuando estén listos PCAP, scripts, reglas y fórmulas; guardar logs y estados.
23. **El ZIP de revisión no incluía los logs IDS (23).** Publicar las salidas necesarias para contrastar el Excel. **Los logs y CSV se publicaron después de esa revisión; comprobar que el tutor puede recuperarlos, incluidos los objetos LFS.**
24. **Snort y Suricata no parten de reglas equivalentes (24).** Snort incluye preprocesadores y reglas SO de Talos; Suricata usa reglas de texto compatibles. Explicar esa diferencia junto a cada comparación y evitar atribuirla al motor sin más.

El correo añade una tarea distinta de esos 47 fallos: en `Rulesets` deben identificarse `os-mobile.rules` de Talos y `emerging-mobile_malware.rules` de ET Open. El tutor propone estudiar pequeñas fuentes adicionales (Fox-IT Hook, SpyNote/Stels, dos firmas móviles de NF-local y reglas de un trabajo GIAC) y documentar origen, URL, número y tipo de firmas. **Un ruleset nuevo supone una nueva variante del experimento; no debe añadirse como si hubiese participado en la corrida ya publicada.**

## 4. Scripts de análisis, Excel y podas Mobile

25. **GID perdido al identificar reglas Snort (25).** Usar GID:SID en los scripts, CSV, tablas y podas; comprobar también alertas benignas, donde un mismo SID puede aparecer con varios GID.
26. **Escala FG incorrecta (26).** Aplicar la escala indicada en la sección 1 y comprobar encabezados y fórmulas del Excel.
27. **Campos de Palo Alto mal leídos (27).** Leer identificador completo de amenaza, aplicación y tipo de log por nombre de campo; probar con dos alertas de firmas distintas.
28. **Flujos FG/PA unidos por `sessionid` (28).** Añadir el nombre del archivo a la clave de flujo y recalcular falsos positivos.
29. **Usabilidad calculada con alertas brutas (29).** Usar alertas correladas y una única definición para optimizador, CSV y Excel.
30. **Empates variables en poda agresiva (30).** Añadir GID y SID al orden de desempate y comprobar que dos ejecuciones producen la misma lista.
31. **El inventario revisado confundía `clear` con ataques (31).** Aceptar la ruta legítima real y validar que aparecen 33 capturas de ataque y la población benigna esperada.
32. **Faltantes de FG/PA convertidos en cero (32).** Si no hay carpeta, log o replay, detener el cálculo o marcarlo «pendiente»; un cero solo vale si el motor procesó la captura.
33. **Porcentajes escritos como texto (33).** Guardar valores numéricos y aplicar formato de porcentaje en Excel.
34. **Faltaban scripts para rehacer todas las tablas y podas (34).** Completar el paso reproducible desde logs y CSV hasta `(A)`, `(B)` y T2–T5, con controles de entradas. No reconstruir manualmente cifras que cambien tras un replay.
35. **Las fórmulas de SID de RS4 apuntaban a RS3 (35).** Corregir las referencias de Snort y Suricata indicadas en `Diferencias_Excel_Mobile.xlsx`; comprobar que los totales por nivel son coherentes.
36. **Había 18 cifras de Enterprise en Tabla 5 (36).** Retirarlas; dejarlas vacías hasta calcular la poda Mobile con sus propios logs.
37. **Las fórmulas FG/PA de Tabla 2 apuntaban a otras columnas (37).** Usar el mapa del Excel de diferencias y probar cada bloque con una fila de resultado conocida antes de cargar FG/PA.
38. **El total «Any» de Tabla 3 leía un solo nivel FG/PA (38).** Sumar alertas de todos los niveles y obtener IDs y flujos distintos de los logs; completar la fila de la que dependen las tablas de rendimiento.
39. **Las métricas por flujo eran estimaciones (39).** No multiplicar flujos por porcentaje de PCAP detectados. Contar flujos realmente marcados y alertados, o retirar esa métrica.
40. **El Excel llamaba usabilidad al cociente con alertas brutas (40).** Dejar como métrica principal el cociente de alertas correladas, con nombre y fórmula únicos.
41. **«#SID por técnica» sumaba apariciones, no firmas distintas (41).** Contar GID:SID únicos o cambiar el rótulo a «suma por captura».
42. **`Rulesets` conservaba escala y rótulos erróneos de Enterprise (42).** Corregir el orden FG, `Lowal`, el tipo de dato de `risk_of_app` y las cabeceras para incluir `critical`.
43. **Había miles de números pegados en vez de fórmulas o salidas enlazadas (43).** Generar cada nivel desde scripts y añadir controles: suma de partes igual al total; prioridades estrictas no pueden superar a las menos estrictas.
44. **Palo Alto aparecía con dos criterios de comparación (44).** Aplicar el criterio fijado para el estudio: IPS para PA e IPS o aplicación para FG; retirar o separar claramente el criterio descartado.
45. **La Tabla 5 estaba sin podas Mobile (45).** Ejecutar los optimizadores corregidos con logs y denominadores definitivos; publicar CSV, parámetros y tablas de cada estrategia.
46. **El material entregado para revisión contenía claves y rutas personales (46).** Revisar lo que se publica, sacar claves privadas y datos personales, y decidir de forma explícita qué claves TLS son necesarias para auditar PCAP cifrados.
47. **Faltaban README, enlaces correctos y algunos hashes (47).** Comprobar el árbol vigente, corregir rutas y registrar SHA-256 de cada PCAP final. No dar por resuelto el hallazgo solo porque ahora exista un README general.

## 5. Orden práctico de revisión

1. **Fijar la evidencia:** identificar commit, Excel, PCAP, reglas, configuraciones, logs y CSV de la corrida que se está revisando. Comparar cada hallazgo con esa versión, no con la copia que recibió el tutor en diciembre.
2. **Resolver validez de PCAP y marcado:** T1660, SS7, tráfico de fondo, flujos sin SYN, puertos cambiados, MTU y clasificación de mensajes/flujos. Cualquier cambio de PCAP obliga a repetir la parte afectada de la matriz.
3. **Corregir reglas y Snort:** filtros `DELETED`, recuentos de ET Open, `http_inspect`, GID:SID y prueba de carga. Guardar reglas anteriores y nuevas con hashes; calcular qué combinaciones requieren replay.
4. **Recontar métricas con el mismo criterio:** inventario, flujos benignos y de ataque, alertas realmente atribuibles al ataque, fórmulas y celdas pegadas. No mezclar resultados anteriores y nuevos en una misma tabla sin etiquetarlos.
5. **Después abordar FG/PA y podas:** adaptar los scripts corregidos, detectar logs incompletos, ejecutar, publicar salidas y rellenar Excel desde datos medidos.

Cada punto cerrado debería dejar **archivo cambiado, motivo, prueba realizada y resultado afectado**. Una diferencia detectada por el tutor no se convierte automáticamente en una corrección aplicada.
