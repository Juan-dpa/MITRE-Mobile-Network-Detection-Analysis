# Auditoría del pipeline Mobile — 29/11/2026

## Validación de Echap traducido

La primera conversión cargaba en Snort, pero daba una alerta falsa para `x.copy9.com`. Se corrigió limitando el QNAME al inicio de la pregunta DNS (`offset:12` en UDP, `offset:14` en TCP, con `depth` igual a la longitud codificada). La versión corregida conserva un mapa entre los SID TCP nuevos y los SID Echap originales.

Snort 2.9.20 cargó **1.923/1.923** reglas derivadas de **994** reglas Echap. En PCAPs sintéticos, Snort y Suricata detectaron los **994/994** indicadores positivos por UDP (929 DNS + 65 IP), los **929/929** dominios por TCP y ninguno de los **928** subdominios negativos probados en cada transporte. Se repitieron todos los casos masivos Snort con una configuración completa, incluidos sus preprocesadores, con idénticos recuentos. La prueba completa del ejecutor verificó también que el SID TCP se normaliza al SID original. Los **33 PCAPs reales de ataque** se ejecutaron sin errores con Echap en los dos motores y ambos dieron cero alertas. La generación reproducible de PCAPs está en `codigo/mobile/crear_pcaps_prueba_echap.py` y `crear_pcaps_todos_echap.py`; el detalle figura en `inventario/validacion_echap_snort.json`.

La equivalencia probada se limita a DNS de puerto 53 con pregunta inicial sin compresión y a las IP del fichero Echap. Consultas en otros puertos, preguntas múltiples o nombres comprimidos requieren una decisión metodológica y pruebas adicionales si aparecen en los PCAPs de estudio. La ejecución de los 33 PCAPs reales usó Snort como usuario normal con una configuración mínima y Suricata con la configuración local; constata que se pueden leer y que no se observaron alertas Echap, pero no es todavía una comparación final con configuración común.

## Matriz de reglas y validación de carga

La configuración Snort Mobile usa una sola plantilla, `config/snort_mobile_base.conf`, para los cinco rulesets. Los originales ajenos al estudio se retiraron del directorio del pipeline. Con esta plantilla se repitió `snort -T` sin privilegios: Echap, ET Open base/CD y Talos nativo base/CD superaron la prueba. Talos CD requiere los preprocesadores estándar `modbus` y `dnp3` para aceptar opciones de sus propias reglas; al retirarlos se observó `Unknown rule option: modbus_func`, y tras restaurarlos la configuración completa pasó `-T`. Su presencia responde a la sintaxis del paquete Talos, no a capturas o reglas específicas del estudio.

| Base | Snort 2.9.20 | Suricata 8.0.8 |
| --- | --- | --- |
| Talos Registered | **16.042 reglas nativas base y 54.693 CD** pasan `-T` en Linux, con 36 módulos SO cargados. Las variantes solo texto (10.764/49.414) se mantienen como diagnóstico, no sustituyen las nativas. | 10.719 reglas base cargadas tras excluir 45; 48.872 CD cargadas tras excluir 542. SO y preprocesador no son transferibles. |
| ET Open | 51.368 base y 67.519 CD pasan `-T`. | 51.826 base y 68.011 CD pasan `-T` tras excluir nueve reglas por variante. |
| Echap | 1.923 traducidas pasan `-T` y las pruebas de detección descritas. | 994 originales pasan `-T` y las pruebas de detección descritas. |

RS1, RS2, RS4, RS5 y RS7 son bases; RS3, RS6, RS8 y RS9 se forman de sus logs según `config/rulesets.json`. Talos nativo completo para Snort y Talos de texto base/CD para Suricata pasaron `-T` localmente; deben generarse y validarse de nuevo en la VM final. Ningún RS tiene aún los **570 PCAPs** procesados en ambos motores; por tanto no hay tasas finales de detección ni falsos positivos.

La revisión automática rechazó ejecutar los binarios SO de Talos como `root` durante `-T`, por tratarse de código de terceros no verificado con privilegios. La alternativa sin privilegios funcionó: se deshabilitó la respuesta activa en la plantilla Mobile, se cargaron los 36 SO y se validaron base y CD como usuario normal. Los SO precompilados para Ubuntu 22.04 cargaron en la prueba local Ubuntu 24.04; la compatibilidad y la memoria (CD alcanzó aproximadamente 4,58 GB con la plantilla final) deben confirmarse en la VM final. Windows bloqueó el fichero de texto Talos CD como potencialmente no deseado; se generó y validó en Linux con Suricata 8.0.8 extraída en un directorio de usuario.

Suricata rechazó 542 de las 49.414 reglas de texto Talos CD candidatas. `inventario/talos_suricata_cd_exclusiones.json` registra todos los SID retirados; las **48.872** restantes pasaron `-T --init-errors-fatal` sin errores. La prueba conserva 11 avisos de flowbits consultados sin regla que los establezca, 28 avisos de `replace` en modo IDS y una dirección de regla deshabilitada. Se verificaron las rutas locales de configuración para evitar avisos de ficheros ausentes. La carga no demuestra que esas reglas detecten igual que en Snort.

## Entrada, ejecutores y métricas

- `inventario/pcaps.csv`: 33 capturas de ataque y 537 benignas. Los 537 benignos se consideran **una sola población** por RS. `inventario/denominador_benigno.json` registra 101.441 flujos, sumados por PCAP a partir de protocolo y par no dirigido IP:puerto.
- Los ejecutores han pasado pruebas integradas con un PCAP positivo y otro benigno en ambos motores. Validan `-T` antes de procesar, conservan EVE/fast y salidas de cada intento, y no convierten fallos en cero alertas. `--reanudar` verifica SHA-256 de binario, configuración, reglas, inventario y mapa Echap antes de saltar capturas completadas.
- La fusión y el resumen benigno comprueban que están presentes exactamente los PCAPs esperados por el inventario. Los optimizadores Snort Mobile leen 33 ataques y 101.441 flujos.
- `HOME_NET` y `EXTERNAL_NET` se fijan conjuntamente para ambos motores mediante `codigo/mobile/redes_mobile.py`. La auditoría completa de las **537** capturas benignas encontró **34.873.508 paquetes IP**, igual que el conteo de flujos, y **cero paquetes con ambos extremos fuera de `HOME_NET`**. Hay orígenes externos en las 537 capturas por las respuestas de servidores; el criterio correcto es que al menos un extremo pertenezca a `HOME_NET`. El detalle reproducible está en `inventario/validacion_home_net.json`.

## Excel y publicación de resultados

El libro Mobile principal de `../Excel/` **no es entrada automática del ejecutor**. La hoja `(A) Ataques` contiene 36 filas académicas que corresponden a los 33 nombres de PCAP de ataque del inventario; algunas capturas figuran en más de una técnica. `(B) Legitimo` identifica las 537 capturas benignas como una población con **101.441 flujos** y 30.871.575.712 bytes. `Rulesets` registra los recuentos validados por motor y deja pendientes FG/PA. `Techniques` contiene las 12 técnicas y subtécnicas Mobile del estudio, tomadas de la matriz MITRE Mobile v18 disponible en `../Excel/`. Se conservaron las **10.574 fórmulas** y los tres gráficos. Solo cambiaron los XML de esas tres hojas, las cadenas compartidas antiguas sin referencias y la relación del enlace de la fuente benigna. Las métricas de alerta no se rellenan hasta completar la matriz experimental.

La primera escritura XML cambió los prefijos de las hojas sin actualizar `mc:Ignorable`: Excel mostró una reparación y eliminó las tres hojas editadas. Se regeneró el libro desde la copia de seguridad anterior a la edición, conservando explícitamente los prefijos de compatibilidad. La copia corregida y la ruta final se abrieron con Microsoft Excel en modo de solo lectura; `Rulesets!D38`, `Techniques!B3` y `(B) Legitimo!D3` permanecen accesibles con los valores esperados y no apareció otro registro de reparación. El generador incorpora esa corrección. La variante secundaria `(version 1).xlsb.xlsx` ya no estaba en `../Excel/` al aplicar la reparación final; su copia original se conserva en el directorio temporal ignorado del workspace, sin recrear el fichero ausente.

## Puertas pendientes antes de resultados finales

1. Generar Talos nativo completo en la VM Linux con `codigo/mobile/preparar_talos_snort_full.py`, escoger los SO precompilados compatibles, generar el `snort.conf` con `--so-rules` y repetir `-T` sin privilegios antes de procesar PCAPs. La prueba local cargó base y CD, pero no autoriza extrapolar la compatibilidad a otra VM.
2. Repetir Talos CD en Suricata de la VM final con la lista de SID descartados y revisar los avisos de flowbits y `replace` antes de interpretar diferencias de detección.
3. Confirmar en la VM final que Snort y Suricata usan exactamente las mismas variables y versiones de reglas. La cobertura de `HOME_NET` sobre las 537 capturas benignas ya está auditada.
4. Ejecutar los 570 PCAPs por cada base y motor, verificar 33 logs de ataque y 537 benignos por base, fusionar RS1–RS9 y comprobar ausencia de errores antes de calcular métricas.
5. Pasar las salidas verificadas al Excel Mobile existente y revisar los cálculos de Tablas 2–5. Los campos de intentos SYN e IP únicas benignas no se han medido y permanecen vacíos. Los NGFW quedan preparados para la VM posterior del tutor y fuera de esta ejecución Open Source.
