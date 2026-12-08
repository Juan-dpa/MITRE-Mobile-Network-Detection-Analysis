# Pipeline de resultados Mobile

El código ejecutable del estudio está en `codigo/mobile/` y la plantilla común de Snort en `config/snort_mobile_base.conf`. Los PCAPs se leen desde `../PCAPs/`, las reglas descargadas van a `rulesets/` y las salidas a `resultados/`. El `.gitignore` global excluye estos ficheros voluminosos. El Excel del estudio sigue en `../Excel/Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx` y no se copia aquí.

## Entradas y salidas

```mermaid
flowchart LR
  P[PCAPs Mobile: 33 ataque + 537 benignos] --> E[Ejecutores por motor y reglas]
  R[Talos, ET Open, Echap] --> E
  E --> V[Validación -T y logs originales]
  E --> L[Logs Mobile: RS1–RS9]
  L --> A[Agregación y optimización]
  D[101.441 flujos benignos] --> A
  A --> X[Resultados para Excel Mobile]
```

Las combinaciones RS1–RS9 están en `config/rulesets.json`; Echap ocupa RS7. RS3, RS6, RS8 y RS9 concatenan los logs de sus reglas base. Las salidas de Snort y Suricata quedan separadas y se conservan los registros originales por ejecución.

## Inventario y denominador

`inventario/pcaps.csv` contiene 33 capturas de ataque y 537 benignas. `inventario/denominador_benigno.json` registra **101.441 flujos benignos** calculados con TShark: para cada PCAP se cuenta una vez cada combinación de protocolo y par no dirigido de extremos IP:puerto, y luego se suman los 537 recuentos. Es una sola población benigna del estudio. Los logs se mantienen por PCAP para auditoría, pero `resumen_benigno.py` produce una única fila por RS. Los optimizadores Snort Mobile leen el denominador y el número de ataques del inventario.

`codigo/mobile/auditar_home_net.py` comprobó los **34.873.508 paquetes IP** de las 537 capturas benignas: ninguno tiene ambos extremos fuera de `HOME_NET`. Los orígenes externos son respuestas de servidores. El informe está en `inventario/validacion_home_net.json`.

El denominador se recalcula con `codigo/mobile/contar_flujos_benignos.py` (`--pcaps`, `--checkpoint`, `--salida`). El inventario se regenera con `codigo/mobile/inventario.py`.

## Reglas y validación

| Motor | Talos | ET Open | Echap |
| --- | --- | --- | --- |
| Snort 2.9.20 | 16.042 reglas nativas base y 54.693 CD cargadas en Linux con 36 módulos SO; repetir en VM final | 51.368 base y 67.519 CD cargadas | 1.923 reglas traducidas cargadas; detección positiva y negativa verificada |
| Suricata 8.0.8 | 10.719 reglas de texto base tras excluir 45; 48.872 CD tras excluir 542 | paquete nativo y variante CD generada, nueve reglas incompatibles excluidas | 994 reglas nativas cargadas |

Los paquetes y SHA-256 constan en `inventario/rulesets.json`. Con Suricata 8.0.8, `-T --init-errors-fatal` cargó 994 reglas Echap, 51.826 ET Open base, 68.011 ET Open CD y 10.719 Talos base, todos con cero fallos después de las exclusiones documentadas. La traducción Echap a Snort pasó `-T` con 1.923 reglas y pruebas sintéticas positivas/negativas de todos los indicadores. Los detalles, límites y pendientes están en `AUDITORIA.md` y `inventario/validacion_echap_snort.json`.

El usuario descargó `snortrules-snapshot-29200.tar.gz` desde su acceso Registered. Su estructura corresponde al paquete Snort 2.9.20 y el SHA-256 consta en `inventario/rulesets.json`; el contenido del archivo no demuestra por sí solo el nivel de la cuenta que lo obtuvo. `codigo/mobile/preparar_talos_snort_full.py` reconstruye Talos nativo completo para Snort, incluidos SO/preprocesador y binarios SO de la plataforma. Base y CD pasaron `-T` como usuario normal en Linux; deben repetirse en la VM final. `codigo/mobile/preparar_talos_suricata.py` extrae solo reglas de texto para Suricata. La base cargó 10.719 reglas tras 45 exclusiones. CD se generó en Linux y cargó 48.872 tras excluir los 542 SID documentados en `inventario/talos_suricata_cd_exclusiones.json`. Persisten avisos de flowbits y de `replace` en modo IDS; la carga no demuestra equivalencia de detección. Community permanece separado y no sustituye a Registered.

## Ejecución

1. Instalar Snort 2.9.20 y Suricata 8 en Linux. Generar allí `registered-full.rules` y `registered-full-cd.rules` con `codigo/mobile/preparar_talos_snort_full.py` y sus SO compatibles. Generar los cinco `snort_*.conf` con `codigo/mobile/generar_snort_conf.py`, pasando `--plantillas config`, `--snort-etc`, `--snort-prefix` y `--so-rules`. Generar `suricata_mobile.yaml` con `codigo/mobile/generar_suricata_yaml.py`; ambos motores comparten las variables de `codigo/mobile/redes_mobile.py`. Cada configuración debe pasar `-T`; el ejecutor lo comprueba otra vez.
2. Lanzar `codigo/mobile/ejecutar_ids.py` para cada par motor/base. Recibe `--motor`, `--binario`, `--config`, `--reglas` (obligatorio en ambos motores), `--ruleset`, `--pcaps`, `--inventario` y `--resultados`. Para Echap/Snort se añade `--mapa-echap inventario/echap_sid_map.csv`. Si falla una captura, conserva el intento y su código de salida; nunca registra el fallo como cero alertas. `--reanudar` salta los PCAPs completos solo si las huellas SHA-256 de los archivos de entrada no cambiaron.
3. Lanzar `codigo/mobile/fusionar.py` con `--raiz resultados/<motor>/logs --composicion config/rulesets.json` y después `codigo/mobile/resumen_benigno.py` para obtener una sola fila benigna por RS.
4. Para Snort, las copias Mobile de `optimo_Snort_GM_v4.py`, `optimo_Snort_Conservative_Generalized.py` y `genera_tablas_intermedias_legitimo.py` leen `resultados/snort/logs/` y los totales Mobile. Sus Excel de salida se revisarán frente al Excel principal.

Se validaron Snort y Suricata con Echap y ET Open, Talos nativo completo base/CD con Snort local y Talos de texto base/CD con Suricata. Echap se probó sobre todos sus indicadores sintéticos y los 33 PCAPs reales de ataque. No se han ejecutado los 570 PCAPs en todas las combinaciones ni se han volcado las métricas de alerta al Excel principal.

En Windows algunas rutas de los PCAPs benignos superan 260 caracteres y Suricata no las abre. El ejecutor comprueba esto antes de empezar. Para una ejecución local, se puede asignar una letra corta a `C:\TFG-LAB\DirectorioResultados\PCAPs` con `subst X: C:\TFG-LAB\DirectorioResultados\PCAPs` y pasar `--pcaps X:\`; en Linux no se necesita esta medida.

## Sistema operativo y conversión

El código Mobile conserva Python multiplataforma para inventario, generación de reglas, ejecución y agregación, pero **el pipeline completo no es portable sin configuración**: requiere binarios, `snort.conf` y `suricata.yaml` propios del sistema. La VM Linux es el destino recomendado. Las pruebas Windows son provisionales; el ejecutable Snort 2.9.20 descargado no arrancó por DLL incompatibles y las rutas largas afectan a Suricata.

No se ha usado un conversor estándar universal. Echap → Snort usa una traducción propia, limitada a los dos patrones reales del fichero Echap (DNS e IP), con mapa de SID; sustituye `dns.query` por coincidencia del QNAME en el payload DNS. Las reglas Talos → Suricata no se reescriben: se extraen las de texto con sintaxis compatible, se someten a `-T` y se excluyen las rechazadas, dejando informe. Esta práctica de validación es necesaria, pero no demuestra equivalencia semántica ni sustituye las pruebas de detección con PCAPs de referencia.

El libro Mobile principal de `../Excel/` sirve de plantilla de presentación: contiene hojas de entrada manual y fórmulas. El ejecutor no lo abre directamente. `(A) Ataques` tiene 36 filas para los 33 PCAPs de ataque; `(B) Legitimo`, `Rulesets` y `Techniques` contienen ahora la población benigna, los rulesets y las técnicas Mobile. Los recuentos de alertas y los valores FG/PA siguen vacíos hasta ejecutar los experimentos correspondientes. La actualización del XML conserva los prefijos de compatibilidad de Excel y se comprobó abriendo el libro con Microsoft Excel en modo de solo lectura.
