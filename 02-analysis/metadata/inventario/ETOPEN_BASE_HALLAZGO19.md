# Hallazgo 19: por qué Mobile tiene más reglas ET Open que Enterprise

El tutor señaló que el número de reglas ET Open por defecto parecía alto **en comparación con Enterprise**. La comprobación de carga Mobile responde a una parte de la duda, pero no explica esa diferencia. Se compararon por SID los archivos reales del repositorio anterior (`Enterprise/snort/reglas/emerging-all.rules` e `ICS/snort/rules/emerging-all.rules`) con `03-snort/rules/etopen/emerging-all.rules` de Mobile. Los dos archivos antiguos son idénticos entre sí (SHA-256 `3b187dc1194ed16241106b2478c8e7234a13f8b37b51becacf1b8577bc032adb`). El archivo Mobile tiene SHA-256 `cd79b61d890780b5607b155673051dedbf95eb4682e0deae4a9623f7e13db178`.

En este estudio, **«por defecto» significa las reglas que ya están activas en `emerging-all.rules`**, sin descomentar las demás. `emerging-all.rules` reúne muchas categorías de ET Open; no es un conjunto limitado al malware Mobile. Como muestra de su amplitud, el archivo Snort contiene 19.455 mensajes que empiezan por `ET TROJAN`, 11.484 por `ET INFO` y 1.144 por `ET MOBILE_MALWARE`. Las reglas comentadas del mismo archivo no forman parte de la variante base: hay 18.921 en la fuente Snort y 19.517 en la de Suricata. Estas cifras se obtuvieron contando líneas con acción de regla activa o comentada, respectivamente, no a partir de las alertas.

| Motor | Reglas activas en `emerging-all.rules` del paquete | Excluidas por incompatibilidad | Reglas cargadas con `-T` | Valor del Excel |
| --- | ---: | ---: | ---: | ---: |
| Snort 2.9.20 | 51.368 | 0 | 51.368 | 51.368 |
| Suricata 8.0.8 | 51.835 | 9 | 51.826 | 51.826 |

En ambos paquetes, `emerging-all.rules` extraído es idéntico en bytes al archivo publicado. Todas las reglas activas tienen SID y no hay SID duplicados entre ellas. Snort y Suricata descargan **paquetes distintos** de ET Open, de ahí que sus cifras iniciales difieran. El archivo `04-suricata/rules/etopen/emerging-all-validado.rules` contiene exactamente las 51.835 activas menos los nueve SID documentados en `etopen_suricata_exclusiones.json`; sus comentarios no cuentan como reglas cargadas.

La prueba Snort ya guardada en `03-snort/config/validacion-hallazgo16/validacion_etopen.log` informa de 51.368 reglas leídas y configuración validada. La prueba actual `suricata -T --init-errors-fatal`, guardada en `04-suricata/config/validacion-hallazgo19/suricata.log`, informa de 51.826 cargadas, cero fallidas y cero omitidas.

## Diferencia con Enterprise

| Conjunto Snort | Reglas activas | Última fecha `created_at`/`updated_at` observada en sus reglas |
| --- | ---: | --- |
| Enterprise e ICS, variante base archivada | 36.658 | 2024-06-28 |
| Mobile, variante base del paquete descargado en 2026-11 | 51.368 | 2026-11-27 |

La diferencia es **14.710 reglas, un 40,13 % más respecto a Enterprise**. Al comparar los SID:

- 35.169 reglas activas del archivo antiguo siguen activas en Mobile.
- 16.199 SID están activos en Mobile y no lo estaban en el archivo base antiguo. De ellos, 16.170 llevan `created_at` posterior al 2024-06-28; los otros 29 tienen fecha de creación anterior.
- 1.489 SID activos en el archivo antiguo ya no están activos en Mobile. De ellos, 1.486 aparecen comentados en la fuente Mobile y tres no aparecen en ella.

Así se obtiene `36.658 + 16.199 − 1.489 = 51.368`. **La causa comprobable es que se están comparando conjuntos de épocas distintas**, no que Mobile haya activado accidentalmente reglas comentadas ni que ET Open tenga una versión especial con un 40 % más para Mobile. La variante CD del repositorio anterior contiene reglas con `created_at` y `updated_at` hasta 2026-03-31, mientras su variante base no supera 2024-06-28; por contenido, tampoco eran dos variantes del mismo snapshot. En el Excel ICS, la fecha mostrada para ET Open es 2026-04-01: no debe interpretarse como fecha de actualización de cada firma del archivo base archivado. No se dispone aquí del paquete `.tar.gz` original de Enterprise para fijar su día exacto de descarga; las fechas anteriores proceden del propio contenido de las reglas.

## Fechas anotadas en los Excel y control en Mobile

La lectura de `RuleSets` en `Enterprise/Tables - Enterprise.xlsx` y de `Rulesets` en `ICS/Tables - ICS.xlsx` muestra **2026-04-01 tanto para ET Open base como para ET Open CD**. Esa igualdad en las celdas no concuerda con la antigüedad observada en las firmas archivadas: la base llega a 2024-06-28 y CD a 2026-03-31. La fecha del Excel parece registrar la preparación o publicación de la tabla, pero no demuestra que las dos variantes procedan del mismo paquete; no hay archivo fuente original para fijar exactamente qué ocurrió.

En `Rulesets` del Excel Mobile, las cinco filas Snort y las cinco Suricata están fechadas **2026-11-28**. Aquí la procedencia se comprobó también en los archivos y preparadores:

| Fuente Mobile | Base y CD | Comprobación |
| --- | --- | --- |
| ET Open para Snort | Un mismo `emerging-all.rules.tar.gz`, SHA-256 `76CB57F3D3627E8FF500427DA49B050F798084C3CCF88E908615986E3E06420A` | Los 51.368 SID y textos de la base están sin cambios en las 67.383 reglas CD corregidas. |
| ET Open para Suricata | Un mismo `emerging-all.rules.tar.gz`, SHA-256 `9A189797F99AE34A73C2B5388CAE556617CB6F2DEA5660BB7F4D4E58A170A18E` | Las 51.826 reglas base validadas están sin cambios en las 67.875 CD corregidas; ambas conservan las mismas nueve exclusiones de compatibilidad. |
| Talos Registered para ambos motores | Un mismo `snortrules-snapshot-29200.tar.gz`, SHA-256 `F37BD71A633831C97ED34A630A8714286D2A4455B549F0110BBAFC51C0792EA1` | Los preparadores base y CD reciben el mismo paquete; CD descomenta reglas además de aplicar las exclusiones descritas en sus informes. |

Las últimas fechas internas de reglas ET Open activas en las fuentes Snort y Suricata Mobile son ambas 2026-11-27, coherentes con la descarga anotada al día siguiente. **No se ha encontrado en Mobile el desfase entre base y CD que existe en los archivos anteriores.** Los paquetes ET para Snort y Suricata son ediciones distintas del proveedor y sus recuentos no tienen que coincidir. Echap es un ruleset independiente, sin variante base/CD. Las cifras CD visibles todavía en el Excel Mobile corresponden a la corrida histórica anterior al filtro `GPL DELETED` del hallazgo 18; su fecha de descarga sigue siendo válida, pero esos dos recuentos requieren actualizarse cuando se incorporen los resultados definitivos.

**Consecuencia:** la cifra **base** Mobile es correcta para su paquete y coincide con la carga y con el Excel. No hay que recortar reglas ni repetir PCAP por este hallazgo aislado. Una comparación de detección o falsos positivos entre Enterprise y Mobile no debe atribuir diferencias solo al tipo de tráfico, porque sus reglas ET Open base no son equivalentes en versión. La comparación base/CD del estudio anterior también necesita esa salvedad de procedencia.
