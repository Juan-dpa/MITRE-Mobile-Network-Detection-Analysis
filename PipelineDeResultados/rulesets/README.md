# Firmas de la matriz Mobile

La fotografía de versiones, URLs y SHA-256 de los paquetes fuente está en `../inventario/rulesets.json`; el hash de cada fichero publicado, en `../inventario/artefactos_publicacion.csv`. Las variantes CD/validadas son derivaciones de la misma corrida, no descargas nuevas. Las reglas exactas utilizadas deben comprobarse contra los manifiestos de `../resultados/matriz-20261206T134649Z/matriz-original.tar.gz`.

| Fuente | Publicación | Licencia y atribución |
| --- | --- | --- |
| ET Open para Snort y Suricata | Fuentes y variantes de ejecución en `snort/etopen/` y `suricata/etopen/`; los `.rules` grandes están en Git LFS | Emerging Threats; cabeceras originales GPLv2/BSD conservadas en los ficheros. [FAQ de ET Open](https://community.emergingthreats.net/t/frequently-asked-questions/56). |
| Echap | Fuente Suricata en `suricata/echap/suricata.rules` y traducción Snort en `snort/echap/echap.rules` | Echap, [stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators), licencia CC BY; la versión Snort es una adaptación del estudio. |
| Talos Registered | Paquete y reglas derivadas **solo locales** en `snort/talos/` y `suricata/talos/` | La [licencia de Snort](https://snort.org/snort_license) restringe la puesta a disposición pública de reglas y modificaciones. Descarga individual desde Snort.org y verificación del SHA-256 en `../inventario/rulesets.json`; después ejecutar `../codigo/mobile/preparar_talos_snort_full.py` y `../codigo/mobile/preparar_talos_suricata.py`. No publicar el Oinkcode. |

La ausencia de Talos Registered en un clon público significa que no puede repetirse una corrida completa sin que el revisor obtenga legítimamente ese paquete. Los CSV, logs y manifiestos históricos sí permiten auditar las salidas existentes.
