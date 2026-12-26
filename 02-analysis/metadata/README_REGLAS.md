# Firmas de la matriz Mobile

`inventario/rulesets.json` registra fuente, fecha, SHA-256 y ruta actual de los paquetes. `inventario/rulesets_historico_20261128.json` conserva el inventario original con las rutas anteriores a la reorganización. `inventario/artefactos_publicacion.csv` contiene hashes de las firmas abiertas y configuraciones publicadas. El archivo [original](../01-logs/matriz-original.tar.gz) conserva los manifiestos con las huellas exactas de cada ejecución.

| Fuente | Ubicación | Licencia y reproducción |
| --- | --- | --- |
| ET Open | `../../03-snort/rules/etopen/` y `../../04-suricata/rules/etopen/` | Fuentes y variantes base/CD, con cabeceras originales GPLv2/BSD. Los `.rules` grandes están en Git LFS. [FAQ de ET Open](https://community.emergingthreats.net/t/frequently-asked-questions/56). |
| Echap | `../../04-suricata/rules/echap/suricata.rules` y adaptación `../../03-snort/rules/echap/echap.rules` | [Echap stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators), licencia CC BY; la variante Snort es una adaptación del estudio. |
| Talos Registered | `../../03-snort/rules/talos/` y `../../04-suricata/rules/talos/`, solo localmente | La [licencia de Snort](https://snort.org/snort_license) restringe su distribución pública. Cada revisor debe descargar el paquete exacto con su cuenta y verificar su SHA-256 antes de ejecutar los scripts `../../05-scripts/mobile/preparar_talos_snort_full.py` y `preparar_talos_suricata.py`. El Oinkcode no se almacena en el repositorio. |

Un clon público permite auditar las salidas existentes, pero necesita una descarga legítima de Talos Registered para repetir la matriz completa.
