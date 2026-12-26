# Suricata Mobile

`config/historica/matriz-20261206T134649Z/suricata_mobile.yaml` conserva la configuración exacta de la corrida histórica, con sus rutas originales de WSL. `rules/etopen/` contiene ET Open base/CD y las variantes validadas; los `.rules` grandes están en Git LFS. `rules/echap/suricata.rules` es la fuente Mobile de Echap.

La conversión Talos de texto permanece local por la licencia de Talos Registered. `../05-scripts/mobile/preparar_talos_suricata.py` y los informes de exclusiones de `../02-analysis/metadata/inventario/` documentan su preparación; hay que volver a comprobar la carga con `suricata -T` en la instalación del revisor. La fuente, fecha y hashes constan en `../02-analysis/metadata/inventario/rulesets.json`.
