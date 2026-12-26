# Snort 2.9 Mobile

`config/snort_mobile_base.conf` es la plantilla del ejecutor. `config/historica/matriz-20261206T134649Z/` conserva, sin alterar sus bytes, las cinco configuraciones generadas de la corrida histórica. Contienen rutas de aquella instalación WSL; sus SHA-256 están en `../02-analysis/metadata/inventario/artefactos_publicacion.csv`.

`rules/etopen/` contiene ET Open base/CD y su fuente; los `.rules` grandes están en Git LFS. `rules/echap/echap.rules` es la adaptación Mobile para Snort. Talos Registered no se redistribuye en el repositorio: `rules/talos/` queda para el paquete descargado legítimamente y sus variantes locales. Los scripts `../05-scripts/mobile/preparar_talos_snort_full.py`, `generar_snort_conf.py` y `preparar_wsl_local.sh` documentan la preparación y carga. La versión y el SHA-256 del paquete Talos usado están en `../02-analysis/metadata/inventario/rulesets.json`.
