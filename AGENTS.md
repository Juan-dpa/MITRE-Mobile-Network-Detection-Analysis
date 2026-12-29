# Repository Guidelines

## Project Structure & Module Organization

`01-traffic/attacks/pcaps/new/` holds the final attack captures; `old/` preserves earlier versions. Benign captures are external, with provenance in `01-traffic/clear/`. `02-analysis/` contains logs, alert CSVs, inventory, validation records, and historical run metadata. Detector configurations and rules live in `03-snort/` and `04-suricata/`. Python execution and analysis code is in `05-scripts/mobile/`, with `test_*.py` tests beside it; `05-scripts/config/` defines ruleset combinations and example settings. `06-docs/` contains the thesis and review records, `07-mitre/` the ATT&CK reference data, and the Mobile workbook sits at the repository root. `08-web/` contains the local read-only viewer, importer, catalog, calculations, and tests; its SQLite file is generated and ignored.

## Build, Test, and Development Commands

Run IDS commands in WSL with the required binaries and local paths configured. From the repository root:

```bash
python3 -m pip install -r 05-scripts/mobile/requirements-analisis.txt
python3 05-scripts/mobile/matriz_wsl.py --config 05-scripts/config/ejecucion_wsl.local.json --motor snort --fase validar
python3 05-scripts/mobile/test_matriz_wsl.py
python3 05-scripts/mobile/test_volcar_resultados_excel_integrado.py
git lfs pull
PYTHONPATH=08-web python3 -m unittest discover -s 08-web/tests -v
```

`validar` checks detector configuration and rule loading without replaying traffic. Run a full matrix only against a new results directory after reviewing the inventory and rule versions. See `05-scripts/README.md` for postprocessing and workbook reconstruction.
See `08-web/README.md` for importing a run and starting the viewer in WSL. Missing results must appear as pending.

## Coding Style & Naming Conventions

Use four spaces in Python, descriptive `snake_case` names, and `Path` for file paths. Keep RS1–RS9, priority levels, motor names (`snort`, `suricata`), and PCAP stems consistent across inventory, logs, and CSVs. No repository-wide formatter or linter is configured; keep changes focused and run `python3 -m py_compile` on modified scripts.

## Testing Guidelines

Tests are standalone Python files named `test_*.py`; run those relevant to a change. For workbook changes, work on a copy and verify formulas, ZIP/XML integrity, and that unrelated sheets remain intact. Never treat missing logs or an unexecuted detector as zero alerts. Preserve manifests, hashes, and the original outputs when recomputing results.

## Commit & Pull Request Guidelines

Recent commits use short Spanish imperative subjects, such as `Reorganiza el estudio Mobile`. Keep commits scoped to one correction. In a pull request, describe the affected PCAPs, rulesets, scripts, or workbook sheets; cite the review finding when applicable; list validation commands and any result limitations. Do not commit credentials, local WSL settings, benign datasets, laboratory generators, or transient runtime files. Large published artifacts use the existing Git LFS rules in `.gitattributes`.
