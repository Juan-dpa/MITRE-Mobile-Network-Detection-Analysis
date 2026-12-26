# Corrida IDS `matriz-20261206T134649Z`

Los 76 CSV de Snort y Suricata proceden de esta corrida histórica y son **preliminares**. El [plan de revisión](../../PLAN_REVISION_TUTOR_MOBILE.md) enumera los hallazgos metodológicos pendientes. Ningún PCAP, regla, configuración o métrica de la corrida se corrige modificando aquí sus resultados.

## Salidas

- [Logs RS individuales](../01-logs/): 33 ataques y 537 benignos por RS y motor, con los nombres de PCAP y hashes en `sha256_logs.csv`.
- [CSV de alertas](../02-alerts/): `number/` para recuentos por PCAP, `IDs/` para SID y `resumen/` para agregados. Cada CSV de capturas tiene 33 o 537 filas de datos. El campo SID histórico no incorpora GID.
- [Archivo original](../01-logs/matriz-original.tar.gz): 191.215.606 bytes, SHA-256 `03450e23ca88f24fd39347c861cf76404caea8dab79d0cfbafd507422e4ce669`. Se descarga con `git lfs pull` e incluye las cinco bases por motor, estados por PCAP y manifiestos de ejecución. La copia sigue sin modificarse.

El inventario original con hash `98957978aa1934fdb1d5f976b3c4f8edbe3e5110a9a9544a4b0721153c65e025` está en `inventario/pcaps_historico_20261206.csv`. El nuevo `inventario/pcaps.csv` solo actualiza rutas para la jerarquía reorganizada y no se presenta como entrada de la corrida anterior. Las combinaciones RS1–RS9 están en `../../05-scripts/config/rulesets.json`; RS3, RS6, RS8 y RS9 fusionan bases ejecutadas por separado.

El [libro Mobile](<../../Tablas 2, 3, 4, 5 MOBILE (con FG-PA).xlsx>) contiene los resultados IDS ya integrados. El ejecutor no lo usa como entrada. El importador histórico de `../../05-scripts/mobile/` no debe ejecutarse sobre sus celdas ya pobladas.
