#!/usr/bin/env bash
set -euo pipefail

# Monta solo los artefactos Open Source ya validados. No reproduce PCAPs.
RUNTIME_ROOT="${1:?Indica un directorio absoluto para la ejecución WSL}"
if [[ "$RUNTIME_ROOT" != /* ]]; then
  echo "El directorio de ejecución debe ser absoluto" >&2
  exit 2
fi

PIPELINE_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
SNORT_BUILD="${SNORT_BUILD:-/home/juadelavi/snort2-mobile-validation}"
SURICATA_BUILD="${SURICATA_BUILD:-/home/juadelavi/suricata8-mobile}"
RULES="$RUNTIME_ROOT/rulesets"
CONF="$RUNTIME_ROOT/config"

for path in \
  snort/talos snort/etopen snort/echap \
  suricata/talos suricata/etopen suricata/echap; do
  mkdir -p -- "$RULES/$path"
done
mkdir -p -- "$CONF" "$RUNTIME_ROOT/resultados"

cp -- "$SNORT_BUILD/talos-registered-full.rules" "$RULES/snort/talos/registered-full.rules"
cp -- "$SNORT_BUILD/talos-registered-full-cd.rules" "$RULES/snort/talos/registered-full-cd.rules"
cp -- "$PIPELINE_ROOT/03-snort/rules/etopen/emerging-all.rules" "$RULES/snort/etopen/"
cp -- "$PIPELINE_ROOT/03-snort/rules/etopen/emerging-all-cd.rules" "$RULES/snort/etopen/"
cp -- "$PIPELINE_ROOT/03-snort/rules/echap/echap.rules" "$RULES/snort/echap/"
cp -- "$PIPELINE_ROOT/04-suricata/rules/talos/talos-validado.rules" "$RULES/suricata/talos/"
cp -- "$SURICATA_BUILD/talos-cd-compatible.rules" "$RULES/suricata/talos/"
cp -- "$PIPELINE_ROOT/04-suricata/rules/etopen/emerging-all-validado.rules" "$RULES/suricata/etopen/"
cp -- "$PIPELINE_ROOT/04-suricata/rules/etopen/emerging-all-cd-validado.rules" "$RULES/suricata/etopen/"
cp -- "$PIPELINE_ROOT/04-suricata/rules/echap/suricata.rules" "$RULES/suricata/echap/"

python3 "$PIPELINE_ROOT/05-scripts/mobile/generar_snort_conf.py" \
  --plantillas "$PIPELINE_ROOT/03-snort/config" \
  --reglas "$RULES" \
  --salida "$CONF" \
  --snort-etc "$SNORT_BUILD/snort-2.9.20/etc" \
  --snort-prefix "$SNORT_BUILD/install" \
  --so-rules "$SNORT_BUILD/talos-so"

cp -- "$SURICATA_BUILD/suricata-mobile.yaml" "$CONF/suricata_mobile.yaml"
echo "Artefactos Open Source preparados en: $RUNTIME_ROOT"
echo "Ejecuta matriz_wsl.py --fase validar antes de cualquier replay."
