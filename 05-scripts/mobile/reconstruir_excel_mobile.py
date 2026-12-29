"""Audita la corrida y genera métricas + copia de trabajo del Excel Mobile.

La copia contiene (A), (B), Tabla 3 y T2 actualizados. T4 se recalcula al
abrir en Excel; las métricas estimadas por flujo de ataque se excluyen del
estudio. T5 espera los resultados de las podas. No publica resultados
definitivos ni modifica el libro original.
"""

import argparse
import json
from pathlib import Path

from parametros_mobile import RAIZ
from preparar_metricas_excel import preparar
from volcar_resultados_excel_integrado import volcar


def reconstruir(config, libro, salida, informe, motor):
    if salida.exists() or informe.exists():
        raise FileExistsError("El Excel o el informe ya existe; elija rutas nuevas para conservar la procedencia")
    cfg = json.loads(config.read_text(encoding="utf-8"))
    motores = ("snort", "suricata") if motor == "ambos" else (motor,)
    medidas = preparar(cfg, motores=motores)
    informe.parent.mkdir(parents=True, exist_ok=True)
    informe.write_text(json.dumps(medidas, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    mapa = RAIZ / "02-analysis/metadata/inventario/mapa_ataques_tecnicas.csv"
    try:
        resultado = volcar(libro, salida, informe, mapa, Path(cfg["inventario"]))
    except Exception:
        informe.unlink(missing_ok=True)
        salida.unlink(missing_ok=True)
        raise
    aviso = {
        "estado": "provisional; no publicar como resultado final",
        "motores_actualizados": list(motores),
        "motores_no_actualizados": sorted({"snort", "suricata"} - set(motores)),
        "t4": "fórmulas recalculables al abrir en Excel; métricas estimadas por flujo excluidas",
        "t5": "pendiente de podas Mobile",
        "excel_original": str(libro),
        "informe_metricas": str(informe),
    }
    salida.with_suffix(".procedencia.json").write_text(
        json.dumps(aviso, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return resultado


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, required=True, help="Configuración local WSL de la corrida")
    p.add_argument("--excel", type=Path, required=True, help="Libro Mobile integrado de origen")
    p.add_argument("--salida", type=Path, required=True, help="Copia nueva de trabajo")
    p.add_argument("--informe", type=Path, required=True, help="JSON de métricas auditadas")
    p.add_argument("--motor", choices=("snort", "suricata", "ambos"), default="snort")
    args = p.parse_args()
    print(json.dumps(reconstruir(args.config, args.excel, args.salida, args.informe, args.motor),
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
