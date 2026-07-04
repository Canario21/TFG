#!/usr/bin/env python3
"""Análisis comparativo de dos informes de auditoría.

Se ejecuta en la estación de análisis (Kali), fuera del equipo auditado, sobre
los informes JSON que genera la herramienta. Lee el informe previo al hardening
y el posterior, agrega la superficie de ataque por categoría y calcula la
reducción absoluta y relativa, es decir, la matriz de reducción de exposición.

Uso:
    python3 analisis.py <informe_antes.json> <informe_despues.json>

No tiene dependencias externas, solo la biblioteca estándar de Python 3.
"""

from __future__ import annotations

import json
import sys

# Orden de presentación de las categorías (el mismo del catálogo).
ORDEN = ["SRV", "NET", "SSH", "ACC", "PERM", "LOG", "UPD"]


def cargar(ruta: str) -> dict:
    with open(ruta, encoding="utf-8") as fh:
        return json.load(fh)


def configuracion_por_categoria(informe: dict) -> dict:
    """Suma la contribución de configuración (peso de las reglas incumplidas)
    de cada categoría. El peso ya es cero en las reglas que cumplen."""
    acumulado: dict = {}
    for regla in informe["audit"]:
        acumulado[regla["categoria"]] = acumulado.get(regla["categoria"], 0) + regla["peso"]
    return acumulado


def porcentaje(antes: int, despues: int) -> float:
    if antes == 0:
        return 0.0
    return (antes - despues) / antes * 100


def _fila(nombre: str, antes: int, despues: int) -> str:
    return (f"{nombre:12} {antes:>7} {despues:>8} {antes - despues:>8} "
            f"{porcentaje(antes, despues):>6.1f}%")


def main(argv: list) -> int:
    if len(argv) != 3:
        print("Uso: python3 analisis.py <informe_antes.json> <informe_despues.json>",
              file=sys.stderr)
        return 1

    antes = cargar(argv[1])
    despues = cargar(argv[2])

    cat_antes = configuracion_por_categoria(antes)
    cat_despues = configuracion_por_categoria(despues)
    presentes = set(cat_antes) | set(cat_despues)
    categorias = [c for c in ORDEN if c in presentes] + sorted(presentes - set(ORDEN))

    print(f"{'CATEGORÍA':12} {'ANTES':>7} {'DESPUÉS':>8} {'REDUCC.':>8} {'%':>7}")
    print("-" * 46)
    for cat in categorias:
        print(_fila(cat, cat_antes.get(cat, 0), cat_despues.get(cat, 0)))

    ma, md = antes["metrics"], despues["metrics"]
    print("-" * 46)
    print(_fila("Config.", ma["configuracion"], md["configuracion"]))
    print(_fila("Exposicion", ma["exposicion"], md["exposicion"]))
    print("=" * 46)
    print(_fila("TOTAL (S)", ma["superficie_total"], md["superficie_total"]))

    sa, sd = ma["superficie_total"], md["superficie_total"]
    print(f"\nReducción de la superficie de ataque: {sa} -> {sd} "
          f"(ΔS = {sa - sd}, -{porcentaje(sa, sd):.1f} %)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
