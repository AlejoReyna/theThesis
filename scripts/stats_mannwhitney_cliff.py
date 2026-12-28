#!/usr/bin/env python3
"""Mann-Whitney U (bilateral) y delta de Cliff sobre el CSV del benchmark de Daredevil.

Uso: python3 scripts/stats_mannwhitney_cliff.py [ruta_csv]

Usa scipy.stats si está instalado; si no, una implementación con la biblioteca
estándar (exacta sin empates, aproximación normal corregida por empates si los hay).

Convenciones:
  * delta > 0 significa que Daredevil tiene valores MAYORES que el brazo A.
  * containment_latency_ms == -1 significa "no contuvo": es un dato censurado, no una
    latencia. Se sustituye por +infinito (peor rango, Lachin 1999).
  * Una columna constante en ambos brazos no admite contraste: se informa "constante".
  * p_holm corrige por todas las comparaciones de la tabla (Holm).
"""
import csv
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

ARM_A, ARM_B = "wazuh_solo", "daredevil_wazuh"
METRICS = ["detection_latency_ms", "containment_latency_ms", "rss_mb"]
DEFAULT_CSV = Path(__file__).resolve().parent.parent / "docs/benchmarks/benchmark_results_n30.csv"

try:
    from scipy.stats import mannwhitneyu as _scipy_mwu
except ImportError:
    _scipy_mwu = None


def u_statistic(x, y):
    """U de x: pares con x > y, más la mitad de los empates."""
    return sum((a > b) + 0.5 * (a == b) for a in x for b in y)


def exact_two_sided_p(u, n, m):
    """P bilateral exacta sin empates. counts[u] = combinaciones con ese U (binomio gaussiano)."""
    counts = [1] + [0] * (n * m)
    for i in range(1, n + 1):
        for k in range(n * m, m + i - 1, -1):
            counts[k] -= counts[k - m - i]
        for k in range(i, n * m + 1):
            counts[k] += counts[k - i]
    tail = sum(counts[: int(min(u, n * m - u)) + 1])
    return min(1.0, 2 * tail / math.comb(n + m, n))


def mann_whitney(x, y):
    n, m, u = len(x), len(y), u_statistic(x, y)
    ties = [t for t in Counter(x + y).values() if t > 1]
    method = "asymptotic" if ties else "exact"
    if _scipy_mwu is not None:
        # scipy no ordena infinitos de forma fiable en todas las versiones: se pasan rangos.
        order = {v: i for i, v in enumerate(sorted(set(x + y)))}
        p = _scipy_mwu([order[v] for v in x], [order[v] for v in y],
                       alternative="two-sided", method=method).pvalue
        return u, float(p), method
    if not ties:
        return u, exact_two_sided_p(u, n, m), method
    total = n + m
    var = n * m / 12 * ((total + 1) - sum(t**3 - t for t in ties) / (total * (total - 1)))
    if var == 0:
        return u, 1.0, method
    z = max(0.0, abs(u - n * m / 2) - 0.5) / math.sqrt(var)
    return u, math.erfc(z / math.sqrt(2)), method


def holm(pvalues):
    order, adjusted, running = sorted(range(len(pvalues)), key=pvalues.__getitem__), [0.0] * len(pvalues), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(pvalues) - rank) * pvalues[i]))
        adjusted[i] = running
    return adjusted


def median(values):
    s, k = sorted(values), len(values) // 2
    return s[k] if len(s) % 2 else (s[k - 1] + s[k]) / 2


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_CSV
    cells, setup = defaultdict(list), set()
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            setup.add((row["arch"], row["os"], row["llm_mode"]))
            for metric in METRICS:
                value = float(row[metric])
                if metric == "containment_latency_ms" and value < 0:
                    value = math.inf
                cells[row["scenario"], metric, row["arm"]].append(value)

    print(f"CSV: {path.name} | entorno(s): {sorted(setup)} | motor: {'scipy' if _scipy_mwu else 'stdlib'}")
    results = []
    for scenario, metric in sorted({(s, m) for s, m, _ in cells}):
        a, b = cells[scenario, metric, ARM_A], cells[scenario, metric, ARM_B]
        if metric == "containment_latency_ms" and scenario == "idle_baseline":
            continue  # sin ataque no hay nada que contener
        if not a or not b:
            sys.exit(f"faltan datos para {scenario}/{metric}: se esperaban los brazos {ARM_A} y {ARM_B}")
        if len(set(a + b)) == 1:
            print(f"{scenario:24}{metric:25} constante en ambos brazos: sin contraste")
            continue
        u, p, method = mann_whitney(b, a)
        results.append((scenario, metric, a, b, u, p, 2 * u / (len(a) * len(b)) - 1, method))

    print(f"{'escenario':24}{'metrica':25}{'nA':>4}{'nB':>4}{'mediana A':>11}{'mediana B':>11}"
          f"{'U':>8}{'p':>11}{'p_holm':>11}{'delta':>8}  metodo")
    for (sc, me, a, b, u, p, d, how), ph in zip(results, holm([r[5] for r in results])):
        note = "  [A censurado al 100 %]" if all(map(math.isinf, a)) else ""
        print(f"{sc:24}{me:25}{len(a):4}{len(b):4}{median(a):11.3f}{median(b):11.3f}"
              f"{u:8.1f}{p:11.2e}{ph:11.2e}{d:+8.3f}  {how}{note}")
    print("\nAviso: si las repeticiones son la misma traza determinista, p mide el ruido del equipo,"
          "\nno la variabilidad del ataque (pseudorreplicación, Hurlbert 1984).")


if __name__ == "__main__":
    main()
