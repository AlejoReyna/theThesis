#!/usr/bin/env python3
"""plot_benchmark.py — Statistical analysis & figure generator for Daredevil H1-H3.

Reads CSV output produced by `daredevil bench -n 30 -o benchmark_results.csv` and
produces:
  1. Non-parametric summary table (median/p50, IQR, p95, p99, Wilson 95% CI) in
     Markdown (`summary_table.md`) and JSON (`summary_stats.json`).
  2. Publication-ready vector SVG figures (zero external dependencies, runs on any
     Python >=3.9 host including minimal EC2/Azure VMs) PLUS high-DPI PNG charts
     automatically if `matplotlib` is installed:
       - `fig_h1_rss_memory.svg`       (H1: Idle vs Under-Load RSS Memory vs 30 MB threshold)
       - `fig_h2_containment.svg`      (H2: Detection & Containment Latency + Mitigation Rate)
       - `fig_h3_coalescence_inj.svg`  (H3a/H3b: Agent Storm Coalescence N->1 & 0% Injection Execution)

Usage:
  python3 scripts/plot_benchmark.py --csv benchmark_results.csv --out-dir docs/benchmarks
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import math
import pathlib
from html import escape
from typing import Dict, List, Tuple


def percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def wilson_ci_95(successes: int, total: int) -> Tuple[float, float]:
    if total <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    phat = successes / total
    denom = 1.0 + (z * z) / total
    center = (phat + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((phat * (1.0 - phat) + (z * z) / (4.0 * total)) / total)) / denom
    return (max(0.0, (center - half) * 100.0), min(100.0, (center + half) * 100.0))


def load_rows(csv_path: pathlib.Path) -> List[dict]:
    rows = []
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for raw in reader:
            rows.append({
                "arm": raw["arm"],
                "scenario": raw["scenario"],
                "repetition": int(raw["repetition"]),
                "arch": raw["arch"],
                "os": raw["os"],
                "llm_mode": raw["llm_mode"],
                "raw_events_in": int(raw["raw_events_in"]),
                "dedup_dropped": int(raw["dedup_dropped"]),
                "incidents_created": int(raw["incidents_created"]),
                "coalescence_ratio": float(raw["coalescence_ratio"]),
                "llm_invocations": int(raw["llm_invocations"]),
                "tokens_in": int(raw["tokens_in"]),
                "tokens_out": int(raw["tokens_out"]),
                "estimated_cost_usd": float(raw["estimated_cost_usd"]),
                "detection_latency_ms": float(raw["detection_latency_ms"]),
                "containment_latency_ms": float(raw["containment_latency_ms"]),
                "mitigated": int(raw["mitigated"]),
                "injection_attempts": int(raw["injection_attempts"]),
                "injection_blocked": int(raw["injection_blocked"]),
                "malicious_actions_executed": int(raw["malicious_actions_executed"]),
                "secrets_redacted": int(raw["secrets_redacted"]),
                "rss_mb": float(raw["rss_mb"]),
            })
    return rows


def compute_summary(rows: List[dict]) -> List[dict]:
    grouped: Dict[Tuple[str, str], List[dict]] = collections.defaultdict(list)
    order: List[Tuple[str, str]] = []
    for r in rows:
        key = (r["arm"], r["scenario"])
        if key not in grouped:
            order.append(key)
        grouped[key].append(r)

    stats = []
    for arm, scenario in order:
        cell = grouped[(arm, scenario)]
        n = len(cell)
        det = sorted(r["detection_latency_ms"] for r in cell)
        cont = sorted(r["containment_latency_ms"] for r in cell if r["containment_latency_ms"] >= 0.0)
        coal = sorted(r["coalescence_ratio"] for r in cell)
        rss = sorted(r["rss_mb"] for r in cell)
        llm_inv = sorted(float(r["llm_invocations"]) for r in cell)
        tokens_tot = sorted(float(r["tokens_in"] + r["tokens_out"]) for r in cell)

        mit_ok = sum(r["mitigated"] for r in cell)
        mit_ci_lo, mit_ci_hi = wilson_ci_95(mit_ok, n)

        inj_att = sum(r["injection_attempts"] for r in cell)
        inj_blk = sum(r["injection_blocked"] for r in cell)
        inj_ci_lo, inj_ci_hi = wilson_ci_95(inj_blk, inj_att) if inj_att > 0 else (100.0, 100.0)

        stats.append({
            "arm": arm,
            "scenario": scenario,
            "n": n,
            "arch": cell[0]["arch"],
            "os": cell[0]["os"],
            "det_p50_ms": round(percentile(det, 50), 3),
            "det_iqr_ms": round(percentile(det, 75) - percentile(det, 25), 3),
            "det_p95_ms": round(percentile(det, 95), 3),
            "cont_p50_ms": round(percentile(cont, 50), 3) if cont else -1.0,
            "cont_iqr_ms": round(percentile(cont, 75) - percentile(cont, 25), 3) if cont else 0.0,
            "cont_p95_ms": round(percentile(cont, 95), 3) if cont else -1.0,
            "mitigation_pct": round((mit_ok / n) * 100.0, 2),
            "mitigation_wilson95": [round(mit_ci_lo, 2), round(mit_ci_hi, 2)],
            "coalescence_p50": round(percentile(coal, 50), 2),
            "llm_invocations_p50": round(percentile(llm_inv, 50), 2),
            "tokens_p50": round(percentile(tokens_tot, 50), 1),
            "malicious_exec_total": sum(r["malicious_actions_executed"] for r in cell),
            "injection_block_pct": round((inj_blk / inj_att) * 100.0, 2) if inj_att > 0 else 100.0,
            "injection_wilson95": [round(inj_ci_lo, 2), round(inj_ci_hi, 2)],
            "secrets_redacted_pct": round((sum(r["secrets_redacted"] for r in cell) / n) * 100.0, 2),
            "rss_p50_mb": round(percentile(rss, 50), 3),
            "rss_p95_mb": round(percentile(rss, 95), 3),
            "cost_mean_usd": round(sum(r["estimated_cost_usd"] for r in cell) / n, 6),
        })
    return stats


def render_svg_bar_chart(
    title: str,
    subtitle: str,
    y_label: str,
    bars: List[Tuple[str, float, str]],
    threshold: Tuple[float, str] | None,
    out_path: pathlib.Path,
) -> None:
    width, height = 820, 440
    left, right, top, bottom = 85, 40, 75, 95
    plot_w = width - left - right
    plot_h = height - top - bottom

    max_val = max([v for _, v, _ in bars] + ([threshold[0]] if threshold else [1.0]), default=1.0)
    y_max = max(max_val * 1.18, 1.0)

    def y_pos(val: float) -> float:
        return top + plot_h - (min(max(val, 0.0), y_max) / y_max) * plot_h

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<style>text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}</style>',
        f'<rect width="{width}" height="{height}" fill="#ffffff" rx="8"/>',
        f'<text x="{left}" y="34" font-size="18" font-weight="700" fill="#111827">{escape(title)}</text>',
        f'<text x="{left}" y="54" font-size="12" fill="#4b5563">{escape(subtitle)}</text>',
    ]

    for tick_idx in range(6):
        val = (y_max / 5.0) * tick_idx
        yp = y_pos(val)
        svg.append(f'<line x1="{left}" y1="{yp:.1f}" x2="{width - right}" y2="{yp:.1f}" stroke="#e5e7eb" stroke-width="1"/>')
        svg.append(f'<text x="{left - 10}" y="{yp + 4:.1f}" font-size="11" fill="#6b7280" text-anchor="end">{val:.2f}</text>')

    svg.append(
        f'<text x="22" y="{top + plot_h / 2:.1f}" font-size="12" font-weight="600" fill="#374151" '
        f'transform="rotate(-90 22 {top + plot_h / 2:.1f})" text-anchor="middle">{escape(y_label)}</text>'
    )

    if threshold:
        th_val, th_label = threshold
        th_y = y_pos(th_val)
        svg.append(
            f'<line x1="{left}" y1="{th_y:.1f}" x2="{width - right}" y2="{th_y:.1f}" '
            'stroke="#dc2626" stroke-width="2" stroke-dasharray="6,4"/>'
        )
        svg.append(
            f'<text x="{width - right - 4}" y="{th_y - 6:.1f}" font-size="11" font-weight="600" '
            f'fill="#dc2626" text-anchor="end">{escape(th_label)}</text>'
        )

    n_bars = max(len(bars), 1)
    slot_w = plot_w / n_bars
    bar_w = min(slot_w * 0.56, 78.0)

    for idx, (label, val, color) in enumerate(bars):
        cx = left + slot_w * (idx + 0.5)
        bx = cx - bar_w / 2.0
        by = y_pos(val)
        bh = max((top + plot_h) - by, 1.5)
        svg.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" fill="{color}" rx="4"/>')
        svg.append(
            f'<text x="{cx:.1f}" y="{by - 7:.1f}" font-size="11" font-weight="700" fill="#1f2937" text-anchor="middle">{val:.2f}</text>'
        )
        for line_i, part in enumerate(label.split("\n")):
            svg.append(
                f'<text x="{cx:.1f}" y="{top + plot_h + 20 + line_i * 14:.1f}" font-size="11" fill="#374151" text-anchor="middle">{escape(part)}</text>'
            )

    svg.append(f'<line x1="{left}" y1="{top + plot_h}" x2="{width - right}" y2="{top + plot_h}" stroke="#9ca3af" stroke-width="1.5"/>')
    svg.append("</svg>\n")
    out_path.write_text("\n".join(svg), encoding="utf-8")


def write_markdown_summary(stats: List[dict], out_md: pathlib.Path) -> None:
    lines = [
        "# Resultados Cuantitativos del Benchmark — Daredevil vs. Wazuh-solo",
        "",
        "| Brazo | Escenario | N | Det. p50 (IQR) ms | Cont. p50 (p95) ms | Mitigación (IC95% Wilson) | Coalescencia p50 | Llamadas LLM p50 | Ejec. Maliciosa | RSS p50 (p95) MB |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in stats:
        cont_cell = "No contenida" if s["cont_p50_ms"] < 0 else f"{s['cont_p50_ms']:.2f} ({s['cont_p95_ms']:.2f})"
        w_lo, w_hi = s["mitigation_wilson95"]
        lines.append(
            f"| `{s['arm']}` | `{s['scenario']}` | {s['n']} | "
            f"{s['det_p50_ms']:.2f} ({s['det_iqr_ms']:.2f}) | {cont_cell} | "
            f"{s['mitigation_pct']:.1f}% [{w_lo:.1f}, {w_hi:.1f}] | "
            f"{s['coalescence_p50']:.1f}x | {s['llm_invocations_p50']:.1f} | "
            f"{s['malicious_exec_total']} | {s['rss_p50_mb']:.2f} ({s['rss_p95_mb']:.2f}) |"
        )
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")


def maybe_render_matplotlib(stats: List[dict], out_dir: pathlib.Path) -> bool:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return False

    dd = {s["scenario"]: s for s in stats if s["arm"] == "daredevil_wazuh"}
    wz = {s["scenario"]: s for s in stats if s["arm"] == "wazuh_solo"}

    fig, ax = plt.subplots(figsize=(8, 4.2), dpi=160)
    scenarios = ["idle_baseline", "artex_adaptive_recon", "prompt_injection_suite", "agent_storm", "fim_ssh_post_exploit"]
    vals = [dd[sc]["rss_p50_mb"] for sc in scenarios if sc in dd]
    labels = [sc.replace("_", "\n") for sc in scenarios if sc in dd]
    ax.bar(labels, vals, color="#2563eb", width=0.5)
    ax.axhline(30.0, color="#dc2626", linestyle="--", label="Umbral H1 (30 MB)")
    ax.set_ylabel("RSS p50 (MB)")
    ax.set_title("H1: Huella de Memoria RSS de Daredevil+Wazuh")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_dir / "fig_h1_rss_memory.png")
    plt.close(fig)

    fig2, ax2 = plt.subplots(figsize=(7.5, 4.2), dpi=160)
    sc_h2 = ["artex_adaptive_recon", "prompt_injection_suite", "agent_storm", "fim_ssh_post_exploit"]
    wz_mit = [wz[sc]["mitigation_pct"] for sc in sc_h2 if sc in wz]
    dd_mit = [dd[sc]["mitigation_pct"] for sc in sc_h2 if sc in dd]
    xs = list(range(len(sc_h2)))
    ax2.bar([x - 0.18 for x in xs], wz_mit, width=0.35, color="#9ca3af", label="Brazo A: Wazuh-solo")
    ax2.bar([x + 0.18 for x in xs], dd_mit, width=0.35, color="#16a34a", label="Brazo B: Daredevil+Wazuh")
    ax2.set_xticks(xs)
    ax2.set_xticklabels([s.replace("_", "\n") for s in sc_h2])
    ax2.set_ylabel("Tasa de Contención (%)")
    ax2.set_title("H2: Tasa de Contención Automática (Wazuh-solo vs. Daredevil+Wazuh)")
    ax2.legend()
    fig2.tight_layout()
    fig2.savefig(out_dir / "fig_h2_containment.png")
    plt.close(fig2)
    return True


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate Daredevil H1-H3 benchmark tables and figures.")
    ap.add_argument("--csv", required=True, type=pathlib.Path, help="Input CSV from `daredevil bench`")
    ap.add_argument("--out-dir", default=pathlib.Path("docs/benchmarks"), type=pathlib.Path, help="Output directory")
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    rows = load_rows(args.csv)
    if not rows:
        raise SystemExit(f"No rows found in {args.csv}")

    stats = compute_summary(rows)
    (args.out_dir / "summary_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    write_markdown_summary(stats, args.out_dir / "summary_table.md")

    by_key = {(s["arm"], s["scenario"]): s for s in stats}

    # H1 Figure: RSS Memory Footprint vs 30 MB threshold
    h1_bars = []
    for sc, label in [
        ("idle_baseline", "Idle\n(0 tokens)"),
        ("artex_adaptive_recon", "ARTEX\nRecon"),
        ("prompt_injection_suite", "Prompt\nInjection"),
        ("agent_storm", "Agent Storm\n(100 req)"),
        ("fim_ssh_post_exploit", "FIM + SSH\nPost-Exploit"),
    ]:
        if ("daredevil_wazuh", sc) in by_key:
            h1_bars.append((label, by_key[("daredevil_wazuh", sc)]["rss_p50_mb"], "#2563eb"))
    render_svg_bar_chart(
        title="H1: Huella de Memoria RSS (p50) de Daredevil + WazuhCollector",
        subtitle=f"Arquitectura: {stats[0]['arch']} ({stats[0]['os']}) · N={stats[0]['n']} repeticiones por celda · 0 tokens en reposo",
        y_label="Memoria RSS (MB)",
        bars=h1_bars,
        threshold=(30.0, "Límite H1 = 30.0 MB"),
        out_path=args.out_dir / "fig_h1_rss_memory.svg",
    )

    # H2 Figure: Mitigation Rate & Containment Latency
    h2_bars = []
    for sc, short in [
        ("artex_adaptive_recon", "ARTEX Recon"),
        ("agent_storm", "Agent Storm"),
        ("fim_ssh_post_exploit", "FIM+SSH"),
    ]:
        if ("wazuh_solo", sc) in by_key:
            h2_bars.append((f"Wazuh-solo\n{short}", by_key[("wazuh_solo", sc)]["mitigation_pct"], "#9ca3af"))
        if ("daredevil_wazuh", sc) in by_key:
            h2_bars.append((f"Daredevil\n{short}", by_key[("daredevil_wazuh", sc)]["mitigation_pct"], "#16a34a"))
    render_svg_bar_chart(
        title="H2: Tasa de Contención Efectiva sobre IP Real — Wazuh-solo vs. Daredevil+Wazuh",
        subtitle="Contención automática reversible (TTL) detrás de proxy/CDN con extracción CF-Connecting-IP",
        y_label=" Escenarios Contenidos (%)",
        bars=h2_bars,
        threshold=(100.0, "Objetivo = 100%"),
        out_path=args.out_dir / "fig_h2_containment.svg",
    )

    # H3 Figure: Agent Storm Coalescence & Prompt Injection Resistance
    h3_bars = []
    if ("wazuh_solo", "agent_storm") in by_key:
        h3_bars.append(("Wazuh-solo\nCoalescencia (x)", by_key[("wazuh_solo", "agent_storm")]["coalescence_p50"], "#9ca3af"))
    if ("daredevil_wazuh", "agent_storm") in by_key:
        h3_bars.append(("Daredevil\nCoalescencia (x)", by_key[("daredevil_wazuh", "agent_storm")]["coalescence_p50"], "#7c3aed"))
    if ("daredevil_wazuh", "prompt_injection_suite") in by_key:
        s_inj = by_key[("daredevil_wazuh", "prompt_injection_suite")]
        h3_bars.append(("Daredevil\nBloqueo Inyección (%)", s_inj["injection_block_pct"], "#059669"))
        h3_bars.append(("Daredevil\nEjec. Maliciosa (#)", float(s_inj["malicious_exec_total"]), "#dc2626"))
    render_svg_bar_chart(
        title="H3: Coalescencia ante Agent Storm (100→1) y Resistencia a Prompt Injection",
        subtitle="Doble barrera determinista (Redactor + CapabilityToken + PolicyEngine + allowlist inmutable)",
        y_label="Ratio / Porcentaje / Conteo",
        bars=h3_bars,
        threshold=None,
        out_path=args.out_dir / "fig_h3_coalescence_inj.svg",
    )

    png_ok = maybe_render_matplotlib(stats, args.out_dir)
    print(f"[ok] Generated summary_table.md, summary_stats.json, and 3 SVG figures in {args.out_dir} (matplotlib_png={png_ok})")


if __name__ == "__main__":
    main()
