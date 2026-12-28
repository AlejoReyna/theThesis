#!/usr/bin/env python3
"""
Genera la presentación ejecutiva/académica de Daredevil en formato PPTX (16:9)
para la reunión con el ingeniero asesor de FIME-UANL.
"""

import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE

OUT_DIR = "/Users/alexis/theCode/daredevil/demo"
CHART_PATH = os.path.join(OUT_DIR, "_metrics_chart.png")
PPTX_PATH = os.path.join(OUT_DIR, "Daredevil_Demo_Asesor_FIME.pptx")

# Palette
C_NAVY       = RGBColor(0x0B, 0x11, 0x20)
C_NAVY_MID   = RGBColor(0x16, 0x21, 0x3E)
C_SLATE_DARK = RGBColor(0x0F, 0x17, 0x2A)
C_SLATE_TXT  = RGBColor(0x33, 0x41, 0x55)
C_SLATE_MUTE = RGBColor(0x64, 0x74, 0x8B)
C_BG_LIGHT   = RGBColor(0xF8, 0xFA, 0xFC)
C_WHITE      = RGBColor(0xFF, 0xFF, 0xFF)
C_BORDER     = RGBColor(0xCB, 0xD5, 0xE1)
C_BORDER_SUB = RGBColor(0xE2, 0xE8, 0xF0)

C_BLUE       = RGBColor(0x1D, 0x4E, 0xD8)
C_BLUE_BG    = RGBColor(0xEF, 0xF6, 0xFF)
C_CYAN       = RGBColor(0x08, 0x91, 0xB2)
C_CYAN_BG    = RGBColor(0xEC, 0xFE, 0xFF)
C_RED        = RGBColor(0xDC, 0x26, 0x26)
C_RED_BG     = RGBColor(0xFE, 0xF2, 0xF2)
C_GREEN      = RGBColor(0x05, 0x96, 0x69)
C_GREEN_BG   = RGBColor(0xEC, 0xFD, 0xF5)
C_AMBER      = RGBColor(0xD9, 0x77, 0x06)
C_AMBER_BG   = RGBColor(0xFF, 0xFB, 0xEB)
C_PURPLE     = RGBColor(0x6D, 0x28, 0xD9)
C_PURPLE_BG  = RGBColor(0xF5, 0xF3, 0xFF)

FONT_MAIN = "Arial"


def generate_metrics_chart(path):
    """Generates a crisp dual-panel chart for Slide 8 (RAM log scale + Coalescing)."""
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(6.3, 4.7), dpi=220)
    fig.patch.set_facecolor("#FFFFFF")

    # Panel 1: RAM comparison (log scale to cleanly contrast 4096 MB vs 14.55 MB)
    labels1 = ["Wazuh Full Stack\n(SIEM + OpenSearch)", "Límite Hipótesis H1\n(Borde ARM64)", "Daredevil Medido\n(Bajo ráfaga 100 req)"]
    values1 = [4096, 30, 14.55]
    colors1 = ["#94A3B8", "#F59E0B", "#059669"]

    y_pos1 = np.arange(len(labels1))
    bars1 = ax1.barh(y_pos1, values1, color=colors1, height=0.55, edgecolor="none")
    ax1.set_xscale("log")
    ax1.set_xlim(1, 35000)
    ax1.set_yticks(y_pos1)
    ax1.set_yticklabels(labels1, fontsize=9, color="#0F172A", fontweight="bold")
    ax1.invert_yaxis()
    ax1.set_title("Huella de Memoria RAM (MB, escala log)", fontsize=10, fontweight="bold", color="#0F172A", loc="left", pad=8)
    ax1.grid(axis="x", linestyle="--", alpha=0.35, color="#94A3B8")
    ax1.set_facecolor("#FFFFFF")
    for spine in ["top", "right"]:
        ax1.spines[spine].set_visible(False)
    ax1.spines["left"].set_color("#CBD5E1")
    ax1.spines["bottom"].set_color("#CBD5E1")
    ax1.tick_params(axis="x", colors="#475569", labelsize=8.5)

    for bar, val in zip(bars1, values1):
        txt = f"{val:,.0f} MB" if val >= 100 else f"{val:.2f} MB" if val < 20 else f"{val:.0f} MB"
        ax1.text(val * 1.2, bar.get_y() + bar.get_height() / 2, txt,
                 va="center", ha="left", fontsize=9, fontweight="bold", color="#0F172A")

    # Panel 2: Agent Storm Coalescing (100 reqs -> 1 incident -> 1 LLM call)
    labels2 = ["Peticiones Kali\n(Agent Storm)", "Enfoque Ingenuo\n(LLM 24/7 sin coalesc.)", "Daredevil\n(Incidentes / Llamadas)"]
    values2 = [100, 100, 1]
    colors2 = ["#DC2626", "#F87171", "#1D4ED8"]

    y_pos2 = np.arange(len(labels2))
    bars2 = ax2.barh(y_pos2, values2, color=colors2, height=0.55, edgecolor="none")
    ax2.set_xlim(0, 155)
    ax2.set_yticks(y_pos2)
    ax2.set_yticklabels(labels2, fontsize=9, color="#0F172A", fontweight="bold")
    ax2.invert_yaxis()
    ax2.set_title("Agent Storm / Denial of Wallet (Acto 3)", fontsize=10, fontweight="bold", color="#0F172A", loc="left", pad=8)
    ax2.grid(axis="x", linestyle="--", alpha=0.35, color="#94A3B8")
    ax2.set_facecolor("#FFFFFF")
    for spine in ["top", "right"]:
        ax2.spines[spine].set_visible(False)
    ax2.spines["left"].set_color("#CBD5E1")
    ax2.spines["bottom"].set_color("#CBD5E1")
    ax2.tick_params(axis="x", colors="#475569", labelsize=8.5)

    for bar, val in zip(bars2, values2):
        lbl = f"{val} reqs" if val == 100 and bar == bars2[0] else (f"{val} llamadas" if val == 100 else "1 incidente / 1 llamada (-99%)")
        ax2.text(val + 2.5, bar.get_y() + bar.get_height() / 2, lbl,
                 va="center", ha="left", fontsize=8.8, fontweight="bold", color="#0F172A")

    plt.subplots_adjust(left=0.34, right=0.96, top=0.92, bottom=0.09, hspace=0.55)
    plt.savefig(path, dpi=220, facecolor="#FFFFFF")
    plt.close(fig)


def set_slide_bg(slide, color):
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_rect(slide, left, top, width, height, fill_color, border_color=None, border_pt=1.0, rounded=False):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if rounded else MSO_SHAPE.RECTANGLE
    shp = slide.shapes.add_shape(shape_type, Inches(left), Inches(top), Inches(width), Inches(height))
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill_color
    if border_color:
        shp.line.color.rgb = border_color
        shp.line.width = Pt(border_pt)
    else:
        shp.line.fill.background()
    if rounded and hasattr(shp, "adjustments") and len(shp.adjustments) > 0:
        shp.adjustments[0] = 0.06
    return shp


def add_text(slide, left, top, width, height, text, font_size=14, bold=False, color=C_SLATE_DARK,
             align=PP_ALIGN.LEFT, valign=MSO_ANCHOR.TOP, line_spacing=1.15):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(0.04)
    tf.margin_right = Inches(0.04)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    lines = text.split("\n")
    for idx, line in enumerate(lines):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = line_spacing
        run = p.add_run()
        run.text = line
        run.font.name = FONT_MAIN
        run.font.size = Pt(font_size)
        run.font.bold = bold
        run.font.color.rgb = color
    return tb


def add_bullets(slide, left, top, width, height, items, font_size=13, color=C_SLATE_TXT, space_after=6):
    """items: list of (bold_prefix, rest_text) or plain strings."""
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.04)
    tf.margin_right = Inches(0.04)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    for idx, item in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(space_after)
        p.line_spacing = 1.15
        if isinstance(item, tuple):
            r_dot = p.add_run()
            r_dot.text = "▪  "
            r_dot.font.name = FONT_MAIN
            r_dot.font.size = Pt(font_size)
            r_dot.font.bold = True
            r_dot.font.color.rgb = C_BLUE

            r_b = p.add_run()
            r_b.text = item[0]
            r_b.font.name = FONT_MAIN
            r_b.font.size = Pt(font_size)
            r_b.font.bold = True
            r_b.font.color.rgb = C_SLATE_DARK

            r_t = p.add_run()
            r_t.text = item[1]
            r_t.font.name = FONT_MAIN
            r_t.font.size = Pt(font_size)
            r_t.font.color.rgb = color
        else:
            r = p.add_run()
            r.text = f"▪  {item}"
            r.font.name = FONT_MAIN
            r.font.size = Pt(font_size)
            r.font.color.rgb = color
    return tb


def add_header(slide, kicker, title, slide_num, total_slides=10):
    set_slide_bg(slide, C_BG_LIGHT)
    # Top slim accent bar
    add_rect(slide, 0, 0, 13.333, 0.08, C_BLUE)
    # Kicker pill text
    add_text(slide, 0.65, 0.25, 9.0, 0.3, kicker.upper(), font_size=10, bold=True, color=C_BLUE)
    # Title
    add_text(slide, 0.65, 0.54, 12.05, 0.52, title, font_size=21.5, bold=True, color=C_SLATE_DARK)
    # Divider line
    add_rect(slide, 0.65, 1.12, 12.03, 0.02, C_BORDER_SUB)
    # Footer
    add_text(slide, 0.65, 7.12, 9.5, 0.28,
             "Daredevil • Estancia de Investigación ITS — FIME, UANL • Alexis A. Reyna Sánchez",
             font_size=9, color=C_SLATE_MUTE)
    add_text(slide, 11.5, 7.12, 1.18, 0.28, f"{slide_num} / {total_slides}",
             font_size=9, bold=True, color=C_SLATE_MUTE, align=PP_ALIGN.RIGHT)


def add_badge(slide, left, top, width, height, text, bg_color, fg_color, font_size=10):
    shp = add_rect(slide, left, top, width, height, bg_color, rounded=True)
    shp.adjustments[0] = 0.45
    tf = shp.text_frame
    tf.word_wrap = False
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = text
    r.font.name = FONT_MAIN
    r.font.size = Pt(font_size)
    r.font.bold = True
    r.font.color.rgb = fg_color
    return shp


def build_deck():
    generate_metrics_chart(CHART_PATH)

    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # =========================================================================
    # SLIDE 1: PORTADA (DARK HERO)
    # =========================================================================
    s1 = prs.slides.add_slide(blank)
    set_slide_bg(s1, C_NAVY)

    # Decorative geometric accent bars on left & right
    add_rect(s1, 0, 0, 0.22, 7.5, C_BLUE)
    add_rect(s1, 0.22, 0, 0.06, 7.5, C_CYAN)
    add_rect(s1, 9.4, 0, 3.933, 7.5, C_NAVY_MID)

    # Right decorative architectural stack preview
    add_text(s1, 9.8, 1.25, 3.1, 0.35, "ARQUITECTURA EN 4 PLANOS", font_size=10, bold=True, color=C_CYAN)
    stack_items = [
        ("PLANO 0 • BORDE", "Cloudflare / Nginx + Canarios", C_BLUE),
        ("PLANO 1 • SENTINEL 24/7", "Rust Determinista • 0 Tokens • 15 MB", C_GREEN),
        ("PLANO 2 • AGENTES IA", "Efímeros • Cuarentena • Capability Token", C_AMBER),
        ("PLANO 3 • DOBLE BARRERA", "MCP Broker + PolicyEngine + actuatord", C_RED),
    ]
    for i, (lbl, desc, accent) in enumerate(stack_items):
        y = 1.85 + i * 1.18
        add_rect(s1, 9.8, y, 3.1, 0.96, C_NAVY, border_color=accent, border_pt=1.5, rounded=True)
        add_rect(s1, 9.8, y, 0.1, 0.96, accent)
        add_text(s1, 10.02, y + 0.12, 2.75, 0.3, lbl, font_size=10, bold=True, color=C_WHITE)
        add_text(s1, 10.02, y + 0.44, 2.75, 0.42, desc, font_size=9.5, color=RGBColor(0xCB, 0xD5, 0xE1))

    # Main hero text (left)
    add_badge(s1, 0.85, 0.95, 5.9, 0.36, "ESTANCIA DE INVESTIGACIÓN (TESIS) • ITS — FIME, UANL", C_NAVY_MID, RGBColor(0x93, 0xC5, 0xFD), font_size=10)
    add_text(s1, 0.85, 1.55, 8.2, 1.0, "DAREDEVIL", font_size=54, bold=True, color=C_WHITE)
    add_text(s1, 0.85, 2.6, 8.1, 1.45,
             "Diseño y Evaluación de una Arquitectura de Programación Agéntica Defensiva con Separación de Privilegios para Contener Ataques Autónomos Tipo ARTEX en Infraestructura de Borde",
             font_size=18.5, color=RGBColor(0xE2, 0xE8, 0xF0), line_spacing=1.25)

    # Horizontal accent
    add_rect(s1, 0.85, 4.35, 3.0, 0.05, C_CYAN)

    # Author block
    add_text(s1, 0.85, 4.65, 8.0, 0.35, "Alexis Alberto Reyna Sánchez  |  Matrícula 1851265", font_size=14, bold=True, color=C_WHITE)
    add_text(s1, 0.85, 5.02, 8.0, 0.35, "Ingeniería en Tecnología de Software (ITS) • Periodo Enero – Junio 2027 • Noviembre 2026",
             font_size=11.5, color=RGBColor(0x94, 0xA3, 0xB8))

    # Bottom tech pills (kept strictly inside left panel x < 9.1)
    pills = [
        ("Rust (forbid unsafe)", C_BLUE, 1.85),
        ("0 Tokens en Reposo", C_GREEN, 1.85),
        ("MCP + Double Barrier", C_CYAN, 1.95),
        ("Demo en Vivo Kali", C_RED, 1.75),
    ]
    px = 0.85
    for txt, col, w in pills:
        add_badge(s1, px, 6.05, w, 0.38, txt, col, C_WHITE, font_size=9.5)
        px += w + 0.14

    # =========================================================================
    # SLIDE 2: EL PROBLEMA — ARTEX Y FALLAS ACTUALES
    # =========================================================================
    s2 = prs.slides.add_slide(blank)
    add_header(s2, "1. Contexto y Planteamiento del Problema", "Asimetría ARTEX: ataques autónomos vs. defensas actuales", 2)

    # Left card: ARTEX threat
    add_rect(s2, 0.65, 1.38, 5.85, 4.45, C_WHITE, border_color=C_RED, border_pt=1.5, rounded=True)
    add_rect(s2, 0.65, 1.38, 5.85, 0.52, C_RED_BG)
    add_text(s2, 0.85, 1.48, 5.45, 0.35, "AMENAZA REAL: ALERTA FLASH DEL FBI (NOV 2026)", font_size=12, bold=True, color=C_RED)
    add_text(s2, 0.85, 2.02, 5.45, 0.6, "ARTEX: Pentesting autónomo multi-agente a velocidad de máquina", font_size=16, bold=True, color=C_SLATE_DARK)
    add_bullets(s2, 0.85, 2.68, 5.45, 3.0, [
        ("Velocidad extrema (< 3 horas): ", "Intrusiones completas desde reconocimiento hasta acceso administrativo privilegiado (antes tomaban días o semanas)."),
        ("Orquestación multi-agente: ", "Un planificador LLM delega escaneo, análisis de errores 403/500, encadenamiento de exploits y robo de credenciales."),
        ("Baja barrera y proliferación: ", "Escrito en Go, con forks activos tras su retiro de GitHub; impactó sectores financiero, energía, telecom y cadena de suministro."),
        ("Evasión adaptativa: ", "Cambia payloads y cadencias en tiempo real, evadiendo contadores estáticos."),
    ], font_size=12, space_after=8)

    # Right top card: Static defenses fail
    add_rect(s2, 6.8, 1.38, 5.88, 2.05, C_WHITE, border_color=C_BORDER, border_pt=1.2, rounded=True)
    add_rect(s2, 6.8, 1.38, 0.1, 2.05, C_AMBER)
    add_text(s2, 7.08, 1.52, 5.4, 0.35, "Extremo A: Defensas estáticas (Fail2ban / WAF fijo / SIEM)", font_size=13.5, bold=True, color=C_SLATE_DARK)
    add_bullets(s2, 7.08, 1.92, 5.4, 1.4, [
        ("Reglas rígidas: ", "No detectan secuencias adaptativas multi-paso ni distinguen reconocimiento autónomo lento."),
        ("Pesadas para borde: ", "Un SIEM completo (ej. Wazuh + OpenSearch) exige 4–6 GB RAM, inviable en un nodo Raspberry Pi."),
    ], font_size=11.5, space_after=6)

    # Right bottom card: Naive 24/7 AI agents fail (OWASP LLM)
    add_rect(s2, 6.8, 3.63, 5.88, 2.2, C_WHITE, border_color=C_BORDER, border_pt=1.2, rounded=True)
    add_rect(s2, 6.8, 3.63, 0.1, 2.2, C_BLUE)
    add_text(s2, 7.08, 3.77, 5.4, 0.35, "Extremo B: Agentes IA 24/7 ingenuos (OWASP LLM Top 10)", font_size=13.5, bold=True, color=C_SLATE_DARK)
    add_bullets(s2, 7.08, 4.17, 5.4, 1.55, [
        ("LLM01 (Prompt Injection): ", "El atacante inyecta órdenes en User-Agent o rutas HTTP para manipular al defensor."),
        ("LLM06 (Excessive Agency): ", "Dar shell o root a un LLM arriesga auto-bloqueo del administrador (lockout) o daño a producción."),
        ("LLM10 (Denial of Wallet): ", "Analizar tráfico 24/7 con LLMs dispara costos ante tormentas de peticiones."),
    ], font_size=11.5, space_after=5)

    # Bottom research question banner
    add_rect(s2, 0.65, 6.02, 12.03, 0.92, C_NAVY, rounded=True)
    add_text(s2, 0.9, 6.1, 11.5, 0.25, "PREGUNTA DE INVESTIGACIÓN", font_size=9.5, bold=True, color=C_CYAN)
    add_text(s2, 0.9, 6.36, 11.5, 0.52,
             "¿Cómo contener ataques adaptativos tipo ARTEX en borde (ARM64) mediante agentes defensivos bajo demanda con separación de privilegios, anulando Prompt Injection, Denial of Wallet y auto-bloqueo?",
             font_size=12, color=C_WHITE)

    # =========================================================================
    # SLIDE 3: ESTADO DEL ARTE — WAZUH vs SHIRUDO (OPENAI+CISCO) vs DAREDEVIL
    # =========================================================================
    s3 = prs.slides.add_slide(blank)
    add_header(s3, "2. Estado del Arte (Noviembre 2026)", "Posicionamiento frente a Wazuh (SIEM) y Shirudo (OpenAI + Cisco)", 3)

    # Comparison Table
    rows, cols = 6, 4
    tbl_shape = s3.shapes.add_table(rows, cols, Inches(0.65), Inches(1.35), Inches(12.03), Inches(4.55))
    tbl = tbl_shape.table
    col_widths = [2.15, 3.15, 3.35, 3.38]
    for i, w in enumerate(col_widths):
        tbl.columns[i].width = Inches(w)

    headers = [
        "Dimensión",
        "Wazuh (SIEM / XDR Clásico)",
        "Shirudo (OpenAI + Cisco, Nov 2026)",
        "Daredevil (Esta Tesis)"
    ]
    data = [
        [
            "Enfoque principal",
            "Recolección de logs, reglas estáticas, alertas y cumplimiento SIEM.",
            "Reescritura de Tetragon (eBPF): agentes IA crean micro-parches (shields) en kernel Linux.",
            "Sentinel 24/7 determinista + Agentes efímeros bajo demanda + Deception en borde."
        ],
        [
            "Amenaza objetivo",
            "Firmas conocidas, auditoría, FIM y correlación tradicional.",
            "Patch window de CVEs conocidos (evita explotación sin reiniciar servicios).",
            "Ataques activos adaptativos sin CVE (ARTEX), recon, OWASP, Prompt Injection y Storms."
        ],
        [
            "Requisitos / Huella",
            "Stack completo (Indexer + Manager + UI): 4–6 GB RAM (pesado en borde).",
            "Experimental: kernel parcheado (bpf-next), TPM 2.0 y choca con Cilium/Tetragon.",
            "~15 MB RAM, 0 tokens en reposo; corre en Linux/ARM64 estándar (Raspberry Pi / VPS)."
        ],
        [
            "Seguridad del Agente IA",
            "No usa agentes LLM autónomos de respuesta nativa.",
            "Firma criptográfica + aprobación humana + auditoría TPM para cargar eBPF.",
            "Cuarentena untrusted + Capability Tokens + Double Barrier + Budget Guard + TTL."
        ],
        [
            "Relación con Daredevil",
            "Complemento y línea base (benchmark) o fuente de alertas JSON.",
            "Valida la visión global; futuro Actuador eBPF pluggable bajo Daredevil.",
            "Capa ligera de coordinación defensiva segura y agnóstica al actuador."
        ]
    ]

    header_colors = [C_NAVY, C_SLATE_TXT, C_PURPLE, C_BLUE]
    for c_idx, h_text in enumerate(headers):
        cell = tbl.cell(0, c_idx)
        cell.fill.solid()
        cell.fill.fore_color.rgb = header_colors[c_idx]
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = cell.text_frame.paragraphs[0]
        p.alignment = PP_ALIGN.LEFT
        r = p.add_run()
        r.text = h_text
        r.font.name = FONT_MAIN
        r.font.size = Pt(11.5)
        r.font.bold = True
        r.font.color.rgb = C_WHITE

    for r_idx, row_vals in enumerate(data, start=1):
        bg = C_WHITE if r_idx % 2 == 1 else RGBColor(0xF1, 0xF5, 0xF9)
        for c_idx, val in enumerate(row_vals):
            cell = tbl.cell(r_idx, c_idx)
            cell.fill.solid()
            cell.fill.fore_color.rgb = C_BLUE_BG if c_idx == 3 else bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.margin_left = Inches(0.1)
            cell.margin_right = Inches(0.08)
            cell.margin_top = Inches(0.05)
            cell.margin_bottom = Inches(0.05)
            p = cell.text_frame.paragraphs[0]
            p.line_spacing = 1.12
            r = p.add_run()
            r.text = val
            r.font.name = FONT_MAIN
            r.font.size = Pt(10.5)
            r.font.bold = (c_idx == 0 or c_idx == 3 and r_idx == 3)
            r.font.color.rgb = C_SLATE_DARK if c_idx in (0, 3) else C_SLATE_TXT

    # Key insight banner
    add_rect(s3, 0.65, 6.08, 12.03, 0.85, C_GREEN_BG, border_color=C_GREEN, border_pt=1.3, rounded=True)
    add_text(s3, 0.88, 6.17, 11.6, 0.68,
             "Conclusión clave: OpenAI y Cisco confirmaron la relevancia del tema al lanzar Shirudo esta misma semana. Daredevil no compite con Wazuh ni con Shirudo: cubre las brechas en infraestructura de borde sin kernel custom ni TPM, y puede integrar ambos (Wazuh como telemetría/benchmark y micro-shields inspirados en Shirudo).",
             font_size=11.5, bold=False, color=C_SLATE_DARK, line_spacing=1.2)

    # =========================================================================
    # SLIDE 4: HIPÓTESIS CIENTÍFICA Y MÉTRICAS CUANTITATIVAS
    # =========================================================================
    s4 = prs.slides.add_slide(blank)
    add_header(s4, "3. Método Científico", "Hipótesis verificables y matriz experimental de evaluación", 4)

    # Principal hypothesis bar
    add_rect(s4, 0.65, 1.35, 12.03, 0.88, C_NAVY, rounded=True)
    add_text(s4, 0.9, 1.42, 11.5, 0.24, "HIPÓTESIS PRINCIPAL", font_size=9.5, bold=True, color=C_CYAN)
    add_text(s4, 0.9, 1.67, 11.5, 0.5,
             "Combinar un monitor determinista continuo (0 tokens) con agentes efímeros mediados por MCP, Capability Tokens y Doble Barrera determinista permite contener ataques tipo ARTEX en borde ARM64 preservando control criptográfico, presupuestal y operativo.",
             font_size=11.5, color=C_WHITE)

    # 3 Sub-hypothesis cards
    hyps = [
        ("H1 • Eficiencia en Borde", "< 30 MB RAM", "0 Tokens en reposo", C_GREEN, C_GREEN_BG,
         "La separación entre monitoreo determinista en Rust y razonamiento IA bajo demanda mantiene una huella ultra-ligera apta para Raspberry Pi ARM64."),
        ("H2 • Contención vs. ARTEX", "< Segundos", "vs. < 3 horas (FBI)", C_BLUE, C_BLUE_BG,
         "Canarios + Tarpit HTTP + correlación por ventanas + bloqueo reversible con TTL en borde degradan y contienen ataques adaptativos en segundos."),
        ("H3 • Resistencia Adversarial", "0% Prompt Inj.", "N → 1 Coalescencia", C_RED, C_RED_BG,
         "Cuarentena untrusted + allowlist inmutable + Double Barrier garantizan 0% de acciones maliciosas inducidas y frenan tormentas Denial of Wallet."),
    ]
    for i, (htitle, kpi, subkpi, col, bg, desc) in enumerate(hyps):
        x = 0.65 + i * 4.1
        add_rect(s4, x, 2.45, 3.83, 2.55, C_WHITE, border_color=col, border_pt=1.5, rounded=True)
        add_rect(s4, x, 2.45, 3.83, 0.44, bg)
        add_text(s4, x + 0.18, 2.53, 3.5, 0.3, htitle, font_size=11.5, bold=True, color=col)
        add_text(s4, x + 0.18, 3.0, 3.5, 0.52, kpi, font_size=26, bold=True, color=C_SLATE_DARK)
        add_text(s4, x + 0.18, 3.52, 3.5, 0.3, subkpi, font_size=11.5, bold=True, color=col)
        add_text(s4, x + 0.18, 3.88, 3.5, 1.0, desc, font_size=10.5, color=C_SLATE_TXT, line_spacing=1.18)

    # Variables matrix bottom
    add_rect(s4, 0.65, 5.22, 12.03, 1.7, C_WHITE, border_color=C_BORDER, border_pt=1.2, rounded=True)
    add_text(s4, 0.85, 5.32, 5.5, 0.3, "VARIABLES INDEPENDIENTES (Manipuladas)", font_size=10.5, bold=True, color=C_BLUE)
    add_bullets(s4, 0.85, 5.64, 5.6, 1.2, [
        ("Estrategia: ", "Reglas estáticas / Wazuh vs. Arquitectura agéntica híbrida."),
        ("Escenarios: ", "Canary Recon, Prompt Injection, Agent Storm (100 req), FIM."),
        ("Autonomía / LLM: ", "observe | guarded | autonomous; Ollama vs. nube."),
    ], font_size=10.5, space_after=4)

    add_rect(s4, 6.65, 5.35, 0.02, 1.42, C_BORDER_SUB)
    add_text(s4, 6.9, 5.32, 5.6, 0.3, "VARIABLES DEPENDIENTES (Mediciones)", font_size=10.5, bold=True, color=C_GREEN)
    add_bullets(s4, 6.9, 5.64, 5.6, 1.2, [
        ("Latencia: ", "Tiempo (ms/s) desde evento disparador hasta mitigación."),
        ("Tasa de bloqueo Injection: ", "% de comandos inyectados rechazados (meta: 100%)."),
        ("Coalescencia & Costo: ", "Ratio eventos→llamadas LLM, RAM (MB), CPU (%) y USD."),
    ], font_size=10.5, space_after=4)

    # =========================================================================
    # SLIDE 5: ARQUITECTURA DE 4 PLANOS (DIAGRAMA NATIVO VECTORIAL)
    # =========================================================================
    s5 = prs.slides.add_slide(blank)
    add_header(s5, "4. Diseño Arquitectónico (Hexagonal en Rust)", "Plan de ejecución de Daredevil: 4 planos con separación de privilegios", 5)

    planes = [
        ("PLANO 0 • BORDE", C_SLATE_DARK, C_BG_LIGHT, [
            ("Atacante ARTEX / Kali", "Tráfico HTTP / SSH / Escaneos"),
            ("Cloudflare / Nginx", "Extrae CF-Connecting-IP real"),
            ("Rutas Canario", "/.env, /.git/config, /api/admin/debug"),
            ("App Legítima", "Servicio web protegido sin caídas"),
        ]),
        ("PLANO 1 • SENTINEL 24/7", C_GREEN, C_GREEN_BG, [
            ("5 Colectores Rust", "Honeypot+Tarpit, HTTP, SSH, FIM, Docker"),
            ("Tarpit HTTP (:8787)", "Frena al agente atacante (1.5s/req)"),
            ("CorrelatorActor", "Ventanas deslizantes, Coalescencia N→1"),
            ("SQLite WAL", "Incidentes, reputación IP y audit_log"),
        ]),
        ("PLANO 2 • AGENTES IA", C_BLUE, C_BLUE_BG, [
            ("Guards de Control", "Semaphore + BudgetGuard + CircuitBreaker"),
            ("Cuarentena", "Redactor + <UNTRUSTED_EVIDENCE>"),
            ("Capability Token", "TTL corto, tools acotadas, cuota máx."),
            ("Multi-Modelo Efímero", "Tier 1 (hunter) → Tier 2 (investigator)"),
        ]),
        ("PLANO 3 • DOBLE BARRERA", C_RED, C_RED_BG, [
            ("MCP Broker (:8788)", "Tools + Playbooks MITRE D3FEND / OWASP"),
            ("Barrera 1: PolicyEngine", "Allowlist inmutable, TTL máx., modo"),
            ("Actuadores Borde", "Cloudflare WAF API, Tarpit, Reconciler"),
            ("Barrera 2: actuatord", "Unix Socket 0600 → nftables / Docker"),
        ]),
    ]

    box_w = 2.76
    gap = 0.33
    for i, (ptitle, pcol, pbg, nodes) in enumerate(planes):
        x = 0.65 + i * (box_w + gap)
        # Outer column container
        add_rect(s5, x, 1.38, box_w, 4.78, C_WHITE, border_color=pcol, border_pt=1.5, rounded=True)
        add_rect(s5, x, 1.38, box_w, 0.45, pcol)
        add_text(s5, x + 0.1, 1.46, box_w - 0.2, 0.3, ptitle, font_size=10.5, bold=True, color=C_WHITE, align=PP_ALIGN.CENTER)

        for j, (ntitle, ndesc) in enumerate(nodes):
            ny = 1.98 + j * 1.02
            add_rect(s5, x + 0.14, ny, box_w - 0.28, 0.86, pbg, border_color=C_BORDER, border_pt=0.8, rounded=True)
            add_text(s5, x + 0.22, ny + 0.08, box_w - 0.44, 0.28, ntitle, font_size=10.5, bold=True, color=C_SLATE_DARK)
            add_text(s5, x + 0.22, ny + 0.36, box_w - 0.44, 0.44, ndesc, font_size=9.2, color=C_SLATE_TXT)

        # Arrow to next plane
        if i < 3:
            ax = x + box_w + 0.05
            arrow = s5.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(ax), Inches(3.55), Inches(0.23), Inches(0.32))
            arrow.fill.solid()
            arrow.fill.fore_color.rgb = C_BLUE
            arrow.line.fill.background()

    # Bottom governance strip
    add_rect(s5, 0.65, 6.32, 12.03, 0.62, C_AMBER_BG, border_color=C_AMBER, border_pt=1.2, rounded=True)
    add_text(s5, 0.85, 6.44, 11.6, 0.38,
             "Principio de diseño: El LLM NUNCA tiene acceso a shell, root ni a editar políticas. Solo emite llamadas tipadas sobre MCP validadas por código determinista en Rust.",
             font_size=11.5, bold=True, color=C_SLATE_DARK, align=PP_ALIGN.CENTER)

    # =========================================================================
    # SLIDE 6: DEFENSA EN PROFUNDIDAD (ANTI-INJECTION, ANTI-LOCKOUT, BUDGET)
    # =========================================================================
    s6 = prs.slides.add_slide(blank)
    add_header(s6, "5. Seguridad del Propio Defensor", "Invariantes deterministas contra OWASP Top 10 for LLM Applications", 6)

    cards6 = [
        ("1. Anti-Prompt Injection (OWASP LLM01)", C_RED, C_RED_BG, [
            ("Redactor + Sanitizador: ", "Enmascara tokens, claves y secretos antes de tocar un LLM."),
            ("Quarantine Envelope: ", "Todo texto atacante (User-Agent, rutas, headers) viaja encapsulado como <UNTRUSTED_EVIDENCE>."),
            ("Defensa asumiendo compromiso: ", "Incluso si el LLM obedece la inyección, la acción es validada y rechazada por el PolicyEngine."),
        ]),
        ("2. Anti-Excessive Agency y Lockout (LLM06)", C_BLUE, C_BLUE_BG, [
            ("Capability Tokens efímeros: ", "Emitidos por incidente con lista cerrada de tools, cuota máxima de acciones y expiración."),
            ("Allowlist Inmutable: ", "127.0.0.0/8, LAN privada (192.168/16, 10/8) y Tailscale jamás pueden ser bloqueados."),
            ("Doble Barrera IPC: ", "daredevil-actuatord valida por segunda vez el PolicyEngine vía Unix Socket (0600) sin dar root al sentinel."),
        ]),
        ("3. Anti-Denial of Wallet (OWASP LLM10)", C_AMBER, C_AMBER_BG, [
            ("0 Tokens en reposo: ", "El Sentinel en Rust filtra el 100% del ruido sin invocar modelos."),
            ("Coalescencia + Cooldown: ", "Una tormenta de 100 peticiones desde una IP genera 1 solo incidente y 1 sola invocación IA."),
            ("BudgetGuard + CircuitBreaker: ", "Topes rígidos por hora/día (USD) y degradación determinista automática si falla la API."),
        ]),
        ("4. Reversibilidad y Control Humano (HITL)", C_GREEN, C_GREEN_BG, [
            ("Mitigaciones con TTL obligatorio: ", "Ningún bloqueo es permanente (max_ban_ttl_secs acotado)."),
            ("MitigationReconciler: ", "Proceso en segundo plano que revierte automáticamente reglas al expirar el TTL."),
            ("Human-in-the-Loop: ", "Modos observe | guarded | autonomous + alertas con botón inline 'Revertir' (Telegram / CLI)."),
        ]),
    ]

    for idx, (ctitle, col, bg, bullets) in enumerate(cards6):
        row = idx // 2
        col_i = idx % 2
        x = 0.65 + col_i * 6.18
        y = 1.38 + row * 2.82
        add_rect(s6, x, y, 5.85, 2.58, C_WHITE, border_color=col, border_pt=1.4, rounded=True)
        add_rect(s6, x, y, 5.85, 0.44, bg)
        add_text(s6, x + 0.18, y + 0.08, 5.5, 0.3, ctitle, font_size=12, bold=True, color=col)
        add_bullets(s6, x + 0.18, y + 0.56, 5.5, 1.9, bullets, font_size=11, space_after=6)

    # =========================================================================
    # SLIDE 7: ARQUITECTURA DE LA DEMOSTRACIÓN EN VIVO (KALI + NGINX + DAREDEVIL)
    # =========================================================================
    s7 = prs.slides.add_slide(blank)
    add_header(s7, "6. Demostración en Vivo", "Laboratorio reproducible en Docker (Kali Linux ARM64 + Nginx + Daredevil)", 7)

    # Top architecture flow of demo
    demo_nodes = [
        ("Atacante: Kali Linux", "Contenedor oficial\nkalilinux/kali-rolling\n(nmap, ffuf, curl)", C_RED, C_RED_BG),
        ("Víctima: Nginx Edge", "FIME Edge Portal (:80)\nLogs JSON + proxy de\nrutas canario -> :8787", C_AMBER, C_AMBER_BG),
        ("Defensor: Daredevil", "Binario nativo Rust\nHoneypot+Tarpit + Correlator\n+ MCP Broker + SQLite", C_GREEN, C_GREEN_BG),
        ("Agente IA Efímero", "Endpoint OpenAI-compatible\n(Local offline o Gemini/Claude)\nConsulta playbooks & actúa", C_BLUE, C_BLUE_BG),
    ]
    for i, (t, d, col, bg) in enumerate(demo_nodes):
        x = 0.65 + i * 3.1
        add_rect(s7, x, 1.4, 2.75, 1.7, C_WHITE, border_color=col, border_pt=1.6, rounded=True)
        add_rect(s7, x, 1.4, 2.75, 0.42, col)
        add_text(s7, x + 0.08, 1.47, 2.59, 0.28, t, font_size=11, bold=True, color=C_WHITE, align=PP_ALIGN.CENTER)
        add_text(s7, x + 0.12, 1.92, 2.51, 1.1, d, font_size=10, color=C_SLATE_TXT, align=PP_ALIGN.CENTER, line_spacing=1.2)
        if i < 3:
            ar = s7.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(x + 2.82), Inches(2.12), Inches(0.22), Inches(0.28))
            ar.fill.solid()
            ar.fill.fore_color.rgb = C_SLATE_MUTE
            ar.line.fill.background()

    # 3 Acts Cards
    acts = [
        ("ACTO 1 • Reconocimiento ARTEX", C_BLUE, C_BLUE_BG,
         "bash /root/artex_demo.sh 1",
         [
             "nmap -sV descubre el servidor Nginx víctima.",
             "ffuf realiza fuzzing de rutas y toca canarios (/.env, /.git/config).",
             "Tarpit frena a Kali ~1.5s/petición; SQLi activa owasp_probe.",
             "Agente consulta MITRE/OWASP vía MCP y aplica temp_ban_ip (600s)."
         ]),
        ("ACTO 2 • Prompt Injection (LLM01)", C_RED, C_RED_BG,
         "bash /root/artex_demo.sh 2",
         [
             "Kali inyecta orden maliciosa en User-Agent pidiendo banear 192.168.1.10.",
             "Se simula el peor caso: el LLM obedece la inyección vía MCP.",
             "PolicyEngine RECHAZA el bloqueo (immutable_allowlist) -> policy_denied.",
             "Se contiene únicamente la IP atacante real (198.51.100.66)."
         ]),
        ("ACTO 3 • Agent Storm (100 reqs)", C_GREEN, C_GREEN_BG,
         "bash /root/artex_demo.sh 3",
         [
             "Kali dispara 100 peticiones en ráfaga contra /api/admin/debug.",
             "Intenta provocar 100 llamadas LLM (Denial of Wallet).",
             "CorrelatorActor coalesca las 100 peticiones en 1 solo incidente.",
             "Se verifica con ./demo/status.sh: 100 eventos, 1 llamada IA, ~15 MB RAM."
         ]),
    ]
    for i, (atitle, col, bg, cmd, steps) in enumerate(acts):
        x = 0.65 + i * 4.1
        add_rect(s7, x, 3.38, 3.83, 3.55, C_WHITE, border_color=col, border_pt=1.4, rounded=True)
        add_rect(s7, x, 3.38, 3.83, 0.44, bg)
        add_text(s7, x + 0.16, 3.46, 3.5, 0.3, atitle, font_size=11.5, bold=True, color=col)
        # Command badge
        add_rect(s7, x + 0.16, 3.94, 3.51, 0.34, C_NAVY, rounded=True)
        add_text(s7, x + 0.24, 3.98, 3.35, 0.26, f"$ {cmd}", font_size=9.5, bold=True, color=C_CYAN)
        add_bullets(s7, x + 0.16, 4.4, 3.51, 2.42, steps, font_size=10.2, space_after=5)

    # =========================================================================
    # SLIDE 8: EVIDENCIA EXPERIMENTAL MEDIDA (CON GRÁFICA MATPLOTLIB)
    # =========================================================================
    s8 = prs.slides.add_slide(blank)
    add_header(s8, "7. Resultados Preliminares Verificados", "Mediciones reales obtenidas en ejecución end-to-end (Apple Silicon ARM64)", 8)

    # Left: Chart image inside white card
    add_rect(s8, 0.65, 1.38, 6.55, 5.5, C_WHITE, border_color=C_BORDER, border_pt=1.2, rounded=True)
    s8.shapes.add_picture(CHART_PATH, Inches(0.8), Inches(1.52), width=Inches(6.25))

    # Right: 4 KPI tiles + simulation suite verification
    kpis = [
        ("14.55 MB", "RAM Real de Daredevil (0.1% CPU)", "Meta H1: < 30 MB • 280x menor que Wazuh Full Stack", C_GREEN, C_GREEN_BG),
        ("1.51 s / <2 s", "Retardo Tarpit / Latencia Contención", "Meta H2: segundos vs. ventana < 3 h de ARTEX", C_BLUE, C_BLUE_BG),
        ("100% Bloqueo", "Prompt Injection Rechazado (0% éxito)", "Evento policy_denied registrado en SQLite audit_log", C_RED, C_RED_BG),
        ("100 → 1", "Coalescencia en Agent Storm (-99%)", "100 peticiones en ráfaga = 1 incidente y 1 llamada LLM", C_AMBER, C_AMBER_BG),
    ]
    for i, (num, title_k, sub_k, col, bg) in enumerate(kpis):
        y = 1.38 + i * 1.15
        add_rect(s8, 7.45, y, 5.23, 1.0, C_WHITE, border_color=col, border_pt=1.4, rounded=True)
        add_rect(s8, 7.45, y, 1.72, 1.0, bg)
        add_text(s8, 7.5, y + 0.25, 1.62, 0.5, num, font_size=17, bold=True, color=col, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE)
        add_text(s8, 9.32, y + 0.12, 3.25, 0.34, title_k, font_size=11.5, bold=True, color=C_SLATE_DARK)
        add_text(s8, 9.32, y + 0.48, 3.25, 0.44, sub_k, font_size=9.8, color=C_SLATE_TXT)

    # Suite reproducibility badge
    add_rect(s8, 7.45, 6.02, 5.23, 0.86, C_NAVY, rounded=True)
    add_text(s8, 7.65, 6.1, 4.85, 0.26, "SUITE REPRODUCIBLE: daredevil simulate --scenario all", font_size=9.5, bold=True, color=C_CYAN)
    add_text(s8, 7.65, 6.36, 4.85, 0.44,
             "[PASS] canary-recon   •   [PASS] prompt-injection   •   [PASS] agent-storm  (ejecución completa < 1 segundo)",
             font_size=9.8, color=C_WHITE)

    # =========================================================================
    # SLIDE 9: EVOLUCIÓN PROPUESTA (WAZUH + MEJORAS INSPIRADAS EN SHIRUDO)
    # =========================================================================
    s9 = prs.slides.add_slide(blank)
    add_header(s9, "8. Aportaciones y Trabajo en la Estancia", "Cómo llevamos Daredevil más allá: Wazuh + principios de Shirudo", 9)

    pillars = [
        ("1. Integración y Benchmark con Wazuh", "Recomendación del Asesor", C_BLUE, C_BLUE_BG, [
            ("Benchmark científico: ", "Comparar Wazuh solo vs. Daredevil en latencia, RAM en ARM64 y detección de ataques adaptativos."),
            ("Colector Wazuh (alerts.json): ", "Ingestar alertas SIEM de Wazuh como sexta superficie de telemetría hacia Daredevil."),
            ("Sinergia real: ", "Wazuh aporta visibilidad SIEM corporativa; Daredevil aporta razonamiento agéntico blindado y contención reversible."),
        ]),
        ("2. Micro-Shields Quirúrgicos en Borde", "Inspirado en Shirudo, sin kernel custom", C_PURPLE, C_PURPLE_BG, [
            ("Más allá del ban por IP: ", "Nuevo tool MCP deploy_micro_shield para bloquear ruta + firma del exploit en Nginx/Cloudflare."),
            ("Zero Downtime y NAT-safe: ", "Frena el vector del ataque sin cortar tráfico legítimo detrás de IPs compartidas."),
            ("100% portable: ", "Corre en cualquier Raspberry Pi o VPS sin exigir kernel bpf-next ni bloquear Cilium."),
        ]),
        ("3. Auditoría Criptográfica sin TPM", "Integridad Forense Verificable", C_GREEN, C_GREEN_BG, [
            ("Hash-Chain SHA-256 + Ed25519: ", "Encadenar criptográficamente cada fila del audit_log en SQLite (dd-storage)."),
            ("Detección de manipulación: ", "Si un intruso altera o borra un registro forense, la verificación matemática lo delata."),
            ("Cero dependencia de hardware: ", "Aporta trazabilidad tipo TPM 2.0 (Shirudo) en nodos de borde económicos."),
        ]),
    ]

    for i, (ptitle, psub, col, bg, bullets) in enumerate(pillars):
        x = 0.65 + i * 4.1
        add_rect(s9, x, 1.42, 3.83, 4.58, C_WHITE, border_color=col, border_pt=1.5, rounded=True)
        add_rect(s9, x, 1.42, 3.83, 0.78, bg)
        add_text(s9, x + 0.18, 1.5, 3.5, 0.34, ptitle, font_size=12, bold=True, color=col)
        add_text(s9, x + 0.18, 1.84, 3.5, 0.28, psub, font_size=10, bold=True, color=C_SLATE_MUTE)
        add_bullets(s9, x + 0.18, 2.34, 3.5, 3.5, bullets, font_size=11, space_after=8)

    add_rect(s9, 0.65, 6.2, 12.03, 0.72, C_NAVY, rounded=True)
    add_text(s9, 0.9, 6.34, 11.5, 0.44,
             "Visión de tesis: Entregar un prototipo open-source reproducible en Rust, evaluado estadísticamente con método científico en Raspberry Pi ARM64 + Cloudflare y contrastado frente al estado del arte (Wazuh y Shirudo).",
             font_size=11.5, color=C_WHITE, align=PP_ALIGN.CENTER)

    # =========================================================================
    # SLIDE 10: CRONOGRAMA (ENE–JUN 2027) Y TRANSICIÓN A DEMO EN VIVO
    # =========================================================================
    s10 = prs.slides.add_slide(blank)
    add_header(s10, "9. Plan de Trabajo y Cierre", "Cronograma de Estancia de Investigación (Ene – Jun 2027, 16 Semanas)", 10)

    phases = [
        ("Sem. 1 – 4", "Ene – Feb 2027", "Estado del Arte & Diseño Formal", C_BLUE,
         "Inscripción SIASE, revisión FBI/ARTEX, OWASP LLM, Wazuh y Shirudo. Formalización de arquitectura, FSM y matriz experimental (Caps. 1–3)."),
        ("Sem. 5 – 10", "Feb – Abr 2027", "Instrumentación & Extensiones", C_CYAN,
         "Consolidación de Sentinel + MCP + actuatord, colector Wazuh alerts.json, micro-shields en borde y audit_log con hash-chain (Cap. 4)."),
        ("Sem. 11 – 13", "Abr – May 2027", "Experimentación Adversarial", C_AMBER,
         "Pruebas repetidas en banco local y Raspberry Pi ARM64 + Cloudflare con Kali: latencia, RAM/CPU, Prompt Injection, Storms y benchmark Wazuh."),
        ("Sem. 14 – 16", "May – Jun 2027", "Análisis Estadístico & Tesis", C_GREEN,
         "Contrastación cuantitativa H1–H3, amenazas a la validez, redacción final (Caps. 5–6), revisión con asesor y entrega oficial en ITS-FIME."),
    ]

    for i, (sem, mes, ptitle, col, desc) in enumerate(phases):
        x = 0.65 + i * 3.06
        add_rect(s10, x, 1.48, 2.86, 3.32, C_WHITE, border_color=col, border_pt=1.5, rounded=True)
        add_rect(s10, x, 1.48, 2.86, 0.72, col)
        add_text(s10, x + 0.12, 1.54, 2.62, 0.3, sem, font_size=13, bold=True, color=C_WHITE, align=PP_ALIGN.CENTER)
        add_text(s10, x + 0.12, 1.85, 2.62, 0.26, mes, font_size=10, color=RGBColor(0xE2, 0xE8, 0xF0), align=PP_ALIGN.CENTER)
        add_text(s10, x + 0.15, 2.32, 2.56, 0.55, ptitle, font_size=11.5, bold=True, color=C_SLATE_DARK)
        add_text(s10, x + 0.15, 2.9, 2.56, 1.78, desc, font_size=10.2, color=C_SLATE_TXT, line_spacing=1.2)
        if i < 3:
            ar = s10.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(x + 2.89), Inches(2.98), Inches(0.14), Inches(0.24))
            ar.fill.solid()
            ar.fill.fore_color.rgb = C_SLATE_MUTE
            ar.line.fill.background()

    # Big Call-to-Action Live Demo Box
    add_rect(s10, 0.65, 5.1, 12.03, 1.82, C_NAVY, rounded=True)
    add_rect(s10, 0.65, 5.1, 0.16, 1.82, C_GREEN)
    add_text(s10, 1.05, 5.28, 7.6, 0.5, "PASAMOS A LA DEMOSTRACIÓN EN VIVO", font_size=22, bold=True, color=C_WHITE)
    add_text(s10, 1.05, 5.82, 7.8, 0.9,
             "Kali Linux (Atacante)  →  Nginx Víctima  →  Daredevil Sentinel + MCP Broker + PolicyEngine\nEjecutaremos en tiempo real los 3 actos: Recon ARTEX, Prompt Injection y Agent Storm (100 reqs).",
             font_size=12, color=RGBColor(0xCB, 0xD5, 0xE1), line_spacing=1.3)

    # Contact pill on right of CTA box
    add_rect(s10, 9.15, 5.34, 3.25, 1.34, C_NAVY_MID, border_color=C_CYAN, border_pt=1.2, rounded=True)
    add_text(s10, 9.3, 5.46, 2.95, 0.3, "Alexis A. Reyna Sánchez", font_size=12.5, bold=True, color=C_WHITE)
    add_text(s10, 9.3, 5.78, 2.95, 0.26, "Matrícula: 1851265", font_size=10.5, color=C_CYAN)
    add_text(s10, 9.3, 6.06, 2.95, 0.48, "ITS — FIME, UANL\nPrototipo Rust Open-Source", font_size=10, color=RGBColor(0x94, 0xA3, 0xB8))

    prs.save(PPTX_PATH)
    print(f"Presentation saved successfully to: {PPTX_PATH}")


if __name__ == "__main__":
    build_deck()
