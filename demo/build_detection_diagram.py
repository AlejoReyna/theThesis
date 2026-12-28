#!/usr/bin/env python3
"""
Genera un diagrama horizontal de 1 página (PDF Landscape 16:9) claro y sencillo
que explica cómo funciona la detección, cómo se usa Wazuh y cómo se trackea cada ataque.
"""

import os
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE

OUT_DIR = "/Users/alexis/theCode/daredevil/demo"
TMP_PPTX = "/tmp/Diagrama_Deteccion_Wazuh_Daredevil.pptx"
OUT_PDF = os.path.join(OUT_DIR, "Diagrama_Deteccion_Wazuh_Daredevil.pdf")

FONT = "Arial"

C_NAVY       = RGBColor(0x0B, 0x11, 0x20)
C_SLATE_DARK = RGBColor(0x0F, 0x17, 0x2A)
C_SLATE_TXT  = RGBColor(0x33, 0x41, 0x55)
C_SLATE_MUTE = RGBColor(0x64, 0x74, 0x8B)
C_BG         = RGBColor(0xF8, 0xFA, 0xFC)
C_WHITE      = RGBColor(0xFF, 0xFF, 0xFF)
C_BORDER     = RGBColor(0xCB, 0xD5, 0xE1)
C_DIVIDER    = RGBColor(0xE2, 0xE8, 0xF0)

C_RED        = RGBColor(0xDC, 0x26, 0x26)
C_RED_BG     = RGBColor(0xFE, 0xF2, 0xF2)
C_AMBER      = RGBColor(0xD9, 0x77, 0x06)
C_AMBER_BG   = RGBColor(0xFF, 0xFB, 0xEB)
C_BLUE       = RGBColor(0x1D, 0x4E, 0xD8)
C_BLUE_BG    = RGBColor(0xEF, 0xF6, 0xFF)
C_PURPLE     = RGBColor(0x6D, 0x28, 0xD9)
C_PURPLE_BG  = RGBColor(0xF5, 0xF3, 0xFF)
C_GREEN      = RGBColor(0x05, 0x96, 0x69)
C_GREEN_BG   = RGBColor(0xEC, 0xFD, 0xF5)
C_CYAN       = RGBColor(0x08, 0x91, 0xB2)
C_CYAN_BG    = RGBColor(0xEC, 0xFE, 0xFF)


def add_rect(slide, x, y, w, h, fill, border=None, border_pt=1.2, rounded=True):
    st = MSO_SHAPE.ROUNDED_RECTANGLE if rounded else MSO_SHAPE.RECTANGLE
    shp = slide.shapes.add_shape(st, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    if border:
        shp.line.color.rgb = border
        shp.line.width = Pt(border_pt)
    else:
        shp.line.fill.background()
    if rounded and hasattr(shp, "adjustments") and len(shp.adjustments) > 0:
        shp.adjustments[0] = 0.06
    return shp


def add_text(slide, x, y, w, h, text, size=11, bold=False, color=C_SLATE_DARK,
             align=PP_ALIGN.LEFT, valign=MSO_ANCHOR.TOP, spacing=1.15):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(0.03)
    tf.margin_right = Inches(0.03)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    for i, line in enumerate(text.split("\n")):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = spacing
        r = p.add_run()
        r.text = line
        r.font.name = FONT
        r.font.size = Pt(size)
        r.font.bold = bold
        r.font.color.rgb = color
    return tb


def add_bullets(slide, x, y, w, h, items, size=9.8, dot_color=C_BLUE, space_after=4):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.03)
    tf.margin_right = Inches(0.03)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    for i, (lead, body) in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(space_after)
        p.line_spacing = 1.15

        r0 = p.add_run()
        r0.text = "▪ "
        r0.font.name = FONT
        r0.font.size = Pt(size)
        r0.font.bold = True
        r0.font.color.rgb = dot_color

        r1 = p.add_run()
        r1.text = lead
        r1.font.name = FONT
        r1.font.size = Pt(size)
        r1.font.bold = True
        r1.font.color.rgb = C_SLATE_DARK

        r2 = p.add_run()
        r2.text = body
        r2.font.name = FONT
        r2.font.size = Pt(size)
        r2.font.color.rgb = C_SLATE_TXT
    return tb


def main():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    slide = prs.slides.add_slide(prs.slide_layouts[6])

    # Background
    bg = slide.background.fill
    bg.solid()
    bg.fore_color.rgb = C_BG

    # Top accent bar + Header
    add_rect(slide, 0, 0, 13.333, 0.09, C_BLUE, rounded=False)
    add_text(slide, 0.5, 0.18, 9.5, 0.25,
             "DIAGRAMA DE FLUJO • DETECCIÓN, WAZUH Y TRACKING DE INCIDENTES (PROYECTO DAREDEVIL — FIME, UANL)",
             size=9.5, bold=True, color=C_BLUE)
    add_text(slide, 0.5, 0.42, 12.3, 0.45,
             "¿Cómo se detecta un ataque, cómo entra Wazuh y cómo se trackea de principio a fin?",
             size=20.5, bold=True, color=C_SLATE_DARK)
    add_rect(slide, 0.5, 0.92, 12.33, 0.02, C_DIVIDER, rounded=False)

    # =========================================================================
    # MAIN HORIZONTAL FLOW: 5 STAGES
    # =========================================================================
    stages = [
        (
            "1. ATAQUE (ORIGEN)", C_RED, C_RED_BG,
            [
                ("Kali / Agente ARTEX", "Escaneo nmap, fuzzing ffuf, rutas /.env, SQLi o ráfagas (100 req)."),
                ("Entrada por Borde", "Cloudflare / Nginx reenvía la IP real en CF-Connecting-IP."),
                ("Rutas Trampa", "Peticiones a canarios van directo al Honeypot + Tarpit."),
            ]
        ),
        (
            "2. DETECCIÓN (WAZUH + RUST)", C_AMBER, C_AMBER_BG,
            [
                ("Wazuh Agent + Manager", "Lee logs Nginx/SSH/FIM, aplica reglas SIEM y genera alerts.json."),
                ("Daredevil Sentinel (0 tok)", "Honeypot+Tarpit (1.5s) y colectores en Rust (~15 MB RAM)."),
                ("Eventos Normalizados", "Ambos emiten IP real, regla, severidad, ruta y timestamp UTC."),
            ]
        ),
        (
            "3. TRACKING Y CORRELACIÓN", C_BLUE, C_BLUE_BG,
            [
                ("Clave (IP + Regla)", "Ventanas deslizantes (60s) rastrean probes adaptativos."),
                ("Coalescencia (100 → 1)", "Agrupa ráfagas bajo un único incident_id (UUID) sin duplicar."),
                ("Reputación IP + Allowlist", "Suma score y canary_hits; protege LAN/localhost de falsos bans."),
            ]
        ),
        (
            "4. DECISIÓN AGÉNTICA", C_PURPLE, C_PURPLE_BG,
            [
                ("Despacho Bajo Demanda", "Solo ante incidentes confirmados (BudgetGuard + Semaphore)."),
                ("Cuarentena + MCP", "Evidencia marcada untrusted; agente consulta MITRE/OWASP."),
                ("PolicyEngine (Barrera)", "Valida Capability Token, allowlist y TTL; rechaza Prompt Injection."),
            ]
        ),
        (
            "5. MITIGACIÓN Y TRAZA", C_GREEN, C_GREEN_BG,
            [
                ("Contención Reversible", "Aplica bloqueo temporal con TTL (Cloudflare, Tarpit, nftables)."),
                ("Reconciler + Humano", "Revierte al vencer el TTL o con botón manual 'Revertir'."),
                ("Auditoría Forense", "SQLite audit_log + Wazuh Dashboard guardan el rastro completo."),
            ]
        ),
    ]

    col_w = 2.26
    gap = 0.258
    start_x = 0.5
    top_y = 1.08
    col_h = 3.45

    for idx, (stitle, col, bg_c, boxes) in enumerate(stages):
        x = start_x + idx * (col_w + gap)
        add_rect(slide, x, top_y, col_w, col_h, C_WHITE, border=col, border_pt=1.5, rounded=True)
        add_rect(slide, x, top_y, col_w, 0.38, col, rounded=False)
        add_text(slide, x + 0.06, top_y + 0.06, col_w - 0.12, 0.26, stitle,
                 size=9.2, bold=True, color=C_WHITE, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE)

        for j, (btitle, bdesc) in enumerate(boxes):
            by = top_y + 0.48 + j * 0.96
            add_rect(slide, x + 0.1, by, col_w - 0.2, 0.86, bg_c, border=C_BORDER, border_pt=0.75, rounded=True)
            add_text(slide, x + 0.16, by + 0.06, col_w - 0.32, 0.22, btitle, size=9.2, bold=True, color=C_SLATE_DARK)
            add_text(slide, x + 0.16, by + 0.28, col_w - 0.32, 0.54, bdesc, size=8.4, color=C_SLATE_TXT, spacing=1.12)

        if idx < 4:
            ar = slide.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(x + col_w + 0.04), Inches(top_y + 1.58), Inches(0.18), Inches(0.28))
            ar.fill.solid()
            ar.fill.fore_color.rgb = C_BLUE
            ar.line.fill.background()

    # =========================================================================
    # BOTTOM TWO EXPLANATORY PANELS: WAZUH + TRACKING
    # =========================================================================
    bot_y = 4.72
    bot_h = 2.38

    # Left panel: HOW WAZUH WORKS HERE
    add_rect(slide, 0.5, bot_y, 6.02, bot_h, C_WHITE, border=C_CYAN, border_pt=1.5, rounded=True)
    add_rect(slide, 0.5, bot_y, 6.02, 0.40, C_CYAN_BG, rounded=False)
    add_text(slide, 0.68, bot_y + 0.08, 5.7, 0.26,
             "¿CÓMO SE USA WAZUH EN ESTA ARQUITECTURA?",
             size=11, bold=True, color=C_CYAN)

    add_bullets(slide, 0.68, bot_y + 0.48, 5.68, 1.82, [
        ("1. Agente en el servidor víctima: ", "Wazuh Agent vigila logs HTTP (Nginx), autenticación SSH (auth.log), cambios en archivos (FIM) y procesos del host."),
        ("2. Análisis en Wazuh Manager: ", "Decodifica eventos, cruza reglas SIEM (reglas web, fuerza bruta, MITRE ATT&CK) y asigna un nivel de severidad (0–15)."),
        ("3. Salida en alerts.json + Dashboard: ", "Cada alerta se visualiza en el SIEM de Wazuh y se escribe en JSON estructurado (timestamp, rule.id, srcip, payload)."),
        ("4. Puente con Daredevil: ", "Daredevil lee alerts.json como sensor adicional (y en la tesis se evalúa Wazuh solo vs. Wazuh + Daredevil) para disparar Tarpit y contención agéntica segura."),
    ], size=9.4, dot_color=C_CYAN, space_after=4)

    # Right panel: HOW TRACKING WORKS
    add_rect(slide, 6.81, bot_y, 6.02, bot_h, C_WHITE, border=C_GREEN, border_pt=1.5, rounded=True)
    add_rect(slide, 6.81, bot_y, 6.02, 0.40, C_GREEN_BG, rounded=False)
    add_text(slide, 6.99, bot_y + 0.08, 5.7, 0.26,
             "¿CÓMO SE TRACKEA (RASTREA) CADA ATAQUE?",
             size=11, bold=True, color=C_GREEN)

    add_bullets(slide, 6.99, bot_y + 0.48, 5.68, 1.82, [
        ("1. IP Real del Atacante: ", "Se extrae CF-Connecting-IP (en Cloudflare/Nginx) o data.srcip (en Wazuh) para rastrear al atacante real y no al proxy."),
        ("2. Correlación por incident_id (UUID): ", "Cada ráfaga se agrupa por (IP, regla) en SQLite (tabla incidents): 100 hits quedan bajo 1 ID con event_count=100."),
        ("3. Score Histórico (ip_reputation): ", "Acumula puntaje por severidad, total de incidentes y toques a canarios (canary_hits) para identificar reincidentes."),
        ("4. Cadena Forense Completa (audit_log + active_mitigations): ", "Registra en UTC cada paso (incident_detected → search_playbook → policy_denied / action_executed → expires_at / reverted)."),
    ], size=9.4, dot_color=C_GREEN, space_after=4)

    # Footer
    add_text(slide, 0.5, 7.18, 12.33, 0.24,
             "Daredevil • Detección Determinista + Integración Wazuh + Contención Agéntica Segura • Alexis A. Reyna Sánchez (ITS — FIME, UANL)",
             size=8.8, color=C_SLATE_MUTE, align=PP_ALIGN.CENTER)

    prs.save(TMP_PPTX)
    print("Saved temp pptx:", TMP_PPTX)


if __name__ == "__main__":
    main()
