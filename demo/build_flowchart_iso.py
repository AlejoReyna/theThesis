#!/usr/bin/env python3
"""
Genera un diagrama de flujo clásico ISO 5807 en blanco y negro (PDF horizontal, 1 página)
exactamente al estilo de la referencia del usuario:
- Cápsulas START / FINISH
- Paralelogramo INPUT
- Rectángulos ACTION
- Rombos IF (Sí / No)
- Documento ondulado OUTPUT
- Líneas ortogonales limpias en negro puro sobre fondo blanco
Explica paso a paso cómo funciona la detección con Wazuh + Daredevil y cómo se trackea cada ataque.
"""

import os
from reportlab.pdfgen import canvas
from reportlab.lib.colors import black, white, HexColor

OUT_PDF = "/Users/alexis/theCode/daredevil/demo/Diagrama_Flujo_Deteccion_Wazuh.pdf"

W = 1008.0  # 14.0 inches (Landscape)
H = 612.0   # 8.5 inches

GRAY_SUB = HexColor("#333333")
GRAY_LIGHT = HexColor("#F5F5F5")


def ry(y_top):
    """Convert top-down Y coordinate to ReportLab bottom-up Y."""
    return H - y_top


def draw_centered_lines(c, cx, cy_top, lines, font="Times-Roman", bold_first=False, size=9.5, leading=11.5):
    total_h = (len(lines) - 1) * leading
    start_y = cy_top - total_h / 2.0 + size * 0.32
    c.setFillColor(black)
    for i, line in enumerate(lines):
        f = ("Times-Bold" if font == "Times-Roman" else "Helvetica-Bold") if (bold_first and i == 0) else font
        c.setFont(f, size)
        c.drawCentredString(cx, ry(start_y + i * leading), line)


def draw_capsule(c, cx, cy, w, h, text, size=11):
    """ISO Terminator (START / FINISH)."""
    r = h / 2.0
    c.setStrokeColor(black)
    c.setFillColor(white)
    c.setLineWidth(2.0)
    c.roundRect(cx - w / 2.0, ry(cy + h / 2.0), w, h, r, stroke=1, fill=1)
    draw_centered_lines(c, cx, cy, [text], font="Times-Bold", size=size)


def draw_parallelogram(c, cx, cy, w, h, lines, skew=14, size=9.2):
    """ISO Input / Output parallelogram."""
    x0 = cx - w / 2.0
    x1 = cx + w / 2.0
    yt = ry(cy - h / 2.0)
    yb = ry(cy + h / 2.0)

    p = c.beginPath()
    p.moveTo(x0 + skew, yt)
    p.lineTo(x1 + skew, yt)
    p.lineTo(x1 - skew, yb)
    p.lineTo(x0 - skew, yb)
    p.close()

    c.setStrokeColor(black)
    c.setFillColor(white)
    c.setLineWidth(2.0)
    c.drawPath(p, stroke=1, fill=1)
    draw_centered_lines(c, cx, cy, lines, font="Times-Roman", bold_first=True, size=size, leading=11.0)


def draw_rect(c, cx, cy, w, h, lines, size=9.0, rounded=False, fill=white):
    """ISO Process rectangle (or rounded note box)."""
    c.setStrokeColor(black)
    c.setFillColor(fill)
    c.setLineWidth(2.0)
    if rounded:
        c.roundRect(cx - w / 2.0, ry(cy + h / 2.0), w, h, 10, stroke=1, fill=1)
    else:
        c.rect(cx - w / 2.0, ry(cy + h / 2.0), w, h, stroke=1, fill=1)
    draw_centered_lines(c, cx, cy, lines, font="Times-Roman", bold_first=True, size=size, leading=11.2)


def draw_diamond(c, cx, cy, w, h, lines, size=9.0):
    """ISO Decision diamond (IF)."""
    p = c.beginPath()
    p.moveTo(cx, ry(cy - h / 2.0))
    p.lineTo(cx + w / 2.0, ry(cy))
    p.lineTo(cx, ry(cy + h / 2.0))
    p.lineTo(cx - w / 2.0, ry(cy))
    p.close()

    c.setStrokeColor(black)
    c.setFillColor(white)
    c.setLineWidth(2.0)
    c.drawPath(p, stroke=1, fill=1)
    draw_centered_lines(c, cx, cy, lines, font="Times-Bold", size=size, leading=10.8)


def draw_document(c, cx, cy, w, h, lines, size=9.2):
    """ISO Document output shape (wavy bottom, exact match to user's reference)."""
    x0 = cx - w / 2.0
    x1 = cx + w / 2.0
    yt = ry(cy - h / 2.0)
    yb = ry(cy + h / 2.0) + 6  # baseline of wave
    amp = 9.0

    p = c.beginPath()
    p.moveTo(x0, yt)
    p.lineTo(x1, yt)
    p.lineTo(x1, yb)
    # Wavy bottom right-to-left using two smooth cubic Beziers
    xm = (x0 + x1) / 2.0
    p.curveTo(x1 - w * 0.17, yb + amp * 1.4, xm + w * 0.17, yb + amp * 1.4, xm, yb)
    p.curveTo(xm - w * 0.17, yb - amp * 1.4, x0 + w * 0.17, yb - amp * 1.4, x0, yb)
    p.close()

    c.setStrokeColor(black)
    c.setFillColor(white)
    c.setLineWidth(2.0)
    c.drawPath(p, stroke=1, fill=1)
    draw_centered_lines(c, cx, cy - 3, lines, font="Times-Roman", bold_first=True, size=size, leading=11.5)


def draw_arrow_path(c, points, arrow=True, lw=1.8):
    """Draw orthogonal polyline in top-down coords with crisp arrowhead at final segment."""
    c.setStrokeColor(black)
    c.setFillColor(black)
    c.setLineWidth(lw)
    p = c.beginPath()
    p.moveTo(points[0][0], ry(points[0][1]))
    for x, y in points[1:]:
        p.lineTo(x, ry(y))
    c.drawPath(p, stroke=1, fill=0)

    if arrow and len(points) >= 2:
        (x1, y1), (x2, y2) = points[-2], points[-1]
        dx = x2 - x1
        dy = y2 - y1
        length = (dx * dx + dy * dy) ** 0.5
        if length < 0.001:
            return
        ux, uy = dx / length, dy / length
        # Perpendicular
        px, py = -uy, ux
        alen = 8.5
        awid = 4.2
        bx, by = x2 - ux * alen, y2 - uy * alen
        tri = c.beginPath()
        tri.moveTo(x2, ry(y2))
        tri.lineTo(bx + px * awid, ry(by + py * awid))
        tri.lineTo(bx - px * awid, ry(by - py * awid))
        tri.close()
        c.drawPath(tri, stroke=0, fill=1)


def draw_label(c, x, y_top, text, size=9.2, align="center"):
    c.setFillColor(black)
    c.setFont("Times-Italic", size)
    if align == "center":
        c.drawCentredString(x, ry(y_top), text)
    elif align == "right":
        c.drawRightString(x, ry(y_top), text)
    else:
        c.drawString(x, ry(y_top), text)


def build_pdf():
    c = canvas.Canvas(OUT_PDF, pagesize=(W, H))
    c.setTitle("Diagrama de Flujo ISO 5807 — Detección con Wazuh y Daredevil")

    # Pure white background
    c.setFillColor(white)
    c.rect(0, 0, W, H, stroke=0, fill=1)

    # Outer subtle page frame
    c.setStrokeColor(black)
    c.setLineWidth(1.0)
    c.rect(18, 18, W - 36, H - 36, stroke=1, fill=0)

    # Title Block
    c.setFillColor(black)
    c.setFont("Times-Bold", 15.5)
    c.drawCentredString(W / 2.0, ry(42), "Diagrama de Flujo: Detección (Wazuh + Daredevil), Tracking y Contención Agéntica")
    c.setFont("Times-Roman", 9.8)
    c.setFillColor(GRAY_SUB)
    c.drawCentredString(W / 2.0, ry(58), "Simbología estándar ISO 5807  |  Proyecto Daredevil — Estancia de Investigación ITS, FIME-UANL")
    c.setStrokeColor(black)
    c.setLineWidth(0.8)
    c.line(36, ry(68), W - 36, ry(68))

    # =========================================================================
    # ROW 1 (MAIN SPINE, LEFT -> RIGHT, cy = 198)
    # =========================================================================
    y1 = 198.0

    # 1. START
    draw_capsule(c, 68, y1, 76, 36, "INICIO", size=10.5)

    # 2. INPUT (Parallelogram)
    draw_parallelogram(c, 192, y1, 114, 54, [
        "ENTRADA",
        "Tráfico HTTP / SSH",
        "(Kali / ARTEX)",
        "CF-Connecting-IP"
    ], skew=12, size=8.6)

    # 3. ACTION 1 (Wazuh + Daredevil Detection)
    draw_rect(c, 362, y1, 152, 68, [
        "DETECCIÓN DUAL",
        "• Wazuh Agent + Manager",
        "  (SIEM → alerts.json)",
        "• Sentinel Rust + Tarpit",
        "  (Honeypot /.env, 1.5s)"
    ], size=8.4)

    # 4. IF 1 (Allowlist)
    draw_diamond(c, 530, y1, 118, 76, [
        "¿IP en",
        "Allowlist",
        "inmutable?"
    ], size=8.6)

    # Above IF1 / IF2: Benign traffic exit box
    draw_rect(c, 616, 108, 134, 38, [
        "Permitir / Ignorar",
        "0 tokens consumidos"
    ], size=8.6, rounded=True, fill=GRAY_LIGHT)

    # 5. IF 2 (Rule / Alert Match)
    draw_diamond(c, 702, y1, 126, 78, [
        "¿Alerta Wazuh,",
        "canario o",
        "regla activa?"
    ], size=8.5)

    # 6. ACTION 2 (Tracking & Correlation)
    draw_rect(c, 888, y1, 166, 70, [
        "TRACKING Y CORRELACIÓN",
        "• Extrae IP real (srcip / CF)",
        "• Agrupa por (IP + regla) 60s",
        "• Actualiza ip_reputation",
        "  (score y canary_hits)"
    ], size=8.3)

    # Arrows Row 1
    draw_arrow_path(c, [(106, y1), (135, y1)])
    draw_arrow_path(c, [(249, y1), (286, y1)])
    draw_arrow_path(c, [(438, y1), (471, y1)])
    draw_arrow_path(c, [(589, y1), (639, y1)])
    draw_label(c, 612, y1 - 7, "No")
    draw_arrow_path(c, [(765, y1), (805, y1)])
    draw_label(c, 784, y1 - 7, "Sí")

    # Branches UP from IF 1 (Sí) and IF 2 (No) to Permitir/Ignorar
    draw_arrow_path(c, [(530, y1 - 38), (530, 108), (549, 108)])
    draw_label(c, 520, 145, "Sí", align="right")
    draw_arrow_path(c, [(702, y1 - 39), (702, 108), (683, 108)])
    draw_label(c, 712, 145, "No", align="left")

    # =========================================================================
    # ROW 2 (SERPENTINE RIGHT -> LEFT, cy = 342)
    # =========================================================================
    y2 = 342.0

    # Vertical drop ACTION 2 -> IF 3
    draw_arrow_path(c, [(888, y1 + 35), (888, y2 - 42)])

    # 7. IF 3 (Coalescing / Agent Storm)
    draw_diamond(c, 888, y2, 142, 84, [
        "¿Incidente",
        "activo en",
        "cooldown?"
    ], size=8.6)

    # Below IF 3 (Sí): Coalesce 100 -> 1
    draw_rect(c, 888, 446, 166, 50, [
        "Coalescencia (100 → 1)",
        "event_count += 1 en SQLite",
        "(Sin nueva llamada LLM)"
    ], size=8.4, fill=GRAY_LIGHT)

    draw_arrow_path(c, [(888, y2 + 42), (888, 421)])
    draw_label(c, 898, 405, "Sí (ráfaga)", align="left")

    # 8. ACTION 3 (Create Incident UUID + Quarantine)
    draw_rect(c, 692, y2, 162, 70, [
        "CREAR INCIDENTE",
        "• Genera incident_id (UUID)",
        "• Guarda en SQLite (incidents)",
        "• Cuarentena <UNTRUSTED>",
        "• Emite Capability Token"
    ], size=8.3)

    # 9. ACTION 4 (Ephemeral AI Agent via MCP)
    draw_rect(c, 492, y2, 160, 70, [
        "AGENTE IA EFÍMERO",
        "• Invocado bajo demanda",
        "• Consulta playbook MITRE",
        "• Propone acción vía MCP",
        "  (temp_ban / tarpit / TTL)"
    ], size=8.3)

    # 10. IF 4 (PolicyEngine / Double Barrier)
    draw_diamond(c, 294, y2, 142, 86, [
        "¿PolicyEngine",
        "y Allowlist",
        "aprueban?"
    ], size=8.6)

    # Below IF 4 (No): Reject Prompt Injection
    draw_rect(c, 294, 446, 166, 50, [
        "Rechazar Acción (0% inj.)",
        "Registra policy_denied",
        "(Protege LAN y TTL máx.)"
    ], size=8.4, fill=GRAY_LIGHT)

    draw_arrow_path(c, [(294, y2 + 43), (294, 421)])
    draw_label(c, 304, 405, "No (Prompt Inj.)", align="left")

    # 11. ACTION 5 (Execute Mitigation + Auto-Revert)
    draw_rect(c, 108, y2, 148, 70, [
        "EJECUTAR MITIGACIÓN",
        "• Cloudflare WAF / Tarpit",
        "• nftables / Docker (actuatord)",
        "• Guarda active_mitigations",
        "• Reconciler revierte al TTL"
    ], size=8.2)

    # Arrows Row 2 (Right -> Left)
    draw_arrow_path(c, [(817, y2), (773, y2)])
    draw_label(c, 795, y2 - 8, "No")
    draw_arrow_path(c, [(611, y2), (572, y2)])
    draw_arrow_path(c, [(412, y2), (365, y2)])
    draw_arrow_path(c, [(223, y2), (182, y2)])
    draw_label(c, 202, y2 - 8, "Sí")

    # =========================================================================
    # ROW 3 (CONVERGENCE: OUTPUT DOCUMENT + FINISH + LEGEND, cy = 536)
    # =========================================================================
    y3 = 536.0

    # 12. OUTPUT (Wavy Document)
    draw_document(c, 492, y3, 224, 70, [
        "SALIDA Y AUDITORÍA (TRACKING)",
        "SQLite: audit_log + incidents + ip_reputation",
        "Wazuh Dashboard + daredevil status"
    ], size=8.5)

    # 13. FINISH (Capsule)
    draw_capsule(c, 706, y3, 86, 38, "FIN", size=10.5)

    # Wire: ACTION 5 (left) -> down to y3 -> right into OUTPUT
    draw_arrow_path(c, [(108, y2 + 35), (108, y3), (380, y3)])

    # Wire: Rechazar (294, 471) -> down to 488 -> right to 430 -> down into top of OUTPUT (y3 - 35 = 501)
    draw_arrow_path(c, [(294, 471), (294, 487), (430, 487), (430, y3 - 35)])

    # Wire: Coalescer (888, 471) -> down to 487 -> left to 554 -> down into top of OUTPUT (y3 - 35 = 501)
    draw_arrow_path(c, [(888, 471), (888, 487), (554, 487), (554, y3 - 35)])

    # Wire: OUTPUT -> FINISH
    draw_arrow_path(c, [(604, y3), (663, y3)])

    # =========================================================================
    # COMPACT ISO SYMBOL LEGEND (Bottom-Right corner, x = 790..974, y = 500..582)
    # =========================================================================
    lx, ly, lw, lh = 788, 499, 186, 84
    c.setStrokeColor(black)
    c.setFillColor(white)
    c.setLineWidth(1.0)
    c.rect(lx, ry(ly + lh), lw, lh, stroke=1, fill=1)
    c.setFont("Times-Bold", 8.2)
    c.setFillColor(black)
    c.drawCentredString(lx + lw / 2.0, ry(ly + 11), "Simbología ISO 5807")
    c.setLineWidth(0.5)
    c.line(lx + 6, ry(ly + 16), lx + lw - 6, ry(ly + 16))

    # Mini symbols in 2 columns
    c.setLineWidth(1.1)
    c.setFont("Times-Roman", 7.6)

    # Col 1: Capsule, Parallelogram, Rectangle
    c.roundRect(lx + 10, ry(ly + 32), 24, 11, 5.5, stroke=1, fill=0)
    c.drawString(lx + 39, ry(ly + 29), "Inicio / Fin")

    p1 = c.beginPath()
    p1.moveTo(lx + 13, ry(ly + 41))
    p1.lineTo(lx + 35, ry(ly + 41))
    p1.lineTo(lx + 31, ry(ly + 52))
    p1.lineTo(lx + 9, ry(ly + 52))
    p1.close()
    c.drawPath(p1, stroke=1, fill=0)
    c.drawString(lx + 39, ry(ly + 49), "Entrada (Input)")

    c.rect(lx + 10, ry(ly + 72), 24, 11, stroke=1, fill=0)
    c.drawString(lx + 39, ry(ly + 69), "Proceso")

    # Col 2: Diamond, Document
    cx2 = lx + 114
    pd = c.beginPath()
    pd.moveTo(cx2, ry(ly + 22))
    pd.lineTo(cx2 + 12, ry(ly + 29))
    pd.lineTo(cx2, ry(ly + 36))
    pd.lineTo(cx2 - 12, ry(ly + 29))
    pd.close()
    c.drawPath(pd, stroke=1, fill=0)
    c.drawString(lx + 130, ry(ly + 31), "Decisión")

    # Mini doc
    dx0, dx1, dyt, dyb = lx + 103, lx + 125, ry(ly + 44), ry(ly + 56)
    pdoc = c.beginPath()
    pdoc.moveTo(dx0, dyt)
    pdoc.lineTo(dx1, dyt)
    pdoc.lineTo(dx1, dyb)
    pdoc.curveTo(dx1 - 4, dyb + 3, dx0 + 11, dyb + 3, (dx0 + dx1) / 2, dyb)
    pdoc.curveTo(dx0 + 7, dyb - 3, dx0 + 3, dyb - 3, dx0, dyb)
    pdoc.close()
    c.drawPath(pdoc, stroke=1, fill=0)
    c.drawString(lx + 130, ry(ly + 52), "Salida / Log")

    c.drawString(lx + 103, ry(ly + 71), "Flecha = Flujo")

    c.showPage()
    c.save()
    print("Generated ISO flowchart PDF:", OUT_PDF)


if __name__ == "__main__":
    build_pdf()
