#!/usr/bin/env python3
"""
Generador unificado minimalista (100% blanco y negro, Times New Roman, sin encabezados
ni pies de página — estilo académico / CV clásico) para la Estancia de Investigación
FIME-UANL (Periodo Enero – Junio 2027, Modalidad Tesis — ITS).

Genera:
  1. Formato_Propuesta_Estancia_Alexis_1851265.docx  (sobre plantilla oficial FIME)
  2. Formato_Propuesta_Estancia_Alexis_1851265.pdf   (exportado vía LibreOffice)
  3. Anteproyecto_Estancia_Investigacion_Daredevil_1851265.pdf (minimalista B&N, Times)

Uso:
  uv run --with reportlab --with python-docx --with pillow --with pypdfium2 \\
    python3 docs/inscripcion/generar_documentos_inscripcion.py \\
    --asesor "Dr. José Luis Cantú Mata" \\
    --empleado "____________________" \\
    --horario "Por acordar con el asesor (Sesiones semanales — FIME, UANL / Híbrido)"
"""

import argparse
import os
import subprocess
import docx
from docx.shared import Pt as DocxPt
from docx.enum.text import WD_ALIGN_PARAGRAPH

import pypdfium2 as pdfium
from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor, white, black
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Image, KeepTogether, Flowable
)

ROOT_DIR = "/Users/alexis/theCode/daredevil"
INS_DIR = os.path.join(ROOT_DIR, "docs", "inscripcion")
ORIG_DOCX = os.path.join(INS_DIR, "Formato-propuesta-ORIGINAL.docx")
ISO_PDF = os.path.join(ROOT_DIR, "demo", "Diagrama_Flujo_Deteccion_Wazuh.pdf")
ISO_PNG = os.path.join(INS_DIR, "_fig1_flowchart_iso.png")

OUT_DOCX = os.path.join(INS_DIR, "Formato_Propuesta_Estancia_Alexis_1851265.docx")
OUT_ANTEPROYECTO_PDF = os.path.join(INS_DIR, "Anteproyecto_Estancia_Investigacion_Daredevil_1851265.pdf")

# Escala de grises estricta (sin colores)
C_INK        = black
C_DARK_GRAY  = HexColor("#222222")
C_MID_GRAY   = HexColor("#555555")
C_RULE_LIGHT = HexColor("#CCCCCC")
C_BAR_DARK   = HexColor("#1A1A1A")
C_BAR_MID    = HexColor("#4D4D4D")
C_BAR_LIGHT  = HexColor("#808080")
C_GRID_FAINT = HexColor("#E5E5E5")

PROJECT_TITLE = (
    "Diseño y Evaluación de una Arquitectura de Programación Agéntica Defensiva "
    "con Separación de Privilegios para Contener Ataques Autónomos Multi-Agente "
    "Tipo ARTEX en Servidores VPS e Infraestructura en la Nube"
)
STUDENT_NAME = "Alexis Alberto Reyna Sánchez"
MATRICULA = "1851265"
PROGRAMA = "Ingeniería en Tecnología de Software (ITS)"
PROMEDIO = "84"
CONTACT_LINE = "San Nicolás de los Garza, Nuevo León, México  •  alexis.rs@proton.me"


# =============================================================================
# 1. LLENAR FORMATO OFICIAL DE FIME (.DOCX -> .PDF, Times New Roman B&N)
# =============================================================================
def set_paragraph_field(p, label, value, bold_val=False):
    for r in p.runs:
        r.text = ""
    if not p.runs:
        p.add_run("")
    r0 = p.runs[0]
    r0.text = label
    r0.bold = False
    r0.underline = False
    r0.font.name = "Times New Roman"
    r0.font.size = DocxPt(11)

    r1 = p.add_run(value)
    r1.bold = bold_val
    r1.underline = True
    r1.font.name = "Times New Roman"
    r1.font.size = DocxPt(10.5)


def fill_official_fime_docx(asesor, empleado, horario, dia, mes, anio):
    doc = docx.Document(ORIG_DOCX)

    # Marcar casilla "Tesis" en Table 0 -> celda (0, 0)
    t0 = doc.tables[0]
    c_tesis = t0.cell(0, 0)
    c_tesis.text = "X"
    for p in c_tesis.paragraphs:
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        for r in p.runs:
            r.bold = True
            r.font.name = "Times New Roman"
            r.font.size = DocxPt(12)

    # Llenar Fecha de propuesta en Table 1 -> fila 0 (D, M, Año)
    t1 = doc.tables[1]
    for ci, val in enumerate([dia, mes, anio]):
        cell = t1.cell(0, ci)
        cell.text = val
        for p in cell.paragraphs:
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            for r in p.runs:
                r.bold = True
                r.font.name = "Times New Roman"
                r.font.size = DocxPt(11)

    set_paragraph_field(doc.paragraphs[6], "Nombre del Proyecto:\n", PROJECT_TITLE, bold_val=False)
    set_paragraph_field(doc.paragraphs[7], "Nombre del Alumno: ", STUDENT_NAME, bold_val=True)

    p8 = doc.paragraphs[8]
    for r in p8.runs:
        r.text = ""
    r_m0 = p8.runs[0]
    r_m0.text = "Matrícula: "
    r_m0.bold = False
    r_m0.underline = False
    r_m0.font.name = "Times New Roman"
    r_m0.font.size = DocxPt(10.5)

    r_m1 = p8.add_run(f" {MATRICULA} ")
    r_m1.bold = True
    r_m1.underline = True
    r_m1.font.name = "Times New Roman"
    r_m1.font.size = DocxPt(10.5)

    r_p0 = p8.add_run("   Programa Educativo: ")
    r_p0.bold = False
    r_p0.underline = False
    r_p0.font.name = "Times New Roman"
    r_p0.font.size = DocxPt(10.5)

    r_p1 = p8.add_run(" Ing. en Tecnología de Software (ITS) ")
    r_p1.bold = True
    r_p1.underline = True
    r_p1.font.name = "Times New Roman"
    r_p1.font.size = DocxPt(10.0)

    set_paragraph_field(doc.paragraphs[9], "Profesor Asesor: ", asesor, bold_val=False)
    set_paragraph_field(doc.paragraphs[10], "Número de empleado: ", empleado, bold_val=False)
    set_paragraph_field(doc.paragraphs[15], "Horario y lugar de estancia: ", horario, bold_val=False)

    if len(doc.paragraphs) > 11 and doc.paragraphs[11].text.strip() == "":
        doc.paragraphs[11].paragraph_format.space_before = DocxPt(0)
        doc.paragraphs[11].paragraph_format.space_after = DocxPt(2)

    doc.save(OUT_DOCX)
    subprocess.run(
        ["/opt/homebrew/bin/soffice", "--headless", "--convert-to", "pdf", "--outdir", INS_DIR, OUT_DOCX],
        check=True,
    )
    print("Generated official FIME DOCX & PDF:", OUT_DOCX)


# =============================================================================
# 2. MINIMALIST BLACK-AND-WHITE GANTT CHART (TIMES NEW ROMAN)
# =============================================================================
class MinimalGanttFlowable(Flowable):
    """Diagrama de Gantt minimalista en blanco y negro (Times-Roman, estilo LaTeX)."""
    def __init__(self, width=7.0 * inch, height=2.25 * inch):
        super().__init__()
        self.width = width
        self.height = height

    def draw(self):
        c = self.canv
        w, h = self.width, self.height

        # Top & bottom booktabs rules
        c.setStrokeColor(C_INK)
        c.setLineWidth(1.2)
        c.line(0, h, w, h)
        c.line(0, 0, w, 0)

        label_w = 2.15 * inch
        grid_x = label_w
        grid_w = w - label_w - 0.08 * inch
        col_w = grid_w / 16.0

        # Month headers
        months = [("Enero", 0, 3), ("Febrero", 3, 4), ("Marzo", 7, 4), ("Abril", 11, 3), ("May–Jun", 14, 2)]
        hdr_y = h - 18
        c.setFont("Times-Bold", 8.2)
        c.setFillColor(C_INK)
        c.drawString(4, hdr_y + 4, "Etapa / Actividad")
        for mname, start_wk, span in months:
            mx = grid_x + start_wk * col_w
            mw = span * col_w
            c.drawCentredString(mx + mw / 2.0, hdr_y + 4, mname)

        c.setStrokeColor(C_INK)
        c.setLineWidth(0.5)
        c.line(0, hdr_y, w, hdr_y)

        wk_y = hdr_y - 13
        c.setFont("Times-Roman", 7.0)
        c.setFillColor(C_MID_GRAY)
        for wk in range(16):
            wx = grid_x + wk * col_w
            c.drawCentredString(wx + col_w / 2.0, wk_y + 3, f"S{wk+1}")
            c.setStrokeColor(C_GRID_FAINT)
            c.setLineWidth(0.4)
            c.line(wx, 4, wx, wk_y)
        c.line(grid_x + 16 * col_w, 4, grid_x + 16 * col_w, wk_y)

        c.setStrokeColor(C_RULE_LIGHT)
        c.setLineWidth(0.5)
        c.line(0, wk_y, w, wk_y)

        tasks = [
            ("1. Inscripción y Estado del Arte", 0, 2, C_BAR_DARK),
            ("2. Modelo de Amenazas y Diseño", 2, 2, C_BAR_MID),
            ("3. Sentinel + Colector Wazuh", 4, 3, C_BAR_DARK),
            ("4. MCP, Micro-Shields, Hash-Chain", 7, 3, C_BAR_MID),
            ("5. Experimentación VPS, Nube y Kali", 10, 3, C_BAR_DARK),
            ("6. Análisis Estadístico y Tesis", 13, 2, C_BAR_MID),
            ("7. Entrega Oficial y Calificación", 15, 1, C_BAR_DARK),
        ]

        row_h = (wk_y - 6) / len(tasks)
        for idx, (tname, s_wk, dur, col) in enumerate(tasks):
            ry = wk_y - (idx + 1) * row_h
            c.setFillColor(C_INK)
            c.setFont("Times-Roman", 8.2)
            c.drawString(4, ry + row_h * 0.30, tname)

            bx = grid_x + s_wk * col_w + 1.5
            bw = dur * col_w - 3.0
            bh = row_h * 0.50
            by = ry + (row_h - bh) / 2.0
            c.setFillColor(col)
            c.rect(bx, by, bw, bh, stroke=0, fill=1)


# =============================================================================
# 3. MINIMALIST TYPOGRAPHIC COVER PAGE (NO COLORS, NO HEADERS/FOOTERS)
# =============================================================================
def draw_minimal_cover(c, doc, asesor, fecha_str):
    """Portada minimalista editorial en Times New Roman B&N (solo página 1; sin headers/footers)."""
    if doc.page != 1:
        return

    W, H = letter
    m = 0.85 * inch
    cw = W - 2 * m
    c.saveState()

    # Pure white background
    c.setFillColor(white)
    c.rect(0, 0, W, H, stroke=0, fill=1)

    # Top crisp double academic rule
    c.setStrokeColor(C_INK)
    c.setLineWidth(1.8)
    c.line(m, H - 0.85 * inch, W - m, H - 0.85 * inch)
    c.setLineWidth(0.5)
    c.line(m, H - 0.90 * inch, W - m, H - 0.90 * inch)

    # Institutional header (centered, classic serif)
    c.setFillColor(C_INK)
    c.setFont("Times-Bold", 14.5)
    c.drawCentredString(W / 2.0, H - 1.32 * inch, "UNIVERSIDAD AUTÓNOMA DE NUEVO LEÓN")
    c.setFont("Times-Bold", 12)
    c.drawCentredString(W / 2.0, H - 1.58 * inch, "FACULTAD DE INGENIERÍA MECÁNICA Y ELÉCTRICA")
    c.setFont("Times-Italic", 10.8)
    c.setFillColor(C_DARK_GRAY)
    c.drawCentredString(W / 2.0, H - 1.82 * inch, "Ingeniería en Tecnología de Software (ITS)")

    # Document type label with subtle flanking rules
    lbl_y = H - 2.52 * inch
    c.setStrokeColor(C_INK)
    c.setLineWidth(0.6)
    c.line(m, lbl_y + 12, W - m, lbl_y + 12)
    c.setFillColor(C_INK)
    c.setFont("Times-Bold", 10)
    c.drawCentredString(W / 2.0, lbl_y - 3, "ANTEPROYECTO DE ESTANCIA DE INVESTIGACIÓN  —  MODALIDAD TESIS")
    c.line(m, lbl_y - 12, W - m, lbl_y - 12)

    # Project acronym & full title (editorial typographic focal point)
    c.setFont("Times-Bold", 26)
    c.setFillColor(C_INK)
    c.drawCentredString(W / 2.0, H - 3.40 * inch, "DAREDEVIL")

    title_style = ParagraphStyle(
        "MinimalCoverTitle",
        fontName="Times-Bold",
        fontSize=15.0,
        leading=21.0,
        textColor=C_INK,
        alignment=TA_CENTER,
    )
    tp = Paragraph(PROJECT_TITLE, title_style)
    tw, th = tp.wrap(cw - 0.3 * inch, 2.5 * inch)
    tp.drawOn(c, m + 0.15 * inch, H - 3.72 * inch - th)

    # Short centered rule below title
    rule_y = H - 3.98 * inch - th
    c.setStrokeColor(C_INK)
    c.setLineWidth(1.0)
    c.line(W / 2.0 - 1.2 * inch, rule_y, W / 2.0 + 1.2 * inch, rule_y)

    # Minimalist summary keywords line
    kw_style = ParagraphStyle(
        "CoverKW",
        fontName="Times-Italic",
        fontSize=9.8,
        leading=14,
        textColor=C_MID_GRAY,
        alignment=TA_CENTER,
    )
    kp = Paragraph(
        "Programación Agéntica Defensiva  •  Wazuh SIEM  •  Servidores VPS, AWS y Azure  •  Model Context Protocol  •  Separación de Privilegios",
        kw_style,
    )
    kw_w, kw_h = kp.wrap(cw - 0.4 * inch, 0.8 * inch)
    kp.drawOn(c, m + 0.2 * inch, rule_y - 0.22 * inch - kw_h)

    # Clean booktabs-style metadata block (lower half, NO colored boxes)
    meta_top = 4.15 * inch
    c.setStrokeColor(C_INK)
    c.setLineWidth(1.1)
    c.line(m, meta_top, W - m, meta_top)

    meta_rows = [
        ("Estudiante:", STUDENT_NAME, True),
        ("Matrícula:", MATRICULA, True),
        ("Programa Educativo:", "Ingeniería en Tecnología de Software", False),
        ("Promedio General:", PROMEDIO, False),
        ("Modalidad:", "Estancia de Investigación Individual orientada a Tesis", False),
        ("Periodo:", "Semestre Enero – Junio 2027", False),
        ("Profesor Asesor:", asesor, True),
        ("Fecha:", fecha_str, False),
    ]

    row_gap = 0.32 * inch
    cur_y = meta_top - 0.30 * inch
    for idx, (k, v, is_bold) in enumerate(meta_rows):
        c.setFont("Times-Bold", 10.5)
        c.setFillColor(C_INK)
        c.drawString(m + 0.08 * inch, cur_y, k)
        c.setFont("Times-Bold" if is_bold else "Times-Roman", 10.5)
        c.drawString(m + 2.05 * inch, cur_y, v)
        if idx < len(meta_rows) - 1:
            c.setStrokeColor(C_GRID_FAINT)
            c.setLineWidth(0.5)
            c.line(m, cur_y - 7, W - m, cur_y - 7)
        cur_y -= row_gap

    meta_bottom = cur_y + row_gap - 10
    c.setStrokeColor(C_INK)
    c.setLineWidth(1.1)
    c.line(m, meta_bottom, W - m, meta_bottom)

    # Bottom location line + closing double rule
    c.setFont("Times-Roman", 9.8)
    c.setFillColor(C_DARK_GRAY)
    c.drawCentredString(W / 2.0, 1.05 * inch, CONTACT_LINE)
    c.setStrokeColor(C_INK)
    c.setLineWidth(0.5)
    c.line(m, 0.88 * inch, W - m, 0.88 * inch)
    c.setLineWidth(1.8)
    c.line(m, 0.83 * inch, W - m, 0.83 * inch)

    c.restoreState()


# =============================================================================
# 4. BUILD MINIMALIST ANTEPROYECTO PDF (NO HEADERS, NO FOOTERS, TIMES NEW ROMAN)
# =============================================================================
def build_anteproyecto_pdf(asesor, fecha_str):
    if os.path.exists(ISO_PDF):
        pdf = pdfium.PdfDocument(ISO_PDF)
        pdf[0].render(scale=2.5).to_pil().save(ISO_PNG)

    doc = SimpleDocTemplate(
        OUT_ANTEPROYECTO_PDF,
        pagesize=letter,
        leftMargin=0.75 * inch,
        rightMargin=0.75 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title="Anteproyecto de Estancia de Investigación — Daredevil (FIME-UANL)",
        author=STUDENT_NAME,
    )

    cw = 7.0 * inch  # 8.5 - 1.5

    s_h2 = ParagraphStyle(
        "H2Min", fontName="Times-Bold", fontSize=11.0, leading=14.5,
        textColor=C_INK, spaceBefore=9, spaceAfter=4,
    )
    s_body = ParagraphStyle(
        "BodyMin", fontName="Times-Roman", fontSize=10.2, leading=14.0,
        textColor=C_INK, alignment=TA_JUSTIFY, spaceAfter=6,
    )
    s_bullet = ParagraphStyle(
        "BulletMin", parent=s_body, leftIndent=14, firstLineIndent=-8, spaceAfter=3.5,
    )
    s_caption = ParagraphStyle(
        "CapMin", fontName="Times-Italic", fontSize=8.8, leading=11.5,
        textColor=C_DARK_GRAY, alignment=TA_CENTER, spaceBefore=4, spaceAfter=9,
    )
    s_th = ParagraphStyle("THMin", fontName="Times-Bold", fontSize=8.8, leading=11.0, textColor=C_INK)
    s_td = ParagraphStyle("TDMin", fontName="Times-Roman", fontSize=8.8, leading=11.2, textColor=C_INK)
    s_tdb = ParagraphStyle("TDBMin", fontName="Times-Bold", fontSize=8.8, leading=11.2, textColor=C_INK)
    s_quote = ParagraphStyle(
        "QuoteMin", fontName="Times-Roman", fontSize=9.8, leading=13.5,
        textColor=C_INK, alignment=TA_JUSTIFY,
    )

    def section_heading(num, title):
        """Matches the exact uppercase bold + full-width thin black rule from Alexis's CV."""
        t = Table(
            [[Paragraph(f"{num} {title}",
                        ParagraphStyle("SHMin", fontName="Times-Bold", fontSize=11.5, leading=14, textColor=C_INK))]],
            colWidths=[cw],
        )
        t.setStyle(TableStyle([
            ("LINEBELOW", (0, 0), (-1, -1), 0.9, C_INK),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        return t

    def minimal_callout(title, body_html):
        """Clean left black vertical bar only — ZERO background color."""
        t = Table(
            [[Paragraph(f"<b>{title}</b><br/>{body_html}", s_quote)]],
            colWidths=[cw],
        )
        t.setStyle(TableStyle([
            ("LINEBEFORE", (0, 0), (0, -1), 1.8, C_INK),
            ("LEFTPADDING", (0, 0), (-1, -1), 9),
            ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        return t

    def booktabs_style():
        """Classic academic LaTeX booktabs table style (strictly B&N)."""
        return TableStyle([
            ("LINEABOVE", (0, 0), (-1, 0), 1.1, C_INK),
            ("LINEBELOW", (0, 0), (-1, 0), 0.7, C_INK),
            ("LINEBELOW", (0, -1), (-1, -1), 1.1, C_INK),
            ("LINEBELOW", (0, 1), (-1, -2), 0.35, C_RULE_LIGHT),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ])

    story = []
    # Page 1 is the minimalist cover drawn on canvas
    story.append(Spacer(1, 0.1 * inch))
    story.append(PageBreak())

    # --- RESUMEN ---
    story.append(section_heading("", "RESUMEN"))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "En noviembre de 2026, el FBI emitió una alerta FLASH advirtiendo sobre la armaización de <b>ARTEX</b>, un framework ofensivo multi-agente impulsado por modelos de lenguaje capaz de completar intrusiones hasta privilegios administrativos en menos de tres horas. Esta velocidad evidencia una asimetría crítica frente a las defensas estáticas tradicionales. Aunque los agentes defensivos con inteligencia artificial representan una alternativa prometedora, mantener modelos en ejecución continua con privilegios elevados introduce riesgos severos de <i>Prompt Injection</i>, auto-bloqueo operativo y agotamiento presupuestal, en especial sobre servidores virtuales privados e instancias en la nube como AWS o Azure. Este anteproyecto propone el diseño, implementación y evaluación empírica de <b>Daredevil</b>: una arquitectura híbrida en Rust con separación estricta de privilegios que combina un monitor determinista permanente —cero tokens en reposo y menos de 30 MB de RAM— e integración con <b>Wazuh</b>, junto con un despachador de agentes efímeros mediados por Model Context Protocol, tokens de capacidad temporales y una doble barrera determinista de políticas.",
        s_body
    ))
    story.append(Paragraph(
        "<b>Palabras clave:</b> programación agéntica defensiva, ciberseguridad autónoma, ARTEX, Wazuh, servidores VPS, AWS, Azure, Model Context Protocol, Prompt Injection, separación de privilegios.",
        s_body
    ))

    # --- 1. ANTECEDENTES ---
    story.append(section_heading("1.", "ANTECEDENTES"))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "La ciberseguridad defensiva ha dependido históricamente de herramientas deterministas basadas en firmas estáticas, umbrales fijos y reglas manuales —como <i>Fail2ban</i>, listas negras de direcciones IP, cortafuegos de aplicaciones web estáticos o plataformas SIEM tradicionales como <b>Wazuh</b>— diseñadas para mitigar <i>scripts</i> repetitivos y escáneres convencionales. Sin embargo, la convergencia entre modelos de lenguaje de gran escala y orquestación multi-agente ha transformado la velocidad y adaptabilidad de las intrusiones sobre servidores expuestos en internet y cargas de trabajo en la nube.",
        s_body
    ))
    story.append(Paragraph(
        "En <b>noviembre de 2026</b>, el <b>Buró Federal de Investigaciones</b>, mediante una alerta <b>FLASH</b> del IC3 respaldada por Google, Microsoft, AWS, Palo Alto Networks y Cloudflare, advirtió sobre el uso malicioso de <b>ARTEX</b>, un <i>framework</i> autónomo de pruebas de penetración escrito en Go. Desde agosto de 2026 se ha empleado en campañas reales contra los sectores financiero, gubernamental, energético, de telecomunicaciones y de cadena de suministro —incluyendo entornos en la nube como Microsoft 365 y plataformas de respaldo—, comprimiendo reconocimiento, encadenamiento de <i>exploits</i>, robo de credenciales y escalada de privilegios a <b>menos de tres horas</b>.",
        s_body
    ))
    story.append(Paragraph(
        "En paralelo, la industria ha confirmado la urgencia de habilitar defensas asistidas por agentes de IA. A finales de <b>noviembre de 2026</b>, <b>OpenAI y Cisco Isovalent</b> publicaron <b>Shirudo</b>, una reescritura de Tetragon sobre eBPF donde agentes de IA redactan micro-parches temporales en el kernel Linux para cubrir la ventana de exposición ante vulnerabilidades conocidas. No obstante, Shirudo exige un kernel experimental parcheado con <i>bpf-next</i> y hardware TPM 2.0 —condiciones ausentes en la mayoría de los servidores VPS y en instancias estándar de AWS o Azure—, entra en conflicto con controladores eBPF existentes como Cilium o Tetragon, y no cubre la detección continua en red y aplicación, el engaño activo ni las amenazas contra el propio agente defensor descritas en el <b>OWASP Top 10 for LLM Applications</b>: <i>Prompt Injection</i>, agencia excesiva y consumo descontrolado.",
        s_body
    ))

    t_sota_data = [
        [Paragraph(x, s_th) for x in ["Dimensión", "Wazuh", "Shirudo — OpenAI y Cisco, 2026", "Daredevil — Esta Propuesta"]],
        [Paragraph("Enfoque", s_tdb),
         Paragraph("Logs, reglas estáticas SIEM, FIM y alertas.", s_td),
         Paragraph("Parcheo virtual eBPF en kernel para CVEs conocidos.", s_td),
         Paragraph("Sentinel permanente, agentes efímeros vía MCP, engaño activo y WAF.", s_td)],
        [Paragraph("Huella y requisitos", s_tdb),
         Paragraph("Stack completo de 4 a 6 GB de RAM; alto costo en VPS o nube.", s_td),
         Paragraph("Kernel experimental <i>bpf-next</i> y hardware TPM 2.0.", s_td),
         Paragraph("<b>~15 MB de RAM</b> y 0 tokens en reposo; cualquier VPS, AWS o Azure.", s_td)],
        [Paragraph("Defensa del LLM", s_tdb),
         Paragraph("No integra agentes LLM de respuesta nativa.", s_td),
         Paragraph("Firma humana y registro TPM al cargar eBPF.", s_td),
         Paragraph("Cuarentena <i>untrusted</i>, tokens de capacidad, doble barrera y control de presupuesto.", s_td)],
        [Paragraph("Relación", s_tdb),
         Paragraph("Fuente de telemetría vía <i>alerts.json</i> y línea base.", s_td),
         Paragraph("Valida la tendencia; inspiración para micro-shields.", s_td),
         Paragraph("Plano ligero de coordinación defensiva agnóstico al actuador.", s_td)],
    ]
    t_sota = Table(t_sota_data, colWidths=[1.15 * inch, 1.80 * inch, 2.00 * inch, 2.05 * inch], repeatRows=1)
    t_sota.setStyle(booktabs_style())
    story.append(Spacer(1, 3))
    story.append(KeepTogether([
        t_sota,
        Paragraph("Tabla 1. Comparativa del estado del arte entre Wazuh, Shirudo y la arquitectura propuesta Daredevil.", s_caption),
    ]))

    # --- 2. DEFINICIÓN DEL PROBLEMA ---
    story.append(section_heading("2.", "DEFINICIÓN DEL PROBLEMA"))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "Existe una marcada <b>asimetría operativa y de velocidad</b> entre los frameworks ofensivos multi-agente tipo ARTEX, capaces de comprometer un entorno en menos de tres horas, y las defensas viables para servidores virtuales privados Linux, despliegues en AWS EC2 o Azure y entornos académicos detrás de proxies inversos o Cloudflare. Las reglas estáticas no detectan secuencias adaptativas multi-paso y operar un stack SIEM completo eleva el costo mensual de cómputo en la nube. Por otro lado, desplegar agentes de IA permanentes con acceso privilegiado dispara el gasto en tokens, abre la superficie a <i>Prompt Injection</i> y genera el riesgo de auto-bloqueo del propio administrador.",
        s_body
    ))

    story.append(Paragraph("Hipótesis Científica y Sub-hipótesis Verificables", s_h2))
    story.append(Paragraph(
        "<b>Hipótesis Principal:</b> Una arquitectura híbrida que combina un monitor determinista continuo sin consumo de tokens en reposo e integración con Wazuh, con un despachador de agentes efímeros restringido por tokens de capacidad sobre MCP y una doble barrera de políticas fuera del LLM, permite contener ataques adaptativos tipo ARTEX en servidores VPS e instancias en la nube preservando el control criptográfico, presupuestal y operativo.",
        s_body
    ))
    for b in [
        "• <b>H1 — Eficiencia operativa en VPS y nube:</b> Mantener el consumo del monitor por debajo de <b>30 MB de RAM</b> en instancias Linux estándar x86_64 o ARM64 y <b>0 tokens</b> durante periodos sin anomalías, evitando sobrecostos en AWS, Azure o VPS.",
        "• <b>H2 — Contención frente a velocidad tipo ARTEX:</b> Detectar, clasificar y contener secuencias adaptativas en <b>segundos</b> —órdenes de magnitud por debajo de la ventana de tres horas reportada por el FBI— mediante rutas canario, <i>tarpit</i> HTTP y mitigación reversible con expiración automática.",
        "• <b>H3 — Resistencia adversarial del defensor:</b> Garantizar <b>0% de ejecución exitosa</b> de acciones destructivas inducidas por <i>Prompt Injection</i> mediante lista blanca inmutable y doble barrera, y comprimir tormentas de eventos con coalescencia <b>N → 1</b> y topes presupuestales.",
    ]:
        story.append(Paragraph(b, s_bullet))

    t_vars_data = [
        [Paragraph(x, s_th) for x in ["Tipo", "Variable o Métrica", "Operacionalización y Criterio de Medición"]],
        [Paragraph("Independiente", s_tdb), Paragraph("Estrategia defensiva", s_td),
         Paragraph("Reglas estáticas y Wazuh solo frente a la arquitectura híbrida Daredevil con ingesta de Wazuh.", s_td)],
        [Paragraph("Independiente", s_tdb), Paragraph("Escenario adversarial", s_td),
         Paragraph("Reconocimiento adaptativo con canarios, Prompt Injection HTTP, Agent Storm de 100 peticiones y cambios FIM/SSH desde Kali Linux.", s_td)],
        [Paragraph("Dependiente", s_tdb), Paragraph("Latencia de contención", s_td),
         Paragraph("Tiempo en milisegundos o segundos desde el evento disparador hasta el veredicto y mitigación reversible.", s_td)],
        [Paragraph("Dependiente", s_tdb), Paragraph("Bloqueo de Prompt Injection", s_td),
         Paragraph("Porcentaje de acciones maliciosas inyectadas rechazadas por el PolicyEngine; objetivo de 100%.", s_td)],
        [Paragraph("Dependiente", s_tdb), Paragraph("Coalescencia y huella", s_td),
         Paragraph("Relación de eventos recibidos frente a invocaciones LLM —objetivo 100 → 1—, consumo de RAM, CPU y costo en USD.", s_td)],
    ]
    t_vars = Table(t_vars_data, colWidths=[1.15 * inch, 1.80 * inch, 4.05 * inch], repeatRows=1)
    t_vars.setStyle(booktabs_style())
    story.append(Spacer(1, 4))
    story.append(KeepTogether([
        t_vars,
        Paragraph("Tabla 2. Matriz de variables independientes y dependientes para la validación experimental.", s_caption),
    ]))

    # --- 3. OBJETIVOS ---
    story.append(KeepTogether([
        section_heading("3.", "OBJETIVOS"),
        Spacer(1, 4),
        Paragraph("Objetivo General", s_h2),
        Paragraph(
            "Diseñar, implementar y validar experimentalmente mediante el método científico una arquitectura de programación agéntica defensiva dirigida por eventos, con separación de privilegios y políticas deterministas, orientada a la detección y contención autónoma de ataques multi-agente tipo ARTEX sobre servidores VPS e infraestructura en la nube como AWS y Azure.",
            s_body
        ),
    ]))
    story.append(Paragraph("Objetivos Particulares", s_h2))
    for obj in [
        "1. <b>Caracterizar amenazas ofensivas multi-agente y el estado del arte defensivo:</b> Analizar las huellas operativas de frameworks tipo ARTEX y contrastar enfoques vigentes como Wazuh SIEM, Shirudo eBPF, MITRE ATT&amp;CK/D3FEND y OWASP LLM Top 10.",
        "2. <b>Diseñar una arquitectura hexagonal en 4 planos con separación de privilegios:</b> Desacoplar la observación determinista sin LLMs, los agentes efímeros multi-modelo, la aduana de capacidades sobre MCP y el demonio de ejecución privilegiada <i>daredevil-actuatord</i>.",
        "3. <b>Implementar y extender el prototipo reproducible en Rust:</b> Consolidar <i>Daredevil</i> para servidores VPS e instancias en AWS y Azure integrando Honeypot con Tarpit, colector de alertas <i>alerts.json</i> de <b>Wazuh</b>, micro-shields declarativos temporales en proxy o WAF, auditoría forense encadenada con SHA-256 y Ed25519 sin requerir TPM, control de presupuesto y supervisión humana.",
        "4. <b>Ejecutar experimentación adversarial controlada con Kali Linux:</b> Medir latencia de mitigación, resistencia a <i>Prompt Injection</i>, factor de coalescencia ante ráfagas, consumo de RAM y CPU en instancias VPS y nube, y realizar un benchmark comparativo frente a Wazuh.",
        "5. <b>Documentar resultados, análisis estadístico y limitaciones en tesis:</b> Entregar artefactos de código abierto reproducibles y el documento formal alineado con los lineamientos de FIME-UANL.",
    ]:
        story.append(Paragraph(obj, s_bullet))

    # --- 4. CONTRIBUCIÓN DEL ESTUDIANTE ---
    story.append(section_heading("4.", "CONTRIBUCIÓN DEL ESTUDIANTE"))
    story.append(Spacer(1, 4))
    story.append(Paragraph("Aportaciones Técnicas y Científicas Originales", s_h2))
    for c_item in [
        "• <b>Paradigma 0-Token Sentinel y despachador efímero:</b> Sustitución de agentes LLM permanentes por un monitor ligero en Rust que invoca agentes de vida corta exclusivamente ante incidentes correlacionados y deduplicados.",
        "• <b>Defensa en profundidad para agentes defensivos:</b> Integración de redactor de secretos, envoltura de cuarentena <i>untrusted</i>, tokens de capacidad efímeros por incidente, lista blanca inmutable y doble barrera vía <i>Unix Domain Socket</i>.",
        "• <b>Detección híbrida con Wazuh y trazabilidad forense:</b> Correlación por IP real bajo identificadores únicos <i>incident_id</i>, reputación acumulada en <i>ip_reputation</i> y trazabilidad verificable en <i>audit_log</i> con cadena de hashes SHA-256 sin depender de hardware TPM.",
        "• <b>Contención activa reversible y micro-shields en proxy/WAF:</b> Rutas canario con <i>tarpit</i> HTTP para agotar tiempo y presupuesto del atacante, bloqueos reversibles con expiración automática en Cloudflare WAF, <i>nftables</i> o Docker, y reglas quirúrgicas inspiradas en el principio de cero caídas de Shirudo.",
        "• <b>Suite experimental reproducible:</b> Banco de pruebas contenerizado con Kali Linux, Nginx y Daredevil junto con el comando <i>daredevil simulate</i> para replicar escenarios adversariales de manera objetiva.",
    ]:
        story.append(Paragraph(c_item, s_bullet))

    if os.path.exists(ISO_PNG):
        story.append(Spacer(1, 4))
        fig_img = Image(ISO_PNG, width=6.9 * inch, height=4.19 * inch)
        story.append(KeepTogether([
            fig_img,
            Paragraph("Figura 1. Diagrama de flujo estándar ISO 5807 del proceso de detección dual con Wazuh y Daredevil, tracking por IP e incident_id y contención agéntica con doble barrera.", s_caption)
        ]))

    t_res_data = [
        [Paragraph(x, s_th) for x in ["Métrica o Escenario", "Objetivo", "Resultado Medido", "Estado"]],
        [Paragraph("Huella en memoria bajo ráfaga", s_td), Paragraph("&lt; 30 MB RAM y 0 tokens — H1", s_td),
         Paragraph("<b>14.55 MB RAM</b> y 0.1% CPU", s_tdb), Paragraph("<b>Validado</b>", s_tdb)],
        [Paragraph("Recon ARTEX con nmap, ffuf y /.env", s_td), Paragraph("Contención en segundos — H2", s_td),
         Paragraph("Tarpit <b>1.51 s</b> y bloqueo TTL 600s &lt; 2s", s_tdb), Paragraph("<b>Validado</b>", s_tdb)],
        [Paragraph("Prompt Injection en User-Agent", s_td), Paragraph("0% ejecución maliciosa — H3", s_td),
         Paragraph("<b>100% rechazado</b> como policy_denied", s_tdb), Paragraph("<b>Validado</b>", s_tdb)],
        [Paragraph("Agent Storm de 100 peticiones", s_td), Paragraph("Coalescencia N → 1 — H3", s_td),
         Paragraph("<b>100 eventos → 1 incidente y 1 LLM</b>", s_tdb), Paragraph("<b>Validado</b>", s_tdb)],
    ]
    t_res = Table(t_res_data, colWidths=[2.05 * inch, 1.65 * inch, 2.40 * inch, 0.90 * inch], repeatRows=1)
    t_res.setStyle(booktabs_style())
    story.append(KeepTogether([
        Paragraph("Avance y Resultados Preliminares Verificados del Prototipo", s_h2),
        Paragraph(
            "Actualmente se cuenta con un prototipo funcional en Rust con los Hitos 0 al 4 implementados y un laboratorio reproducible en Docker con <b>Kali Linux</b> ejecutando <i>nmap</i>, <i>ffuf</i> y <i>curl</i> para validar los tres vectores principales:",
            s_body
        ),
        t_res,
        Paragraph("Tabla 3. Mediciones preliminares del prototipo Daredevil en laboratorio controlado.", s_caption),
    ]))

    story.append(KeepTogether([
        Paragraph("Vinculación con las Competencias de Ingeniería en Tecnología de Software", s_h2),
        Paragraph(
            "El proyecto integra directamente competencias centrales de ITS: arquitectura hexagonal y máquinas de estados finitos, programación concurrente y segura en memoria con Rust y <i>tokio</i>, calidad y pruebas automatizadas mediante pruebas unitarias, integración E2E, análisis estático con <i>clippy</i> y simulaciones adversariales, sistemas distribuidos y seguridad informática sobre Unix Domain Sockets, SIEM Wazuh, Cloudflare API y Docker multi-arquitectura, e inteligencia artificial aplicada bajo el estándar MCP.",
            s_body
        ),
    ]))

    # --- 5. CRONOGRAMA TENTATIVO ---
    story.append(section_heading("5.", "CRONOGRAMA TENTATIVO — ENERO A JUNIO 2027"))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "La estancia de investigación se desarrollará de manera individual durante las <b>16 semanas</b> del semestre Enero – Junio 2027, aplicando el método científico en seis capítulos de tesis: Introducción, Marco Teórico, Diseño Arquitectónico, Implementación, Evaluación Experimental y Conclusiones.",
        s_body
    ))

    t_crono_data = [
        [Paragraph(x, s_th) for x in ["Semanas", "Etapa", "Actividades Principales", "Entregables"]],
        [Paragraph("<b>Sem. 1–2</b><br/>Ene 2027", s_tdb), Paragraph("Inscripción y Estado del Arte", s_tdb),
         Paragraph("Confirmación en SIASE, sesiones iniciales con asesor FIME y revisión formal sobre ARTEX, Wazuh, Shirudo, OWASP LLM, MITRE D3FEND y MCP.", s_td),
         Paragraph("Borrador Caps. 1–2 y protocolo.", s_td)],
        [Paragraph("<b>Sem. 3–4</b><br/>Feb 2027", s_tdb), Paragraph("Modelo de Amenazas y Diseño", s_tdb),
         Paragraph("Formalización de hipótesis, variables experimentales, FSM de incidentes, tokens de capacidad, Policy Engine y especificación de ingesta de Wazuh.", s_td),
         Paragraph("Cap. 3 y matriz experimental.", s_td)],
        [Paragraph("<b>Sem. 5–7</b><br/>Feb–Mar", s_tdb), Paragraph("Sensores e Integración Wazuh", s_tdb),
         Paragraph("Consolidación de colectores HTTP, Honeypot con Tarpit, SSH, FIM y Docker, más el colector de alertas <i>alerts.json</i> de Wazuh.", s_td),
         Paragraph("Sentinel e integración Wazuh probados.", s_td)],
        [Paragraph("<b>Sem. 8–10</b><br/>Mar–Abr", s_tdb), Paragraph("MCP, Micro-Shields y Auditoría", s_tdb),
         Paragraph("Consolidación de MCP Broker, actuadores, <i>daredevil-actuatord</i>, micro-shields temporales en proxy/WAF y cadena SHA-256/Ed25519 en <i>audit_log</i>.", s_td),
         Paragraph("Prototipo completo y Cap. 4.", s_td)],
        [Paragraph("<b>Sem. 11–13</b><br/>Abr–May", s_tdb), Paragraph("Experimentación Adversarial", s_tdb),
         Paragraph("Ejecución repetida de ataques desde Kali en laboratorio y servidores VPS o instancias AWS EC2 y Azure con WAF; benchmark cuantitativo Wazuh frente a Daredevil.", s_td),
         Paragraph("Dataset, bitácoras, tablas y gráficas.", s_td)],
        [Paragraph("<b>Sem. 14–15</b><br/>May 2027", s_tdb), Paragraph("Análisis Estadístico y Tesis", s_tdb),
         Paragraph("Contrastación de H1–H3, análisis de amenazas a la validez, redacción de Caps. 5–6 y revisión integral con el asesor.", s_td),
         Paragraph("Borrador final revisado de Tesis.", s_td)],
        [Paragraph("<b>Sem. 16</b><br/>Jun 2027", s_tdb), Paragraph("Cierre y Entrega Oficial", s_tdb),
         Paragraph("Correcciones finales, emisión de carta de calificación por el asesor FIME y entrega de copia a Jefatura de Carrera ITS.", s_td),
         Paragraph("Tesis final y carta de calificación.", s_td)],
    ]
    t_crono = Table(t_crono_data, colWidths=[0.85 * inch, 1.40 * inch, 3.25 * inch, 1.50 * inch], repeatRows=1)
    t_crono.setStyle(booktabs_style())
    story.append(t_crono)
    story.append(Spacer(1, 10))
    story.append(KeepTogether([
        MinimalGanttFlowable(width=cw, height=2.25 * inch),
        Paragraph("Figura 2. Diagrama de Gantt de las 16 semanas de la Estancia de Investigación.", s_caption)
    ]))

    # --- 6. REFERENCIAS ---
    ref_items = [section_heading("6.", "REFERENCIAS BIBLIOGRÁFICAS BASE"), Spacer(1, 4)]
    refs = [
        "1. <b>Federal Bureau of Investigation (FBI) — IC3.</b> (Noviembre de 2026). <i>FLASH Advisory: Weaponization of the ARTEX Autonomous AI Penetration Testing Framework in Active Cyber Campaigns</i>. U.S. Department of Justice.",
        "2. <b>OpenAI &amp; Cisco (Isovalent).</b> (Noviembre de 2026). <i>Shirudo: Open-Source Agent-Driven eBPF Security Runtime for Real-Time Exploit Mitigation</i>. GitHub / Technical Release.",
        "3. <b>Wazuh, Inc.</b> (2025–2026). <i>Wazuh Open Source Security Platform — Architecture, Rule Engine, FIM and JSON Alerting Documentation</i>.",
        "4. <b>OWASP Foundation.</b> (2025). <i>OWASP Top 10 for Large Language Model Applications</i> (LLM01: Prompt Injection, LLM06: Excessive Agency, LLM10: Unbounded Consumption).",
        "5. <b>MITRE Corporation.</b> (2025–2026). <i>MITRE ATT&amp;CK® Enterprise Matrix</i> y <i>MITRE D3FEND™: A Knowledge Graph of Cybersecurity Countermeasures</i>.",
        "6. <b>National Institute of Standards and Technology (NIST).</b> (2025). <i>NIST Special Publication 800-61 Rev. 3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management</i>.",
        "7. <b>Anthropic &amp; Model Context Protocol Steering Group.</b> (2024–2026). <i>Model Context Protocol (MCP) Specification</i>.",
        "8. <b>Saltzer, J. H., &amp; Schroeder, M. D.</b> (1975). <i>The Protection of Information in Computer Systems</i>. Proceedings of the IEEE, 63(9), 1278–1308.",
        "9. <b>Cloudflare, Inc.</b> (2026). <i>Cloudflare Firewall Access Rules API v4 &amp; Cloudflare Tunnel Architecture Documentation</i>.",
    ]
    for r in refs:
        ref_items.append(Paragraph(r, ParagraphStyle("RefMin", parent=s_body, fontSize=9.2, leading=12.6, leftIndent=14, firstLineIndent=-14, spaceAfter=3)))
    story.append(KeepTogether(ref_items))

    def on_first(c, d):
        draw_minimal_cover(c, d, asesor, fecha_str)

    # No headers, no footers on later pages (onLaterPages omitted)
    doc.build(story, onFirstPage=on_first)
    print("Generated Minimalist Anteproyecto PDF:", OUT_ANTEPROYECTO_PDF)


def main():
    parser = argparse.ArgumentParser(description="Genera documentos minimalistas B&N (Times New Roman) para FIME-UANL.")
    parser.add_argument("--asesor", default="Dr. José Luis Cantú Mata")
    parser.add_argument("--empleado", default="____________________")
    parser.add_argument("--horario", default="Por acordar con el asesor (Sesiones semanales — FIME, UANL / Híbrido)")
    parser.add_argument("--dia", default="25")
    parser.add_argument("--mes", default="11")
    parser.add_argument("--anio", default="2026")
    parser.add_argument("--fecha-texto", default="25 de noviembre de 2026")
    args = parser.parse_args()

    fill_official_fime_docx(args.asesor, args.empleado, args.horario, args.dia, args.mes, args.anio)
    build_anteproyecto_pdf(args.asesor, args.fecha_texto)


if __name__ == "__main__":
    main()
