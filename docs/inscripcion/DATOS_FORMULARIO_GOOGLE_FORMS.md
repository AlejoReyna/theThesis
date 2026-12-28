# Checklist y Datos Listos para Inscripción — Estancia de Investigación FIME (Enero – Junio 2027)

## 1. Documentos Oficiales Ya Preparados (en `docs/inscripcion/`)

1. **Formato Propuesta de Estancia de Investigación (Plantilla Oficial FIME Nov 2026):**
   - Editable Word: `docs/inscripcion/Formato_Propuesta_Estancia_Alexis_1851265.docx`
   - Vista PDF: `docs/inscripcion/Formato_Propuesta_Estancia_Alexis_1851265.pdf`
   - *Nota oficial de convocatoria:* **Solo requiere firma del estudiante y firma del asesor.** Las firmas de VoBo (Jefe de Programa Educativo, Coordinador General Académico y Sub Director Académico) y la fecha de autorización **se dejan en blanco**.
2. **Anteproyecto de Investigación (PDF con portada editorial NO genérica + Diagrama ISO 5807 + Gantt):**
   - `docs/inscripcion/Anteproyecto_Estancia_Investigacion_Daredevil_1851265.pdf`
   - Cumple al 100% los 6 apartados exigidos por los lineamientos oficiales de FIME:
     - Portada (título, nombre, matrícula, asesor, fecha — diseño editorial propio)
     - Antecedentes (FBI ARTEX Nov 2026, Wazuh SIEM, OWASP LLM Top 10, Shirudo OpenAI+Cisco Nov 2026)
     - Definición del problema (planteamiento, pregunta, hipótesis H1–H3, matriz de variables)
     - Objetivos (General y 5 Particulares)
     - Contribución del estudiante (aportaciones, Diagrama de Flujo ISO 5807, resultados preliminares medidos con Kali y vinculación con ITS)
     - Cronograma tentativo (16 semanas Ene–Jun 2027 en tabla + Diagrama de Gantt) + Referencias

---

## 2. Cómo poner el nombre y número de empleado de tu asesor en 4 segundos

En cuanto tu ingeniero asesor te confirme su **nombre completo con grado**, **número de empleado** y **horario/lugar de sesiones**, corre este único comando desde `/Users/alexis/theCode/daredevil` y se actualizan automáticamente tanto el `.docx`/`.pdf` oficial de FIME como la portada del Anteproyecto PDF:

```bash
uv run --with reportlab --with python-docx --with pillow --with pypdfium2 \
  python3 docs/inscripcion/generar_documentos_inscripcion.py \
  --asesor "Ing. / M.C. / Dr. NOMBRE COMPLETO DEL ASESOR" \
  --empleado "NUMERO_EMPLEADO" \
  --horario "Día y hora — FIME, UANL / Híbrido"
```

---

## 3. Datos Listos para Copiar y Pegar en el Google Form

- **Enlace del formulario:** `https://forms.gle/s9nPktPHH9GLdvwt7`
- **Lineamientos oficiales leídos:** `https://www.fime.uanl.mx/tramites/estancia-de-investigacion/`

| Campo típico del formulario | Texto listo para copiar y pegar |
| :--- | :--- |
| **Nombre completo del estudiante** | `Alexis Alberto Reyna Sánchez` |
| **Matrícula** | `1851265` |
| **Programa Educativo / Carrera** | `Ingeniería en Tecnología de Software (ITS)` |
| **Promedio general** | `84` *(requisito oficial FIME: > 80)* |
| **Semestre / Periodo** | `Enero – Junio 2027` |
| **Modalidad / Opción a cursar** | `Tesis` *(trabajo individual)* |
| **Título del proyecto** | `Diseño y Evaluación de una Arquitectura de Programación Agéntica Defensiva con Separación de Privilegios para Contener Ataques Autónomos Multi-Agente Tipo ARTEX en Servidores VPS e Infraestructura en la Nube` |
| **Nombre corto / Acrónimo** | `Daredevil` |
| **Profesor Asesor (docente FIME)** | `Dr. José Luis Cantú Mata` |
| **Número de empleado del asesor** | *(Pedir al asesor antes de firmar el formato)* |
| **Resumen breve (si lo pide el form)** | `Diseño, implementación en Rust y evaluación experimental de una arquitectura defensiva híbrida con separación de privilegios (monitor determinista 0-tokens + integración con Wazuh + agentes IA efímeros mediados por MCP, Capability Tokens y doble barrera de políticas) para detectar y contener ataques autónomos tipo ARTEX en servidores VPS e infraestructura en la nube (AWS / Azure), anulando Prompt Injection, Denial of Wallet y auto-bloqueo operativo.` |

---

## 4. Recordatorios Clave de los Lineamientos Oficiales de FIME

- **Promedio > 80:** Tu promedio general es **84** (cumples el requisito; si el formulario pide comprobante, descarga tu Kardex/constancia en SIASE).
- **Límite del asesor:** Confirma con tu asesor FIME que no exceda el tope de **3 tutorados** en el semestre Enero–Junio 2027.
- **Envío doble:** Los lineamientos indican subir el anteproyecto y formato firmado en el **Google Forms** y enviar el anteproyecto también a tu **Jefe de Carrera ITS** (y revisar requisitos de titulación por tesis en el Departamento de Titulación de FIME).
- **Alta en SIASE:** Si el proyecto es aceptado, Escolar realiza la inscripción directamente en **SIASE** y te aparece en tu horario a más tardar en la **segunda semana de clases**.
