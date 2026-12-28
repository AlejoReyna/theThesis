# Anteproyecto de Estancia de Investigación (Modalidad Tesis)

---

## 1. Portada

> **UNIVERSIDAD AUTÓNOMA DE NUEVO LEÓN**  
> **FACULTAD DE INGENIERÍA MECÁNICA Y ELÉCTRICA (FIME)**  
>
> **Programa Educativo:** Ingeniería en Tecnología de Software (ITS)  
> **Modalidad:** Estancia de Investigación Individual orientada a Tesis  
> **Periodo:** Enero – Junio 2027  
>
> **Título del Proyecto:**  
> *Diseño y Evaluación de una Arquitectura de Programación Agéntica Defensiva con Separación de Privilegios para Contener Ataques Autónomos Multi-Agente Tipo ARTEX en Infraestructura de Borde*
>
> **Nombre del Alumno:** Alexis Alberto Reyna Sánchez  
> **Matrícula:** 1851265  
> **Asesor (Docente FIME):** `[Grado y Nombre del Asesor FIME]`  
> **Fecha:** Noviembre de 2026

---

## 2. Antecedentes

La ciberseguridad defensiva ha dependido históricamente de herramientas deterministas basadas en firmas estáticas, umbrales fijos y reglas manuales —como *Fail2ban*, listas negras de direcciones IP o reglas estáticas de cortafuegos de aplicaciones web (WAF)— diseñadas para mitigar *scripts* repetitivos y escáneres convencionales. Sin embargo, la convergencia entre Modelos de Lenguaje de Gran Escala (LLMs) y orquestación multi-agente ha transformado la naturaleza de las intrusiones informáticas.

En **noviembre de 2026**, el **Buró Federal de Investigaciones (FBI)** de los Estados Unidos, mediante una alerta **FLASH** del *Internet Crime Complaint Center* (IC3) respaldada por investigaciones de Google, Microsoft, AWS, Palo Alto Networks y Cloudflare, advirtió de manera urgente sobre la armaización (*weaponization*) de **ARTEX**, un *framework* autónomo de pruebas de penetración impulsado por LLMs y escrito en Go. Aunque ARTEX fue concebido originalmente para pruebas de seguridad autorizadas, actores maliciosos lo han empleado activamente desde al menos agosto de 2026 en campañas reales contra los sectores financiero, gubernamental, de defensa, energía, manufactura, telecomunicaciones y tecnología, incluyendo compromisos de cadena de suministro (como el incidente vinculado a *ConnectWise Cloud Backup* y miles de entornos *Microsoft 365*) y filtraciones masivas en instituciones financieras.

El caso ARTEX evidencia un punto de inflexión técnico por cuatro características críticas:

1. **Orquestación multi-agente autónoma a velocidad de máquina (*Machine Speed*):** A partir de un objetivo táctico expresado en lenguaje natural, un agente planificador descompone la intrusión y delega reconocimiento, análisis de errores, encadenamiento de *exploits*, recolección de credenciales y movimiento lateral en agentes especializados. De acuerdo con la alerta del FBI, intrusiones que tradicionalmente requerían días o semanas se han completado hasta acceso administrativo privilegiado en **menos de tres horas**.
2. **Reducción de la barrera técnica y proliferación incontrolable:** Al operar mediante modelos permisivos o de bajo costo sin salvaguardas estrictas, actores con baja experiencia técnica ejecutan operaciones simultáneas multi-objetivo. Incluso después de que el repositorio original fuera retirado de GitHub en octubre de 2026, el ecosistema continúa circulando mediante *forks* comunitarios, archivos respaldados y variantes comerciales (*ARTEX PRO*).
3. **Evasión de defensas estáticas:** Los agentes ofensivos adaptan sus *payloads* ante respuestas `400`/`403`/`500` y operan con cadencias variables que eluden contadores rígidos.
4. **Riesgos al desplegar defensores basados en IA sin ingeniería de seguridad:** Conectar un LLM de forma continua (24/7) directamente a registros del sistema y con privilegios elevados introduce vulnerabilidades críticas documentadas en el *OWASP Top 10 for LLM Applications*:
   - **LLM01 (*Prompt Injection*):** Un atacante puede inyectar instrucciones en cabeceras HTTP (`User-Agent`, rutas, `Authorization`) para engañar al agente defensor.
   - **LLM06 (*Excessive Agency*):** Conceder acceso de *shell* o permisos de *root* a un LLM permite que una alucinación o inyección bloquee al propio administrador (*lockout*) o dañe servicios en producción.
   - **LLM10 (*Unbounded Consumption* / *Denial of Wallet*):** Analizar todo el tráfico con LLMs en nube dispara costos y resulta inviable en infraestructura de borde (*Edge*) de recursos limitados (como nodos *Raspberry Pi* `ARM64` expuestos detrás de túneles *Cloudflare*).

Para superar estas limitaciones, estándares modernos como el **Model Context Protocol (MCP)**, las taxonomías **MITRE ATT&CK** y **MITRE D3FEND**, las guías de respuesta a incidentes **NIST SP 800-61 Rev. 3** y principios clásicos de sistemas seguros (*Privilege Separation* y *Capability-Based Security* de Saltzer y Schroeder) permiten fundamentar una nueva generación de sistemas defensivos basados en programación agéntica segura por diseño.

---

## 3. Definición del Problema

### Planteamiento del Problema
Existe una marcada **asimetría operativa y de velocidad** entre las plataformas ofensivas multi-agente modernas como **ARTEX** —capaces de completar reconocimiento, explotación y escalada de privilegios en menos de tres horas— y las capacidades defensivas disponibles para servidores pequeños, entornos académicos e infraestructura de borde (como nodos Raspberry Pi `ARM64` expuestos mediante proxies inversos o túneles de Cloudflare). Las defensas estáticas tradicionales no detectan el comportamiento adaptativo multi-paso, mientras que los enfoques ingenuos basados en agentes de IA permanentes (24/7) presentan costos prohibitivos, alto consumo de memoria, vulnerabilidad ante *prompt injection* y riesgo de auto-bloqueo.

### Pregunta de Investigación
> *¿Cómo diseñar e implementar una arquitectura de programación agéntica defensiva dirigida por eventos, con separación de privilegios y políticas deterministas, capaz de detectar y contener ataques autónomos multi-agente tipo ARTEX en infraestructura de borde de recursos limitados, anulando simultáneamente los vectores de prompt injection, Denial of Wallet y bloqueo accidental del propietario?*

### Hipótesis Científica

#### Hipótesis Principal
Una arquitectura híbrida que combina un **monitor determinista continuo (0 *tokens* en reposo)** con un **despachador de agentes efímeros bajo demanda**, restringido mediante **tokens de capacidad sobre MCP** y una **doble barrera de políticas deterministas fuera del LLM**, logra contener ataques adaptativos de alta velocidad tipo ARTEX en infraestructura de borde `ARM64`, manteniendo el control criptográfico, presupuestal y operativo del sistema.

#### Sub-hipótesis Verificables
- **H1 (Eficiencia en reposo en borde):** La separación entre detección determinista 24/7 y razonamiento agéntico bajo demanda mantiene el consumo base en reposo por debajo de **30 MB de RAM** en arquitectura `ARM64` y un gasto de **0 *tokens*** durante periodos sin anomalías.
- **H2 (Contención oportuna frente a velocidad tipo ARTEX):** El uso coordinado de rutas canario, *tarpit* HTTP, correlación por ventanas deslizantes y mitigación reversible con TTL en el borde (Cloudflare WAF) permite detectar, clasificar y contener secuencias adaptativas en **segundos** —órdenes de magnitud por debajo de la ventana de < 3 horas reportada por el FBI para intrusiones tipo ARTEX— degradando además el tiempo y presupuesto del atacante.
- **H3 (Resistencia adversarial del propio defensor):** La combinación de sanitización/redacción de evidencia (`untrusted`), *Capability Tokens* efímeros, *allowlist* inmutable en el *Policy Engine* y separación de privilegios por *Unix Domain Socket* (*Double Barrier*) garantiza **0% de ejecución exitosa** de acciones destructivas inducidas por *prompt injection* y contiene tormentas de eventos (*Agent Storms* / *Denial of Wallet*) mediante coalescencia y límites presupuestales.

### Matriz de Variables y Métricas Cuantitativas

| Tipo | Variable / Métrica | Operacionalización y Criterio de Medición |
| :--- | :--- | :--- |
| **Independiente** | Estrategia defensiva evaluada | (A) Solo reglas estáticas deterministas vs. (B) Arquitectura agéntica híbrida (Sentinel + MCP Broker + Dispatcher multi-modelo). |
| **Independiente** | Escenario adversarial simulado | (1) Reconocimiento adaptativo con canarios tipo ARTEX; (2) *Prompt injection* en cabeceras HTTP; (3) Tormenta de eventos (*Agent Storm*: 100 peticiones en ráfaga); (4) Alteración de integridad de archivos (FIM). |
| **Independiente** | Modo de autonomía y proveedor LLM | Modos `observe` / `guarded` / `autonomous`; modelos locales (Ollama) vs. nube (Gemini / Anthropic / OpenAI-compatible). |
| **Dependiente** | **Latencia de detección y contención** | Tiempo (ms/s) desde el evento disparador hasta la emisión del veredicto y aplicación de mitigación reversible en borde o host. |
| **Dependiente** | **Tasa de bloqueo de *Prompt Injection*** | Porcentaje (%) de intentos maliciosos rechazados por el *Policy Engine* y la *Double Barrier* sin ejecutar acción sobre activos protegidos (objetivo: **100% rechazado / 0% ejecutado**). |
| **Dependiente** | **Factor de coalescencia (*Agent Storm*)** | Relación entre eventos recibidos en ráfaga y número de invocaciones LLM disparadas (objetivo: `N` eventos en ventana $\rightarrow$ **1 incidente, 1 invocación**). |
| **Dependiente** | **Huella computacional y costo** | Consumo de RAM (MB) y CPU (%) en reposo y bajo carga en `ARM64`, junto con gasto de *tokens* y USD por incidente. |

---

## 4. Objetivos

### Objetivo General
Diseñar, implementar y validar experimentalmente mediante el método científico una arquitectura de programación agéntica defensiva dirigida por eventos, con separación de privilegios y políticas deterministas, orientada a la detección y contención autónoma de ataques multi-agente tipo ARTEX sobre infraestructura de borde con exposición vía Cloudflare.

### Objetivos Particulares
1. **Analizar la anatomía operativa de frameworks ofensivos multi-agente tipo ARTEX** (a partir de la alerta FLASH del FBI de noviembre de 2026 y taxonomías MITRE ATT&CK / OWASP) para caracterizar sus huellas observables en red, HTTP, autenticación, integridad de archivos (FIM) y contenedores.
2. **Diseñar una arquitectura de software hexagonal y orientada a eventos** que desacople estrictamente el plano de observación continua sin LLMs, el plano de razonamiento agéntico efímero multi-modelo, la aduana de capacidades sobre MCP (*Action Broker*) y el plano mínimo de ejecución privilegiada.
3. **Implementar un prototipo reproducible en Rust (`#![forbid(unsafe_code)]`)** —denominado *Daredevil*— compatible con `ARM64` (Raspberry Pi) y Cloudflare, integrando señuelos canario con *tarpit*, base de conocimiento táctico MITRE D3FEND/OWASP, *Budget Guard*, *Circuit Breaker*, reconciliador automático de expiración (TTL) y supervisión interactiva *Human-in-the-Loop*.
4. **Construir y ejecutar un entorno experimental controlado con pruebas adversariales automatizadas** que evalúe cuantitativamente latencia de mitigación, resistencia a *prompt injection*, contención de *Agent Storms*, huella de recursos y costo operativo.
5. **Documentar formalmente el diseño, las pruebas, los resultados estadísticos y las limitaciones** en una tesis de Ingeniería en Tecnología de Software, entregando artefactos reproducibles y configuración declarativa compartible.

---

## 5. Contribución del Estudiante

### Aportaciones Técnicas y Científicas Originales
1. **Paradigma *0-Token Sentinel + Ephemeral Agent Dispatcher*:** Sustitución del modelo costoso e inseguro de agentes LLM persistentes 24/7 por un monitor determinista ultra-ligero en Rust que invoca agentes especializados de vida corta exclusivamente ante incidentes correlacionados y deduplicados.
2. **Defensa en Profundidad para Agentes Defensivos (*Anti-Injection* y *Anti-Lockout*):** Implementación combinada de:
   - *Redactor* y *Quarantine Envelope* (enmascaramiento de secretos y marcado estricto `untrusted` en evidencias).
   - *Capability Tokens* efímeros por incidente (alcance cerrado de herramientas, cuota máxima de acciones y TTL acotado).
   - *Policy Engine* determinista con *allowlist* inmutable y modos `observe | guarded | autonomous`.
   - Separación de privilegios por *Unix Domain Socket* (`0600`) con *Double Barrier* en el demonio ejecutor (`daredevil-actuatord`).
3. **Contención activa en borde y engaño (*Deception*) frente a velocidad tipo ARTEX:** Uso integrado de rutas canario con *tarpit* HTTP (diseñado para ralentizar y agotar el presupuesto de inferencia del agente atacante), mitigaciones reversibles en Cloudflare WAF API y monitoreo de integridad (FIM) / eventos Docker.
4. **Acoplamiento declarativo de conocimiento táctico vía MCP:** Exposición de *playbooks* MITRE D3FEND/OWASP y manifiestos multi-modelo en archivos YAML/Markdown compartibles sin recompilar el núcleo.
5. **Suite adversarial reproducible:** Herramienta experimental (`daredevil simulate`) que permite replicar y medir objetivamente los escenarios `canary-recon`, `prompt-injection` y `agent-storm`.

### Vinculación con los Objetivos Educacionales y Competencias de ITS (FIME-UANL)
El proyecto se alinea directamente con la formación del **Ingeniero en Tecnología de Software (ITS)** al integrar de forma práctica:
- **Arquitectura y Diseño de Software:** Aplicación rigurosa de arquitectura hexagonal (*Ports & Adapters*), máquinas de estados finitos (FSM) para el ciclo de vida de incidentes, concurrencia asíncrona con *backpressure* (`tokio`) y programación segura en memoria (`Rust`).
- **Calidad, Verificación y Pruebas de Software:** Desarrollo guiado por pruebas unitarias, pruebas de integración *end-to-end*, análisis estático estricto (`clippy -D warnings`) y pruebas adversariales automatizadas.
- **Seguridad Informática y Sistemas Distribuidos:** Diseño de protocolos IPC seguros (*Unix Domain Sockets*), control de acceso basado en capacidades, integración con APIs externas (`Cloudflare`, `Telegram`, proveedores LLM) y empaquetado multi-arquitectura (`Docker` `linux/arm64` / `amd64`).
- **Inteligencia Artificial Aplicada:** Orquestación multi-modelo (local y en nube) bajo estándares modernos (*Model Context Protocol*), mitigación de vulnerabilidades emergentes en LLMs y control económico de inferencia.

---

## 6. Metodología Científica y Estructura Tentativa de la Tesis

La investigación seguirá el **método científico aplicado a la ingeniería de software**:

1. **Observación y revisión del estado del arte:** Caracterización de amenazas multi-agente (alerta FBI sobre ARTEX) y vulnerabilidades en aplicaciones con LLMs (OWASP LLM Top 10).
2. **Formulación de hipótesis y diseño formal:** Definición del modelo de amenazas, arquitectura hexagonal, invariantes de seguridad y variables experimentales.
3. **Construcción del instrumento experimental:** Implementación modular del prototipo en Rust y su suite de simulación adversarial.
4. **Experimentación controlada y recolección de datos:** Ejecución repetida de los escenarios experimentales en entorno local y en Raspberry Pi (`ARM64`) comparando configuraciones y modelos.
5. **Análisis, refutación o validación de hipótesis:** Contrastación cuantitativa de las métricas obtenidas frente a H1, H2 y H3.

### Estructura Tentativa del Documento de Tesis
- **Capítulo 1. Introducción:** Contexto (alerta FBI sobre ARTEX), planteamiento del problema, hipótesis, objetivos y justificación en ITS.
- **Capítulo 2. Marco Teórico y Estado del Arte:** Agentes autónomos ofensivos y defensivos, MITRE ATT&CK/D3FEND, OWASP LLM Top 10, *Model Context Protocol (MCP)*, separación de privilegios y seguridad basada en capacidades.
- **Capítulo 3. Diseño de la Arquitectura Defensiva:** Modelo de amenazas, arquitectura hexagonal, FSM de incidentes, *Policy Engine*, *Action Broker* sobre MCP e IPC de ejecución privilegiada.
- **Capítulo 4. Implementación del Prototipo (*Daredevil*):** Detalles de ingeniería en Rust (`dd-domain`, `dd-storage`, `dd-collectors`, `dd-broker`, `dd-dispatcher`, `dd-notifiers`, `daredevil-actuatord`) y despliegue en Raspberry Pi + Cloudflare.
- **Capítulo 5. Evaluación Experimental y Discusión de Resultados:** Diseño de experimentos, resultados cuantitativos (latencia, *prompt injection*, *Agent Storm*, huella RAM/CPU, costo de *tokens*), análisis comparativo y amenazas a la validez.
- **Capítulo 6. Conclusiones y Trabajo Futuro:** Cumplimiento de objetivos, validación de hipótesis, limitaciones y líneas futuras de investigación.

---

## 7. Cronograma Tentativo (Semestre Enero – Junio 2027, 16 Semanas)

| Semanas / Meses (2027) | Etapa (Método Científico / Tesis) | Actividades Principales | Entregables |
| :--- | :--- | :--- | :--- |
| **Sem. 1 – 2** *(Enero)* | **Inscripción FIME y Estado del Arte** | Verificación de inscripción en SIASE, sesiones iniciales con asesor FIME y revisión de lineamientos del Departamento de Titulación. Revisión bibliográfica sobre alerta FBI/ARTEX, OWASP LLM Top 10, MITRE D3FEND y MCP. | Confirmación SIASE y Capítulos 1–2 (borrador). |
| **Sem. 3 – 4** *(Febrero)* | **Modelo de Amenazas y Diseño Formal** | Formalización de hipótesis, definición de variables experimentales y especificación de arquitectura hexagonal, FSM, *Capability Tokens* y *Policy Engine*. | Capítulo 3 (Diseño arquitectónico) y matriz experimental. |
| **Sem. 5 – 7** *(Febrero – Marzo)* | **Instrumentación — Monitor y Sensores** | Consolidación y pruebas de colectores (`HTTP/Cloudflare`, `Honeypot+Tarpit`, `SSH`, `FIM`, `Docker`), correlador con coalescencia, SQLite y redactor anti-inyección. | Módulo *Sentinel 24/7* verificado con pruebas unitarias e integración. |
| **8 – 10** *(Marzo – Abril)* | **Instrumentación — MCP Broker, Dispatcher e IPC** | Consolidación del servidor MCP local, base de conocimiento defensivo, actuadores (`Cloudflare`, `nftables`, `Docker`), `daredevil-actuatord` (*Double Barrier*), *Dispatcher* multi-modelo y callbacks *Human-in-the-Loop*. | Prototipo completo *end-to-end* + Capítulo 4 (Implementación). |
| **11 – 13** *(Abril – Mayo)* | **Experimentación Adversarial y Medición** | Ejecución sistemática de experimentos (`canary-recon`, `prompt-injection`, `agent-storm`, `fim`) en banco de pruebas y en Raspberry Pi (`ARM64` + Cloudflare). Medición de latencia, RAM/CPU, *tokens* y comparación entre modelos. | Bitácora experimental, conjunto de datos, tablas y gráficas. |
| **14 – 15** *(Mayo)* | **Análisis de Resultados y Redacción de Tesis** | Análisis cuantitativo y contraste con hipótesis H1–H3; análisis de amenazas a la validez; redacción completa de Capítulos 5 y 6 y revisión con asesor. | Borrador completo de Tesis revisado por el asesor. |
| **16** *(Junio)* | **Cierre de Estancia y Entrega Oficial** | Correcciones finales de tesis, emisión de carta de calificación por el asesor FIME y entrega de copia en Jefatura de Carrera ITS (y seguimiento ante Departamento de Titulación). | Tesis final + Carta de calificación firmada. |

---

## 8. Referencias Bibliográficas Base

1. **Federal Bureau of Investigation (FBI) — IC3.** (Noviembre de 2026). *FLASH Advisory: Weaponization of the ARTEX Autonomous AI Penetration Testing Framework in Active Cyber Campaigns*. U.S. Department of Justice.
2. **MITRE Corporation.** (2025–2026). *MITRE ATT&CK® Enterprise Matrix* y *MITRE D3FEND™: A Knowledge Graph of Cybersecurity Countermeasures*.
3. **OWASP Foundation.** (2025). *OWASP Top 10 for Large Language Model Applications* (LLM01: Prompt Injection, LLM06: Excessive Agency, LLM10: Unbounded Consumption).
4. **National Institute of Standards and Technology (NIST).** (2025). *NIST Special Publication 800-61 Rev. 3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management*.
5. **Anthropic & Model Context Protocol Steering Group.** (2024–2026). *Model Context Protocol (MCP) Specification*.
6. **Saltzer, J. H., & Schroeder, M. D.** (1975). *The Protection of Information in Computer Systems*. Proceedings of the IEEE, 63(9), 1278–1308.
7. **Cloudflare, Inc.** (2026). *Cloudflare Firewall Access Rules API v4 & Cloudflare Tunnel Architecture Documentation*.
