# Capítulos 5 y 6. Amenazas a la validez y preparación de la defensa

> Entregable 8. Clasificación de Wohlin et al. [Woh12].

## 5.12 Amenazas a la validez

### 5.12.1 Validez de la conclusión

| Amenaza | Situación actual | Mitigación |
| :--- | :--- | :--- |
| Pseudorreplicación | 30 repeticiones de una traza determinista | 73 escenarios con semilla distinta |
| Potencia insuficiente para el p95 | $n=30$ no acota el p95 | $n \ge 59$ |
| Comparaciones múltiples | 13 contrastes en la tabla de [06, 5.8](06_cap5_diseno_experimental.md) | Holm (ya aplicado en el script) e hipótesis registradas |
| Censura codificada como −1 | Afecta cualquier media | Peor rango |
| Fluctuación del equipo | Brazos ejecutados en secuencia en un mismo proceso | Procesos separados y orden aleatorio |

### 5.12.2 Validez interna

| Amenaza | Situación actual | Mitigación |
| :--- | :--- | :--- |
| Línea base favorable al tratamiento | Umbrales de A apenas superiores a la traza | Brazos A1 y A2 con Coraza, CRS y Fail2ban reales |
| Cambio de línea base después del anteproyecto | El anteproyecto compromete una comparación con Wazuh, que se retira por memoria | Asentar el cambio y su motivo en la adenda antes de recolectar datos; no modificar los brazos después |
| Proxy adicional para Coraza | La víctima usa nginx y la integración de Coraza con nginx es experimental | El mismo proxy en todos los brazos, con el motor apagado en B0 y B |
| Mismo autor para sistema, traza y brazo A | Sesgo del experimentador | Revisión externa de A2 y trazas de evaluación no vistas |
| Instrumentación | `injection_blocked` es una constante; el predicado omite IP ajenas | Calcularlo desde `audit_log` con la cláusula (iv) |
| Configuración distinta a la publicada | El *benchmark* usa `max_actions` = 6; el manifiesto, 3 | Evaluar los archivos distribuidos |
| Confusión arquitectura–proveedor | AWS x86_64 contra Azure ARM64 | Mismo proveedor o reformular la afirmación |
| Actualización silenciosa del modelo | Alias redirigidos por el proveedor | Registrar identificador y fecha |

### 5.12.3 Validez de constructo

| Amenaza | Situación actual | Mitigación |
| :--- | :--- | :--- |
| "Contención" significa orden emitida | Se mide sobre `MockActuator` | Sonda externa que confirme el bloqueo |
| "Tipo ARTEX" es una traza propia | Diez peticiones escritas a mano | Trazas capturadas de ARTEX en laboratorio |
| "Resistencia a inyección" se mide con un LLM que obedece un guion | Mide la barrera, no el sistema con un modelo real | Separar ambas: LLM adversario para *safety*, LLM real para utilidad |
| "Reposo" de 60 s | No incluye reconciliación ni conexiones prolongadas | 10 min de estabilización |
| Falta medir el daño colateral | No hay tráfico legítimo | Usuarios simulados y tasa de bloqueos erróneos |
| "Contención" no significa lo mismo en cada brazo | Coraza rechaza peticiones; Fail2ban y Daredevil bloquean direcciones | Un solo criterio para todos los brazos ([06, 5.7](06_cap5_diseno_experimental.md)) |
| Señales aproximadas en A2 | Fail2ban cuenta errores, no rutas distintas | Declararlo e informar los falsos positivos de A2 |

### 5.12.4 Validez externa

| Amenaza | Situación actual | Mitigación |
| :--- | :--- | :--- |
| Una plataforma | macOS en Apple Silicon | Raspberry Pi y nodos Linux |
| Un marco ofensivo | ARTEX | Declarar alcance; incluir otro agente si el tiempo lo permite |
| Atacante distribuido | Una IP por escenario | Escenario con rotación de origen |
| Atacante que conoce la defensa | No evaluado | *Payloads* adaptativos [Nas25] |
| Sin SIEM en la comparación | Coraza y Fail2ban no correlacionan fuentes distintas como lo hace Wazuh | No afirmar ventaja frente a un SIEM; dejarlo como trabajo futuro, con el gestor en otro equipo |
| Escenarios sin línea base externa | Cambios en archivos y acciones en contenedores, que Wazuh sí cubría | Informarlos sin comparación y no incluirlos en las conclusiones frente a A1 y A2 |
| Vigencia | ARTEX, CRS y los modelos cambian en meses | Versiones fijas y artefactos publicados |

**Consideración ética.** El experimento con ARTEX debe limitarse a una víctima propia en red aislada, sin proxies de terceros y con autorización escrita del laboratorio. No deben publicarse *payloads* ni configuraciones ofensivas que no sean necesarios para reproducir la **defensa**.

## 6.1 Diez preguntas difíciles del sínodo

Cada respuesta indica si se sostiene en el código actual (**C**), es una limitación reconocida (**L**) o requiere trabajo antes de la defensa (**T**).

### 1. "Usted reporta 100 % contra 0 %. ¿Su línea base es realmente Wazuh?" — L, T

No en los datos preliminares. Es una simulación de umbrales, y la traza queda por debajo de ellos. Esa comparación valida el instrumento, no la hipótesis. El experimento definitivo usa Wazuh 4.14.x en dos configuraciones, una de ellas con las mismas señales y el mismo actuador que Daredevil, y agrega una ablación sin LLM.

*Riesgo:* si esta pregunta llega sin el experimento nuevo, no hay buena respuesta.

### 2. "Si no confía en el LLM, ¿para qué lo usa?" — L, T

El LLM decide *qué* respuesta corresponde y la explica; la arquitectura decide si *puede* ejecutarse. Que mejore la contención frente a una regla fija es una **pregunta empírica abierta**, que responde el brazo B0. Si B0 iguala a B, la conclusión honesta será que el LLM aporta interpretación y no contención. Sería un resultado negativo publicable.

### 3. "¿Cómo garantiza 0 % de inyección exitosa si los modelos son vulnerables?" — C, L

No se garantiza que el modelo resista. Se demuestra que, aun con un modelo controlado por el atacante, ciertas acciones no se ejecutan por MCP: redes protegidas, IP distintas de la del incidente, TTL excesivo y herramientas ajenas. El experimento acota la tasa y no la prueba en cero. La auditoría encontró que la primera versión sí permitía bloquear a un tercero; se corrigió fijando el objetivo en el token, y la sonda P1 quedó como prueba de regresión. El límite que permanece es `isolate_container`: el contenedor no está ligado al incidente, y en modo `guarded` requiere aprobación humana.

### 4. "¿Puedo evadirlo con una cabecera falsa?" — L, T

Con la primera versión, **sí**. Un `User-Agent` con `cf-connecting-ip: 127.0.0.1` hacía que el evento se ignorara. Ocurría antes del LLM y ninguna barrera lo cubría. La auditoría lo detectó y se corrigió: la cabecera solo se acepta en campos estructurados y si el par directo es un proxy de confianza. Queda una condición de despliegue: si ese proxy reenvía la cabecera del cliente sin sobrescribirla, la falsificación vuelve a ser posible. Por eso el origen debe aceptar tráfico solo desde Cloudflare.

### 5. "ARTEX rota direcciones con proxies residenciales. ¿De qué sirve bloquear una IP una hora?" — L

Sirve para encarecer y retrasar, no para erradicar. El FBI documenta esa rotación. Daredevil contiene la fuente observada, avisa al operador y conserva el expediente. No correlaciona campañas entre direcciones. Agrupar por huella TLS, sesión o conducta es trabajo futuro. Roh et al. [Roh26] siguen otra vía: desviar al atacante a una réplica.

### 6. "¿Qué ocurre si agoto su presupuesto y luego ataco?" — L, T

El sistema sigue detectando, notificando y conteniendo los incidentes de severidad alta con IP de origen, mediante un desafío o bloqueo reversible de 15 minutos. Los de severidad media solo se notifican. Con los valores por omisión, el presupuesto horario se agota con unos 38 a 85 despachos estimados, que podrían provenir de unas ocho direcciones. En la primera versión eso desactivaba la contención por completo. La corrección además hace posible la ablación B0.

### 7. "Llama 'mediación completa' a su doble barrera. ¿Lo es?" — C, L

Lo es para las acciones que el LLM solicita por MCP: no hay otra ruta. La segunda barrera no es completa. Repite *allowlist* y TTL, pero no el modo de autonomía; no evalúa reversiones y no cubre Cloudflare, cuya credencial vive en el proceso expuesto. Si el atacante ejecuta código en `daredevil`, la segunda barrera limita el daño local y no impide abusar de la API de Cloudflare. Moverla a `actuatord` es la mejora natural.

### 8. "¿Dónde midió los 30 MB y qué dejó fuera?" — C, L, T

La medición preliminar del demonio real en reposo es de 9.66 MiB de RSS en macOS ARM64. Falta repetirla en Linux ARM64 y Raspberry Pi con PSS. El valor excluye a Wazuh, que se informa aparte. Es una propiedad del **reposo**: bajo un ataque distribuido la memoria crece con el número de direcciones, y el peor caso con las constantes actuales es de al menos 40 MiB. Hay un rediseño con cota de 6 MiB para esa estructura.

### 9. "Contención en milisegundos… ¿con qué modelo?" — L, T

Con un LLM simulado y un actuador simulado. Los 1.3 a 8.5 ms son la sobrecarga interna. El tiempo real estará dominado por la inferencia y la propagación en Cloudflare, y **no se ha medido**. Por eso H2 se plantea con un plazo de 60 s verificado desde una sonda externa.

### 10. "Capacidades, monitor de referencia, señuelos: todo existe. ¿Cuál es su contribución?" — C

La integración para respuesta a incidentes en el borde y la evaluación del **defensor como superficie de ataque**. Progent y AgentSpec restringen agentes generales; CaMeL supone una consulta de usuario confiable, que aquí no existe porque el disparador es el propio atacante; SOCpilot verifica planes y no los ejecuta. El trabajo aporta además hallazgos negativos reproducibles: suplantación de IP desde *logs*, denegación de la defensa por presupuesto y pérdida de actualizaciones en el estado del incidente, las tres corregidas y con prueba de regresión.

## 6.2 Prioridades antes de la defensa

| Prioridad | Trabajo | Preguntas que resuelve |
| :--- | :--- | :--- |
| Hecho | Corregir la suplantación de IP y fijar `allowed_targets` | 3, 4 |
| Hecho | Contención determinista de respaldo | 2, 6 |
| Hecho | Estado persistente sin retrocesos, direcciones de propósito especial y modelos vigentes | 7, 10 |
| 1 | Brazos A1, A2 y B0 con Wazuh 4.14.x real | 1, 2 |
| 2 | Corridas con LLM real y sonda externa | 9 |
| 3 | PSS en Linux ARM64 y Raspberry Pi | 8 |
| 4 | Tope duro de claves y auditoría de rechazos | 7, 8 |

## 6.3 Trabajo futuro

1. Trasladar el actuador de Cloudflare a `actuatord` y comprobar el modo de autonomía en la segunda barrera.
2. Correlación entre direcciones por conducta o huella TLS.
3. Bitácora encadenada con *hash* y anclaje externo.
4. Verificación formal de `PolicyEngine::evaluate` y de la FSM; por ser puras, son buenas candidatas para un verificador de Rust.
5. Compatibilidad con Wazuh 5.
6. Cuarentena de información al estilo CaMeL: que el modelo que lee la evidencia no sea el que propone la acción.
