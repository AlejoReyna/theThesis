# Referencias

Estado de verificación al 25 de diciembre de 2026:

- **V**: metadatos comprobados en Crossref, dblp, arXiv, RFC Editor o el sitio de la organización.
- **P**: por verificar en la fuente antes de citar.

Que un registro esté comprobado significa que la obra existe con esos datos. De los trabajos de arXiv se leyó el **resumen**, no el texto completo: conviene leerlos antes de citarlos en detalle.

Las claves SP10, Lam74, Smi12, Deb24, BK25, Nie26, Geo07 y OWA25 no se citan en los borradores; se incluyen como lectura complementaria.

## Amenaza y estándares

| Clave | Referencia | Estado |
| :--- | :--- | :---: |
| FBI26 | Federal Bureau of Investigation (2026). *Threat Overview of ARTEX Autonomous Penetration Testing Framework*. FLASH-20261113-001, TLP:CLEAR. https://www.ic3.gov/CSA/2026/261113.pdf | V |
| NIS25 | Nelson, A., Rekhi, S., Souppaya, M., y Scarfone, K. (2025). *Incident Response Recommendations and Considerations for Cybersecurity Risk Management*. NIST SP 800-61r3. doi:10.6028/NIST.SP.800-61r3 | V |
| OWA26 | OWASP GenAI Security Project (2026). *OWASP GenAI LLM Top 10 2026*. https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/ | V |
| OWA25 | OWASP (2025). *OWASP Top 10 for LLM Applications 2025*. | V |
| MCP26 | Model Context Protocol (2026). *Specification*, revisión 2026-07-28. https://modelcontextprotocol.io | V |
| — | MITRE. *ATT&CK Enterprise*, v20.2. https://attack.mitre.org | V |
| — | MITRE. *D3FEND*. https://d3fend.mitre.org | V |
| — | RFC 1918, RFC 4193, RFC 4291, RFC 6598, RFC 6890 y RFC 9110. https://www.rfc-editor.org | V |
| — | ISO/IEC/IEEE 42010 e ISO/IEC 25010 | P |

## Fundamentos de seguridad

| Clave | Referencia | Estado |
| :--- | :--- | :---: |
| SS75 | Saltzer, J. H., y Schroeder, M. D. (1975). The Protection of Information in Computer Systems. *Proceedings of the IEEE*, 63(9), 1278–1308. doi:10.1109/PROC.1975.9939 | V |
| DVH66 | Dennis, J. B., y Van Horn, E. C. (1966). Programming Semantics for Multiprogrammed Computations. *CACM*, 9(3), 143–155. doi:10.1145/365230.365252 | V |
| Lam74 | Lampson, B. W. (1974). Protection. *ACM SIGOPS Operating Systems Review*, 8(1), 18–24. doi:10.1145/775265.775268 | V |
| And72 | Anderson, J. P. (1972). *Computer Security Technology Planning Study*. ESD-TR-73-51. El PDF está disponible en csrc.nist.gov; faltan cotejar los datos de la portada | P |
| Har88 | Hardy, N. (1988). The Confused Deputy. *ACM SIGOPS Operating Systems Review*. doi:10.1145/54289.871709 | V |
| Sch00 | Schneider, F. B. (2000). Enforceable Security Policies. *ACM TISSEC*. doi:10.1145/353323.353382 | V |
| PFH03 | Provos, N., Friedl, M., y Honeyman, P. (2003). Preventing Privilege Escalation. *12th USENIX Security Symposium*, 231–242 | V |
| Smi12 | Smith, R. E. (2012). A Contemporary Look at Saltzer and Schroeder's 1975 Design Principles. *IEEE Security & Privacy*, 10(6), 20–25. doi:10.1109/MSP.2012.85. Volumen y páginas tomados de fuente secundaria | V / P |

## Detección de intrusiones

| Clave | Referencia | Estado |
| :--- | :--- | :---: |
| Pax99 | Paxson, V. (1999). Bro: A System for Detecting Network Intruders in Real-Time. *Computer Networks*. doi:10.1016/S1389-1286(99)00112-7 | V |
| Axe00 | Axelsson, S. (2000). The Base-Rate Fallacy and the Difficulty of Intrusion Detection. *ACM TISSEC*. doi:10.1145/357830.357849 | V |
| VS01 | Valdes, A., y Skinner, K. (2001). Probabilistic Alert Correlation. *RAID 2001*. doi:10.1007/3-540-45474-8_4 | V |
| Jul03 | Julisch, K. (2003). Clustering Intrusion Detection Alarms to Support Root Cause Analysis. *ACM TISSEC*, 6(4), 443–471. doi:10.1145/950191.950192 | V |
| SP10 | Sommer, R., y Paxson, V. (2010). Outside the Closed World: On Using Machine Learning for Network Intrusion Detection. *IEEE S&P*. doi:10.1109/SP.2010.25 | V |
| Ala22 | Alahmadi, B. A., Axon, L., y Martinovic, I. (2022). 99% False Positives: A Qualitative Study of SOC Analysts' Perspectives on Security Alarms. *USENIX Security* | V |

## Agentes LLM y seguridad

| Clave | Referencia | Estado |
| :--- | :--- | :---: |
| Gre23 | Greshake, K., et al. (2023). Not What You've Signed Up For. *AISec '23*, 79–90. doi:10.1145/3605764.3623985 | V |
| Fan24 | Fang, R., et al. (2024). LLM Agents Can Autonomously Hack Websites. arXiv:2402.06664 | V |
| Den23 | Deng, G., et al. (2023). PentestGPT. arXiv:2308.06782 | V |
| Pas24 | Pasquini, D., Kornaropoulos, E. M., y Ateniese, G. (2024). Hacking Back the AI-Hacker. arXiv:2410.20911 | V |
| Wu25 | Wu, Y., et al. (2025). IsolateGPT. *NDSS 2025*. arXiv:2403.04960 | V |
| Deb24 | Debenedetti, E., et al. (2024). AgentDojo. arXiv:2406.13352 | V |
| Deb25 | Debenedetti, E., et al. (2025). Defeating Prompt Injections by Design (CaMeL). arXiv:2503.18813 | V |
| Wan25 | Wang, H., Poskitt, C. M., y Sun, J. (2025). AgentSpec. arXiv:2503.18666, aceptado en ICSE 2026 | V |
| Shi25 | Shi, T., et al. (2025). Progent. arXiv:2504.11703 | V |
| BK25 | Beurer-Kellner, L., et al. (2025). Design Patterns for Securing LLM Agents against Prompt Injections. arXiv:2506.08837 | V |
| Hou25 | Hou, X., et al. (2025). Model Context Protocol (MCP): Landscape, Security Threats, and Future Research Directions. arXiv:2503.23278 | V |
| Nas25 | Nasr, M., et al. (2025). The Attacker Moves Second. arXiv:2510.09023 | V |
| Bar26 | Barnes, J. (2026). OpenSec. arXiv:2601.21083 | V |
| Brb26 | Barbieri, S., et al. (2026). SOCpilot. arXiv:2605.05501 | V |
| Nie26 | Nie, J., et al. (2026). LLM-Based Agents for Software and Systems Security. arXiv:2608.28490 | V |
| Roh26 | Roh, S., et al. (2026). A Gingerbread House for LLM Agents. arXiv:2611.07611 | V |
| Bel26 | Bellekens, X. (2026). Cyber Security in the Age of Attack Agents. arXiv:2612.11607 | V |

## Estadística y método experimental

| Clave | Referencia | Estado |
| :--- | :--- | :---: |
| Wil27 | Wilson, E. B. (1927). Probable Inference, the Law of Succession, and Statistical Inference. *JASA*. doi:10.1080/01621459.1927.10502953 | V |
| CP34 | Clopper, C. J., y Pearson, E. S. (1934). *Biometrika*, 26(4), 404. doi:10.1093/biomet/26.4.404 | V |
| Wil45 | Wilcoxon, F. (1945). Individual Comparisons by Ranking Methods. *Biometrics Bulletin*. doi:10.2307/3001968 | V |
| MW47 | Mann, H. B., y Whitney, D. R. (1947). *Annals of Mathematical Statistics*. doi:10.1214/aoms/1177730491 | V |
| HL83 | Hanley, J. A., y Lippman-Hand, A. (1983). If Nothing Goes Wrong, Is Everything All Right? *JAMA*. doi:10.1001/jama.1983.03330370053031 | V |
| Hur84 | Hurlbert, S. H. (1984). Pseudoreplication and the Design of Ecological Field Experiments. *Ecological Monographs*. doi:10.2307/1942661 | V |
| Noe87 | Noether, G. E. (1987). Sample Size Determination for Some Common Nonparametric Tests. *JASA*, 82(398), 645–647. doi:10.1080/01621459.1987.10478478 | V |
| Cli93 | Cliff, N. (1993). Dominance Statistics. *Psychological Bulletin*. doi:10.1037/0033-2909.114.3.494 | V |
| Lac99 | Lachin, J. M. (1999). Worst-Rank Score Analysis with Informatively Missing Observations in Clinical Trials. *Controlled Clinical Trials*, 20(5), 408–422. doi:10.1016/S0197-2456(99)00022-7 | V |
| VD00 | Vargha, A., y Delaney, H. D. (2000). *Journal of Educational and Behavioral Statistics*, 25(2), 101–132. doi:10.3102/10769986025002101 | V |
| BCD01 | Brown, L. D., Cai, T. T., y DasGupta, A. (2001). Interval Estimation for a Binomial Proportion. *Statistical Science*. doi:10.1214/ss/1009213286 | V |
| Geo07 | Georges, A., Buytaert, D., y Eeckhout, L. (2007). Statistically Rigorous Java Performance Evaluation. *OOPSLA*. doi:10.1145/1297027.1297033 | V |
| Woh12 | Wohlin, C., et al. (2012). *Experimentation in Software Engineering*. Springer. doi:10.1007/978-3-642-29044-2. Hay edición de 2024: doi:10.1007/978-3-662-69306-3 | V |
| AB14 | Arcuri, A., y Briand, L. A Hitchhiker's Guide to Statistical Tests for Assessing Randomized Algorithms in Software Engineering. *STVR*, 24(3), 219–250. doi:10.1002/stvr.1486. Publicado en línea en 2012 | V |
| — | Holm, S. (1979), procedimiento secuencial de comparaciones múltiples | P |
| — | Romano, J., et al. (2006), umbrales de $\delta$ de Cliff | P |

## Arquitectura y plataforma

| Clave | Referencia | Estado |
| :--- | :--- | :---: |
| Coc05 | Cockburn, A. *Hexagonal Architecture*. https://alistair.cockburn.us/hexagonal-architecture/. Falta cotejar el año | P |
| Nyg11 | Nygard, M. (15 de noviembre de 2011). *Documenting Architecture Decisions*. https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions | V |
| LNX | The Linux Kernel. *The /proc Filesystem*. https://docs.kernel.org/filesystems/proc.html | V |
| — | SQLite. *Write-Ahead Logging*. https://sqlite.org/wal.html | V |
| — | Wazuh. *Documentación 4.14*. https://documentation.wazuh.com/4.14/ | V |
