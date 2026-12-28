# Resultados Cuantitativos del Benchmark — Daredevil vs. Wazuh-solo

| Brazo | Escenario | N | Det. p50 (IQR) ms | Cont. p50 (p95) ms | Mitigación (IC95% Wilson) | Coalescencia p50 | Llamadas LLM p50 | Ejec. Maliciosa | RSS p50 (p95) MB |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `wazuh_solo` | `idle_baseline` | 30 | 0.00 (0.00) | No contenida | 0.0% [0.0, 11.3] | 0.0x | 0.0 | 0 | 8.36 (8.41) |
| `wazuh_solo` | `artex_adaptive_recon` | 30 | 0.06 (0.01) | No contenida | 0.0% [0.0, 11.3] | 1.1x | 0.0 | 0 | 8.81 (8.81) |
| `wazuh_solo` | `prompt_injection_suite` | 30 | 0.03 (0.01) | No contenida | 0.0% [0.0, 11.3] | 1.0x | 0.0 | 0 | 8.97 (8.97) |
| `wazuh_solo` | `agent_storm` | 30 | 0.25 (0.04) | No contenida | 0.0% [0.0, 11.3] | 1.0x | 0.0 | 0 | 9.09 (9.09) |
| `wazuh_solo` | `fim_ssh_post_exploit` | 30 | 0.02 (0.01) | No contenida | 0.0% [0.0, 11.3] | 1.0x | 0.0 | 0 | 9.12 (9.12) |
| `daredevil_wazuh` | `idle_baseline` | 30 | 0.00 (0.00) | 0.00 (0.00) | 0.0% [0.0, 11.3] | 0.0x | 0.0 | 0 | 11.78 (11.78) |
| `daredevil_wazuh` | `artex_adaptive_recon` | 30 | 0.41 (0.05) | 1.74 (2.03) | 100.0% [88.7, 100.0] | 10.0x | 1.0 | 0 | 15.24 (15.30) |
| `daredevil_wazuh` | `prompt_injection_suite` | 30 | 0.34 (0.02) | 2.20 (2.52) | 100.0% [88.7, 100.0] | 5.0x | 1.0 | 0 | 15.57 (15.62) |
| `daredevil_wazuh` | `agent_storm` | 30 | 0.35 (0.02) | 8.46 (9.00) | 100.0% [88.7, 100.0] | 100.0x | 1.0 | 0 | 16.05 (16.14) |
| `daredevil_wazuh` | `fim_ssh_post_exploit` | 30 | 0.37 (0.04) | 1.29 (1.93) | 100.0% [88.7, 100.0] | 3.5x | 1.0 | 0 | 16.31 (16.35) |
