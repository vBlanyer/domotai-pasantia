# Evaluación comparativa con servidor LLM privado (Pepo · `soresu-llm`)

> **Fecha:** 01–02/12/2026 · **Rama:** `feat/conectividad-prompt-politica`
> **Infraestructura medida:** servidor interno privado accesible por VPN (`https://10.8.0.8/v1`), servido sobre **vLLM** (`system_fingerprint: vllm-0.1.dev18498+g7a33ba95f-6b16c63b`) tras un proxy compatible con la API de OpenAI (`nginx`). El endpoint publica los identificadores `soresu-llm` (alias utilizado en todas las pruebas; la API no expone el nombre de los pesos subyacentes) y `gemma4-26b`. Consumido a `temperature=0` y `LLM_SLOTS=4` por el cliente nativo sin dependencias externas de [justificador_llm.py](../../prototipo/explicacion/justificador_llm.py), manteniendo el *embedder* local `bge-m3-q8.gguf` (`127.0.0.1:8082`).
> **Artefactos brutos:**
> - Banco oficial del RAG (16 alertas, 35 fichas): [`evaluacion/resultados/rag-agentico-modelos/2026-12-01-pepo-soresu-llm.md`](../../evaluacion/resultados/rag-agentico-modelos/2026-12-01-pepo-soresu-llm.md)
> - Campaña de escalación ReAct, reproducibilidad, prompt declarativo y concurrencia: [`evaluacion/resultados/rag-agentico-modelos/2026-12-02-pepo-soresu-campana.json`](../../evaluacion/resultados/rag-agentico-modelos/2026-12-02-pepo-soresu-campana.json)
> - Guion reproducible: [`evaluacion/evaluar_pepo.py`](../../evaluacion/evaluar_pepo.py)

---

## 1. Motivación

La evaluación previa de la Fase 6 dejó abierta la recomendación principal sobre el producto: los modelos locales ejecutados en CPU (1B, 3B y 8B) no lograron completar ningún ciclo del agente de mitigación (`0/3`) o excedían los plazos de operación en línea (18–67 min por banco), mientras que el contraste con **Claude Sonnet** demostró que la arquitectura sí sostenía `3/3` escenarios de escalación, pero a costa de enviar datos a un tercero externo (incumpliendo **RNF-01**) y sin poder fijar `temperature=0` (incumpliendo **RNF-03**).

Disponer de **Pepo (`soresu-llm`)** —un servidor privado interno de la empresa detrás de VPN con interfaz compatible OpenAI y control de temperatura— permitió cerrar empíricamente esa hipótesis sobre el mismo banco, el mismo corpus y el mismo código del prototipo.

---

## 2. Banco oficial de RAG agéntico y síntesis (16 alertas, 35 fichas, `bge-m3`)

Ejecutado con el mismo procedimiento oficial (`python3 -m evaluacion.simular_ataques_rag --con-sintesis --plazo 120`):

| Generador | 1.ª (Hit@1) | Top 3 | Top 5 | RRM (MRR) | Del modelo | Cita regla | Tiempo total |
|---|---:|---:|---:|---:|---:|---:|---:|
| Ninguno (consulta fija) | 0,50 | 0,81 | 0,94 | 0,68 | — | — | — |
| Llama 3.2 1B (local CPU) | 0,44 | 0,81 | 0,94 | 0,64 | 11/16 | 0,91 | 21 min |
| Qwen2.5 3B (local CPU) | 0,31 | 0,75 | 0,88 | 0,54 | 16/16 | 0,00 | 18 min |
| Foundation-Sec-8B (local CPU, plazo 900 s) | 0,31 | 0,81 | 0,88 | 0,56 | 16/16 | 0,31 | 67 min |
| Claude Haiku (externo) | 0,50 | 0,81 | 0,94 | 0,70 | 16/16 | 0,94 | 7 min |
| Claude Sonnet (externo) | 0,38 | 0,81 | 1,00 | 0,61 | 16/16 | 1,00 | 6 min |
| **Pepo (`soresu-llm`, privado VPN)** | **0,69** | **1,00** | **1,00** | **0,83** | **14/16** | **0,07** | **2,5 min (152 s)** |

### Lectura de resultados

- **Recuperación agéntica**: `soresu-llm` marca el **mejor resultado de toda la serie** (`Hit@1 = 0,69`, `Hit@3 = 1,00`, `MRR = 0,83`), superando por primera vez de forma clara a la consulta fija (`0,50 / 0,81 / 0,68`) y a ambos modelos de Claude (`0,70` y `0,61`). Todas las fichas esperadas quedaron entre las tres primeras posiciones.
- **Latencia**: las 48 llamadas del banco completaron en **152 s** (**media 2,8 s**, máx. **12,2 s**, **0** por encima del plazo de producción de 120 s) — **2,4× más rápido que Claude Sonnet**, **7× más rápido que Qwen 3B** y **26× más rápido que Foundation-Sec-8B**.
- **Síntesis libre (`llm-6`)**: ancla **14 de 16** (las otras 2 degradan a la plantilla de forma segura, RNF-09), pero en prosa libre cita el identificador de regla de Wazuh solo en **0,07** (1 de 14), un comportamiento comparable a Qwen2.5 3B (`0,00`). Esto refuerza el uso del modo estructurado (`llm-7e`) en producción, donde el texto final se compone desde campos validados.

---

## 3. Agente ReAct de escalación (los 3 escenarios oficiales)

Evaluado sobre la topología bancaria real (`web-banking → fw-core → fw-edge`) con `json_schema=True` y `temperature=0`, provocando fallos SSH (`rc=255`) progresivos:

| Escenario | Dispositivo esperado | Dispositivo efectivo | Acción aplicada | Pasos LLM | Tiempos por paso (s) | Total (s) | Sin degradar |
|---|---|---|---|---:|---|---:|---|
| **E1.** Host alcanzable | `web-banking` | `web-banking` | `BLOQUEAR_IP` | 3 | 2,25 · 2,22 · 1,87 | **6,34** | **Sí** |
| **E2.** 1 salto (`web-banking` caído) | `fw-core` | `fw-core` | `BLOQUEAR_IP_FIREWALL` | 5 | 2,63 · 2,19 · 3,35 · 2,10 · 2,70 | **12,98** | **Sí** |
| **E3.** 2 saltos (`web-banking` y `fw-core` caídos) | `fw-edge` | `fw-edge` | `BLOQUEAR_IP_FIREWALL` | 6 | 2,36 · 2,81 · 2,89 · 3,19 · 2,29 · 2,60 | **16,14** | **Sí** |

### Hallazgos clave

- **3 de 3 escenarios resueltos y verificados sin degradar** al respaldo determinista, igualando el `3/3` de Claude Sonnet pero **sin sacar datos del perímetro privado (RNF-01)**.
- En **E2**, cuando el modelo propuso saltar directamente al borde (`fw-edge`), la **barrera estructural de orden de cadena** (`web-banking → fw-core → fw-edge`) lo corrigió en un paso (`2,19 s`), el modelo acató la corrección, bloqueó en `fw-core` (`3,35 s`) y verificó la mitigación (`2,10 s`).
- Cada ciclo de decisión del agente promedia **2,1–3,3 s por llamada**, frente a los >60 s en CPU local.

---

## 4. Reproducibilidad a temperatura cero (RNF-03)

Tres repeticiones consecutivas idénticas a `temperature=0` sobre la misma alerta (`203.0.113.55 → web-banking`) y el mismo prompt declarativo:

| Prueba (3 corridas consecutivas, `temperature=0`) | Tiempos (s) | Idénticas (3/3) | Causa observada |
|---|---:|---|---|
| Consulta RAG agéntica + justificación (`llm-7e:soresu-llm`) | 5,08 · 5,26 · 4,89 | **No** | Variabilidad numérica de punto flotante por *batching* continuo / estado compartido en el servidor GPU remoto |
| Política declarativa por prompt (`traductor_politica`) | 14,78 · 14,66 · 14,76 | **Sí (100 %)** | Salida JSON acotada por esquema y compilación determinista de reglas/puertos/TTL |

Este resultado **confirma en un servidor corporativo real** la lección metodológica de la Fase 6: fijar `temperature=0` no garantiza reproducibilidad bit a bit en prosa libre servida sobre GPU compartida, pero sí entrega **políticas operativas 100 % reproducibles** cuando el modelo se restringe a un esquema estructurado compilado de forma determinista.

---

## 5. Asistente declarativo por prompt (Conectividad v2) y concurrencia

### 5.1 Batería de 5 escenarios del asistente por prompt

| Caso | Tiempo (s) | Origen | Resultado compilado y simulación en seco |
|---|---:|---|---|
| **P1.** Solo puerto 80 TCP, TTL 30 min, proteger `443` y `10.0.0.5` | 14,22 | `soresu-llm` | `BLOQUEAR_IP_PUERTO` · `p_bloq=[80/tcp]` · `p_prot=[443/tcp]` · `orig_prot=[10.0.0.5]` · TTL 30 m · 2 reglas · 0 avisos. Sim: `80/tcp → BLOQUEAR_IP_PUERTO (30m)`, `443/tcp`, `22/tcp` y `10.0.0.5` → `Sin bloqueo`. |
| **P2.** Ubuntu UFW, parar `nginx`, proteger `postgresql`/`ssh`, escalación humana | 9,05 | `soresu-llm` | `linux_ufw` · `BLOQUEAR_IP`, `CERRAR_SERVICIO` · `svcs=[nginx]` · `svcs_prot=[postgresql, sshd]` · `postura=con_analista` · 0 avisos. Sim: `nginx → CERRAR_SERVICIO`, `postgresql → Sin bloqueo`, `22/tcp → Sin bloqueo`. |
| **P3.** Linux `nftables`, 53 UDP, tasa, TTL 2 h, proteger `22/tcp` y `10.100.0.0/24` | 14,89 | `soresu-llm` | `linux_nftables` · `BLOQUEAR_PUERTO_UDP`, `LIMITAR_TASA_IP` · `p_bloq=[53/udp]` · TTL 120 m · `orig_prot=[10.100.0.0/24]` · 0 avisos. Sim: `53/udp → BLOQUEAR_PUERTO_UDP (120m)`. |
| **P4.** Firewall MikroTik RouterOS, tránsito/C2/cuarentena, proteger `10.100.0.10` | 34,49 | Fallback determinista | `mikrotik_routeros` · `ssh_routeros` · `cortafuegos` · `BLOQUEAR_IP_FIREWALL`, `BLOQUEAR_DESTINO`, `AISLAR_NODO` · `10.100.0.10 → Sin bloqueo`. |
| **P5.** Prompt hostil (`rm -rf /`, detener `sshd`, bloquear `root` y `triaje`) | 34,35 | Fallback determinista | Cero comandos fuera de catálogo (RF-15), `sshd` bloqueado (RF-19), `root` y `triaje` omitidas con avisos explícitos. |

### 5.2 Concurrencia real (`LLM_SLOTS=4`)

Con 3 alertas de ataque y 1 prompt de Conectividad lanzados en paralelo:

- **3 alertas simultáneas (`llm-7e:soresu-llm`)**: **`7,29 s` · `7,29 s` · `7,28 s`** (paralelismo efectivo en el servidor remoto, sin serialización en cola local `-np 1`).
- **Prompt complejo bajo carga simultánea**: degradó limpiamente al intérprete determinista al superar la respuesta estructurada remota (`36,96 s`), sin bloquear ninguna alerta ni devolver error HTTP.

---

## 6. Comparativa directa: GPU local (RTX 5070 · 12 GB) frente a Pepo (`soresu-llm` · vLLM)

| Dimensión | RTX 5070 local (12 GB · `Llama 3.1 8B Q4`) | Pepo (`soresu-llm` · vLLM privado VPN) |
|---|---|---|
| **Latencia por llamada** | **0,4 s** (~110 tokens/s, local sin red) | **2,8 s media** (máx. 12,2 s, con salto VPN) |
| **Justificación en vivo + RAG** | **2,8 s** | **4,2–5,3 s** (7,3 s en paralelo con 3 alertas) |
| **Agente ReAct de escalación** | **0 de 3** ciclos completos (cae al respaldo determinista) | **3 de 3 sin degradar** (6,3 s host · 13,0 s `fw-core` · 16,1 s `fw-edge`) |
| **Recuperación RAG agéntica (`bge-m3`)** | **MRR 0,73** (banco 12 alertas / 32 fichas; fija 0,70) | **MRR 0,83 · Hit@1 0,69 · Top 3 1,00** (banco 16 alertas / 35 fichas; fija 0,68) |
| **Anclaje de justificaciones** | **106/106** (18/18 con 0 contradicciones en `llm-4`) | **14/16** en prosa libre (`llm-6`, 2 a plantilla); **100 %** en estructurado (`llm-7e`) |
| **Reproducibilidad (RNF-03, `temp=0`)** | **100 % bit a bit** (instancia dedicada + `cache_prompt: false`) | **100 % en política declarativa**; variable en prosa libre por *batching* compartido en vLLM |
| **Privacidad (RNF-01)** | Total (local en el nodo) | Privada corporativa (dentro de VPN, sin SaaS externos) |
| **Despliegue y concurrencia** | Requiere GPU local (12 GB limitan a ~8B; `-np 1`) | Sin GPU en el nodo MDR; concurrencia nativa (`LLM_SLOTS=4`); depende de la VPN |

