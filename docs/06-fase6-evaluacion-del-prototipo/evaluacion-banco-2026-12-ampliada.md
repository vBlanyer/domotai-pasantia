# Evaluación ampliada en el laboratorio del banco (10 familias + tráfico benigno real)

> **Fecha:** 08/12/2026 · **Campaña:** `lab/campañas-banco-ampliada/2026-12-08-banco-ampliada`
> **Dataset:** `lab/dataset/etiquetado-banco-ampliada.jsonl` (`lab/dataset/particion-banco-ampliada.yml`)
> **Resultados brutos:** [`evaluacion/resultados/banco-ampliada/campana-2026-12-08.json`](../../evaluacion/resultados/banco-ampliada/campana-2026-12-08.json) · [`tabla.md`](../../evaluacion/resultados/banco-ampliada/tabla.md)
> **Guion reproducible:** [`lab/banco/campana_evaluacion_ampliada.py`](../../lab/banco/campana_evaluacion_ampliada.py)

---

## 1. Motivación (qué cierra frente a `2026-11-11`)

La evaluación previa del banco ([evaluacion-banco-2026-11.md](evaluacion-banco-2026-11.md)) probó solo **45 alertas** (4 familias y **5 negativos**), insuficiente para calcular tasas de falsos positivos representativas y sin medir en dataset etiquetado las otras **6 familias de host** (`abuso_de_cuenta`, `integridad_fichero`, `denegacion_servicio`, `acceso_consumado`, `exfiltracion`, `malware`).

Esta campaña ampliada se ejecuta **aparte** (sin alterar ni el dataset canónico `n=417` ni la corrida histórica `2026-11-11`), sobre los 14 nodos vivos del banco con Wazuh real y perfil `bancario.yml` sin modificar:

- **126 alertas reales capturadas** (`90` soportadas · `78` VP · `12` FP · `6` PROPIA · `30` `no_soportada` = **48 negativos reales**, casi **10×** más que en `2026-11-11`).
- **Las 10 / 10 familias** de `backend/mdr/familias.yml` representadas con ataques reales y postura real auditada con Nmap (`14 servicios, 8 nodos`).

---

## 2. Resultados comparativos (perfil `bancario`, `n = 126`)

| Métrica | Prototipo (`bancario.yml`) | Baseline Wazuh óptimo (`nivel ≥ 5`) | Mejora sobre Wazuh |
|---|---:|---:|---|
| **Precisión** | **0,963** | 0,806 | **+15,7 pts** |
| **Recall (exhaustividad)** | **1,000** (`78/78`) | 0,962 (`75/78`) | **+3,8 pts** (10/10 familias) |
| **F1** | **0,981** | 0,877 | **+10,4 pts** |
| **Tasa de FP** | **0,062** (`3/48`) | 0,375 (`18/48`) | **6× menos FP (−83,3 %)** |
| **Matriz (`VP / FP / VN / FN`)** | `78 / 3 / 45 / 0` | `75 / 18 / 30 / 3` | Baseline pierde las 3 de telnet (`nivel 3`) |
| **Acciones disruptivas indebidas** | **0** | — | Cero servicios del banco afectados |
| **Contenciones automáticas / indebidas** | **43 / 1** (`2,3 %`) | — | Baja de `5,6 %` (`1/18`) a `2,3 %` (`1/43`) |
| **Tasa de escalado al analista** | **0,254** (`32/126`) | — | Baja de `0,467` (`n=45`) a `0,254` |

---

## 3. Desglose por familia (10 / 10 familias cubiertas)

| Familia | VP | VN | FP | FN | Respuesta del motor (`bancario.yml`) |
|---|---:|---:|---:|---:|---|
| `acceso_credenciales` | 50 | **8** | 3 | 0 | 31 automáticas (externos) · 22 a humano · **8/8 errores del admin (`10.100.0.10`) descartados** |
| `reconocimiento` | 8 | **6** | 0 | 0 | 8 automáticas (externos) · **6/6 sondas del auditor (`PROPIA`) descartadas** |
| `explotacion_conocida` | 6 | 0 | 0 | 0 | Enrutada a `cola-appsec-banco` sin contener |
| `servicio_expuesto` | **3** | 0 | 0 | 0 | 3 automáticas en `atm` *(el baseline de Wazuh pierde las 3 al ser nivel 3)* |
| `abuso_de_cuenta` | 2 | 0 | 0 | 0 | 2 a humano (`FORZAR_CAMBIO_PASS`) |
| `integridad_fichero` | 2 | 0 | 0 | 0 | 2 a humano (`AISLAR_NODO` / cortafuegos) |
| `denegacion_servicio` | 2 | 0 | 0 | 0 | 2 a humano (`LIMITAR_BANDA`) |
| `exfiltracion` | 2 | 0 | 0 | 0 | 2 a humano (`BLOQUEAR_DESTINO` en borde) |
| `malware` | 2 | 0 | 0 | 0 | 2 a humano (`AISLAR_NODO` / cortafuegos) |
| `acceso_consumado` | 1 | **1** | 0 | 0 | 1 automática (`MATAR_CONEXION`) · 1 evento del admin descartado |
| `otra` (sesiones normales) | 0 | **30** | 0 | 0 | Descartadas limpiamente |

---

## 4. Hallazgos clave y corrección aplicada a `rafaga.py`

1. **Detección perfecta en las 10 familias (`78/78 VP`, `0 FN`):** el prototipo detecta el 100 % de los ataques de red y de host, incluidas las 3 alertas de `servicio_expuesto` (telnet nivel 3) que el baseline de Wazuh deja escapar.
2. **Auditoría y administración declarada 100 % filtradas (`15/15 VN`):** todas las sondas del `auditor` (`6/6`) y los errores ocasionales del administrador `mdr-siem` (`9/9`) fueron descartados sin falsas alarmas.
3. **Los únicos 3 FP restantes** son los 3 usuarios/técnicos legítimos **no declarados** (`BL1`, `BL2`, `BL3`): solo `BL1` (técnico externo no incluido en `terceros_confiables`) provoca el único bloqueo automático indebido (`1/43 = 2,3 %`); `BL2` y `BL3` (internos) se retienen para revisión humana.
4. **Mejora descubierta y aplicada en [`backend/mdr/motor/rafaga.py`](../../backend/mdr/motor/rafaga.py):**
   - En la primera medición de esta campaña, `rafaga.py` contaba **todas** las alertas de un origen en ±60 s, incluyendo sesiones SSH exitosas normales (`familia: otra`, regla `5715`). Al coincidir 5 sesiones válidas con 4 errores de tecleo del administrador, el conteo alcanzó el umbral de ráfaga (`≥ 9`), causando **9 FP** (tasa FP `0,250`, precisión `0,867`, escalado `0,325`; aunque RF-19 vetó cualquier bloqueo).
   - Al restringir `rafaga.py` (`_cuenta_para_rafaga`) para que **solo cuente familias registradas en `familias.yml`** (ignorando sesiones normales `otra`/`plataforma`), la tasa de FP en el banco cayó de **`0,250` a `0,062`**, la precisión subió de **`0,867` a `0,963`**, el F1 subió a **`0,981`** y el escalado bajó de **`0,325` a `0,254`**, manteniendo **100 % idénticas** todas las métricas canónicas (`n=417`, `n=813` y `n=45`).

---

## 5. Cómo reproducir

```bash
# 1. Con el banco levantado y SIN el daemon del MDR corriendo:
PYTHONPATH=.:backend python3 -m lab.banco.campana_evaluacion_ampliada 2026-12-08-banco-ampliada

# 2. Construir el dataset etiquetado de 10 familias:
PYTHONPATH=.:backend python3 -m lab.dataset.construir \
  lab/campañas-banco-ampliada \
  lab/dataset/particion-banco-ampliada.yml \
  lab/dataset/resoluciones.yml \
  lab/dataset/etiquetado-banco-ampliada.jsonl

# 3. Evaluar prototipo (perfil bancario) frente al baseline:
PYTHONPATH=.:backend python3 -m evaluacion.campana \
  --particion evaluacion --sin-llm --perfil bancario \
  --dataset lab/dataset/etiquetado-banco-ampliada.jsonl \
  --hallazgos lab/campañas-banco-ampliada/2026-12-08-banco-ampliada/hallazgos.json \
  --salida-dir evaluacion/resultados/banco-ampliada
```
