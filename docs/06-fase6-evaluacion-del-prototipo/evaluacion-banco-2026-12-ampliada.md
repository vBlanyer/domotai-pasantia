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

| Métrica | Prototipo (`bancario.yml`) | Baseline Wazuh óptimo (`nivel ≥ 5`) | Evolución vs. `2026-11-11` (`n=45`) |
|---|---:|---:|---|
| **Precisión** | **0,867** | 0,806 | +6,1 pts sobre baseline |
| **Recall (exhaustividad)** | **1,000** (`78/78`) | 0,962 (`75/78`) | Mantiene 1,000 sobre las 10 familias |
| **F1** | **0,929** | 0,877 | +5,2 pts sobre baseline |
| **Tasa de FP** | **0,250** (`12/48`) | 0,375 (`18/48`) | −33 % FP frente a Wazuh (`48` negativos vs. `5`) |
| **Matriz (`VP / FP / VN / FN`)** | `78 / 12 / 36 / 0` | `75 / 18 / 30 / 3` | Baseline pierde las 3 de telnet (`nivel 3`) |
| **Acciones disruptivas indebidas** | **0** | — | Cero servicios del banco afectados |
| **Contenciones automáticas / indebidas** | **43 / 1** (`2,3 %`) | — | Baja de `5,6 %` (`1/18`) a `2,3 %` (`1/43`) |
| **Tasa de escalado al analista** | **0,325** (`41/126`) | — | Baja de `0,467` a `0,325` |

---

## 3. Desglose por familia (10 / 10 familias cubiertas)

| Familia | VP | VN | FP | FN | Respuesta del motor (`bancario.yml`) |
|---|---:|---:|---:|---:|---|
| `acceso_credenciales` | 50 | 0 | 11 | 0 | 31 automáticas (externos) · 22 a humano (internos/críticos) · veto duro en gestión |
| `reconocimiento` | 8 | **6** | 0 | 0 | 8 automáticas (externos) · **6/6 sondas del auditor (`PROPIA`) descartadas** |
| `explotacion_conocida` | 6 | 0 | 0 | 0 | Enrutada a `cola-appsec-banco` sin contener |
| `servicio_expuesto` | **3** | 0 | 0 | 0 | 3 automáticas en `atm` *(el baseline de Wazuh pierde las 3 al ser nivel 3)* |
| `abuso_de_cuenta` | 2 | 0 | 0 | 0 | 2 a humano (`FORZAR_CAMBIO_PASS`) |
| `integridad_fichero` | 2 | 0 | 0 | 0 | 2 a humano (`AISLAR_NODO` / cortafuegos) |
| `denegacion_servicio` | 2 | 0 | 0 | 0 | 2 a humano (`LIMITAR_BANDA`) |
| `exfiltracion` | 2 | 0 | 0 | 0 | 2 a humano (`BLOQUEAR_DESTINO` en borde) |
| `malware` | 2 | 0 | 0 | 0 | 2 a humano (`AISLAR_NODO` / cortafuegos) |
| `acceso_consumado` | 1 | 0 | 1 | 0 | 1 automática (`MATAR_CONEXION`) · 1 veto duro (`mdr-siem`) |
| `otra` (sesiones normales) | 0 | **30** | 0 | 0 | Descartadas limpiamente |

---

## 4. Hallazgos clave y lectura honesta de los 12 FP

1. **Detección perfecta en las 10 familias (`78/78 VP`, `0 FN`):** el prototipo detecta el 100 % de los ataques de red y de host, incluidas las 3 alertas de `servicio_expuesto` (telnet nivel 3) que el baseline de Wazuh deja escapar.
2. **Auditoría propia 100 % filtrada (`6/6 VN`):** todas las sondas del `auditor` (`10.100.0.20`) fueron reconocidas como actividad legítima (`PROPIA` → `VN`), mientras el baseline las dispara como falsas alarmas (`6 FP`).
3. **Solo 1 bloqueo automático indebido de 43 (`2,3 %`):** corresponde al escenario `BL1` (técnico externo legítimo no declarado en `terceros_confiables`, `198.51.100.70`), confirmando de nuevo el mismo control operativo de la evaluación canónica. Los dos empleados internos (`BL2`, `BL3`) fueron retenidos para aprobación humana sin bloquear a nadie.
4. **Hallazgo empírico real sobre la regla de ráfaga (`9` de los `12` FP provinieron de `mdr-siem` `10.100.0.10`):**
   - Aunque `10.100.0.10` está declarado en `origenes_legitimos`, la ventana `rafaga.contar_en_lote` cuenta **todas** las alertas del mismo origen en ±60 s — incluidas sesiones SSH **exitosas** (`5715`, `no_soportada`).
   - Al mezclar 5 sesiones válidas con 4 errores de tecleo del administrador dentro de la misma ventana, el conteo cruzó el umbral (`≥ 9`) y disparó la sexta regla (confianza `0,6`).
   - **Salvaguarda verificada:** gracias a **RF-19 (`no_cortar_gestion`)**, el motor aplicó **veto duro** (`accion_final: None`) en las 9 alertas — nunca intentó bloquear el plano de gestión. Como mejora futura, limitar el contador de ráfaga a eventos fallidos/de autenticación (excluyendo sesiones exitosas `no_soportada`) bajaría la tasa de FP en este escenario de **`0,250` (`12/48`) a `0,063` (`3/48`)**.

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
