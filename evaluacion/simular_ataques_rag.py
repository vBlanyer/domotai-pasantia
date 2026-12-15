"""Banco de simulación y evaluación del RAG (calibración con escenarios de ataque del perímetro MITRE).

Separa la LÓGICA de métricas (pura, testeable con fakes) del RUN real (índice + 1B, en `main`). Mide
la recuperación vectorial con Hit Rate@K, Precision@K y MRR sobre alertas sintéticas etiquetadas, y la
síntesis del 1B por su tasa de anclaje. La recuperación se mide contra el `id` de ficha esperado (verdad
estructural), no contra el texto de las fichas (sin circularidad).
"""
import datetime, json, os, sys

RUTA_SIM = os.path.join(os.path.dirname(__file__), "simulaciones", "ataques.jsonl")
DIR_RESULTADOS = os.path.join(os.path.dirname(__file__), "resultados")

def cargar_simulaciones(ruta=RUTA_SIM):
    with open(ruta, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]

# ------------------------------------------------------------- recuperación --

def _reciprocal_rank(ids_recuperados, esperados):
    esp = set(esperados)
    for i, d in enumerate(ids_recuperados, 1):
        if d in esp:
            return 1.0 / i
    return 0.0

def _metricas_alerta(ids_recuperados, esperados, ks):
    esp = set(esperados)
    por_k = {}
    for k in ks:
        topk = ids_recuperados[:k]
        rel = sum(1 for d in topk if d in esp)
        por_k[k] = {"hit": 1.0 if rel > 0 else 0.0, "precision": rel / k}
    return {"rr": _reciprocal_rank(ids_recuperados, esperados), "por_k": por_k}

def evaluar_recuperacion(alertas, recuperar_ids, ks=(1, 3, 5)):
    """Mide la recuperación vectorial. `recuperar_ids(alerta) -> [id,...]` ordenado por relevancia.
    Devuelve por-alerta y agregado (Hit Rate@K, Precision@K, MRR). Puro: `recuperar_ids` inyectable."""
    filas = [{"id_alerta": a.get("id_alerta"), **_metricas_alerta(recuperar_ids(a), a["esperado"], ks)}
             for a in alertas]
    n = len(filas) or 1
    agg = {"mrr": sum(f["rr"] for f in filas) / n, "por_k": {}}
    for k in ks:
        agg["por_k"][k] = {
            "hit_rate": sum(f["por_k"][k]["hit"] for f in filas) / n,
            "precision": sum(f["por_k"][k]["precision"] for f in filas) / n,
        }
    return {"n": len(filas), "filas": filas, "agregado": agg}

# ---------------------------------------------------------------- síntesis --

def evaluar_sintesis(alertas, justificar_texto, anclado_fn):
    """Mide cómo el 1B sintetiza la justificación: `anclado_fn(texto, alerta)` (reusa verificar_anclaje)
    y si aparece `termino_esperado`. `justificar_texto(alerta) -> str` inyectable."""
    filas = []
    for a in alertas:
        r = justificar_texto(a)
        # Puede devolver el texto o el resultado del justificador ({texto, justificador}). Un texto del
        # modelo que no pasa el anclaje se sustituye por la plantilla, anclada por construcción: el
        # anclaje y el término solo miden al modelo si se separan sus textos de los de la plantilla.
        texto = (r.get("texto") if isinstance(r, dict) else r) or ""
        plantilla = isinstance(r, dict) and r.get("justificador") == "plantilla"
        term = a.get("termino_esperado", "")
        filas.append({"id_alerta": a.get("id_alerta"),
                      "anclado": bool(anclado_fn(texto, a)),
                      "menciona_termino": bool(term and term in texto),
                      "plantilla": plantilla})
    n = len(filas) or 1
    del_modelo = [f for f in filas if not f["plantilla"]]
    return {"n": len(filas),
            "tasa_anclaje": sum(f["anclado"] for f in filas) / n,
            "tasa_termino": sum(f["menciona_termino"] for f in filas) / n,
            "plantilla": len(filas) - len(del_modelo), "del_modelo": len(del_modelo),
            "tasa_termino_modelo": (sum(f["menciona_termino"] for f in del_modelo) / len(del_modelo)
                                    if del_modelo else None),
            "filas": filas}

# ---------------------------------------------------------------- informe --

def _fmt(x):
    return "—" if x is None else f"{x:.2f}"

def formatear_informe(rec_fija, rec_agentica, sintesis=None, ks=(1, 3, 5), condiciones=None):
    af, aa = rec_fija["agregado"], rec_agentica["agregado"]
    L = ["# Evaluación del RAG por simulación de ataques", "",
         f"Sobre {rec_fija.get('n', '')} alertas sintéticas etiquetadas (perímetro MITRE). Recuperación medida "
         "contra el `id` de ficha esperado (verdad estructural).", ""]
    # Sin esto, dos corridas con modelos distintos se leen como si fueran comparables.
    if condiciones:
        L += [f"**Condiciones:** {condiciones}", ""]
    L += [
         "## Recuperación: consulta Fija vs Agéntica", "",
         "| Métrica | Fija | Agéntica |", "|---|---|---|"]
    for k in ks:
        L.append(f"| Hit Rate@{k} | {_fmt(af['por_k'][k]['hit_rate'])} | {_fmt(aa['por_k'][k]['hit_rate'])} |")
    for k in ks:
        L.append(f"| Precision@{k} | {_fmt(af['por_k'][k]['precision'])} | {_fmt(aa['por_k'][k]['precision'])} |")
    L.append(f"| MRR | {_fmt(af['mrr'])} | {_fmt(aa['mrr'])} |")
    if sintesis:
        L += ["", "## Síntesis del 1B (justificación con contexto recuperado)",
              f"- Tasa de anclaje: {_fmt(sintesis['tasa_anclaje'])}  ·  Tasa de término: {_fmt(sintesis['tasa_termino'])}"]
        if sintesis.get("plantilla") is not None:
            L.append(f"- Justificaciones que cayeron a la plantilla: {sintesis['plantilla']} de {sintesis['n']} "
                     f"(texto del modelo sin anclar, fallo o plazo superado)")
        if sintesis.get("del_modelo") is not None:
            L.append(f"- Escritas por el modelo (y ancladas): {sintesis['del_modelo']} de {sintesis['n']}  ·  "
                     f"Término en las del modelo: {_fmt(sintesis['tasa_termino_modelo'])}")
    return "\n".join(L) + "\n"

# -------------------------------------------------------------------- run --

def _recuperar_ids_fijo(indice, embedder, k):
    from mdr.explicacion import rag
    # via consultar_conocimiento (generador=None) para aplicar el mismo filtro de conocimiento (palanca 3)
    return lambda a: [p["id"] for p in rag.consultar_conocimiento(a, indice, embedder, generador=None, k=k,
                                                                  clase=a.get("clase"))["pasajes"]]

def _recuperar_ids_agentico(indice, embedder, generador, k):
    from mdr.explicacion import rag
    def _fn(a):
        r = rag.consultar_conocimiento(a, indice, embedder, generador=generador, k=k, clase=a.get("clase"))
        return [p["id"] for p in r["pasajes"]]
    return _fn

def generador_con_plazo(gen, plazo, tiempos, reloj=None):
    """El generador con otro plazo por llamada (solo para el banco: producción espera 120 s) y el tiempo
    de cada llamada anotado en `tiempos`. Sirve para medir un modelo más lento que el plazo de
    producción sin que todas sus justificaciones caigan a la plantilla."""
    import time
    reloj = reloj or time.monotonic
    def _g(prompt, **kw):
        t0 = reloj()
        try:
            return gen(prompt, timeout=plazo, **kw)
        finally:
            tiempos.append(reloj() - t0)
    _g.__name__ = getattr(gen, "__name__", "generador")
    return _g

def resumen_tiempos(tiempos, plazo_produccion=120):
    n = len(tiempos)
    if not n:
        return "- Llamadas al modelo: 0"
    return (f"- Llamadas al modelo: {n} · media {sum(tiempos) / n:.1f} s · máx {max(tiempos):.1f} s · "
            f"por encima de {plazo_produccion} s: {sum(1 for t in tiempos if t > plazo_produccion)}")

def main(argv):
    from mdr.explicacion import rag, justificador_llm as jl
    ks = (1, 3, 5)
    kmax = max(ks)
    con_sintesis = "--con-sintesis" in argv
    salida_dir = argv[argv.index("--salida-dir") + 1] if "--salida-dir" in argv else DIR_RESULTADOS
    alertas = cargar_simulaciones()
    indice = rag.cargar_indice()
    emb, gen = rag.embedder_por_defecto(), jl.generador_por_defecto()
    tiempos = []
    plazo = int(argv[argv.index("--plazo") + 1]) if "--plazo" in argv else None
    if plazo:
        gen = generador_con_plazo(gen, plazo, tiempos)
    print(f"Evaluando recuperación (fija y agéntica) sobre {len(alertas)} alertas... (usa el 1B, lento)")
    rec_fija = evaluar_recuperacion(alertas, _recuperar_ids_fijo(indice, emb, kmax), ks)
    rec_ag = evaluar_recuperacion(alertas, _recuperar_ids_agentico(indice, emb, gen, kmax), ks)
    sintesis = None
    if con_sintesis:
        print("Evaluando síntesis del 1B (justificación con RAG)...")
        rec_fn = rag.recuperar_fn_agentico(indice, emb, generador=gen, k=kmax)
        def _justificar(a):
            ctx = {"postura": {"expuesto": True}, "criticidad": "alta"}
            return jl.justificar_con_rag(a, ctx, a.get("clase", "vp_intento_acceso"), gen, rec_fn)
        sintesis = evaluar_sintesis(alertas, _justificar, jl.verificar_anclaje)
    condiciones = (f"embedder `{os.path.basename(rag.MODELO)}` ({emb.__name__}) · "
                   f"generador `{jl._version_llm()}` ({gen.__name__})")
    informe = formatear_informe(rec_fija, rec_ag, sintesis, ks, condiciones=condiciones)
    if plazo:
        informe += f"\n## Tiempos (plazo del banco: {plazo} s; producción: 120 s)\n{resumen_tiempos(tiempos)}\n"
    os.makedirs(salida_dir, exist_ok=True)
    ruta = os.path.join(salida_dir, f"rag-simulacion-{datetime.date.today().isoformat()}.md")
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(informe)
    print("\n" + informe + f"-> {ruta}")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
