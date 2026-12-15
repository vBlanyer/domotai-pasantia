"""Validación humana por terminal (RF-08): muestra la decisión y captura el veredicto.

Veredictos: "aprobar" ejecuta la acción propuesta; "rechazar" retiene sin ejecutar; "reclasificar"
retiene sin ejecutar y captura la **clase corregida** por el analista, que el lazo registra como
feedback (RF-12) — si el triaje se equivocó de clase, no se ejecuta su acción. `pedir` devuelve un
dict `{"veredicto", "clase_nueva"}` (`clase_nueva` solo con "reclasificar"; con la alternativa de la
respuesta lateral, la opción 4, además `"alternativa": True`).

La clase corregida se elige de un **menú cerrado** (las clases de `analisis.CLASES` menos la actual
del incidente), no por texto libre: así no entran typos ni clases inexistentes al feedback (misma
filosofía de catálogo cerrado que RF-15).
"""
from mdr.motor.analisis import CLASES


def texto_terminal(t):
    """Texto que viene de la alerta o de un export del cliente, seguro para la TERMINAL del
    analista: los caracteres de control se sustituyen por «·» visible — una secuencia ANSI metida
    en el log por el atacante podría alterar u ocultar lo que el operador ve (B3). Por CATEGORÍA
    Unicode, no por rango: también los C1 de 8 bits (\\x9b = CSI en terminales que los honran) y
    los de formato (overrides bidi U+202E, que invierten visualmente una IP o una ruta)."""
    import unicodedata
    return "".join(c if c == "\t" or unicodedata.category(c) not in ("Cc", "Cf") else "·"
                   for c in str(t))

def filtro_legible(decision):
    """Qué significa para el analista el `resultado_filtro` (el valor de la traza no cambia). `veta`
    tiene dos lecturas según haya acción final: RETENIDA (se ejecuta si el analista aprueba) o VETADA
    (veto duro: gestión, sin reversión o fuera del catálogo; no se ejecuta aunque se apruebe)."""
    r, final = decision.get("resultado_filtro"), decision.get("accion_final")
    if r == "veta":
        return "retenida — espera tu aprobación" if final else "vetada — no se puede ejecutar"
    if r == "degrada":
        txt = f"degradada — se sustituye por {final}"
        return txt + "; espera tu aprobación" if decision.get("requiere_humano") else txt
    return {"permite": "automática", "sin_accion": "sin acción",
            "revisar": "revisar — alerta no soportada de severidad alta, sin acción automática"}.get(r, str(r))

_RESPUESTA_LEGIBLE = {"contener_origen": "contener el origen (bloquear la IP atacante)",
                      "endurecer_servicio": "endurecer el servicio", "enrutar": "enrutar para revision/parcheo",
                      "observar": "observar/vigilar", "aislar_host": "aislar el host afectado (cuarentena en el borde)",
                      "limitar_banda": "acotar la banda del enlace (contención gradual)",
                      "cortar_sesion": "cortar la conexión viva del atacante",
                      "bloquear_destino": "bloquear el egreso al destino malicioso (en el borde)"}

def _recomendado(decision):
    """Línea asesora (RF-05): la respuesta dirigida que recomienda el triaje. NO es la acción que se
    ejecuta (esa es `accion_final`), es lo que el analista/agente debería valorar."""
    rec = decision.get("recomendacion")
    if not rec:
        return ""
    txt = _RESPUESTA_LEGIBLE.get(rec.get("respuesta"), rec.get("respuesta"))
    lat = decision.get("lateral") or {}
    if (rec.get("respuesta") in ("contener_origen", "cortar_sesion") and lat.get("aislable") is True
            and decision.get("accion_final") == "AISLAR_NODO" and lat.get("origen")):
        # Respuesta lateral (D8): se contiene el origen aislándolo, no bloqueando su IP en la víctima.
        txt = f"aislar el equipo de origen {texto_terminal(lat['origen'])} (cuarentena en su cortafuegos de borde)"
    elif rec.get("respuesta") == "endurecer_servicio" and rec.get("servicio"):
        txt = f"endurecer el servicio {rec['servicio']}"
    if rec.get("ruta"):
        txt += f" → {rec['ruta']}"
    nota = f" — {rec['nota']}" if rec.get("nota") else ""
    return f"Recomendado: {txt}{nota}\n"

def mostrar(decision, alerta):
    est = decision.get("justificacion_estructurada", {}) or {}
    mitre = ", ".join(est.get("tecnica_mitre") or []) or "—"
    # La consecuencia de aprobar: a quién bloquea y qué servicios detiene (impacto determinado, RF-17).
    det = decision.get("impacto_determinado") or {}
    motivo = det.get("motivo")
    if motivo and decision.get("accion_final") is None:
        # Sin acción final no hay nada que aprobar: la consecuencia es la del veto duro, no la de
        # una acción que se fuera a ejecutar. Sin el prefijo se lee como si ya hubiera pasado.
        motivo = f"(vetada) {motivo}"
    consecuencia = f"Consecuencia: {motivo}\n" if motivo else ""
    return (
        "── Validación humana requerida ──\n"
        f"Activo: {alerta.get('activo')}  ·  Origen: {alerta.get('origen_ip')}  ·  Servicio: {alerta.get('servicio')}\n"
        f"Clase: {decision.get('clase')}  ·  Prioridad: {decision.get('prioridad')}  ·  Confianza: {decision.get('confianza')}\n"
        f"Técnica MITRE: {mitre}\n"
        f"Justificación: {decision.get('justificacion')}\n"
        f"{_descarte(decision)}"
        f"Acción sugerida: {est.get('accion_sugerida', decision.get('accion_propuesta'))}  ·  Impacto: {decision.get('impacto')}  ·  Filtro: {filtro_legible(decision)}\n"
        f"{_recomendado(decision)}"
        f"{consecuencia}"
        f"Acción final: {decision.get('accion_final') or 'ninguna (vetada)'}\n"
    )

def _descarte(decision):
    d = decision.get("justificacion_descartada")
    return f"El modelo respondió, pero su texto se descartó: {d.get('motivo')}\n" if d else ""

def _menu(escribir, leer, titulo, etiquetas):
    """Menú numerado cerrado, compartido por el prompt de veredicto y el de clase. Devuelve el índice
    0-based elegido, o None si el analista deja la respuesta en blanco (se echa atrás). Entrada
    inválida (no es un número de la lista) -> repregunta. Números, no texto libre: sin typos ni
    opciones inexistentes (misma filosofía de catálogo cerrado que RF-15)."""
    cuerpo = titulo + "\n" + "\n".join(f"  {i}) {e}" for i, e in enumerate(etiquetas, 1))
    while True:
        escribir(cuerpo)
        resp = leer(f"Elige [1-{len(etiquetas)}]: ").strip()
        if not resp:
            return None
        if resp.isdigit() and 1 <= int(resp) <= len(etiquetas):
            return int(resp) - 1
        escribir("  opción no válida; elige un número de la lista")

_VEREDICTOS = ("aprobar", "rechazar", "reclasificar")
_ETIQUETAS_VEREDICTO = ("aprobar       — ejecuta la acción propuesta",
                        "rechazar      — retiene sin ejecutar",
                        "reclasificar  — corrige la clase")

# Respuesta lateral (D8): la cuarta opción ejecuta la acción original en la víctima en vez de aislar al origen.
_ETIQUETA_ALTERNATIVA = {"BLOQUEAR_IP": "solo bloquear su IP — en {atacado}",
                         "MATAR_CONEXION": "solo cortar su conexión — en {atacado}"}


def etiqueta_alternativa(decision):
    """El texto de la opción 4 si la decisión propone aislar al origen interno (`lateral` aislable con
    su acción original); None en cualquier otro caso: sin aislamiento propuesto no hay alternativa."""
    lat = (decision or {}).get("lateral") or {}
    plantilla = _ETIQUETA_ALTERNATIVA.get(lat.get("accion_original"))
    if not (lat.get("aislable") is True and plantilla and lat.get("atacado")):
        return None
    return plantilla.format(atacado=texto_terminal(lat["atacado"]))


def etiquetas_veredicto(decision):
    """Las opciones del menú de veredicto: las tres de siempre, más la alternativa lateral si la hay."""
    alt = etiqueta_alternativa(decision)
    return _ETIQUETAS_VEREDICTO + ((alt,) if alt else ())


def pedir(decision, alerta, leer=input, escribir=print):
    escribir(mostrar(decision, alerta))
    i = _menu(escribir, leer, "¿Qué hacer con este incidente?", etiquetas_veredicto(decision))
    if i == len(_VEREDICTOS):                     # la opción 4 (solo existe con la alternativa lateral)
        return {"veredicto": "aprobar", "clase_nueva": None, "alternativa": True}
    veredicto = _VEREDICTOS[i] if i is not None else "rechazar"   # en blanco -> rechazar seguro
    if veredicto == "aprobar":
        return {"veredicto": "aprobar", "clase_nueva": None}
    if veredicto == "reclasificar":
        return _elegir_clase(decision, leer, escribir)
    return {"veredicto": "rechazar", "clase_nueva": None}

def _elegir_clase(decision, leer, escribir):
    """Submenú de clases: las de `analisis.CLASES` menos la actual del incidente (reclasificar es
    cambiarla, no repetirla). Índice válido -> reclasificar con esa clase; en blanco -> rechazar
    (se echa atrás, sin corregir)."""
    opciones = [c for c in CLASES if c != decision.get("clase")]
    i = _menu(escribir, leer, "Nueva clase:", opciones)
    if i is None:
        return {"veredicto": "rechazar", "clase_nueva": None}
    return {"veredicto": "reclasificar", "clase_nueva": opciones[i]}
