"""Expiración automática (TTL) de contenciones temporales.

No guarda estado propio en memoria: lee las contenciones activas directamente desde la traza
encadenada (`contenciones.activas`), de modo que los vencimientos sobreviven a reinicios del daemon.
Cada liberación automática se ejecuta vía `revertir.revertir_una` y queda encadenada en la misma
traza SHA-256 con el operador `mdr-ttl` y el motivo `expiración automática (TTL)`.
"""
import datetime
import threading

from prototipo.accion import contenciones, revertir
from prototipo.servicio import traza


def _parse_iso(ts):
    if not ts or not isinstance(ts, str):
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def vencidas(registros, catalogo, ahora=None):
    """Contenciones activas cuyo `expira_en` ya venció respecto a `ahora` (UTC)."""
    ref = ahora or datetime.datetime.now(datetime.timezone.utc)
    if isinstance(ref, str):
        ref = _parse_iso(ref) or datetime.datetime.now(datetime.timezone.utc)
    out = []
    for c in contenciones.activas(registros, catalogo):
        exp = _parse_iso(c.get("expira_en"))
        if exp is not None and exp <= ref:
            out.append(c)
    return out


def liberar_vencidas(ruta_traza, catalogo, ejecutor, ahora=None, estado=None):
    """Revierte todas las contenciones activas cuyo TTL haya expirado. Devuelve resumen."""
    if not ruta_traza:
        return {"revertidas": 0, "fallidas": 0, "detalle": []}
    regs = traza.leer_registros(ruta_traza)
    caducadas = vencidas(regs, catalogo, ahora=ahora)
    if not caducadas:
        return {"revertidas": 0, "fallidas": 0, "detalle": []}
    revertidas = fallidas = 0
    detalle = []
    for c in caducadas:
        res = revertir.revertir_una(
            ruta_traza, c["indice"], catalogo, ejecutor,
            motivo=f"expiración automática (TTL {c.get('ttl_min') or '?'} min)",
            operador="mdr-ttl",
        )
        ok = bool(res.get("revertida"))
        if ok:
            revertidas += 1
            if estado is not None:
                estado.olvidar([c.get("id_decision")])
                estado.anotar_linea(
                    f"⏱ TTL expirado: liberada {c.get('accion_id')} en {c.get('nodo')} ({c.get('objetivo')})"
                )
        else:
            fallidas += 1
        detalle.append({"indice": c["indice"], "id_decision": c.get("id_decision"),
                        "nodo": c.get("nodo"), "objetivo": c.get("objetivo"), "exito": ok})
    return {"revertidas": revertidas, "fallidas": fallidas, "detalle": detalle}


def iniciar_monitor(ruta_traza, catalogo, ejecutor, estado=None, intervalo_s=30, parar=None):
    """Lanza un hilo daemon ligero que libera contenciones temporales al vencer su TTL."""
    stop = parar or threading.Event()

    def _bucle():
        while not stop.wait(intervalo_s):
            try:
                liberar_vencidas(ruta_traza, catalogo, ejecutor, estado=estado)
            except Exception:
                pass

    t = threading.Thread(target=_bucle, name="mdr-ttl", daemon=True)
    t.start()
    return t, stop
