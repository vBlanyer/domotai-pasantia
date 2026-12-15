"""Respuesta lateral (D8): un activo interno ataca a otro activo interno. En vez de proponer
«bloquear la IP del atacante en la víctima» (que deja al equipo propio, ya sospechoso, vivo en la red),
el motor propone AISLAR_NODO sobre el ORIGEN, evaluado como si el origen fuera el activo. La decisión
sigue a nombre de la víctima y lleva el bloque `lateral`. Puro y determinista; el diseño está en
docs/05-fase5-implementacion-del-prototipo/diseno-respuesta-lateral.md (§5.1-§5.3).

Nunca más permisivo que hoy: solo sustituye una acción sobre el origen que YA espera a un humano;
un veto duro no se levanta, una acción automática no se toca, y si el aislamiento del origen se veta
la decisión queda como estaba (`aislable: false`)."""
from mdr.motor import actores, perfil as perfilm
from mdr.motor.analisis import _sanear

ACCIONES_SUSTITUIBLES = {"BLOQUEAR_IP", "MATAR_CONEXION"}   # = orden._ACCIONES_SOBRE_ORIGEN


def _interno(ip, perfil):
    actor = actores.quien_es(ip, perfil)
    if actor and actor.get("tipo") == "activo_interno" and actor.get("nombre"):
        return actor["nombre"]
    return None


def detectar(alerta, clase, perfil):
    """{origen, origen_ip, atacado} si es un ataque de un activo interno a otro (§5.1), o None."""
    if (perfil or {}).get("respuesta_lateral") is False:
        return None
    if not isinstance(clase, str) or not clase.startswith("vp_"):
        return None
    origen_ip, atacado = alerta.get("origen_ip"), alerta.get("activo")
    if not origen_ip or not atacado:
        return None
    origen = _interno(origen_ip, perfil)
    if not origen or origen == atacado:
        return None
    ip_victima = actores.ip_de(perfil, atacado)
    if not ip_victima or _interno(ip_victima, perfil) != atacado:
        return None
    return {"origen": origen, "origen_ip": origen_ip, "atacado": atacado}


def extras_del_filtro(filtro):
    """Lo que el filtro original deja en la decisión además de la acción, con los nombres y las condiciones
    de `traza.construir`: su resultado y su impacto determinado (RF-17: a quién afecta el bloqueo, no el
    aislamiento) y, si los hay, TTL, parámetros y regla del equipo. La sustitución lo saca de la decisión,
    y la alternativa («solo bloquear su IP») tiene que ejecutarse y quedar escrita como la acción original."""
    f = filtro or {}
    return {"resultado_filtro": f.get("resultado"), "impacto_determinado": f.get("impacto"),
            **({"params_override": f["params_override"]} if f.get("params_override") else {}),
            **({"ttl_min": f["ttl_min"]} if f.get("ttl_min") is not None else {}),
            **({"regla_equipo": f["regla_equipo"]} if f.get("regla_equipo") else {})}


def aplicar(alerta, clase, confianza, accion, params, filtro, perfil, catalogo, hallazgos):
    """(accion, params, filtro, lateral). Sin sustitución devuelve lo recibido; `lateral` es None salvo
    que la regla sustituiría y el filtro de AISLAR_NODO del origen lo veta (entonces `aislable: false`)."""
    lat = detectar(alerta, clase, perfil)
    final = filtro.get("accion_final")
    if lat is None or final not in ACCIONES_SUSTITUIBLES or not filtro.get("requiere_humano"):
        return accion, params, filtro, None
    origen = lat["origen"]
    f_aislar = perfilm.filtrar(perfil, "AISLAR_NODO", {}, catalogo, origen, None, confianza, hallazgos=hallazgos)
    ejecutor = perfilm.ejecutor_aislamiento(perfil, origen)[0]
    base = {**lat, "accion_original": final,
            "params_original": dict(params or {}), "nodo_original": lat["atacado"], "ejecutor": ejecutor,
            "extras_original": extras_del_filtro(filtro)}
    if f_aislar.get("accion_final") != "AISLAR_NODO":
        motivo = ((f_aislar.get("impacto") or {}).get("motivo")
                  or "el filtro del perfil no permite aislar al equipo de origen")
        return accion, params, filtro, {**base, "aislable": False, "motivo_no_aislable": motivo}
    return "AISLAR_NODO", {}, f_aislar, {**base, "aislable": True, "motivo_no_aislable": None}


def frases(lat):
    """La frase fija que la justificación añade por la respuesta lateral (§5.7), como las de correlación:
    así el contexto está aunque el texto del justificador (plantilla o LLM) no lo diga. [] sin `lateral`."""
    if not isinstance(lat, dict) or not lat.get("origen"):
        return []
    origen = _sanear(lat.get("origen"))
    if lat.get("aislable") is True:
        return [f"El origen es el equipo interno {origen}: se propone aislarlo de la red "
                "(la decisión espera aprobación humana)."]
    original = _sanear(lat.get("accion_original"))
    return [f"El origen es el equipo interno {origen}, pero no se puede aislar"
            + (f": se propone {original}." if original else ".")]
