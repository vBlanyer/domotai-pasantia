"""Construye la orden de acción (mensaje) que el conector consume. Frontera motor↔conector."""
import datetime
from mdr.motor import perfil as perfilm
from mdr.motor import actores

# Respaldo heredado del laboratorio: mapa activo->IP de la red pequeña, SOLO para quien no tiene perfil
# o tiene uno sin ninguna IP (pruebas antiguas). Un perfil de cliente declara IPs: a un equipo suyo
# sin IP no se le asigna la del laboratorio que se llame igual (ver `_ip`).
IP_DE_NODO = {
    "objetivo-vuln": "192.168.1.30", "puesto": "192.168.1.10",
    "iot": "192.168.1.20", "borde": "192.168.1.1",
}


def _declara_ips(perfil):
    secciones = ((perfil or {}).get("activos") or {}, (perfil or {}).get("topologia") or {})
    return any(isinstance(v, dict) and v.get("ip") for sec in secciones for v in sec.values())


def _ip(perfil, activo):
    """La IP del equipo según el perfil. El mapa del laboratorio solo cubre a quien no tiene perfil o
    tiene uno heredado SIN ninguna IP (las pruebas de la red pequeña); un perfil de cliente declara
    IPs, y a un equipo suyo sin IP no se le inventa una."""
    ip = perfilm.ip_de(perfil, activo) if perfil else None
    if ip or (perfil and _declara_ips(perfil)):
        return ip
    return IP_DE_NODO.get(activo)


_ACCIONES_SOBRE_ORIGEN = {"BLOQUEAR_IP", "MATAR_CONEXION"}
_ACCIONES_SOBRE_CUENTA = {"FORZAR_CAMBIO_PASS"}   # la acción recae sobre el usuario, no la IP ni el servicio
_ACCIONES_SOBRE_NODO = {"AISLAR_NODO"}            # cuarentena: se ejecuta en el cortafuegos de borde, no en el host

def _con_meta(orden, perfil, nodo_ejecutor, decision=None):
    out = dict(orden)
    if perfil and nodo_ejecutor:
        b = ((perfil.get("backends_equipo") or {}).get(nodo_ejecutor)
             or ((perfil.get("papeles_equipo") or {}).get(nodo_ejecutor) or {}).get("backend"))
        if b and b != "linux_iptables":
            out["backend"] = b
        tr_info = (perfil.get("transportes_equipo") or {}).get(nodo_ejecutor) or {}
        tr = tr_info.get("transporte")
        if tr and tr != "ssh_clave":
            out["transporte"] = tr
        if isinstance(tr_info.get("conexion_api"), dict):
            out["conexion_api"] = dict(tr_info["conexion_api"])
    ttl = (decision or {}).get("ttl_min")
    if isinstance(ttl, int) and ttl > 0:
        out["ttl_min"] = ttl
        exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=ttl)
        out["expira_en"] = exp.isoformat(timespec="seconds")
    return out


def construir(decision, alerta, perfil=None):
    accion = decision.get("accion_final")
    if accion is None:
        return None
    activo = decision.get("activo")
    extra = decision.get("params_override") or {}
    if accion in _ACCIONES_SOBRE_NODO:
        # D8: con respuesta lateral se aísla el origen interno, no el activo atacado de la decisión.
        host = (decision.get("lateral") or {}).get("origen") or activo
        objetivo = perfilm.ip_de(perfil, host) if perfil else None
        _ejec, ejec_ip = perfilm.ejecutor_aislamiento(perfil, host) if perfil else (None, None)
        gestion = (perfil or {}).get("ip_gestion")
        if not objetivo or not ejec_ip or not actores.es_ipv4(gestion):
            return None
        return _con_meta({
            "decision_id": decision.get("id_decision"), "accion_id": accion,
            "nodo_objetivo": host,
            "nodo_ip": ejec_ip,
            "params": {"ip_nodo": objetivo, "ip_gestion": gestion},
            "impacto": decision.get("impacto"), "justificacion": decision.get("justificacion"),
        }, perfil, _ejec, decision)
    if accion == "LIMITAR_BANDA":
        interfaz = perfilm.interfaz_de(perfil, activo) if perfil else None
        if not interfaz:
            return None
        rate = str(((perfil or {}).get("continuidad") or {}).get("limite_banda") or "1mbit").lower()
        return _con_meta({
            "decision_id": decision.get("id_decision"), "accion_id": accion,
            "nodo_objetivo": activo,
            "nodo_ip": _ip(perfil, activo),
            "params": {"if": interfaz, "rate": rate},
            "impacto": decision.get("impacto"), "justificacion": decision.get("justificacion"),
        }, perfil, activo, decision)
    if accion in ("BLOQUEAR_DESTINO", "BLOQUEAR_DESTINO_PUERTO"):
        destino = alerta.get("destino_ip")
        _ejec, ejec_ip = perfilm.ejecutor_aislamiento(perfil, activo) if perfil else (None, None)
        if not actores.es_ipv4(destino) or not ejec_ip:
            return None
        params = {"ip": destino}
        if accion == "BLOQUEAR_DESTINO_PUERTO":
            puerto = extra.get("puerto") or alerta.get("puerto_destino")
            proto = extra.get("proto") or alerta.get("protocolo") or "tcp"
            if not puerto:
                return None
            params.update({"puerto": int(puerto), "proto": str(proto)})
        return _con_meta({
            "decision_id": decision.get("id_decision"), "accion_id": accion,
            "nodo_objetivo": activo,
            "nodo_ip": ejec_ip,
            "params": params,
            "impacto": decision.get("impacto"), "justificacion": decision.get("justificacion"),
        }, perfil, _ejec, decision)
    if accion in ("BLOQUEAR_IP_PUERTO", "LIMITAR_TASA_IP"):
        ip = alerta.get("origen_ip")
        puerto = extra.get("puerto") or alerta.get("puerto_destino")
        proto = extra.get("proto") or alerta.get("protocolo") or "tcp"
        if not actores.es_ipv4(ip) or not puerto:
            return None
        params = {"ip": ip, "puerto": int(puerto), "proto": str(proto)}
        if accion == "LIMITAR_TASA_IP":
            params["tasa"] = str(extra.get("tasa") or "20/min")
        return _con_meta({
            "decision_id": decision.get("id_decision"), "accion_id": accion,
            "nodo_objetivo": activo, "nodo_ip": _ip(perfil, activo),
            "params": params,
            "impacto": decision.get("impacto"), "justificacion": decision.get("justificacion"),
        }, perfil, activo, decision)
    if accion in ("BLOQUEAR_PUERTO", "BLOQUEAR_PUERTO_UDP"):
        puerto = extra.get("puerto") or alerta.get("puerto_destino")
        if not puerto:
            return None
        return _con_meta({
            "decision_id": decision.get("id_decision"), "accion_id": accion,
            "nodo_objetivo": activo, "nodo_ip": _ip(perfil, activo),
            "params": {"puerto": int(puerto)},
            "impacto": decision.get("impacto"), "justificacion": decision.get("justificacion"),
        }, perfil, activo, decision)
    if accion in _ACCIONES_SOBRE_ORIGEN:
        params = {"ip": alerta.get("origen_ip")}
    elif accion in _ACCIONES_SOBRE_CUENTA:
        params = {"usuario": alerta.get("usuario")}
    else:
        params = {"servicio": alerta.get("servicio")}
    return _con_meta({
        "decision_id": decision.get("id_decision"),
        "accion_id": accion,
        "nodo_objetivo": activo,
        "nodo_ip": _ip(perfil, activo),
        "params": params,
        "impacto": decision.get("impacto"),
        "justificacion": decision.get("justificacion"),
    }, perfil, activo, decision)
