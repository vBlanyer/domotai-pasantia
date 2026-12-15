"""Postura del activo según el auditor: el contexto que enriquece la alerta antes de clasificar (RF-02).

Pieza de producto (usada por `analisis.enriquecer` y por el etiquetado del dataset). Nunca infiere lo
ausente: un servicio desconocido o un nodo no escaneado dan `None` (caso gris) — RNF-07.
"""

# El SIEM nombra el servicio por el programa que escribió el log (apache, nginx…) y el auditor (nmap)
# por el protocolo del puerto (http, https). Sin esta traducción, un ataque web real contra un activo
# con 80/443 abiertos salía «no expuesto» (caso EXPLOIT del banco). Solo se usa para comparar con el
# auditor: el nombre de la alerta no cambia, porque las órdenes (`service {servicio} stop`) lo usan.
_WEB = frozenset({"http", "https"})
# Ídem para FTP (11/11/2026, fijado antes de medir la ampliación R1): vsftpd escribe como «vsftpd» y el
# auditor lista el puerto 21 como «ftp»; sin esto, un ataque real a un FTP expuesto salía «no expuesto».
_FTP = frozenset({"ftp"})
_PROTOCOLOS = {"apache": _WEB, "apache2": _WEB, "httpd": _WEB, "nginx": _WEB, "http": _WEB, "https": _WEB,
               "vsftpd": _FTP, "proftpd": _FTP, "pure-ftpd": _FTP}


def _protocolos(servicio):
    """Los nombres con que el auditor puede listar el servicio de la alerta."""
    return _PROTOCOLOS.get(servicio, frozenset({servicio}))


def postura_de(hallazgos, activo, servicio, puerto=None):
    """`puerto`: el puerto atacado, si la alerta lo trae. Un puerto abierto en el escaneo expone el
    servicio aunque los nombres no casen: el SIEM nombra por el programa que escribió el log
    (`ossec-swift`) y Nmap por el protocolo que adivina (`nimhub`). Sin puerto, se compara por nombre."""
    # I1: la alerta no identifica el servicio atacado (ni por nombre ni por puerto) -> caso gris, no FP.
    # Adivinar aquí (asumir "no coincide con nada abierto" = no expuesto)
    # corrompería el ground truth en silencio.
    if (not servicio or servicio == "desconocido") and puerto is None:
        return None
    nodos = hallazgos.get("nodos", {})
    # I2: un nodo ausente de "nodos" es "no escaneado con éxito" (desconocido
    # → gris), NUNCA "sin servicios abiertos" (FP). auditar.sh omite la clave
    # del nodo cuando el escaneo falla, precisamente para caer en esta rama.
    if activo not in nodos:
        return None  # nodo desconocido → caso gris, decide un humano
    sin_nombre = not servicio or servicio == "desconocido"
    if sin_nombre and not any(s.get("puerto") == puerto for s in nodos[activo]):
        return None  # solo hay puerto y el auditor no lo escaneó: no se sabe (RNF-07), decide un humano
    abiertos = [s for s in nodos[activo] if s.get("estado") == "open"]
    servicios = {s.get("servicio") for s in abiertos}
    expuesto = bool(_protocolos(servicio) & servicios)
    p = {"expuesto": expuesto, "servicios_abiertos": sorted(servicios)}
    en_puerto = next((s.get("servicio") for s in abiertos if puerto is not None and s.get("puerto") == puerto), None)
    if en_puerto is not None:
        p["expuesto"] = True
        p["servicio_en_puerto"] = en_puerto   # el nombre del auditor: no se repite en «otros expuestos»
    return p

def otros_servicios_expuestos(postura, servicio):
    """Otros servicios abiertos del activo, distintos del atacado — contexto que enriquece la
    justificación (RF-02). Vacío si no hay postura, no está expuesto, o no se conocen otros."""
    if not postura or not postura.get("expuesto"):
        return []
    propios = _protocolos(servicio) | ({postura["servicio_en_puerto"]} if postura.get("servicio_en_puerto") else set())
    return [s for s in postura.get("servicios_abiertos", []) if s not in propios]

def resumen_otros_expuestos(postura, servicio, tope=4):
    """Los otros servicios expuestos, resumidos para una justificación legible: los primeros `tope`
    y «y N más» si hay más. Cadena vacía si no hay otros (para no meter ruido)."""
    otros = otros_servicios_expuestos(postura, servicio)
    if not otros:
        return ""
    if len(otros) <= tope:
        return ", ".join(otros)
    return ", ".join(otros[:tope]) + f" y {len(otros) - tope} más"
