"""Política declarativa y reglas condicionales por equipo (capa motor, sin I/O).

Permite definir por cada equipo:
- fronteras ejecutables: `puertos_bloqueables`, `puertos_protegidos`, `servicios_protegidos`,
  `origenes_protegidos` (allowlist local de IPs/CIDRs intocables);
- `ttl_defecto_min`: expiración automática opcional para contenciones reversibles;
- `reglas_triaje`: lista ordenada de reglas condicionales (`cuando` → `hacer`) para controlar con
  precisión qué puertos/servicios/familias se contienen, con qué acción (`BLOQUEAR_IP_PUERTO`,
  `BLOQUEAR_IP`, `BLOQUEAR_PUERTO`, `LIMITAR_TASA_IP`, `SOLO_OBSERVAR`, `VETAR`, etc.), postura
  (`heredar` | `si_hay_certeza` | `con_analista`) y TTL.

Importa únicamente `actores` y `servicios` dentro de `motor` (cumple `test_arquitectura.py`).
"""
import ipaddress
import re

from prototipo.motor import actores, servicios

_NOMBRE_SEGURO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}\Z")
_TASA_SEGURA = re.compile(r"^[0-9]{1,5}/(second|minute|hour|sec|min)\Z")
_PROTOS = ("tcp", "udp")
_DIRECCIONES = ("entrada", "salida", "transito", "cualquiera")
_ORIGENES = ("externo", "interno", "cualquiera")
_POSTURAS = ("heredar", "si_hay_certeza", "con_analista")
_ACCIONES_ESPECIALES = ("HEREDAR", "SOLO_OBSERVAR", "VETAR")

PUERTO_POR_SERVICIO = {
    "ftp": (21, "tcp"), "vsftpd": (21, "tcp"),
    "ssh": (22, "tcp"), "sshd": (22, "tcp"), "openssh-server": (22, "tcp"),
    "telnet": (23, "tcp"),
    "smtp": (25, "tcp"), "postfix": (25, "tcp"),
    "dns": (53, "udp"), "bind9": (53, "udp"), "named": (53, "udp"),
    "http": (80, "tcp"), "nginx": (80, "tcp"), "apache2": (80, "tcp"), "httpd": (80, "tcp"), "web": (80, "tcp"),
    "imap": (143, "tcp"), "snmp": (161, "udp"),
    "https": (443, "tcp"), "tls": (443, "tcp"),
    "smb": (445, "tcp"), "smbd": (445, "tcp"), "samba": (445, "tcp"),
    "mysql": (3306, "tcp"), "mariadb": (3306, "tcp"),
    "rdp": (3389, "tcp"),
    "postgresql": (5432, "tcp"), "postgres": (5432, "tcp"),
    "redis": (6379, "tcp"), "redis-server": (6379, "tcp"),
    "http-alt": (8080, "tcp"), "tomcat": (8080, "tcp"),
    "mongodb": (27017, "tcp"), "mongod": (27017, "tcp"),
}

_ACCIONES_PUERTO = {
    "BLOQUEAR_PUERTO", "BLOQUEAR_PUERTO_UDP", "BLOQUEAR_IP_PUERTO",
    "BLOQUEAR_DESTINO_PUERTO", "LIMITAR_TASA_IP",
}


def normalizar_puerto_spec(v):
    """Normaliza 80, '80', '80/tcp', '53/udp' -> '80/tcp' o '53/udp'. ValueError si no vale."""
    if isinstance(v, bool):
        raise ValueError(f"puerto inválido: {v!r}")
    if isinstance(v, int):
        p, proto = v, "tcp"
    elif isinstance(v, str):
        s = v.strip().lower()
        if "/" in s:
            ps, proto = s.split("/", 1)
        else:
            ps, proto = s, "tcp"
        if not ps.isdigit() or proto not in _PROTOS:
            raise ValueError(f"puerto/protocolo inválido: {v!r}")
        p = int(ps)
    else:
        raise ValueError(f"puerto inválido: {v!r}")
    if not 1 <= p <= 65535:
        raise ValueError(f"puerto fuera de rango: {p}")
    return f"{p}/{proto}"


def _puerto_num(spec):
    return int(str(spec).split("/", 1)[0])


def _lista_puertos(vals, campo):
    if vals is None:
        return []
    if not isinstance(vals, list) or len(vals) > 30:
        raise ValueError(f"{campo}: se esperaba una lista (máx. 30)")
    out = []
    for v in vals:
        s = normalizar_puerto_spec(v)
        if s not in out:
            out.append(s)
    return out


def _lista_nombres(vals, campo):
    if vals is None:
        return []
    if not isinstance(vals, list) or len(vals) > 30:
        raise ValueError(f"{campo}: se esperaba una lista (máx. 30)")
    out = []
    for v in vals:
        s = str(v).strip()
        if not _NOMBRE_SEGURO.match(s):
            raise ValueError(f"{campo}: valor no válido ({s!r})")
        if s not in out:
            out.append(s)
    return out


def _lista_origenes(vals, campo):
    if vals is None:
        return []
    if not isinstance(vals, list) or len(vals) > 30:
        raise ValueError(f"{campo}: se esperaba una lista (máx. 30)")
    out = []
    for v in vals:
        s = str(v).strip()
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            raise ValueError(f"{campo}: IP o CIDR no válido ({s!r})")
        canon = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        if canon not in out:
            out.append(canon)
    return out


def _ttl_val(v, campo="ttl_min"):
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        raise ValueError(f"{campo}: entero en minutos (1..10080)")
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ValueError(f"{campo}: entero en minutos (1..10080)")
    if n == 0:
        return None
    if not 1 <= n <= 10080:
        raise ValueError(f"{campo}: debe estar entre 1 y 10080 minutos (7 días)")
    return n


def _normalizar_regla(r, catalogo=None):
    if not isinstance(r, dict):
        raise ValueError("reglas_triaje: cada regla debe ser un objeto")
    nombre = re.sub(r"[\x00-\x1f\x7f]", " ", str(r.get("nombre") or "Regla")).strip()[:80] or "Regla"
    cuando = r.get("cuando") if isinstance(r.get("cuando"), dict) else {}
    hacer = r.get("hacer") if isinstance(r.get("hacer"), dict) else {}

    puertos_raw = cuando.get("puertos")
    if puertos_raw is None or puertos_raw == "*" or puertos_raw == []:
        puertos = "*"
    elif isinstance(puertos_raw, list):
        puertos = []
        for x in puertos_raw[:20]:
            p = _puerto_num(normalizar_puerto_spec(x))
            if p not in puertos:
                puertos.append(p)
        puertos = puertos or "*"
    else:
        puertos = [_puerto_num(normalizar_puerto_spec(puertos_raw))]

    proto = str(cuando.get("protocolo") or "cualquiera").strip().lower()
    if proto not in ("tcp", "udp", "cualquiera"):
        raise ValueError(f"protocolo inválido: {proto!r}")
    svcs = _lista_nombres(cuando.get("servicios"), "regla.servicios")
    fams = _lista_nombres(cuando.get("familias"), "regla.familias")
    direccion = str(cuando.get("direccion") or "cualquiera").strip().lower()
    if direccion not in _DIRECCIONES:
        raise ValueError(f"direccion inválida: {direccion!r}")
    origen = str(cuando.get("origen") or "cualquiera").strip().lower()
    if origen not in _ORIGENES:
        raise ValueError(f"origen inválido: {origen!r}")

    accion = str(hacer.get("accion") or "HEREDAR").strip()
    if accion not in _ACCIONES_ESPECIALES and (catalogo is not None and accion not in catalogo):
        raise ValueError(f"regla.accion fuera del catálogo: {accion!r}")
    postura = str(hacer.get("postura") or "heredar").strip()
    if postura not in _POSTURAS:
        raise ValueError(f"regla.postura inválida: {postura!r}")
    ttl_min = _ttl_val(hacer.get("ttl_min"), "regla.ttl_min")
    tasa = hacer.get("tasa")
    if tasa is not None and str(tasa).strip():
        tasa = str(tasa).strip()
        if not _TASA_SEGURA.match(tasa):
            raise ValueError(f"regla.tasa inválida ({tasa!r}; ej. 20/min)")
    else:
        tasa = None

    return {
        "nombre": nombre,
        "cuando": {
            "puertos": puertos, "protocolo": proto, "servicios": svcs,
            "familias": fams, "direccion": direccion, "origen": origen,
        },
        "hacer": {
            "accion": accion, "postura": postura,
            **({"ttl_min": ttl_min} if ttl_min is not None else {}),
            **({"tasa": tasa} if tasa is not None else {}),
        },
    }


def normalizar_politica_equipo(datos, catalogo=None):
    """Valida y normaliza el bloque de política declarativa de un equipo."""
    d = datos if isinstance(datos, dict) else {}
    puertos_bloq = _lista_puertos(d.get("puertos_bloqueables"), "puertos_bloqueables")
    puertos_prot = _lista_puertos(d.get("puertos_protegidos"), "puertos_protegidos")
    solape = sorted(set(puertos_bloq) & set(puertos_prot))
    if solape:
        raise ValueError(f"conflicto de puertos: {', '.join(solape)} figura a la vez en puertos bloqueables y protegidos")
    svcs_prot = _lista_nombres(d.get("servicios_protegidos"), "servicios_protegidos")
    orig_prot = _lista_origenes(d.get("origenes_protegidos"), "origenes_protegidos")
    ttl_def = _ttl_val(d.get("ttl_defecto_min"), "ttl_defecto_min")
    reglas_raw = d.get("reglas_triaje") or []
    if not isinstance(reglas_raw, list) or len(reglas_raw) > 20:
        raise ValueError("reglas_triaje: se esperaba una lista (máx. 20)")
    reglas = [_normalizar_regla(r, catalogo=catalogo) for r in reglas_raw]
    return {
        "puertos_bloqueables": puertos_bloq,
        "puertos_protegidos": puertos_prot,
        "servicios_protegidos": svcs_prot,
        "origenes_protegidos": orig_prot,
        "ttl_defecto_min": ttl_def,
        "reglas_triaje": reglas,
    }


def tiene_politica(pol):
    if not isinstance(pol, dict):
        return False
    return any(bool(pol.get(k)) for k in (
        "puertos_bloqueables", "puertos_protegidos", "servicios_protegidos",
        "origenes_protegidos", "ttl_defecto_min", "reglas_triaje",
    ))


def _ip_en_lista(ip, lista_cidr):
    if not ip or not lista_cidr:
        return False
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    for entry in lista_cidr:
        try:
            if addr in ipaddress.ip_network(str(entry), strict=False):
                return True
        except ValueError:
            continue
    return False


def resolver_puerto_proto(params=None, puerto_destino=None, protocolo=None, servicio=None, perfil=None, activo=None):
    """Determina (puerto:int|None, proto:'tcp'|'udp') combinando params, alerta, perfil y mapa estándar."""
    p = (params or {}).get("puerto")
    if p is None:
        p = puerto_destino
    try:
        p = int(p) if p is not None and not isinstance(p, bool) else None
    except (TypeError, ValueError):
        p = None
    proto = str((params or {}).get("proto") or protocolo or "").strip().lower()
    if proto not in _PROTOS:
        proto = None

    svc = str((params or {}).get("servicio") or servicio or "").strip().lower()
    if p is None and svc and perfil and activo:
        for e in servicios.de_activo(perfil, activo):
            if (e.get("servicio") or "").lower() == svc and e.get("puerto"):
                p = e["puerto"]
                break
    if p is None and svc in PUERTO_POR_SERVICIO:
        p, proto_def = PUERTO_POR_SERVICIO[svc]
        proto = proto or proto_def
    elif proto is None and svc in PUERTO_POR_SERVICIO:
        proto = PUERTO_POR_SERVICIO[svc][1]
    return p, (proto or "tcp")


def _direccion_de(accion_id):
    if accion_id in ("BLOQUEAR_DESTINO", "BLOQUEAR_DESTINO_PUERTO"):
        return "salida"
    if accion_id in ("BLOQUEAR_IP_FIREWALL", "AISLAR_NODO"):
        return "transito"
    return "entrada"


def _coincide_puerto(spec_lista, puerto, proto):
    if puerto is None or not spec_lista:
        return False
    objetivo = f"{puerto}/{proto}"
    return objetivo in spec_lista or any(s == objetivo for s in spec_lista)


def _casa_regla(regla, puerto, proto, servicio, familia, direccion, tipo_origen):
    c = regla.get("cuando") or {}
    puertos = c.get("puertos", "*")
    if puertos != "*":
        if puerto is None or puerto not in puertos:
            return False
    if c.get("protocolo", "cualquiera") != "cualquiera" and proto != c["protocolo"]:
        return False
    svcs = c.get("servicios") or []
    if svcs and (not servicio or str(servicio).lower() not in {s.lower() for s in svcs}):
        return False
    fams = c.get("familias") or []
    if fams and (not familia or familia not in fams):
        return False
    if c.get("direccion", "cualquiera") != "cualquiera" and direccion != c["direccion"]:
        return False
    if c.get("origen", "cualquiera") != "cualquiera":
        es_ext = tipo_origen == "desconocido"
        if c["origen"] == "externo" and not es_ext:
            return False
        if c["origen"] == "interno" and es_ext:
            return False
    return True


def evaluar(perfil, activo, accion_id, params, catalogo, servicio=None, familia=None,
            puerto_destino=None, protocolo=None, nodo_ejecucion=None):
    """Evalúa la política declarativa del equipo ejecutor (si tiene).

    Devuelve None si el equipo no tiene política declarativa; si la tiene, devuelve:
      - {"veto": True, "motivo": ..., "regla": ...}
      - o {"veto": False, "accion": accion_final, "params_extra": {...}, "postura": ..., "ttl_min": ..., "regla": ...}
    """
    politicas = (perfil or {}).get("politicas_equipo") or {}
    nodo = nodo_ejecucion or activo
    pol = politicas.get(nodo)
    if not tiene_politica(pol):
        return None

    params = params or {}
    puerto, proto = resolver_puerto_proto(params, puerto_destino, protocolo, servicio, perfil, activo)
    ip = params.get("ip")
    svc_obj = params.get("servicio") or servicio

    # 1. Lista blanca local de IPs/CIDRs protegidos en este equipo
    if ip and _ip_en_lista(ip, pol.get("origenes_protegidos") or []):
        return {"veto": True, "regla": "origenes_protegidos",
                "motivo": f"origen {ip} protegido en la lista blanca de {nodo}: nunca se bloquea en este equipo"}

    # 2. Servicios protegidos en este equipo (veto duro sobre CERRAR_SERVICIO)
    svcs_prot = {s.lower() for s in (pol.get("servicios_protegidos") or [])}
    if accion_id == "CERRAR_SERVICIO" and svc_obj and str(svc_obj).lower() in svcs_prot:
        return {"veto": True, "regla": "servicios_protegidos",
                "motivo": f"servicio «{svc_obj}» protegido en {nodo}: prohibido detenerlo"}

    # 3. Reglas condicionales ordenadas (primera coincidencia gana)
    actor = actores.quien_es(ip, perfil) if ip else None
    tipo_origen = (actor or {}).get("tipo") or "desconocido"
    direccion = _direccion_de(accion_id)
    accion_nueva = accion_id
    postura = "heredar"
    ttl_min = pol.get("ttl_defecto_min")
    tasa = None
    regla_aplicada = None

    for r in pol.get("reglas_triaje") or []:
        if _casa_regla(r, puerto, proto, svc_obj, familia, direccion, tipo_origen):
            hacer = r.get("hacer") or {}
            regla_aplicada = r.get("nombre")
            acc_r = hacer.get("accion") or "HEREDAR"
            if acc_r in ("SOLO_OBSERVAR", "VETAR"):
                return {"veto": True, "regla": regla_aplicada,
                        "motivo": f"regla «{regla_aplicada}» de {nodo}: {acc_r.lower().replace('_', ' ')}"}
            if acc_r != "HEREDAR" and acc_r in catalogo:
                accion_nueva = acc_r
            postura = hacer.get("postura") or "heredar"
            if hacer.get("ttl_min") is not None:
                ttl_min = hacer["ttl_min"]
            if hacer.get("tasa"):
                tasa = hacer["tasa"]
            break

    # 4. Verificación dura de puertos protegidos y puertos bloqueables sobre la acción final
    puertos_prot = pol.get("puertos_protegidos") or []
    puertos_bloq = pol.get("puertos_bloqueables") or []
    # Si el equipo declara puertos protegidos o bloqueables y la acción es un bloqueo de IP
    # disparado sobre un puerto concreto de la alerta, también se respetan esas fronteras.
    if accion_nueva in ("BLOQUEAR_IP", "BLOQUEAR_IP_FIREWALL") and puerto is not None:
        if _coincide_puerto(puertos_prot, puerto, proto):
            return {"veto": True, "regla": "puertos_protegidos",
                    "motivo": f"puerto {puerto}/{proto} protegido en {nodo}: prohibido bloquear tráfico hacia ese puerto"}
        if puertos_bloq:
            if not _coincide_puerto(puertos_bloq, puerto, proto):
                return {"veto": True, "regla": "puertos_bloqueables",
                        "motivo": f"puerto {puerto}/{proto} fuera de los puertos autorizados de {nodo} ({', '.join(puertos_bloq)})"}
            if accion_nueva == "BLOQUEAR_IP" and "BLOQUEAR_IP_PUERTO" in catalogo and regla_aplicada is None:
                accion_nueva = "BLOQUEAR_IP_PUERTO"
    if accion_nueva in _ACCIONES_PUERTO:
        proto_eff = "udp" if accion_nueva == "BLOQUEAR_PUERTO_UDP" else proto
        if puerto is None:
            return {"veto": True, "regla": regla_aplicada or "puerto_requerido",
                    "motivo": f"{accion_nueva} requiere conocer el puerto destino (no presente en la alerta ni en el perfil)"}
        if _coincide_puerto(puertos_prot, puerto, proto_eff):
            return {"veto": True, "regla": "puertos_protegidos",
                    "motivo": f"puerto {puerto}/{proto_eff} protegido en {nodo}: prohibido bloquearlo"}
        if puertos_bloq and not _coincide_puerto(puertos_bloq, puerto, proto_eff):
            return {"veto": True, "regla": "puertos_bloqueables",
                    "motivo": f"puerto {puerto}/{proto_eff} fuera de los puertos autorizados de {nodo} ({', '.join(puertos_bloq)})"}

    # 5. Parámetros enriquecidos para acciones por puerto o tasa
    params_extra = {}
    if accion_nueva in ("BLOQUEAR_IP_PUERTO", "BLOQUEAR_DESTINO_PUERTO", "LIMITAR_TASA_IP"):
        params_extra["puerto"] = puerto
        params_extra["proto"] = proto
        if accion_nueva == "LIMITAR_TASA_IP":
            params_extra["tasa"] = tasa or "20/min"
    elif accion_nueva in ("BLOQUEAR_PUERTO", "BLOQUEAR_PUERTO_UDP"):
        params_extra["puerto"] = puerto

    return {
        "veto": False,
        "accion": accion_nueva,
        "params_extra": params_extra,
        "postura": postura,
        "ttl_min": ttl_min,
        "regla": regla_aplicada,
    }


def simular(perfil, catalogo, activo, escenarios):
    """Simulación pura en seco: evalúa escenarios de alerta sintéticos contra `perfil` (sin SSH ni disco).
    Permite al operador comprobar «¿Qué haría el MDR ante un ataque al puerto 80 vs al 443?» antes de guardar."""
    from prototipo.motor import analisis, familias, orden as ordenm, perfil as perfilm, politica

    reg = familias.registro()
    resultados = []
    for esc in (escenarios or [])[:12]:
        if not isinstance(esc, dict):
            continue
        fam = str(esc.get("familia") or "acceso_credenciales")
        origen = str(esc.get("origen_ip") or "203.0.113.99")
        puerto = esc.get("puerto_destino")
        try:
            puerto = int(puerto) if puerto is not None and str(puerto).strip() != "" else None
        except (TypeError, ValueError):
            puerto = None
        proto = str(esc.get("protocolo") or "tcp").strip().lower()
        if proto not in _PROTOS:
            proto = "tcp"
        svc = str(esc.get("servicio") or ("http" if puerto == 80 else "https" if puerto == 443 else "ssh" if puerto == 22 else "desconocido"))
        conf = float(esc.get("confianza") if esc.get("confianza") is not None else 0.9)
        alerta = {
            "activo": activo, "familia": fam, "origen_ip": origen, "servicio": svc,
            "destino_ip": esc.get("destino_ip"),
            "usuario": esc.get("usuario"),
            **({"puerto_destino": puerto} if puerto is not None else {}),
            "protocolo": proto,
        }
        clas = analisis.clasificar(alerta, {"postura": {"expuesto": True}, "criticidad": perfilm.criticidad_de(perfil or {}, activo)}, reg)
        accion_prop, params = politica.proponer(clas["clase"], alerta)
        if esc.get("accion_prueba") in catalogo:
            accion_prop = esc["accion_prueba"]
            if accion_prop in ("BLOQUEAR_PUERTO", "BLOQUEAR_PUERTO_UDP"):
                params = {"puerto": puerto}
            elif accion_prop == "CERRAR_SERVICIO":
                params = {"servicio": svc}
        filtro = perfilm.filtrar(
            perfil or {}, accion_prop, params, catalogo, activo, svc, conf,
            familia=fam, puerto_destino=puerto, protocolo=proto,
        )
        dec_fake = {
            "id_decision": "sim", "activo": activo,
            "accion_final": filtro.get("accion_final"),
            "impacto": (catalogo.get(filtro.get("accion_final")) or {}).get("impacto") if filtro.get("accion_final") else None,
            **({"params_override": filtro["params_override"]} if filtro.get("params_override") else {}),
            **({"ttl_min": filtro["ttl_min"]} if filtro.get("ttl_min") is not None else {}),
        }
        ord_sim = ordenm.construir(dec_fake, alerta, perfil) if filtro.get("accion_final") else None
        resultados.append({
            "escenario": esc.get("nombre") or f"{fam} → {svc} ({puerto or '?'}/{proto}) desde {origen}",
            "puerto": puerto, "protocolo": proto, "servicio": svc, "origen_ip": origen,
            "accion_propuesta": accion_prop,
            "accion_final": filtro.get("accion_final"),
            "resultado": filtro.get("resultado"),
            "requiere_humano": bool(filtro.get("requiere_humano")),
            "ttl_min": filtro.get("ttl_min"),
            "regla_equipo": filtro.get("regla_equipo"),
            "motivo": (filtro.get("impacto") or {}).get("motivo") or "",
            "params": (ord_sim or {}).get("params"),
        })
    return resultados

