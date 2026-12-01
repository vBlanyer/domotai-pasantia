"""El perfil de cliente (V3/V4) y el filtro permite/degrada/veta (RNF-14, RF-17/18/19)."""
import ipaddress
import re
import yaml
from prototipo.motor import actores, impacto as impactom

UMBRAL_CONFIANZA = 0.7   # default; configurable por perfil en continuidad.umbral_confianza (RF-07). Sin calibrar aún (barrido pendiente)
DEGRADACION = {"BLOQUEAR_PUERTO": "BLOQUEAR_IP"}   # alcanza_servicio -> localizado
_ACCIONES_SOBRE_CUENTA = frozenset({"FORZAR_CAMBIO_PASS"})   # la acción recae sobre una cuenta (usuario)
_REVERSION_OK = {"definida", "auto", "transitoria"}
_CRITICIDADES = ("baja", "media", "alta", "critica")

def cargar(ruta):
    with open(ruta, encoding="utf-8") as f:
        return yaml.safe_load(f)

def _ip_ok(s):
    return actores._canon(s) is not None

def _cidr_ok(s):
    try:
        ipaddress.ip_network(str(s), strict=False)
        return True
    except ValueError:
        return False


def perfil_minimo(ip_gestion, redes):
    """El perfil con el que arranca una instalación nueva antes de describir la red (asistente de red):
    solo el equipo del MDR, su red de gestión y los rangos del cliente. Sin equipos que contener: el
    asistente propone después el perfil completo. ValueError si algo no es válido."""
    try:
        ip = str(ipaddress.IPv4Address(str(ip_gestion)))
    except ValueError:
        raise ValueError(f"IP del MDR no válida: {ip_gestion}")
    if not redes:
        raise ValueError("hace falta al menos un rango de la red del cliente")
    normalizadas = []
    for r in redes:
        try:
            normalizadas.append(str(ipaddress.IPv4Network(str(r), strict=False)))
        except ValueError:
            raise ValueError(f"rango no válido: {r}")
    return {"version": "v0", "ip_gestion": ip, "redes_internas": normalizadas,
            "activos": {"mdr": {"ip": ip, "funcion": "equipo MDR (plano de gestión)", "criticidad": "critica",
                                "servicios_prestados": []}},
            "red": {"zonas": {"Gestión": ["mdr"]}},
            "continuidad": {"reversibilidad_obligatoria": True, "no_cortar_gestion": True}}

_PREFIJO_ID = re.compile(r"^[A-Z0-9]{1,8}$")


def prefijo_id(perfil):
    """El prefijo de los ids de decisión (`prefijo_id`, p. ej. «BCO» en BCO-20261123-0042), en mayúsculas, o
    None si falta o no vale."""
    p = (perfil or {}).get("prefijo_id")
    if not isinstance(p, str):
        return None
    p = p.strip().upper()
    return p if _PREFIJO_ID.match(p) else None


def validar(perfil):
    """Revisa el perfil al cargarlo y devuelve una lista de avisos (vacía = coherente), SIN romper:
    un perfil mal escrito debe verse al arrancar, no fallar en silencio en la primera alerta. No
    cambia ninguna decisión; es un chequeo de cordura (B11)."""
    perfil = perfil or {}
    avisos = []
    if "prefijo_id" in perfil and prefijo_id(perfil) is None:
        avisos.append(f"prefijo_id: {perfil.get('prefijo_id')!r} no vale (de 1 a 8 letras o cifras); "
                      "los ids de decisión irán sin prefijo")
    activos = perfil.get("activos")
    if activos is not None and not isinstance(activos, dict):
        avisos.append("activos: se esperaba un mapa de equipos")
        activos = {}
    activos = activos or {}
    topologia = perfil.get("topologia")
    if topologia is not None and not isinstance(topologia, dict):
        avisos.append("topologia: se esperaba un mapa")
    if not perfil.get("ip_gestion"):
        avisos.append("no hay ip_gestion declarada: RF-19 no puede proteger el plano de gestión")
    elif not _ip_ok(perfil.get("ip_gestion")):
        avisos.append(f"ip_gestion no es una IP válida: {perfil.get('ip_gestion')!r}")
    for nombre, a in activos.items():
        if not isinstance(a, dict):
            avisos.append(f"activo {nombre}: se esperaba un mapa")
            continue
        if a.get("ip") is not None and not _ip_ok(a.get("ip")):
            avisos.append(f"activo {nombre}: IP no parseable {a.get('ip')!r}")
        dep_de = a.get("depende_de")
        if dep_de is not None and not isinstance(dep_de, (list, tuple)):
            avisos.append(f"activo {nombre}: depende_de debe ser una lista, no {dep_de!r}")
        else:
            for dep in dep_de or []:
                if dep not in activos:
                    avisos.append(f"activo {nombre}: depende_de un activo inexistente ({dep})")
        for sp in a.get("servicios_prestados") or []:
            if isinstance(sp, dict):
                if sp.get("puerto") is None:
                    avisos.append(f"activo {nombre}: servicio sin puerto ({sp!r})")
                c = sp.get("criticidad")
                if c is not None and c not in _CRITICIDADES:
                    avisos.append(f"activo {nombre}: criticidad de servicio no reconocida ({c!r})")
    for clave in ("origenes_legitimos", "terceros_confiables", "redes_internas"):
        v = perfil.get(clave)
        if v is None:
            continue
        if not isinstance(v, (list, tuple)):
            avisos.append(f"{clave}: se esperaba una lista, no {v!r}")
            continue
        for item in v:
            if not (_ip_ok(item) or _cidr_ok(item)):
                avisos.append(f"{clave}: entrada no es IP ni CIDR válido ({item!r})")
    rutas = perfil.get("rutas")
    if rutas is not None and not isinstance(rutas, dict):
        avisos.append("rutas: se esperaba un mapa rol->destino")
    u = (perfil.get("continuidad") or {}).get("umbral_confianza")
    if u is not None and not (isinstance(u, (int, float)) and 0 <= u <= 1):
        avisos.append(f"continuidad.umbral_confianza fuera de [0,1]: {u!r}")
    r = (perfil.get("rafaga") or {}).get("umbral")
    if r is not None and not (isinstance(r, int) and r > 0):
        avisos.append(f"rafaga.umbral debe ser un entero positivo: {r!r}")
    nr = (perfil.get("continuidad") or {}).get("revisar_no_soportada_nivel")
    if nr is not None and not (isinstance(nr, int) and not isinstance(nr, bool) and nr > 0):
        avisos.append(f"continuidad.revisar_no_soportada_nivel debe ser un entero positivo: {nr!r}")
    lb = (perfil.get("continuidad") or {}).get("limite_banda")
    if lb is not None and not re.fullmatch(r"[0-9]{1,9}(bit|kbit|mbit|gbit)", str(lb).lower()):
        avisos.append(f"continuidad.limite_banda debe ser un número con bit/kbit/mbit/gbit (p. ej. 1mbit): {lb!r}; "
                      "la limitación de banda fallaría en el equipo")
    avisos.extend(_avisos_posturas(perfil, activos))
    avisos.extend(avisos_topologia(perfil))
    return avisos


def avisos_topologia(perfil):
    """Lo que un cambio a medias en la red deja roto en la cadena de contención y no se ve en otro sitio:
    un `gateway` que apunta a un equipo que ya no está en la topología (la escalada se corta ahí, sin
    llegar al perímetro) y un equipo a contener que sigue en la topología pero ya no en `activos`
    (se borró a medias: el mapa lo sigue pintando y el MDR sigue conteniendo en él)."""
    perfil = perfil or {}
    topo = perfil.get("topologia")
    activos = perfil.get("activos") if isinstance(perfil.get("activos"), dict) else {}
    if not isinstance(topo, dict):
        return []
    out = []
    for nombre, t in topo.items():
        if not isinstance(t, dict):
            continue
        gw = t.get("gateway")
        if gw is not None and not isinstance(topo.get(gw), dict):
            out.append(f"topologia.{nombre}: su gateway {gw} no está en la topología; la escalada desde "
                       f"{nombre} salta a los cortafuegos perimetrales y su cuarentena (AISLAR_NODO) no se "
                       f"puede ejecutar hasta que lo corrijas")
        if t.get("rol") == "host_victima" and nombre not in activos:
            out.append(f"topologia.{nombre}: está en la topología pero no en activos (¿borrado a medias?); "
                       f"se sigue pintando y conteniendo en él")
    return out

_POSTURAS = ("automatica_si_confianza", "humano_siempre")
_DIMENSIONES_POLITICA = ("automatizacion_por_familia", "politicas_por_zona", "overrides_por_activo")

def _avisos_posturas(perfil, activos):
    """Avisos sobre las tres dimensiones de política: postura válida y clave (zona/activo) conocida."""
    avisos = []
    zonas = (perfil.get("red") or {}).get("zonas")
    for dim in _DIMENSIONES_POLITICA:
        mapa = perfil.get(dim)
        if mapa is None:
            continue
        if not isinstance(mapa, dict):
            avisos.append(f"{dim}: se esperaba un mapa clave->politica")
            continue
        for clave, pol in mapa.items():
            post = pol.get("automatizacion") if isinstance(pol, dict) else None
            if post not in _POSTURAS:
                avisos.append(f"{dim}.{clave}: automatizacion no reconocida ({post!r})")
            if dim == "politicas_por_zona" and isinstance(zonas, dict) and clave not in zonas:
                avisos.append(f"{dim}: zona desconocida ({clave})")
            if dim == "overrides_por_activo" and activos and clave not in activos:
                avisos.append(f"{dim}: activo desconocido ({clave})")
    return avisos

def cambio_afloja(base, seccion, clave, valor):
    """¿Abriría este cambio de consola lo que la base (perfil + politica.yml) deja en humano_siempre?
    En equipos, también si la zona del equipo lo cierra: el override por equipo gana a la zona."""
    if valor == "humano_siempre":
        return False
    if ((base.get(seccion) or {}).get(clave) or {}).get("automatizacion") == "humano_siempre":
        return True
    return seccion == "overrides_por_activo" and postura_zona_activo(base, clave) == "humano_siempre"


def fusionar_politicas(perfil, overlay):
    """Perfil NUEVO con el overlay de la consola aplicado por clave a las tres dimensiones de política.
    La consola SOLO ENDURECE: una entrada que aflojaría la base se ignora, y None deja el valor de la
    base (nunca lo borra). No muta `perfil`."""
    out = dict(perfil or {})
    for dim in _DIMENSIONES_POLITICA:
        if dim not in (overlay or {}):
            continue
        merged = dict(out.get(dim) or {})
        for clave, pol in (overlay[dim] or {}).items():
            if not isinstance(pol, dict) or cambio_afloja(perfil or {}, dim, clave, pol.get("automatizacion")):
                continue
            merged[clave] = pol
        out[dim] = merged
    return out


def overlay_efectivo(base, overlay):
    """Las entradas del overlay que cambian algo: ni aflojan la base (se ignoran al fusionar) ni
    repiten lo que ya dice (p. ej. tras aprobar la propuesta e instalar la política nueva)."""
    out = {}
    for dim in _DIMENSIONES_POLITICA:
        for clave, pol in ((overlay or {}).get(dim) or {}).items():
            valor = (pol or {}).get("automatizacion") if isinstance(pol, dict) else None
            if (valor is None or cambio_afloja(base or {}, dim, clave, valor)
                    or valor == (((base or {}).get(dim) or {}).get(clave) or {}).get("automatizacion")):
                continue
            out.setdefault(dim, {})[clave] = pol
    return out

_EN_EL_BORDE = {"AISLAR_NODO", "BLOQUEAR_DESTINO"}   # se ejecutan en el cortafuegos de borde del activo
# Cuentas que el MDR no bloquea nunca, aunque el papel del equipo admita «cualquier cuenta»: bloquear
# root o una cuenta de servicio tumba el equipo; la del conector le dejaría sin poder responder.
CUENTAS_DEL_SISTEMA = frozenset({"root", "daemon", "bin", "sys", "sync", "sshd", "nobody", "games", "man", "lp",
                                 "mail", "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "operator",
                                 "postgres", "mysql", "triaje"})


# Acciones cuyo objetivo es un nombre de una lista del equipo: el papel las trae, pero sin lista autorizada en
# Conectividad no quedan en su sudoers (catalogo.acciones_efectivas). {acción: (lista, qué, papeles que la traen)};
# una prueba lo cruza con catalogo.PAPELES (el motor no importa la capa de acción).
_CON_LISTA = {"FORZAR_CAMBIO_PASS": ("cuentas", "cuentas autorizadas para bloquear", {"servidor", "puesto"}),
              "CERRAR_SERVICIO": ("servicios", "servicios autorizados para parar", {"servidor"})}


def papel_deniega(perfil, accion, activo, params=None, nodo=None):
    """Motivo por el que el papel del equipo de ejecución no admite `accion`, o None si la admite o el
    equipo no declara papel (comportamiento de siempre). `nodo`: el equipo donde se ejecuta, cuando no
    es el activo atacado (un salto de la escalada se ejecuta en el cortafuegos, no en el activo)."""
    papeles = (perfil or {}).get("papeles_equipo") or {}
    if not papeles:
        return None
    if nodo is None:
        nodo = ejecutor_aislamiento(perfil, activo)[0] if accion in _EN_EL_BORDE else activo
    pe = papeles.get(nodo)
    if not pe:
        return None
    if accion not in (pe.get("acciones") or []):
        lista, que, papeles_con = _CON_LISTA.get(accion, (None, None, ()))
        if pe.get("papel") in papeles_con and not pe.get(lista) and not (lista == "cuentas" and pe.get("cuentas_cualquiera")):
            cuentas = lista == "cuentas"
            return (f"{nodo} no tiene {que}: {'autorízalas' if cuentas else 'autorízalos'} en Conectividad "
                    f"({'«cualquier cuenta» o ' if cuentas else ''}una lista) y vuelve a ejecutar su paquete de alta")
        return f"el papel de {nodo} no incluye {accion}: su sudoers la denegaría"
    if accion == "CERRAR_SERVICIO" and (params or {}).get("servicio") not in (pe.get("servicios") or []):
        return f"{nodo} no admite parar el servicio {(params or {}).get('servicio') or '(sin servicio)'}: no está en su lista"
    if accion == "FORZAR_CAMBIO_PASS":
        usuario = (params or {}).get("usuario")
        if pe.get("cuentas_cualquiera"):
            if not usuario or usuario in CUENTAS_DEL_SISTEMA:
                return f"no se bloquea la cuenta {usuario or '(sin cuenta)'} en {nodo}: es una cuenta del sistema"
        elif usuario not in (pe.get("cuentas") or []):
            return f"{nodo} no admite bloquear la cuenta {usuario or '(sin cuenta)'}: no está en su lista"
    return None


def criticidad_de(perfil, activo):
    return perfil.get("activos", {}).get(activo, {}).get("criticidad", "media")

def ip_de(perfil, nodo):
    """IP de ejecución de `nodo` declarada en el perfil (ver `actores.ip_de`). None si el perfil no
    la declara (orden.construir cae entonces al mapa heredado del laboratorio)."""
    return actores.ip_de(perfil, nodo)

def ejecutor_aislamiento(perfil, activo):
    """Nodo que pone en CUARENTENA a `activo` (AISLAR_NODO): su cortafuegos de borde —el primer
    `firewall_perimetral` siguiendo la cadena `gateway` de la topología—, no el propio host: un host
    hoja no se aísla con una regla FORWARD sobre sí mismo (solo afecta al tráfico en tránsito). Reusa
    el mismo mecanismo que BLOQUEAR_IP_FIREWALL (bloqueo de reenvío en el borde). Devuelve (nombre, ip),
    o (None, None) si el activo no tiene ruta a un cortafuegos (sin cuarentena ejecutable -> fail-closed)."""
    topo = (perfil or {}).get("topologia") or {}
    visto = set()
    actual = (topo.get(activo) or {}).get("gateway")
    while actual and actual not in visto:
        visto.add(actual)
        nodo = topo.get(actual)
        if not isinstance(nodo, dict):
            break
        if nodo.get("rol") == "firewall_perimetral":
            return actual, ip_de(perfil, actual)
        actual = nodo.get("gateway")
    return None, None

def interfaz_de(perfil, activo):
    """Interfaz de red declarada del `activo` en el inventario (para LIMITAR_BANDA: la interfaz cuyo
    `tc` se acota). None si no está declarada -> sin throttle ejecutable (fail-closed)."""
    info = ((perfil or {}).get("activos") or {}).get(activo) or {}
    return info.get("interfaz") if isinstance(info, dict) else None

def ruta_de(perfil, rol):
    """Rol logico de ruta (p. ej. 'appsec') -> destino real del cliente. Sin binding, el rol mismo.
    El registro de familias es agnostico; el binding a la cola/equipo del cliente vive en el perfil."""
    if not rol:
        return None
    return perfil.get("rutas", {}).get(rol, rol)

def _res(resultado, accion_final, requiere_humano):
    return {"resultado": resultado, "accion_final": accion_final, "requiere_humano": requiere_humano}

def _umbral(perfil):
    # RF-07: el umbral de escalado es configurable por perfil; 0.7 por defecto.
    return perfil.get("continuidad", {}).get("umbral_confianza", UMBRAL_CONFIANZA)

def _corta_gestion(catalogo, accion_id, servicio):
    # Sin `corta_gestion_si` la acción no corta la gestión: una alerta sin servicio (None) no puede
    # casar con la clave ausente (None), o cualquier acción suya quedaría vetada en duro.
    corta = catalogo.get(accion_id, {}).get("corta_gestion_si")
    return corta is not None and corta == servicio

def _excepcion_nunca_automatica(perfil, activo, params):
    # La excepción del perfil marca un puerto/servicio de un activo como no-automatico.
    puerto = params.get("puerto")
    for ex in perfil.get("excepciones", []) or []:
        if (ex.get("activo") == activo and ex.get("regla") == "nunca_automatica"
                and ex.get("servicio") == puerto):
            return True
    return False

def _permite_nivel(perfil, nivel, confianza):
    # regla impacto_<nivel> del perfil: ¿la deja en automático con esta confianza?
    regla = perfil.get("continuidad", {}).get(f"impacto_{nivel}", "humano_siempre")
    if regla == "automatica":
        return True
    if regla == "automatica_si_confianza":
        return confianza >= _umbral(perfil)
    return False

def _permite_localizado(perfil, confianza):
    # regla impacto_localizado del perfil aplicada a una acción ya localizada
    return _permite_nivel(perfil, "localizado", confianza)

def _filtrar_reglas(perfil, accion_id, params, catalogo, activo, servicio, confianza, nivel):
    """Las reglas de continuidad de siempre (RF-17 a RF-19), aplicadas con el nivel de impacto
    DETERMINADO (`nivel`, nunca por debajo del catálogo: C2)."""
    acc = catalogo[accion_id]
    cont = perfil.get("continuidad", {})
    # Precondición dura RF-19: no cortar el plano de gestión.
    if cont.get("no_cortar_gestion") and _corta_gestion(catalogo, accion_id, servicio):
        return _res("veta", None, True)
    # Precondición dura RF-18: reversión definida y verificable.
    if cont.get("reversibilidad_obligatoria") and acc.get("reversion") not in _REVERSION_OK:
        return _res("veta", None, True)
    # Excepción por servicio/activo (más específica que la regla por impacto).
    if _excepcion_nunca_automatica(perfil, activo, params):
        alt = DEGRADACION.get(accion_id)
        if alt is not None:
            return _res("degrada", alt, not _permite_localizado(perfil, confianza))
        return _res("veta", accion_id, True)
    regla = cont.get(f"impacto_{nivel}", "humano_siempre")
    if regla == "automatica":
        return _res("permite", accion_id, False)
    if regla == "automatica_si_confianza":
        if confianza >= _umbral(perfil):
            return _res("permite", accion_id, False)
        return _res("veta", accion_id, True)
    # regla == "humano_siempre" (impacto alcanza_servicio): intentar degradar
    alt = DEGRADACION.get(accion_id)
    if alt is not None:
        if _permite_localizado(perfil, confianza):
            return _res("degrada", alt, False)
        return _res("degrada", alt, True)
    return _res("veta", accion_id, True)

def _aplicar_actor(res, perfil, det):
    """A quién bloquea la acción FINAL (C1, C4). El canal de gestión es veto duro (RF-19): cortarlo
    impide la siguiente respuesta y la verificación. Un activo interno o un dispositivo de red con
    política `humano_siempre` queda retenido para validación humana (el analista puede aprobarlo)."""
    actor = det.get("actor")
    if not res["accion_final"] or not actor:
        return res
    if actor["tipo"] == "gestion":
        return _res("veta", None, True)
    if (actor["tipo"] in actores.TIPOS_CON_POLITICA
            and actores.politica(perfil, actor["tipo"]) == "humano_siempre"):
        return _res("degrada" if res["resultado"] == "degrada" else "veta", res["accion_final"], True)
    return res

def origen_vigilado(ip, perfil):
    """La entrada de la watchlist (`perfil.origenes_vigilados`, IP o CIDR) que cubre `ip`, o None."""
    if not ip:
        return None
    for e in (perfil or {}).get("origenes_vigilados") or []:
        ind = e.get("indicador") if isinstance(e, dict) else e
        try:
            dentro = ipaddress.ip_address(ip) in ipaddress.ip_network(str(ind), strict=False)
        except ValueError:
            dentro = False
        if dentro:
            return e if isinstance(e, dict) else {"indicador": ind}
    return None


def zona_de(perfil, activo):
    """Zona de red (`red.zonas`) a la que pertenece el activo, o None si no está en ninguna."""
    for zona, activos in ((perfil.get("red") or {}).get("zonas") or {}).items():
        if activo in (activos or []):
            return zona
    return None

def postura_familia(perfil, familia):
    """Postura de automatización declarada para la familia de ataque, o None."""
    return ((perfil.get("automatizacion_por_familia") or {}).get(familia) or {}).get("automatizacion")

def postura_zona_activo(perfil, activo):
    """Postura por dispositivo (gana) o, si no la hay, por la zona del activo; None si ninguna."""
    ov = ((perfil.get("overrides_por_activo") or {}).get(activo) or {}).get("automatizacion")
    if ov:
        return ov
    zona = zona_de(perfil, activo)
    if zona is None:
        return None
    return ((perfil.get("politicas_por_zona") or {}).get(zona) or {}).get("automatizacion")

def filtrar(perfil, accion_id, params, catalogo, activo, servicio, confianza, hallazgos=None, familia=None,
            nodo_ejecucion=None, puerto_destino=None, protocolo=None):
    """permite / degrada / veta. El resultado lleva `impacto`: el impacto DETERMINADO de la acción
    final (a quién bloquea y qué servicios detiene, `impacto.determinar`). Quien no lo use sigue
    funcionando igual. La conciencia de actores vive aquí (C5) para que ningún punto de decisión
    —tampoco un salto de la escalada— pueda saltársela."""
    if accion_id is None:
        return _res("sin_accion", None, False)
    if accion_id not in catalogo:
        return _res("veta", None, True)
    det = impactom.determinar(accion_id, params, activo, perfil, catalogo, hallazgos)
    if accion_id in impactom.ACCIONES_SOBRE_IP and not actores.es_ipv4((params or {}).get("ip")):
        # Sin IP de origen (p. ej. una alerta sin srcip) o con una IPv6 no hay a quien bloquear con
        # el catalogo: sin este veto se ejecutaba 'iptables -A INPUT -s None -j DROP' en automatico.
        return {**_res("veta", None, True),
                "impacto": {**det, "motivo": "sin IP de origen IPv4 válida: no hay a quién bloquear"}}
    if accion_id in _ACCIONES_SOBRE_CUENTA and not (params or {}).get("usuario"):
        # Simétrico al veto anterior: sin la cuenta en el evento no hay nada que bloquear; se veta en
        # duro en vez de gastar una decisión humana sobre la cuenta "None" (falla-cerrado antes).
        return {**_res("veta", None, True),
                "impacto": {**det, "motivo": "sin usuario: no hay cuenta que bloquear"}}
    # Bloquear por ORIGEN a un externo NO inventariado (el atacante) corta SOLO a esa IP —0 colateral,
    # "0 servicios detenidos"—, lo mismo en el host que en el perímetro: no se retiene al humano solo
    # por ser un salto perimetral (impacto de catálogo alcanza_servicio). Así la escalada de un ataque
    # externo cuyo activo no responde (E1) se contiene sola en el cortafuegos. El humano se reserva para
    # cuando el bloqueado podría ser una IP PROPIA: un activo_interno o un dispositivo_red conservan su
    # nivel y su política de actor (abajo), y un cliente cauto lo retiene con
    # continuidad.contener_externos_desconocidos (el guard de más abajo sigue actuando).
    nivel_efectivo = det["nivel"]
    if (accion_id in impactom.ACCIONES_SOBRE_IP and (det.get("actor") or {}).get("tipo") == "desconocido"):
        nivel_efectivo = min(det["nivel"], "localizado", key=impactom.NIVELES.index)
    res = _filtrar_reglas(perfil, accion_id, params, catalogo, activo, servicio, confianza, nivel_efectivo)
    if res["accion_final"] and res["accion_final"] != accion_id:   # degradada: se ejecuta otra acción
        det = impactom.determinar(res["accion_final"], params, activo, perfil, catalogo, hallazgos)
        # C2: `_filtrar_reglas` decidió con el nivel de la acción PROPUESTA; la acción degradada
        # puede resultar en un nivel MAYOR (p. ej. bloquear IP de un dispositivo de red sube a
        # alcanza_servicio). Si la regla de continuidad para ese nivel final no lo autoriza en
        # automático, la acción sigue ejecutándose (sigue "degrada"), pero retenida para el humano.
        if not _permite_nivel(perfil, det["nivel"], confianza):
            res = {**res, "requiere_humano": True}
    final = _aplicar_actor(res, perfil, det)
    # Tercero externo de confianza (socio crítico): un ataque aparente desde él no se auto-bloquea
    # —cortarlo tiraría un servicio de negocio—, se retiene para un humano (la acción se conserva).
    if (accion_id in impactom.ACCIONES_SOBRE_IP and final.get("accion_final")
            and not final.get("requiere_humano")
            and actores.es_tercero_confiable((params or {}).get("ip"), perfil)):
        final = {**final, "requiere_humano": True}
        det = {**det, "motivo": f"{det.get('motivo') or ''} · origen en terceros_confiables: "
                                "no se bloquea en automático, requiere aprobación".strip()}
    # Postura conservadora OPCIONAL (continuidad.contener_externos_desconocidos: humano_siempre): un
    # externo no inventariado puede ser una IP legítima SUPLANTADA (srcip/XFF forjado) para provocar un
    # auto-bloqueo dañino. Si el perfil lo activa, se retiene para humano. Apagado por defecto -> el
    # comportamiento (y las métricas canónicas) no cambian.
    if (accion_id in impactom.ACCIONES_SOBRE_IP and final.get("accion_final")
            and not final.get("requiere_humano")
            and (det.get("actor") or {}).get("tipo") == "desconocido"
            and perfil.get("continuidad", {}).get("contener_externos_desconocidos") == "humano_siempre"):
        final = {**final, "requiere_humano": True}
        det = {**det, "motivo": f"{det.get('motivo') or ''} · externo desconocido: "
                                "no se bloquea en automático (política del perfil)".strip()}
    # Origen en vigilancia («Revertir y vigilar», la watchlist): si la política lo pide (continuidad.vigilados:
    # humano_siempre), lo siguiente contra ese origen lo decide una persona. La lista llega en el perfil
    # (`origenes_vigilados`, que el servicio rellena desde la watchlist): el motor no lee ficheros.
    if (accion_id in impactom.ACCIONES_SOBRE_IP and final.get("accion_final")
            and not final.get("requiere_humano")
            and perfil.get("continuidad", {}).get("vigilados") == "humano_siempre"):
        vig = origen_vigilado((params or {}).get("ip"), perfil)
        if vig:
            final = {**final, "requiere_humano": True}
            nota = f": {vig['nota']}" if vig.get("nota") else ""
            det = {**det, "motivo": f"{det.get('motivo') or ''} · origen en vigilancia{nota} — "
                                    "lo decide un analista (política)".strip()}
    # Acciones marcadas `nunca_automatica` en el catálogo (REINICIAR_NODO/AISLAR_NODO): guard duro,
    # jamás se auto-ejecutan aunque el perfil del cliente las autorizara. Un atacante que forje una
    # alerta de alta confianza no puede disparar un reinicio/aislamiento de una joya de la corona.
    if final.get("accion_final") and catalogo.get(final["accion_final"], {}).get("nunca_automatica"):
        final = {**final, "requiere_humano": True}
    # Cuarentena real en el borde (6ª familia, FIM): AISLAR_NODO corta el reenvío del host en su
    # cortafuegos de borde (como BLOQUEAR_IP_FIREWALL), no en el propio host. Si no hay IP del host en
    # el inventario o no hay cortafuegos al que escalar, no existe cuarentena ejecutable: fail-closed a
    # veto duro (el humano recibe la alerta, sin una acción que no correría). Va al final: no pisa un
    # veto previo (p. ej. gestión, que ya anuló `accion_final`).
    if final.get("accion_final") == "AISLAR_NODO":
        if not actores.es_ipv4((perfil or {}).get("ip_gestion")):
            # la cuarentena deja pasar lo que va al MDR (`! -d ip_gestion`); sin esa IP aislaría también al
            # MDR, que no podría verificarla ni deshacerla
            return {**_res("veta", None, True),
                    "impacto": {**det, "motivo": "no se puede aislar el host sin cortar también al MDR: el perfil no "
                                "declara una IP de gestión (IPv4) a la que dejar pasar"}}
        _ejec, ejec_ip = ejecutor_aislamiento(perfil, activo)
        if not actores.es_ipv4(ip_de(perfil, activo)) or not ejec_ip:
            return {**_res("veta", None, True),
                    "impacto": {**det, "motivo": "no se puede aislar el host: sin IP en el inventario "
                                "o sin cortafuegos de borde al que escalar la cuarentena"}}
    # DoS/flood (7ª familia): LIMITAR_BANDA acota la banda del enlace del host víctima. No se acota el
    # canal de gestión (RF-19: degradarlo impide responder/verificar), y sin interfaz declarada no hay
    # throttle ejecutable -> ambos fail-closed a veto duro.
    if final.get("accion_final") == "LIMITAR_BANDA":
        objetivo_ip = ip_de(perfil, activo)
        gestion = (perfil or {}).get("ip_gestion")
        # Fail-closed: sin IP del host no se puede acotar la banda (el conector la necesita) NI
        # comprobar que no es el canal de gestión -> veto duro, sin depender de que el conector rechace.
        if not objetivo_ip:
            return {**_res("veta", None, True),
                    "impacto": {**det, "motivo": "no se puede acotar la banda: el activo no tiene IP en el inventario"}}
        if gestion and actores._coincide(objetivo_ip, gestion):
            return {**_res("veta", None, True),
                    "impacto": {**det, "motivo": "no se acota la banda del canal de gestión (RF-19)"}}
        if not interfaz_de(perfil, activo):
            return {**_res("veta", None, True),
                    "impacto": {**det, "motivo": "no se puede acotar la banda: el activo no declara interfaz en el inventario"}}
    # Exfiltración/C2 (9ª familia): BLOQUEAR_DESTINO corta el egreso al destino malicioso en el
    # cortafuegos de borde del host que baliza (como AISLAR_NODO). Sin una IP de destino IPv4 válida
    # (params.ip, que pone politica.proponer desde la alerta) no hay egreso que cortar con el catálogo,
    # y sin cortafuegos de borde al que escalar no hay dónde ejecutarlo -> ambos fail-closed a veto duro.
    if final.get("accion_final") == "BLOQUEAR_DESTINO":
        destino = (params or {}).get("ip")
        _ejec, ejec_ip = ejecutor_aislamiento(perfil, activo)
        if not actores.es_ipv4(destino):
            return {**_res("veta", None, True),
                    "impacto": {**det, "motivo": "no se puede bloquear el egreso: sin IP de destino IPv4 válida"}}
        # RF-19 + anti self-DoS: el destino de un C2 real es EXTERNO (no inventariado). Como BLOQUEAR_DESTINO
        # no pasa por la conciencia de actores (actúa sobre el destino, no el origen), aquí se comprueba
        # explícitamente: si el destino coincide con una IP PROPIA —el canal de gestión, un activo interno
        # o un dispositivo de red—, bloquear el egreso hacia ella cortaría tráfico legítimo/el plano SOC.
        # Eso nunca es un C2 legítimo (señal de alerta forjada o FP de la lista de amenazas): veto duro.
        quien = actores.quien_es(destino, perfil)
        if quien and quien.get("tipo") != "desconocido":
            return {**_res("veta", None, True),
                    "impacto": {**det, "motivo": "no se bloquea el egreso hacia una IP propia "
                                f"({impactom._TIPO_LEGIBLE.get(quien['tipo'], quien['tipo'])}): "
                                "un destino de C2 es externo; coincidir con un activo propio es forja o FP"}}
        if not ejec_ip:
            return {**_res("veta", None, True),
                    "impacto": {**det, "motivo": "no se puede bloquear el egreso: sin cortafuegos de borde al que escalar"}}
        # Destino externo bloqueable que además es un tercero de confianza (socio crítico declarado):
        # cortar el egreso hacia él tiraría un servicio de negocio. Ya se retiene para humano
        # (nunca_automatica), pero el analista debe verlo EXPLÍCITO, igual que al bloquear un tercero por
        # ORIGEN: una alerta forjada/FP que marque al socio como C2 no debe cortarlo sin ojo humano.
        if actores.es_tercero_confiable(destino, perfil):
            det = {**det, "motivo": (f"{det.get('motivo') or ''} · destino en terceros_confiables: "
                   "cortar el egreso tiraría un servicio de negocio, revisar con cuidado").strip()}
    # Política declarativa por equipo (puertos bloqueables/protegidos, servicios/IPs protegidos,
    # reglas condicionales por puerto/servicio/familia y TTL). Se evalúa después de los frenos duros
    # (RF-19, RF-18, nunca_automatica) y solo endurece o acota la acción dentro del catálogo cerrado.
    extra_regla = {}
    if final.get("accion_final"):
        from prototipo.motor import reglas_equipo
        ev = reglas_equipo.evaluar(
            perfil, activo, final["accion_final"], params, catalogo,
            servicio=servicio, familia=familia,
            puerto_destino=puerto_destino, protocolo=protocolo,
            nodo_ejecucion=nodo_ejecucion,
        )
        if ev is not None:
            if ev.get("veto"):
                return {**_res("veta", None, True),
                        "impacto": {**det, "motivo": ev.get("motivo") or "vetado por política del equipo"},
                        **({"regla_equipo": ev["regla"]} if ev.get("regla") else {})}
            acc_ev = ev.get("accion")
            if acc_ev and acc_ev != final["accion_final"] and acc_ev in catalogo:
                final = {**final, "accion_final": acc_ev}
                if catalogo.get(acc_ev, {}).get("nunca_automatica"):
                    final = {**final, "requiere_humano": True}
            if ev.get("postura") == "con_analista":
                final = {**final, "requiere_humano": True}
            if ev.get("params_extra"):
                extra_regla["params_override"] = ev["params_extra"]
            if ev.get("ttl_min") is not None:
                extra_regla["ttl_min"] = ev["ttl_min"]
            if ev.get("regla"):
                extra_regla["regla_equipo"] = ev["regla"]
    # Papel del equipo (inventario operativo de la consola): si el equipo DONDE SE EJECUTA la acción
    # declara su papel y la acción no está en él —o el servicio/la cuenta no está en su lista—, su
    # sudoers la denegaría: veto duro con el motivo, en vez de una contención que fallaría al ejecutarse.
    # Un equipo sin papel declarado (el perfil canónico) no cambia nada.
    if final.get("accion_final"):
        params_check = {**(params or {}), **(extra_regla.get("params_override") or {})}
        motivo = papel_deniega(perfil, final["accion_final"], activo, params_check, nodo=nodo_ejecucion)
        if motivo:
            return {**_res("veta", None, True), "impacto": {**det, "motivo": motivo}}
    # Compuertas de postura (política editable): por familia de ataque y por zona/dispositivo. SOLO
    # degradan auto -> humano (conservan la acción); nunca suben a auto. Los vetos duros de arriba ya
    # devolvieron antes y mandan sobre esta compuerta.
    if (final.get("accion_final") and not final.get("requiere_humano")
            and "humano_siempre" in (postura_familia(perfil, familia), postura_zona_activo(perfil, activo))):
        final = {**final, "requiere_humano": True}
    return {**final, "impacto": det, **extra_regla}
