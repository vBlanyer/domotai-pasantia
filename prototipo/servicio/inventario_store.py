"""Inventario operativo: equipos dados de alta desde la consola y el PAPEL de cada equipo (qué acciones
del catálogo admite y sobre qué servicios y cuentas), en una capa encima del perfil del cliente. Mismo
patrón que el overlay de Políticas: el perfil canónico no se toca, la capa se fusiona al cargar y cada
cambio va al registro de auditoría.

Un equipo nuevo nace «pendiente»: aún no tiene usuario ni sudoers en el equipo, así que el motor no lo
ve. Pasa a «activo» cuando el analista fija su clave del host y la prueba de conexión pasa; solo
entonces entra en el perfil vivo (inventario, zona, enlace) y el motor puede contener en él.
"""
import copy
import ipaddress
import os
import re
import tempfile

import yaml

from prototipo.accion import backends, catalogo as catalogom
from prototipo.motor import reglas_equipo

_NOMBRE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}\Z")
_INTERFAZ = re.compile(r"^[a-z][a-z0-9._-]{0,14}\Z")
CRITICIDADES = ("baja", "media", "alta")
from prototipo.motor.perfil import CUENTAS_DEL_SISTEMA as _CUENTAS_PROHIBIDAS   # nunca en una lista de cuentas
_VACIO = {"equipos": {}}


def cargar(ruta):
    """Inventario saneado ({"equipos": {nombre: {...}}}); un fichero roto o ausente es inventario vacío."""
    try:
        with open(ruta, encoding="utf-8") as f:
            bruto = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError, TypeError):
        return copy.deepcopy(_VACIO)
    equipos = bruto.get("equipos") if isinstance(bruto, dict) else None
    if not isinstance(equipos, dict):
        return copy.deepcopy(_VACIO)
    return {"equipos": {n: e for n, e in equipos.items() if isinstance(n, str) and _NOMBRE.match(n) and isinstance(e, dict)}}


def guardar(ruta, inventario):
    """Escritura atómica (temporal + os.replace), permisos 0600."""
    directorio = os.path.dirname(os.path.abspath(ruta))
    fd, tmp = tempfile.mkstemp(dir=directorio, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            yaml.safe_dump(inventario, f, allow_unicode=True, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, ruta)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _lista(v, que):
    if v is None:
        return []
    if not isinstance(v, list) or len(v) > 20:
        raise ValueError(f"{que}: se esperaba una lista corta")
    out = []
    for x in v:
        x = str(x).strip()
        if not catalogom._VALOR_SEGURO.match(x):
            raise ValueError(f"{que}: valor no válido ({x!r})")
        if x not in out:
            out.append(x)
    return out


def validar_reglas(catalogo, datos):
    """Papel, backend, acciones, listas y política declarativa de un equipo, validados contra el catálogo cerrado."""
    papel = datos.get("papel")
    if papel not in catalogom.PAPELES:
        raise ValueError("papel desconocido")
    backend = backends.normalizar_backend(datos.get("backend"))
    acciones = datos.get("acciones")
    acciones = list(catalogom.PAPELES[papel]["acciones"]) if acciones is None else acciones
    if not isinstance(acciones, list) or any(a not in catalogo for a in acciones):
        raise ValueError("acciones: solo acciones del catálogo")
    servicios = _lista(datos.get("servicios"), "servicios")
    cuentas = _lista(datos.get("cuentas"), "cuentas")
    if set(cuentas) & _CUENTAS_PROHIBIDAS:
        raise ValueError("cuentas: no se admiten cuentas del sistema ni la del conector")
    cualquiera = datos.get("cuentas_cualquiera") is True
    pol = reglas_equipo.normalizar_politica_equipo(datos, catalogo=catalogo)
    # Transporte y conexión API opcionales (sin secretos en claro: solo referencia a variable de entorno)
    transporte = str(datos.get("transporte") or "").strip() or None
    conexion_api = datos.get("conexion_api") if isinstance(datos.get("conexion_api"), dict) else None
    out = {
        "papel": papel, "backend": backend, "acciones": [a for a in catalogo if a in set(acciones)],
        "servicios": servicios, "cuentas": [] if cualquiera else cuentas, "cuentas_cualquiera": cualquiera,
        **({k: v for k, v in pol.items() if v is not None and v != []}),
    }
    if transporte:
        out["transporte"] = transporte
    if conexion_api:
        out["conexion_api"] = _validar_conexion_api(conexion_api)
    return out


_ENV_NOMBRE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}\Z")


def _validar_conexion_api(cfg):
    url = str(cfg.get("url") or "").strip()
    if url and not (url.startswith("https://") or url.startswith("http://")):
        raise ValueError("conexion_api.url: debe empezar por https:// (o http:// en laboratorio)")
    env_var = str(cfg.get("secreto_env") or "").strip()
    if env_var and not _ENV_NOMBRE.match(env_var):
        raise ValueError("conexion_api.secreto_env: nombre de variable de entorno inválido (ej. MDR_API_PFSENSE)")
    # Nunca admitir claves/tokens literales en disco
    for prohibido in ("token", "password", "clave", "secret", "api_key", "api_secret"):
        if prohibido in cfg and cfg[prohibido]:
            raise ValueError(f"conexion_api.{prohibido}: nunca guardes secretos en claro; usa secreto_env")
    return {
        **({"url": url} if url else {}),
        **({"secreto_env": env_var} if env_var else {}),
        "verificar_tls": cfg.get("verificar_tls", True) is not False,
    }


def _nombres_e_ips(perfil, inventario):
    nombres, ips = set(), set()
    red = (perfil or {}).get("red") or {}
    for fuente in ((perfil or {}).get("activos") or {}, (perfil or {}).get("topologia") or {}, red.get("nodos") or {}):
        for n, v in fuente.items():
            nombres.add(n)
            if isinstance(v, dict) and v.get("ip"):
                ips.add(str(v["ip"]))
    if (perfil or {}).get("ip_gestion"):
        ips.add(str(perfil["ip_gestion"]))
    for n, e in (inventario or {}).get("equipos", {}).items():
        nombres.add(n)
        if e.get("ip"):
            ips.add(str(e["ip"]))
    return nombres, ips


def _ips_del_perfil(perfil):
    """{nombre: ip} de los equipos del perfil (activos y topología)."""
    out = {}
    for fuente in ((perfil or {}).get("activos") or {}, (perfil or {}).get("topologia") or {}):
        for n, v in fuente.items():
            if isinstance(v, dict) and v.get("ip"):
                out.setdefault(n, str(v["ip"]))
    return out


def seguir_por_ip(perfil, inventario):
    """(inventario, renombrados, cambiado): el papel de un equipo del perfil sigue a su IP. Se apunta la IP de
    cada uno; si el perfil le da otro nombre a esa IP (se renombró), su entrada pasa al nombre nuevo, salvo que
    ese ya tenga la suya. Los equipos nuevos de Conectividad (`nuevo`) llevan su IP y su nombre: no se tocan.
    Antes, renombrar en el perfil dejaba el papel huérfano y obligaba a repetir el alta (24/11)."""
    ips = _ips_del_perfil(perfil)
    por_ip = {}
    for n, ip in ips.items():
        por_ip.setdefault(ip, n)
    equipos = copy.deepcopy((inventario or {}).get("equipos") or {})
    renombrados, cambiado = [], False
    for n in sorted(equipos):
        e = equipos[n]
        if e.get("nuevo"):
            continue
        if n in ips:
            if e.get("ip") != ips[n]:
                e["ip"], cambiado = ips[n], True
            continue
        otro = por_ip.get(str(e.get("ip") or ""))
        if otro and otro not in equipos:
            equipos[otro] = {**equipos.pop(n), "ip": ips[otro]}
            renombrados.append((n, otro))
            cambiado = True
    return {"equipos": equipos}, renombrados, cambiado


def zonas(perfil):
    return list(((perfil or {}).get("red") or {}).get("zonas") or {})


def validar_alta(perfil, inventario, datos):
    """Datos de inventario de un equipo NUEVO. ValueError con el motivo si algo no vale."""
    nombre = datos.get("nombre")
    if not isinstance(nombre, str) or not _NOMBRE.match(nombre):
        raise ValueError("nombre: minúsculas, números y guiones (2 a 31)")
    nombres, ips = _nombres_e_ips(perfil, inventario)
    if nombre in nombres:
        raise ValueError("ya hay un equipo con ese nombre")
    try:
        ip = ipaddress.IPv4Address(str(datos.get("ip") or ""))
    except ValueError:
        raise ValueError("ip: IPv4 no válida")
    if str(ip) in ips:
        raise ValueError("esa IP ya es de otro equipo")
    internas = (perfil or {}).get("redes_internas") or []
    try:
        if internas and not any(ip in ipaddress.ip_network(str(r), strict=False) for r in internas):
            raise ValueError("ip: fuera de las redes internas del perfil")
    except (TypeError, ValueError) as ex:
        if "fuera" in str(ex):
            raise
    zona = datos.get("zona")
    if zona not in zonas(perfil):
        raise ValueError("zona desconocida")
    criticidad = datos.get("criticidad") or "media"
    if criticidad not in CRITICIDADES:
        raise ValueError("criticidad: baja, media o alta")
    activos = set(((perfil or {}).get("activos") or {}))
    depende = datos.get("depende_de") or []
    if not isinstance(depende, list) or any(d not in activos for d in depende):
        raise ValueError("depende_de: solo equipos del inventario")
    funcion = re.sub(r"[\x00-\x1f\x7f]", "", str(datos.get("funcion") or "")).strip()[:80]
    interfaz = datos.get("interfaz") or None
    if interfaz is not None and not _INTERFAZ.match(str(interfaz)):
        raise ValueError("interfaz no válida")
    return {"ip": str(ip), "zona": zona, "funcion": funcion, "criticidad": criticidad,
            "depende_de": list(depende), **({"interfaz": interfaz} if interfaz else {})}


def fusionar(perfil, inventario):
    """Perfil NUEVO con el inventario operativo aplicado (no muta `perfil`):
    - cada equipo nuevo ACTIVO entra en `activos`, en su zona, con el enlace y el cortafuegos de sus
      vecinos de zona (así el mapa y el aislamiento en el borde funcionan igual que para los demás);
    - el papel de cada equipo va a `papeles_equipo` (lo lee el filtro del motor). Un pendiente no entra."""
    out = copy.deepcopy(perfil or {})
    papeles = dict(out.get("papeles_equipo") or {})
    backends_eq = dict(out.get("backends_equipo") or {})
    politicas_eq = dict(out.get("politicas_equipo") or {})
    transportes_eq = dict(out.get("transportes_equipo") or {})
    for n, e in sorted((inventario or {}).get("equipos", {}).items()):
        if e.get("nuevo"):
            if e.get("estado") != "activo":
                continue
            out.setdefault("activos", {})[n] = {"ip": e["ip"], "funcion": e.get("funcion") or "",
                                                 "criticidad": e.get("criticidad") or "media",
                                                 "depende_de": list(e.get("depende_de") or []),
                                                 **({"interfaz": e["interfaz"]} if e.get("interfaz") else {})}
            red = out.setdefault("red", {})
            miembros = red.setdefault("zonas", {}).setdefault(e["zona"], [])
            if n not in miembros:
                miembros.append(n)
            enlaces = red.setdefault("enlaces", {})
            vecino = next((m for m in miembros if m != n and m in enlaces), None)
            if vecino:
                enlaces[n] = enlaces[vecino]
            topo = out.get("topologia") or {}
            vt = next((topo[m] for m in miembros if m != n and isinstance(topo.get(m), dict) and topo[m].get("gateway")), None)
            if vt:
                out.setdefault("topologia", {})[n] = {"rol": "host_victima", "ip": e["ip"], "gateway": vt["gateway"]}
        b = None
        if e.get("backend"):
            try:
                b = backends.normalizar_backend(e.get("backend"))
            except ValueError:
                b = backends.BACKEND_DEFECTO
            if b != backends.BACKEND_DEFECTO:
                backends_eq[n] = b
        if e.get("transporte") or e.get("conexion_api"):
            transportes_eq[n] = {
                **({"transporte": e["transporte"]} if e.get("transporte") else {}),
                **({"conexion_api": copy.deepcopy(e["conexion_api"])} if isinstance(e.get("conexion_api"), dict) else {}),
            }
        try:
            pol = reglas_equipo.normalizar_politica_equipo(e)
            if reglas_equipo.tiene_politica(pol):
                politicas_eq[n] = pol
        except ValueError:
            pass
        if e.get("papel") in catalogom.PAPELES:
            cualquiera = e.get("cuentas_cualquiera") is True
            papeles[n] = {"papel": e["papel"],
                          "acciones": catalogom.acciones_efectivas(e.get("acciones") or [], e.get("servicios"), e.get("cuentas"), cualquiera),
                          "servicios": list(e.get("servicios") or []), "cuentas": list(e.get("cuentas") or []),
                          "cuentas_cualquiera": cualquiera,
                          **({"backend": b} if b and b != backends.BACKEND_DEFECTO else {})}
    if papeles:
        out["papeles_equipo"] = papeles
    if backends_eq:
        out["backends_equipo"] = backends_eq
    if politicas_eq:
        out["politicas_equipo"] = politicas_eq
    if transportes_eq:
        out["transportes_equipo"] = transportes_eq
    return out
