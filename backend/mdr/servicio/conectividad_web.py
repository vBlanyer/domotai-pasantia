"""API de la vista «Conectividad» del visor (GET/POST /api/conectividad…).

Junta el perfil (qué equipos hay y cuál es el canal de gestión, que no se toca), el inventario
operativo (equipos dados de alta desde la consola y el papel de cada uno), los ajustes del conector
(accion/conectividad), la clave del conector y el known_hosts. Reglas:

- La clave PRIVADA no sale nunca: solo la huella y la clave pública.
- Probar, leer la clave de un equipo, editar, dar de alta y rotar son FAIL-CLOSED, como el editor de
  Políticas: hace falta un operador identificado por el mapa de tokens (no repudio); sin mapa, solo con
  el opt-in de laboratorio TRIAJE_CONECTIVIDAD_ABIERTA=1. Ver la configuración basta con la sesión.
- Probar o leer la clave de un mismo equipo, como mucho una vez cada FRENO_S segundos.
- Un ajuste de equipo SOLO se guarda si la prueba de conexión con ese ajuste pasa.
- Una clave del host nueva SOLO se acepta si su huella es la que el analista vio y confirmó.
- Un equipo nuevo SOLO pasa a activo (y el motor lo ve) con su clave del host fijada y la prueba en verde.
- En modo laboratorio (contraseña) o sin configurar no se hace nada de esto: no aplicaría.
Cada prueba, lectura y cambio va al registro de auditoría (JSONL append-only, formato de Políticas).
"""
import json
import os
import threading
import time
from datetime import datetime, timezone

from mdr.accion import backends, catalogo as catalogom, conectividad as cx, conector, fallos, transportes
from mdr.servicio import inventario_store as inv, politica_store

_MODOS_EDITABLES = ("clave", "directo")
FRENO_S = 10
FRENO_PROMPT_S = 2
_lock = threading.Lock()


def _junto(ruta, nombre):
    return os.path.join(os.path.dirname(os.path.abspath(ruta)), nombre) if ruta else None


def instalar(srv, ruta, ruta_auditoria):
    """Configura el servidor; `conectividad_*` son inyectables (los tests no tocan red ni docker).
    Carga el inventario operativo y lo fusiona en la base del perfil (antes de que se apliquen las
    Políticas encima): así el motor y el mapa ven los equipos dados de alta desde la consola."""
    srv.ruta_conectividad, srv.ruta_auditoria_conectividad = ruta, ruta_auditoria
    srv.conectividad_modo = conector.modo_actual
    srv.conectividad_correr = conector.correr_donde_las_claves
    srv.conectividad_ejecutor = conector.ejecutor_con
    srv.ruta_pruebas = _junto(ruta, "conectividad-pruebas.json")
    srv.conectividad_pruebas = cx.cargar_pruebas(srv.ruta_pruebas)    # ip -> última prueba (sobrevive al reinicio)
    srv.conectividad_ultimo = {}                                        # (qué, ip) -> instante, para el freno
    srv.conectividad_operativo = {}     # ip -> último fallo de una contención real (en memoria; fase 3)
    srv.ruta_inventario = _junto(ruta, "inventario-operativo.yml")
    srv.ruta_rotacion = cx.ruta_rotacion(ruta) if ruta else None
    srv._perfil_canonico = srv._perfil_base
    if srv.ruta_inventario:
        _seguir_por_ip(srv)
        srv._perfil_base = inv.fusionar(srv._perfil_canonico, inv.cargar(srv.ruta_inventario))


def _seguir_por_ip(srv):
    """El papel de cada equipo sigue a su IP: renombrarlo en el perfil no lo deja huérfano (24/11)."""
    if not os.path.exists(srv.ruta_inventario):
        return
    nuevo, renombrados, cambiado = inv.seguir_por_ip(srv._perfil_canonico, inv.cargar(srv.ruta_inventario))
    if not cambiado:
        return
    inv.guardar(srv.ruta_inventario, nuevo)
    for viejo, actual in renombrados:
        _auditar(srv, "mdr", "inventario_renombrado", actual, viejo, actual)


def _reaplicar_perfil(srv):
    """Tras un cambio del inventario: base = canónico + inventario; vivo = base + Políticas."""
    from mdr.motor import perfil as perfilm
    lock = getattr(srv, "_politica_lock", None) or threading.Lock()
    with lock:
        srv._perfil_base = inv.fusionar(srv._perfil_canonico, inv.cargar(srv.ruta_inventario))
        if getattr(srv, "ruta_overlay", None):
            srv.perfil = perfilm.fusionar_politicas(srv._perfil_base, politica_store.cargar_overlay(srv.ruta_overlay))
        else:
            srv.perfil = srv._perfil_base


def _inventario(srv):
    return inv.cargar(srv.ruta_inventario) if getattr(srv, "ruta_inventario", None) else {"equipos": {}}


def _equipos(srv):
    from mdr.servicio.tablero import _red_segura
    perfil = srv.perfil or {}
    gestion = perfil.get("ip_gestion")
    activos = perfil.get("activos") or {}
    r, _ = _red_segura(perfil)
    inventario = _inventario(srv)["equipos"]
    out = []
    for n, v in r["nodos"].items():
        if v.get("ip") and v.get("tipo") != "externo":
            i = inventario.get(n) or {}
            act_info = activos.get(n) if isinstance(activos.get(n), dict) else {}
            es_gestion = v.get("ip") == gestion or v.get("tipo") == "gestion"
            es_no_tocar = (not es_gestion) and bool(act_info.get("no_tocar"))
            motivo_prot = "gestion" if es_gestion else ("no_tocar" if es_no_tocar else None)
            out.append({"nombre": n, "ip": v.get("ip"), "zona": v.get("zona"), "tipo": v.get("tipo"), "funcion": v.get("funcion"),
                        "protegido": es_gestion or es_no_tocar, "motivo_protegido": motivo_prot,
                        "alta": "activo" if i.get("nuevo") else None, **_reglas_vista(i)})
    for n, i in sorted(inventario.items()):
        if i.get("nuevo") and i.get("estado") != "activo":
            out.append({"nombre": n, "ip": i.get("ip"), "zona": i.get("zona"), "tipo": "host", "funcion": i.get("funcion"),
                        "protegido": False, "motivo_protegido": None, "alta": "pendiente", "criticidad": i.get("criticidad"),
                        "depende_de": i.get("depende_de") or [], "interfaz": i.get("interfaz"), **_reglas_vista(i)})
    return out


def _reglas_vista(i):
    return {"papel": i.get("papel"), "backend": i.get("backend") or backends.BACKEND_DEFECTO,
            "transporte": i.get("transporte"), "conexion_api": i.get("conexion_api"),
            "acciones": i.get("acciones"), "servicios": i.get("servicios") or [],
            "servicios_protegidos": i.get("servicios_protegidos") or [],
            "cuentas": i.get("cuentas") or [], "cuentas_cualquiera": i.get("cuentas_cualquiera") is True,
            "puertos_bloqueables": i.get("puertos_bloqueables") or [],
            "puertos_protegidos": i.get("puertos_protegidos") or [],
            "origenes_protegidos": i.get("origenes_protegidos") or [],
            "ttl_defecto_min": i.get("ttl_defecto_min"),
            "reglas_triaje": i.get("reglas_triaje") or []}


def _destino_claves(modo):
    """Dónde viven (o vivirán) la clave y el known_hosts del conector: el modo con clave en uso o, si el
    daemon arrancó sin clave («sin_configurar»), el que pide TRIAJE_SSH_MODO (directo = este host) o el
    nodo de gestión. En modo laboratorio (contraseña) no hay clave que gestionar."""
    if modo in _MODOS_EDITABLES:
        return modo
    if modo == "sin_configurar":
        return "directo" if os.environ.get("TRIAJE_SSH_MODO") == "directo" else "clave"
    return None


def _clave_conector(srv, modo):
    """{huella, tipo, publica} de la clave PÚBLICA del conector, o None si aún no existe."""
    destino = _destino_claves(modo)
    if not destino:
        return None
    rc, pub = srv.conectividad_correr(destino)(["cat", conector.SSH_CLAVE + ".pub"])
    huella, tipo = cx.huella_de(pub) if rc == 0 else (None, None)
    return {"huella": huella, "tipo": tipo, "publica": pub.strip()} if huella else None


DESACTIVADA = ("la vista Conectividad está desactivada por la administración (TRIAJE_CONECTIVIDAD_DESACTIVADA): "
               "no prueba, no lee claves ni cambia nada")


def _desactivada():
    """La administración puede apagar la vista sin tocar código: solo lectura de la configuración
    guardada, sin abrir conexiones ni leer claves del host."""
    return os.environ.get("TRIAJE_CONECTIVIDAD_DESACTIVADA") == "1"


def _puede_editar(srv, operador, rol=None, solo_diagnostico=False):
    if getattr(srv, "puente_db", None) is not None:
        if not operador:
            return False
        if solo_diagnostico:
            return rol in ("operador", "admin") or rol is None
        return rol == "admin" or rol is None
    hay_mapa = bool(getattr(srv, "operadores", None))
    return bool(operador) and (hay_mapa or os.environ.get("TRIAJE_CONECTIVIDAD_ABIERTA") == "1")


def _motivo_no_editable(modo, alcanzable=True):
    """Por qué no se puede probar ni cambiar nada en Conectividad con este modo del conector."""
    if modo == "password":
        return "el conector está en modo contraseña (pruebas): probar y cambiar no aplicarían"
    if not alcanzable:
        return "el conector no está configurado (no se alcanza el nodo de gestión ni hay modo directo activo)"
    return "el conector aún no tiene clave: genérala primero con «Generar la clave del conector»"


def _permisos(srv, operador, modo, alcanzable=True, rol=None, solo_diagnostico=False):
    if _desactivada():
        return False, DESACTIVADA
    if modo not in _MODOS_EDITABLES:
        return False, _motivo_no_editable(modo, alcanzable=alcanzable)
    if not srv.ruta_conectividad:
        return False, "el daemon no tiene fichero de ajustes del conector"
    if not _puede_editar(srv, operador, rol=rol, solo_diagnostico=solo_diagnostico):
        if getattr(srv, "puente_db", None) is not None and operador and rol != "admin":
            return False, "editar la configuración de conectividad exige rol administrador"
        return False, "probar y cambiar exigen un operador identificado por su token"
    return True, None


def _cambios(srv, n=40):
    ruta = srv.ruta_auditoria_conectividad
    if not ruta or not os.path.exists(ruta):
        return []
    with open(ruta, encoding="utf-8") as f:
        lineas = f.readlines()[-n:]
    out = []
    for l in reversed(lineas):
        try:
            out.append(json.loads(l))
        except ValueError:
            continue
    return out


def _catalogo(srv):
    return getattr(srv, "catalogo", None) or {}


def _esperadas(srv, e):
    """Reglas del sudoers que el equipo debería tener según su papel y backend."""
    cat = _catalogo(srv)
    if not cat:
        return None
    backend = e.get("backend") or backends.BACKEND_DEFECTO
    if e.get("papel"):
        return catalogom.reglas_de_equipo(cat, e.get("acciones") or [], e.get("servicios"), e.get("cuentas"),
                                          e.get("cuentas_cualquiera") is True, backend=backend)
    return catalogom.reglas_de_equipo(cat, None, backend=backend)


def _permitido(esperadas):
    """Un comando del catálogo SIN comodines para la prueba (adaptado al backend del equipo)."""
    if not esperadas:
        return None
    preferidos = (
        ("iptables", "-L -n"),
        ("nft", "list set inet mdr bloqueados_in"),
        ("ufw", "status"),
        ("firewall-cmd", "--list-ports"),
        ("ss", "-tunap"),
    )
    for par in preferidos:
        if par in esperadas:
            return f"{par[0]} {par[1]}".strip()
    sin = next(((b, a) for b, a in esperadas if "*" not in a), None)
    return f"{sin[0]} {sin[1]}".strip() if sin else None


def _rotacion_vista(srv):
    r = cx.cargar_rotacion(srv.ruta_rotacion) if getattr(srv, "ruta_rotacion", None) else None
    if not r:
        return None
    return {"iniciada_por": r.get("iniciada_por"), "en": r.get("en"), "huella_nueva": cx.huella_de(r.get("publica_nueva"))[0],
            "equipos": r.get("equipos") or {}}


def _vigente(prueba, clave, fijada):
    """Una prueba solo vale con la MISMA clave del conector y la MISMA clave del host con las que se hizo:
    tras recrear el laboratorio, rotar la clave o aceptar otra del host, la vieja ya no dice nada."""
    if not prueba:
        return False
    if prueba.get("transporte") == "api_https":
        return True
    return prueba.get("clave_conector") == (clave or {}).get("huella") and prueba.get("huella_host") == fijada


_CAMPOS_OPERATIVO = ("clase", "descripcion", "accion", "posible_ataque", "regresion")


def registrar_operativo(srv, ip, causa):
    """El resultado de una contención real en un equipo: un fallo deja un aviso encima de su prueba;
    una contención verificada lo quita. Nunca pone nada en «verificada»: solo resta confianza. La
    evidencia en bruto no se guarda aquí (está en la traza de la decisión)."""
    with _lock:
        if causa is None:
            srv.conectividad_operativo.pop(ip, None)
        else:
            from mdr.accion.conector import ahora_iso
            srv.conectividad_operativo[ip] = {**{k: causa.get(k) for k in _CAMPOS_OPERATIVO}, "en": ahora_iso()}


def sondear_acceso(srv, ip):
    """Sondeo inocuo de la memoria de fallos (fase 5): entra por SSH SIN sudo y ejecuta `true`, con el
    usuario y el puerto del equipo. Sin sudo no deja fallos de sudo en el registro del equipo (que el SIEM
    vería). None si el conector no está en un modo con clave (entonces se usa el ejecutor del lazo)."""
    modo = srv.conectividad_modo()
    if modo not in _MODOS_EDITABLES:
        return None
    ajustes = cx.cargar(srv.ruta_conectividad) if srv.ruta_conectividad else {"usuario_defecto": None, "equipos": {}}
    aj = ajustes["equipos"].get(ip) or {}
    usuario = aj.get("usuario") or ajustes.get("usuario_defecto") or conector.SSH_USUARIO
    return srv.conectividad_ejecutor(modo, usuario=usuario, puerto=aj.get("puerto") or 22, sudo=False)(ip, "true")


def contexto_equipo(srv, ip, accion_id=None):
    """Lo que la consola sabe de un equipo para clasificar un fallo de contención (accion/fallos):
    si tiene su clave del host fijada, si estaba verificado con las claves actuales (regresión) y, si su
    última prueba vigente lo dice, qué regla de la acción falta en su envoltorio. Solo lectura."""
    modo = srv.conectividad_modo()
    destino = _destino_claves(modo)
    if not destino or not ip:
        return {}
    rc, kh = srv.conectividad_correr(destino)(["cat", conector.SSH_KNOWN_HOSTS])
    huellas = cx.huellas_fijadas(kh) if rc == 0 else {}
    prueba = srv.conectividad_pruebas.get(ip)
    vigente = _vigente(prueba, _clave_conector(srv, modo), huellas.get(ip))
    ctx = {"aprovisionado": ip in huellas, "verificado": bool(vigente and prueba.get("estado") == "verificada"),
           "prueba_en": prueba.get("en") if vigente else None}
    cat = _catalogo(srv)
    if vigente and accion_id in cat:
        eq = next((x for x in _equipos(srv) if x.get("ip") == ip), None)
        b = (eq or {}).get("backend") or backends.BACKEND_DEFECTO
        cat_b = backends.catalogo_para_backend(cat, b)
        faltan = set((prueba.get("reglas") or {}).get("faltan") or [])
        texto = lambda r: f"{r[0]} {r[1]}".strip()
        falta = next((texto(cx._norm(b_bin, a)) for b_bin, a in catalogom.reglas({accion_id: cat_b[accion_id]})
                      if texto(cx._norm(b_bin, a)) in faltan), None)
        if falta:
            ctx["regla_falta"] = falta
    return ctx


def resumen(srv, operador, rol=None):
    modo = srv.conectividad_modo()
    ajustes = cx.cargar(srv.ruta_conectividad) if srv.ruta_conectividad else {"usuario_defecto": None, "equipos": {}}
    clave, huellas = _clave_conector(srv, modo), {}        # la PÚBLICA: la privada no se lee nunca
    destino = None if _desactivada() else _destino_claves(modo)
    if _desactivada():
        clave = None
    alcanzable = False
    if destino:
        correr = srv.conectividad_correr(destino)
        rc3, kh = correr(["cat", conector.SSH_KNOWN_HOSTS])
        huellas = cx.huellas_fijadas(kh) if rc3 == 0 else {}
        alcanzable = modo in _MODOS_EDITABLES or correr(["true"])[0] == 0
        _limpiar_rotacion_huerfana(srv, correr, operador)
    defecto = ajustes.get("usuario_defecto")
    equipos = []
    for e in _equipos(srv):
        aj = ajustes["equipos"].get(e["ip"]) or {}
        equipos.append({**e, "puerto": aj.get("puerto") or 22, "usuario": aj.get("usuario") or defecto or conector.SSH_USUARIO,
                        "ajustado": bool(aj), "huella_fijada": huellas.get(e["ip"]),
                        "ultima_prueba": (lambda p: p if _vigente(p, clave, huellas.get(e["ip"])) else None)(
                            srv.conectividad_pruebas.get(e["ip"])),
                        "operativo": srv.conectividad_operativo.get(e["ip"]),
                        "sin_acceso": fallos.sin_acceso(e["ip"])})
    puede, motivo = _permisos(srv, operador, modo, alcanzable=alcanzable, rol=rol)
    puede_probar, _ = _permisos(srv, operador, modo, alcanzable=alcanzable, rol=rol, solo_diagnostico=True)
    falta_clave = clave is None and alcanzable
    if falta_clave:
        puede, puede_probar, motivo = False, False, "falta la clave del conector: genérala para empezar"
    cat = _catalogo(srv)
    perfil = srv.perfil or {}
    return {"modo": modo, "nodo_gestion": conector.nodo_gestion() if modo == "clave" else None,
            "editable": puede, "motivo_no_editable": motivo,
            "permisos": {"probar": puede_probar, "editar": puede, "motivo": motivo,
                         "generar_clave": falta_clave and _puede_editar(srv, operador, rol=rol) and bool(srv.ruta_conectividad)},
            "falta_clave": falta_clave,
            "usuario_defecto": defecto, "usuario_entorno": conector.SSH_USUARIO,
            "ruta_clave": conector.SSH_CLAVE, "known_hosts": conector.SSH_KNOWN_HOSTS,
            "clave": clave, "equipos": equipos, "cambios": _cambios(srv),
            "papeles": [{"id": k, **v} for k, v in catalogom.PAPELES.items()],
            "backends": backends.listar_backends(),
            "transportes": transportes.listar_transportes(),
            "acciones": [{"id": k, "comando": (v.get("comando") or "").split(";")[0].strip(), "nunca_automatica": bool(v.get("nunca_automatica")),
                          "lista": (catalogom.ACCION_CON_LISTA.get(k) or (None, None))[1]} for k, v in cat.items()],
            "zonas": inv.zonas(perfil), "activos": sorted((perfil.get("activos") or {}).keys()),
            "criticidades": list(inv.CRITICIDADES), "rotacion": _rotacion_vista(srv)}


def _equipo(srv, nombre):
    return next((e for e in _equipos(srv) if e["nombre"] == nombre), None) if isinstance(nombre, str) else None


def _auditar(srv, operador, dimension, clave, antes, despues):
    """Cada prueba, alta o cambio queda en el registro de Conectividad y, si el daemon lo da, también
    en la traza encadenada y firmada (no se puede borrar sin que se note)."""
    if srv.ruta_auditoria_conectividad:
        politica_store.registrar_auditoria(srv.ruta_auditoria_conectividad, operador, dimension, clave, antes, despues)
    estado = getattr(srv, "estado", None)
    if estado is not None:
        estado.auditar_en_traza({"id_decision": f"conectividad~{_ahora()}", "tipo": "auditoria_conectividad",
                                 "timestamp": _ahora(), "operador": operador, "dimension": dimension,
                                 "clave": clave, "antes": antes, "despues": despues})


def _candidatos(srv, e, cuerpo):
    """(usuario, puerto) a probar: lo que viene en el cuerpo (None = quitar el ajuste) o lo guardado."""
    ajustes = cx.cargar(srv.ruta_conectividad) if srv.ruta_conectividad else {"usuario_defecto": None, "equipos": {}}
    aj = ajustes["equipos"].get(e["ip"]) or {}
    puerto = cx.validar_puerto(cuerpo["puerto"]) if "puerto" in cuerpo else aj.get("puerto")
    usuario = cx.validar_usuario(cuerpo["usuario"]) if "usuario" in cuerpo else aj.get("usuario")
    return ajustes, usuario, puerto


def _efectivo(srv, usuario):
    ajustes = cx.cargar(srv.ruta_conectividad) if srv.ruta_conectividad else {}
    return usuario or ajustes.get("usuario_defecto") or conector.SSH_USUARIO


def _probar_api_https(srv, e, operador=None):
    from mdr.accion.conector import ahora_iso
    cfg = e.get("conexion_api") or {}
    url_base = str(cfg.get("url") or "").strip()
    env_var = str(cfg.get("secreto_env") or "").strip()
    pasos = []
    if not url_base:
        pasos.append({"paso": "URL de API configurada", "ok": False, "detalle": "falta conexion_api.url"})
        estado, ok = "sin_aprovisionar", False
    else:
        pasos.append({"paso": "URL de API configurada", "ok": True, "detalle": url_base})
        if not env_var or not os.environ.get(env_var):
            pasos.append({"paso": "credencial en variable de entorno", "ok": False,
                          "detalle": f"define {env_var or 'la variable secreto_env'} en el entorno del daemon"})
            estado, ok = "sin_aprovisionar", False
        else:
            pasos.append({"paso": "credencial en variable de entorno", "ok": True, "detalle": f"{env_var} presente (secreto nunca expuesto)"})
            abrir = getattr(srv, "conectividad_api_abrir", None)
            ej = (transportes.ejecutor_api_https(e.get("backend"), cfg, _abrir=abrir)
                  if abrir else transportes.ejecutor_api_https(e.get("backend"), cfg))
            rc, out = ej(e["ip"], "api check_ip 0.0.0.0")
            auth_err = isinstance(out, str) and ("HTTP 401" in out or "HTTP 403" in out)
            if rc in (0, 1) and not auth_err:
                pasos.append({"paso": "consulta HTTPS de solo lectura", "ok": True, "detalle": "endpoint accesible y autenticado"})
                estado, ok = "verificada", True
            else:
                pasos.append({"paso": "consulta HTTPS de solo lectura", "ok": False, "detalle": (out or f"rc={rc}")[:180]})
                estado, ok = ("sin_aprovisionar" if auth_err else "sin_acceso"), False
    r = {"ok": ok, "estado": estado, "pasos": pasos, "en": ahora_iso(), "puerto": 443,
         "usuario": env_var or "api", "por": operador, "transporte": "api_https",
         "clave_conector": None, "huella_host": None}
    with _lock:
        srv.conectividad_pruebas[e["ip"]] = r
        if ok:
            srv.conectividad_operativo.pop(e["ip"], None)
        try:
            cx.guardar_pruebas(srv.ruta_pruebas, srv.conectividad_pruebas)
        except OSError:
            pass
    if getattr(srv, "puente_db", None) is not None:
        srv.puente_db.sincronizar_prueba_conectividad(e["nombre"], r, operador=operador)
    return r


def _probar(srv, modo, e, usuario, puerto, operador=None):
    if e.get("transporte") == "api_https":
        return _probar_api_https(srv, e, operador=operador)
    from mdr.accion.conector import ahora_iso
    efectivo = _efectivo(srv, usuario)
    esperadas = _esperadas(srv, e)
    listar = srv.conectividad_ejecutor(modo, usuario=efectivo, puerto=puerto or 22, sudo=False) if esperadas else None
    r = cx.probar(srv.conectividad_ejecutor(modo, usuario=efectivo, puerto=puerto or 22), e["ip"],
                  permitido=_permitido(esperadas), listar=listar, esperadas=esperadas)
    # con qué claves se hizo: si cambian (laboratorio recreado, rotación, otra clave del host), deja de valer
    rc, kh = srv.conectividad_correr(modo)(["cat", conector.SSH_KNOWN_HOSTS])
    r = {**r, "en": ahora_iso(), "puerto": puerto or 22, "usuario": efectivo, "por": operador,
         "clave_conector": ((_clave_conector(srv, modo) or {}).get("huella")),
         "huella_host": (cx.huellas_fijadas(kh) if rc == 0 else {}).get(e["ip"])}
    with _lock:
        srv.conectividad_pruebas[e["ip"]] = r
        if r.get("estado") == "verificada":
            srv.conectividad_operativo.pop(e["ip"], None)    # una prueba correcta quita el aviso
        try:
            cx.guardar_pruebas(srv.ruta_pruebas, srv.conectividad_pruebas)
        except OSError:
            pass                    # la prueba vale aunque no se pueda guardar en disco
    if getattr(srv, "puente_db", None) is not None:
        srv.puente_db.sincronizar_prueba_conectividad(e["nombre"], r, operador=operador)
    return r


def _frenar(srv, que, ip, ventana=FRENO_S):
    """Segundos que faltan para poder repetir `que` sobre `ip` (0 = adelante, y se anota)."""
    ahora = time.monotonic()
    with _lock:
        antes = srv.conectividad_ultimo.get((que, ip))
        if antes is not None and ahora - antes < ventana:
            return max(1, int(ventana - (ahora - antes) + 0.999))
        srv.conectividad_ultimo[(que, ip)] = ahora
    return 0


def _ahora():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def post(srv, ruta, cuerpo, operador, rol=None):
    """(estado_http, cuerpo) para los POST de conectividad."""
    if _desactivada():
        return 403, {"error": DESACTIVADA}
    if not isinstance(cuerpo, dict):
        return 400, {"error": "cuerpo invalido"}
    modo = srv.conectividad_modo()
    if ruta == "/api/conectividad/clave-conector":
        return _post_clave_conector(srv, modo, cuerpo, operador, rol=rol)
    solo_diag = ruta in ("/api/conectividad/probar", "/api/conectividad/simular-politica")
    puede, motivo = _permisos(srv, operador, modo, rol=rol, solo_diagnostico=solo_diag)
    if not puede:
        # FAIL-CLOSED: sin operador identificado ni opt-in no se abre ninguna conexión ni se cambia nada
        codigo = 403 if motivo and ("operador" in motivo or "rol" in motivo) else 409
        return codigo, {"error": motivo}
    if ruta == "/api/conectividad/probar":
        e = _equipo(srv, cuerpo.get("equipo"))
        if not e or e["protegido"]:
            return 400, {"error": "equipo desconocido o protegido"}
        try:
            _, usuario, puerto = _candidatos(srv, e, cuerpo)
        except ValueError as ex:
            return 400, {"error": str(ex)}
        espera = _frenar(srv, "probar", e["ip"])
        if espera:
            return 429, {"error": f"espera {espera} s para volver a probar {e['nombre']}", "reintentar_en": espera}
        r = _probar(srv, modo, e, usuario, puerto, operador)
        _auditar(srv, operador, "prueba", e["nombre"], None, {"estado": r["estado"], "reglas": (r.get("reglas") or {}).get("estado")})
        return 200, r
    if ruta == "/api/conectividad/leer-clave-host":
        e = _equipo(srv, cuerpo.get("equipo"))
        if not e or e["protegido"]:
            return 400, {"error": "equipo desconocido o protegido"}
        espera = _frenar(srv, "leer", e["ip"])
        if espera:
            return 429, {"error": f"espera {espera} s para volver a leer {e['nombre']}", "reintentar_en": espera}
        correr = srv.conectividad_correr(modo)
        ajustes = cx.cargar(srv.ruta_conectividad)
        puerto = (ajustes["equipos"].get(e["ip"]) or {}).get("puerto") or 22
        rc, kh = correr(["cat", conector.SSH_KNOWN_HOSTS])
        claves = (cx.claves_de_known_hosts(kh) if rc == 0 else {}).get(e["ip"]) or []
        presentada, tipo = cx.huella_presentada_con_tipo(e["ip"], puerto, correr)
        _auditar(srv, operador, "lectura_clave_host", e["nombre"], None, presentada)
        return 200, {"equipo": e["nombre"], "fijada": cx.huellas_fijadas(kh).get(e["ip"]) if rc == 0 else None,
                     "presentada": presentada, "tipo": tipo,
                     "coincide": bool(presentada and presentada in {h for _, h in claves})}
    if ruta == "/api/conectividad/inventario":
        return _post_inventario(srv, cuerpo, operador)
    if ruta == "/api/conectividad/interpretar-prompt":
        return _post_interpretar_prompt(srv, cuerpo, operador)
    if ruta == "/api/conectividad/simular-politica":
        return _post_simular_politica(srv, cuerpo, operador)
    if ruta == "/api/conectividad/maniobra":
        return _post_maniobra(srv, modo, cuerpo, operador)
    if ruta == "/api/conectividad/inventario/quitar":
        return _post_quitar(srv, cuerpo, operador)
    if ruta == "/api/conectividad/alta":
        return _post_alta(srv, modo, cuerpo, operador)
    if ruta == "/api/conectividad/rotacion":
        return _post_rotacion(srv, modo, cuerpo, operador)
    if ruta == "/api/conectividad/clave-host":
        e = _equipo(srv, cuerpo.get("equipo"))
        if not e or e["protegido"]:
            return 400, {"error": "equipo desconocido o protegido"}
        huella = cuerpo.get("huella")
        if not isinstance(huella, str) or not huella.startswith("SHA256:"):
            return 400, {"error": "huella invalida"}
        correr = srv.conectividad_correr(modo)
        ajustes = cx.cargar(srv.ruta_conectividad)
        puerto = (ajustes["equipos"].get(e["ip"]) or {}).get("puerto") or 22
        with _lock:
            rc, kh = correr(["cat", conector.SSH_KNOWN_HOSTS])
            antes = (cx.huellas_fijadas(kh) if rc == 0 else {}).get(e["ip"])
            if antes and antes != huella and cuerpo.get("reemplazar") is not True:
                # Sustituir una clave ya fijada es el caso de una posible suplantación: no basta con la
                # huella, hay que pedirlo explícitamente (la consola lo hace tras su diálogo).
                return 409, {"error": f"{e['nombre']} ya tiene otra clave fijada ({antes}); sustituirla exige "
                                      "confirmarlo explícitamente (reemplazar)"}
            try:
                nueva = cx.aceptar_clave_host(e["ip"], puerto, huella, conector.SSH_KNOWN_HOSTS, correr)
            except cx.HuellaDistinta as ex:
                return 409, {"error": str(ex)}
            _auditar(srv, operador, "clave_host", e["nombre"], antes, nueva)
            srv.conectividad_pruebas.pop(e["ip"], None)
        return 200, {"equipo": e["nombre"], "huella": nueva}

    # POST /api/conectividad: usuario por defecto, o puerto/usuario de un equipo (probado antes)
    if "usuario_defecto" in cuerpo and "equipo" not in cuerpo:
        try:
            nuevo = cx.validar_usuario(cuerpo["usuario_defecto"])
        except ValueError as ex:
            return 400, {"error": str(ex)}
        with _lock:
            ajustes = cx.cargar(srv.ruta_conectividad)
            antes = ajustes.get("usuario_defecto")
            cx.guardar(srv.ruta_conectividad, {**ajustes, "usuario_defecto": nuevo})
            _auditar(srv, operador, "usuario_defecto", "*", antes, nuevo)
        return 200, {"guardado": True, "usuario_defecto": nuevo}
    e = _equipo(srv, cuerpo.get("equipo"))
    if not e:
        return 400, {"error": "equipo desconocido"}
    if e["protegido"]:
        return 400, {"error": "equipo protegido (canal de gestión del MDR): no se configura desde aquí"}
    try:
        ajustes, usuario, puerto = _candidatos(srv, e, cuerpo)
    except ValueError as ex:
        return 400, {"error": str(ex)}
    prueba = _probar(srv, modo, e, usuario, puerto, operador)
    if not prueba["ok"]:
        return 409, {"guardado": False, "prueba": prueba}
    with _lock:
        ajustes = cx.cargar(srv.ruta_conectividad)
        antes = ajustes["equipos"].get(e["ip"])
        nuevos = cx.con_cambio(ajustes, e["ip"], e["nombre"], puerto, usuario)
        cx.guardar(srv.ruta_conectividad, nuevos)
        _auditar(srv, operador, "equipo", e["nombre"], antes, nuevos["equipos"].get(e["ip"]))
    return 200, {"guardado": True, "prueba": prueba}


# --------------------------------------------------------- clave del conector, desde cero --
def _post_clave_conector(srv, modo, cuerpo, operador, rol=None):
    """Genera el par de claves del conector cuando NO hay ninguno (un despliegue nuevo, sin el script de
    aprovisionamiento). Si ya hay clave, se cambia con la rotación (que no deja a ningún equipo fuera).
    La privada se crea y se queda donde vive el conector; aquí solo vuelve la pública."""
    if not _puede_editar(srv, operador, rol=rol):
        return 403, {"error": "generar la clave exige un administrador identificado por su token"}
    destino = _destino_claves(modo)
    if not destino or not srv.ruta_conectividad:
        return 409, {"error": "el conector está en modo laboratorio (contraseña): no usa clave"}
    if _clave_conector(srv, modo):
        return 409, {"error": "el conector ya tiene clave: para cambiarla, usa la rotación"}
    tipo = cuerpo.get("tipo") or "ed25519"
    if tipo not in ("ed25519", "rsa"):
        return 400, {"error": "tipo: ed25519 o rsa"}
    correr = srv.conectividad_correr(destino)
    import posixpath
    directorio = posixpath.dirname(conector.SSH_CLAVE)
    correr(["mkdir", "-p", directorio])
    correr(["chmod", "700", directorio])
    correr(["rm", "-f", conector.SSH_CLAVE, conector.SSH_CLAVE + ".pub"])     # restos sin pareja (la pública falta)
    args = ["-t", "ed25519"] if tipo == "ed25519" else ["-t", "rsa", "-b", "3072"]
    rc, salida = correr(["ssh-keygen", "-q", *args, "-N", "", "-C", "mdr-conector", "-f", conector.SSH_CLAVE])
    nueva = _clave_conector(srv, modo if modo in _MODOS_EDITABLES else destino)
    if rc != 0 or not nueva:
        return 500, {"error": "no se pudo generar la clave donde vive el conector (¿falta ssh-keygen en el nodo de gestión?)"}
    _auditar(srv, operador, "clave_conector", "generar", None, nueva["huella"])
    return 200, {"clave": nueva}


def _limpiar_rotacion_huerfana(srv, correr, operador):
    """Una rotación en curso cuyo par nuevo ya no existe (laboratorio recreado) se descarta."""
    if not getattr(srv, "ruta_rotacion", None) or not cx.cargar_rotacion(srv.ruta_rotacion):
        return
    if correr(["test", "-f", conector.SSH_CLAVE + ".nueva"])[0] != 0:
        cx.guardar_rotacion(srv.ruta_rotacion, None)
        _auditar(srv, operador, "rotacion", "abandonada", None, "el par nuevo ya no existe")


# ---------------------------------------------------------------- inventario y alta --
def _olvidar_prueba(srv, ip):
    """La última prueba de un equipo deja de valer si cambia su papel (comparaba con otras reglas)."""
    if ip and srv.conectividad_pruebas.pop(ip, None) is not None:
        try:
            cx.guardar_pruebas(srv.ruta_pruebas, srv.conectividad_pruebas)
        except OSError:
            pass


def _post_simular_politica(srv, cuerpo, operador):
    """POST /api/conectividad/simular-politica: evalúa en seco (sin SSH ni escritura) escenarios
    de ataque contra una política candidata de equipo para verificar qué haría el motor antes de guardar."""
    from mdr.motor import reglas_equipo
    nombre = cuerpo.get("equipo")
    e = _equipo(srv, nombre) if nombre else None
    if not e or e["protegido"]:
        return 400, {"error": "equipo desconocido o protegido"}
    cat = _catalogo(srv)
    if not cat:
        return 503, {"error": "catálogo de acciones no disponible"}
    cand = cuerpo.get("candidata") if isinstance(cuerpo.get("candidata"), dict) else {}
    try:
        reglas = inv.validar_reglas(cat, {
            "papel": cand.get("papel") or e.get("papel") or "servidor",
            "backend": cand.get("backend") or e.get("backend") or backends.BACKEND_DEFECTO,
            "acciones": cand.get("acciones") if cand.get("acciones") is not None else (e.get("acciones") or list(catalogom.PAPELES["servidor"]["acciones"])),
            "servicios": cand.get("servicios") if cand.get("servicios") is not None else (e.get("servicios") or []),
            "servicios_protegidos": cand.get("servicios_protegidos") if cand.get("servicios_protegidos") is not None else (e.get("servicios_protegidos") or []),
            "cuentas": cand.get("cuentas") if cand.get("cuentas") is not None else (e.get("cuentas") or []),
            "cuentas_cualquiera": cand.get("cuentas_cualquiera", e.get("cuentas_cualquiera") is True),
            "puertos_bloqueables": cand.get("puertos_bloqueables") if cand.get("puertos_bloqueables") is not None else (e.get("puertos_bloqueables") or []),
            "puertos_protegidos": cand.get("puertos_protegidos") if cand.get("puertos_protegidos") is not None else (e.get("puertos_protegidos") or []),
            "origenes_protegidos": cand.get("origenes_protegidos") if cand.get("origenes_protegidos") is not None else (e.get("origenes_protegidos") or []),
            "ttl_defecto_min": cand.get("ttl_defecto_min", e.get("ttl_defecto_min")),
            "reglas_triaje": cand.get("reglas_triaje") if cand.get("reglas_triaje") is not None else (e.get("reglas_triaje") or []),
        })
    except ValueError as ex:
        return 400, {"error": str(ex)}
    inventario_tmp = _inventario(srv)
    inventario_tmp["equipos"][nombre] = {**(inventario_tmp["equipos"].get(nombre) or {}), **reglas, "nuevo": False, "ip": e["ip"]}
    perfil_cand = inv.fusionar(srv._perfil_canonico, inventario_tmp)
    escenarios = cuerpo.get("escenarios")
    if not isinstance(escenarios, list) or not escenarios:
        escenarios = [
            {"nombre": "Ataque web HTTP (80/tcp)", "origen_ip": "203.0.113.50", "puerto_destino": 80, "protocolo": "tcp", "servicio": "http"},
            {"nombre": "Ataque HTTPS (443/tcp)", "origen_ip": "203.0.113.50", "puerto_destino": 443, "protocolo": "tcp", "servicio": "https"},
            {"nombre": "Fuerza bruta SSH (22/tcp)", "origen_ip": "203.0.113.50", "puerto_destino": 22, "protocolo": "tcp", "servicio": "ssh"},
        ]
    res = reglas_equipo.simular(perfil_cand, cat, nombre, escenarios)
    backend = reglas["backend"]
    cat_b = backends.catalogo_para_backend(cat, backend)
    for fila in res:
        acc = fila.get("accion_final")
        params = fila.get("params") or {}
        if acc and acc in cat_b:
            try:
                fila["comando_preview"] = cat_b[acc]["comando"].format(**params)
            except Exception:
                fila["comando_preview"] = cat_b[acc]["comando"]
        else:
            fila["comando_preview"] = None
    return 200, {"equipo": nombre, "backend": backend, "resultados": res}


_OPERACIONES_MANIOBRA = {
    "bloquear_ip": ("BLOQUEAR_IP", "aplicar"),
    "liberar_ip": ("BLOQUEAR_IP", "liberar"),
    "bloquear_ip_puerto": ("BLOQUEAR_IP_PUERTO", "aplicar"),
    "liberar_ip_puerto": ("BLOQUEAR_IP_PUERTO", "liberar"),
    "bloquear_puerto": ("BLOQUEAR_PUERTO", "aplicar"),
    "liberar_puerto": ("BLOQUEAR_PUERTO", "liberar"),
    "bloquear_puerto_udp": ("BLOQUEAR_PUERTO_UDP", "aplicar"),
    "liberar_puerto_udp": ("BLOQUEAR_PUERTO_UDP", "liberar"),
    "bloquear_destino": ("BLOQUEAR_DESTINO", "aplicar"),
    "liberar_destino": ("BLOQUEAR_DESTINO", "liberar"),
    "bloquear_destino_puerto": ("BLOQUEAR_DESTINO_PUERTO", "aplicar"),
    "liberar_destino_puerto": ("BLOQUEAR_DESTINO_PUERTO", "liberar"),
    "parar_servicio": ("CERRAR_SERVICIO", "aplicar"),
    "arrancar_servicio": ("CERRAR_SERVICIO", "liberar"),
}


def _post_maniobra(srv, modo, cuerpo, operador):
    """POST /api/conectividad/maniobra: ejecución o liberación directa auditada (bloquear/liberar
    IP, IP+puerto, puerto TCP/UDP, destino o servicio) respetando RF-15, RF-18, RF-19 y la política del equipo."""
    from datetime import timedelta
    from mdr.accion import verificacion
    from mdr.motor import actores, perfil as perfilm, reglas_equipo
    from mdr.servicio import traza

    if cuerpo.get("confirmar") is not True:
        return 400, {"error": "falta confirmar: true"}
    motivo = str(cuerpo.get("motivo") or "").strip()[:200]
    if len(motivo) < 3:
        return 400, {"error": "indica un motivo breve (mínimo 3 caracteres) para la traza de auditoría"}
    e = _equipo(srv, cuerpo.get("equipo"))
    if not e or e["protegido"]:
        return 400, {"error": "equipo desconocido o protegido (canal de gestión RF-19)"}
    op = str(cuerpo.get("operacion") or "").strip()
    if op not in _OPERACIONES_MANIOBRA:
        return 400, {"error": f"operación desconocida: {op!r}"}
    accion_id, sentido = _OPERACIONES_MANIOBRA[op]
    cat = _catalogo(srv)
    if accion_id not in cat:
        return 400, {"error": f"acción {accion_id} no disponible en el catálogo"}

    # Construcción y validación estricta de parámetros
    params = {}
    if accion_id in ("BLOQUEAR_IP", "BLOQUEAR_IP_PUERTO", "BLOQUEAR_DESTINO", "BLOQUEAR_DESTINO_PUERTO"):
        ip_obj = str(cuerpo.get("ip") or "").strip()
        if not actores.es_ipv4(ip_obj):
            return 400, {"error": "ip: se requiere una dirección IPv4 válida"}
        gestion = (srv.perfil or {}).get("ip_gestion")
        if gestion and actores._coincide(ip_obj, gestion):
            return 400, {"error": "no se permite bloquear la IP del canal de gestión (RF-19)"}
        if sentido == "aplicar" and reglas_equipo._ip_en_lista(ip_obj, e.get("origenes_protegidos") or []):
            return 409, {"error": f"{ip_obj} está en la lista de orígenes protegidos de {e['nombre']}"}
        params["ip"] = ip_obj
    if accion_id in ("BLOQUEAR_IP_PUERTO", "BLOQUEAR_PUERTO", "BLOQUEAR_PUERTO_UDP", "BLOQUEAR_DESTINO_PUERTO"):
        try:
            p = int(cuerpo.get("puerto"))
            assert 1 <= p <= 65535
        except (TypeError, ValueError, AssertionError):
            return 400, {"error": "puerto: entero válido entre 1 y 65535"}
        proto = "udp" if accion_id == "BLOQUEAR_PUERTO_UDP" else str(cuerpo.get("proto") or "tcp").strip().lower()
        if proto not in ("tcp", "udp"):
            return 400, {"error": "proto: tcp o udp"}
        if sentido == "aplicar":
            if f"{p}/{proto}" in (e.get("puertos_protegidos") or []):
                return 409, {"error": f"puerto {p}/{proto} protegido en {e['nombre']}: prohibido bloquearlo"}
            bloq = e.get("puertos_bloqueables") or []
            if bloq and f"{p}/{proto}" not in bloq:
                return 409, {"error": f"puerto {p}/{proto} fuera de los puertos autorizados de {e['nombre']}"}
        params["puerto"] = p
        if accion_id in ("BLOQUEAR_IP_PUERTO", "BLOQUEAR_DESTINO_PUERTO"):
            params["proto"] = proto
    if accion_id == "CERRAR_SERVICIO":
        svc = str(cuerpo.get("servicio") or "").strip()
        if not catalogom._VALOR_SEGURO.match(svc):
            return 400, {"error": "servicio: nombre inválido"}
        if sentido == "aplicar" and svc.lower() in ("ssh", "sshd", "openssh-server"):
            return 409, {"error": "prohibido detener SSH: cortaría el plano de gestión (RF-19)"}
        if sentido == "aplicar" and svc.lower() in {s.lower() for s in (e.get("servicios_protegidos") or [])}:
            return 409, {"error": f"servicio «{svc}» protegido en {e['nombre']}"}
        if e.get("papel") and svc not in (e.get("servicios") or []):
            return 409, {"error": f"servicio «{svc}» no está en la lista de servicios autorizados de {e['nombre']}"}
        params["servicio"] = svc

    # Verificar que el papel del equipo admite la acción
    if e.get("papel"):
        den = perfilm.papel_deniega(srv.perfil, accion_id, e["nombre"], params, nodo=e["nombre"])
        if den:
            return 409, {"error": den}

    ttl_min = None
    expira_en = None
    if sentido == "aplicar" and cuerpo.get("ttl_min") not in (None, ""):
        try:
            ttl_min = reglas_equipo._ttl_val(cuerpo.get("ttl_min"))
        except ValueError as ex:
            return 400, {"error": str(ex)}
        if ttl_min:
            expira_en = (datetime.now(timezone.utc) + timedelta(minutes=ttl_min)).isoformat(timespec="seconds")

    backend = e.get("backend") or backends.BACKEND_DEFECTO
    cat_b = backends.catalogo_para_backend(cat, backend)
    _, usuario, puerto_ssh = _candidatos(srv, e, {})
    efectivo = _efectivo(srv, usuario)
    # Permite inyectar ejecutor en tests (srv.conectividad_ejecutor) o usar el transporte del equipo
    if e.get("transporte") in ("api_https", "docker_exec", "ssh_windows", "ssh_routeros"):
        ejecutor = transportes.ejecutor_para_equipo(e, modo, usuario=efectivo, puerto=puerto_ssh or 22)
    else:
        ejecutor = srv.conectividad_ejecutor(modo, usuario=efectivo, puerto=puerto_ssh or 22)

    ahora = _ahora()
    id_man = f"man~{ahora}"
    orden = {
        "decision_id": id_man, "accion_id": accion_id, "nodo_objetivo": e["nombre"],
        "nodo_ip": e["ip"], "params": params, "impacto": cat[accion_id]["impacto"],
        **({"backend": backend} if backend != backends.BACKEND_DEFECTO else {}),
        **({"ttl_min": ttl_min, "expira_en": expira_en} if ttl_min else {}),
    }

    if sentido == "aplicar":
        if accion_id == "CERRAR_SERVICIO":
            # `ss -lntu` devuelve rc=0 siempre: ejecutamos `stop` explícitamente sin cortocircuito de idempotencia.
            cmd_ejec = cat_b[accion_id]["comando"].format(**params)
            rc, out = ejecutor(e["ip"], cmd_ejec)
            ok = rc == 0
            ejec = {"decision_id": id_man, "accion_id": accion_id, "nodo": e["nombre"],
                    "comando_ejecutado": cmd_ejec, "codigo_salida": rc, "salida": out[:600],
                    "exito": ok, "idempotente": False, "timestamp": ahora, "ejecutado_en": ahora}
            verif = {"verificado": ok, "evidencia": out[:300]}
        else:
            ejec = conector.ejecutar_orden(orden, cat, ejecutor, ahora)
            verif = verificacion.confirmar(orden, cat, ejecutor) if ejec.get("exito") else {"verificado": False, "evidencia": ""}
            ok = bool(ejec.get("exito") and verif.get("verificado"))
            cmd_ejec = ejec.get("comando_ejecutado")
        reg_traza = {
            "tipo": "maniobra_manual", "id_decision": id_man, "timestamp": ahora, "decidido_en": ahora,
            "activo": e["nombre"], "operador": operador, "operacion": op, "motivo": motivo,
            "accion_final": accion_id, "orden": orden, "ejecucion": ejec, "verificacion": verif,
        }
    else:
        rev_tpl = cat_b[accion_id].get("reversion_cmd")
        ver_tpl = cat_b[accion_id].get("verificacion")
        cmd_ejec = rev_tpl.format(**params)
        rc, out = ejecutor(e["ip"], cmd_ejec)
        rc_v, out_v = (ejecutor(e["ip"], ver_tpl.format(**params)) if ver_tpl and accion_id != "CERRAR_SERVICIO" else (1, ""))
        ok = (rc == 0) if accion_id == "CERRAR_SERVICIO" else (rc == 0 and rc_v != 0)
        reg_traza = {
            "tipo": "maniobra_manual", "id_decision": id_man, "timestamp": ahora, "decidido_en": ahora,
            "activo": e["nombre"], "operador": operador, "operacion": op, "motivo": motivo,
            "accion_final": accion_id, "comando_ejecutado": cmd_ejec,
            "codigo_salida": rc, "salida": (out + out_v)[:600], "exito": ok,
        }

    # Escribir en la traza encadenada SHA-256 (si el daemon tiene ruta_traza)
    ruta_traza = getattr(srv, "ruta_traza", None)
    estado = getattr(srv, "estado", None)
    revertidos_ids = []
    if ruta_traza and os.path.exists(os.path.dirname(os.path.abspath(ruta_traza))):
        from mdr.accion import contenciones
        with traza.abrir_append(ruta_traza) as f:
            previos = traza.leer_registros(ruta_traza)
            cadena = traza.Cadena(f, traza.ultimo_hash(ruta_traza), n=len(previos),
                                  nombre=os.path.basename(ruta_traza), linaje=traza.linaje_de(previos),
                                  ruta=ruta_traza)
            cadena.escribir(reg_traza)
            if sentido == "liberar" and ok:
                if params.get("ip") and params.get("puerto"):
                    objetivo = f"{params['ip']}:{params['puerto']}/{params.get('proto') or 'tcp'}"
                elif params.get("puerto") and not params.get("ip"):
                    objetivo = f"{params['puerto']}/{'udp' if accion_id == 'BLOQUEAR_PUERTO_UDP' else 'tcp'}"
                else:
                    objetivo = params.get("ip") or params.get("servicio")
                for act in contenciones.activas(previos, cat):
                    if act.get("objetivo") == objetivo and act.get("nodo") == e["nombre"] and act.get("accion_id") == accion_id:
                        cadena.escribir({
                            "tipo": "reversion",
                            "id_decision_revertida": act.get("id_decision"),
                            "indice_revertido": act["indice"],
                            "accion_id": accion_id,
                            "nodo": e["nombre"],
                            "comando_ejecutado": cmd_ejec,
                            "codigo_salida": rc,
                            "salida": f"liberado mediante maniobra manual ({op})",
                            "exito": True,
                            "motivo": motivo,
                            "operador": operador,
                            "timestamp": ahora,
                        })
                        if act.get("id_decision"):
                            revertidos_ids.append(act["id_decision"])
    if revertidos_ids and estado is not None:
        estado.olvidar(revertidos_ids)
    _auditar(srv, operador, "maniobra", e["nombre"], None,
             {"operacion": op, "params": params, "exito": ok, "motivo": motivo, **({"ttl_min": ttl_min} if ttl_min else {})})
    if estado is not None:
        estado.anotar_linea(f"⚙ maniobra {op} en {e['nombre']} ({params}) -> {'OK' if ok else 'FALLÓ'} · por {operador}")
    return (200 if ok else 409), {
        "ok": ok, "operacion": op, "equipo": e["nombre"], "comando": cmd_ejec,
        "params": params, "ttl_min": ttl_min, "expira_en": expira_en,
        "error": None if ok else "el comando falló o no pudo verificarse en el equipo",
    }


def _post_interpretar_prompt(srv, cuerpo, operador):
    """POST /api/conectividad/interpretar-prompt: traduce lenguaje natural a propuesta cerrada
    de papel, backend, acciones y postura (sin escribir nada hasta que el operador confirme)."""
    from mdr.explicacion import traductor_politica as tp
    prompt = cuerpo.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        return 400, {"error": "describe qué equipo es y qué acciones se pueden o no bloquear"}
    if len(prompt.strip()) > tp.MAX_PROMPT:
        return 400, {"error": f"la descripción supera el límite de {tp.MAX_PROMPT} caracteres"}
    nombre_eq = cuerpo.get("equipo")
    e = _equipo(srv, nombre_eq) if nombre_eq else None
    if e and e["protegido"]:
        return 400, {"error": "equipo protegido (canal de gestión del MDR): no se configura desde aquí"}
    clave_freno = f"{operador}:{nombre_eq or '*'}"
    espera = _frenar(srv, "prompt", clave_freno, ventana=FRENO_PROMPT_S)
    if espera:
        return 429, {"error": f"espera {espera} s antes de volver a interpretar un prompt", "reintentar_en": espera}
    cat = _catalogo(srv)
    if not cat:
        return 503, {"error": "catálogo de acciones no disponible"}
    ajustes = cx.cargar(srv.ruta_conectividad) if srv.ruta_conectividad else {"usuario_defecto": None, "equipos": {}}
    usuario_eq = ((ajustes["equipos"].get(e["ip"]) or {}).get("usuario") if e else None) or ajustes.get("usuario_defecto") or conector.SSH_USUARIO
    equipo_ctx = dict(e) if e else ({"nombre": str(nombre_eq).strip()} if isinstance(nombre_eq, str) and nombre_eq.strip() else None)
    usar_llm = cuerpo.get("usar_llm", True) is not False
    gen = getattr(srv, "conectividad_traductor_llm", None)
    try:
        res = tp.interpretar_y_compilar(
            prompt, cat, equipo=equipo_ctx, perfil=srv._perfil_base, usuario_conector=usuario_eq,
            usar_llm=usar_llm, generador=gen,
        )
    except ValueError as ex:
        return 400, {"error": str(ex)}
    prop = res["propuesta"]
    _auditar(srv, operador, "prompt_interpretado", (equipo_ctx or {}).get("nombre") or "(nuevo)", None, {
        "origen": res["origen"], "modelo": res.get("modelo"), "backend": prop["backend"],
        "papel": prop["papel"], "acciones": len(prop["acciones_efectivas"]), "prompt_hash": res["prompt_hash"],
    })
    return 200, res


def _aplicar_politica_equipo(srv, nombre, postura, operador):
    """Aplica opcionalmente el override de automatización del equipo en Políticas respetando la
    precedencia de politica.yml (solo endurece, nunca afloja). Devuelve (valor_aplicado, aviso)."""
    from mdr.motor import perfil as perfilm
    mapa = {"con_analista": "humano_siempre", "si_hay_certeza": "automatica_si_confianza"}
    valor = mapa.get(postura)
    if not valor:
        return None, None
    ruta_ov = getattr(srv, "ruta_overlay", None)
    if not ruta_ov:
        return None, "la edición de Políticas no está habilitada en este arranque"
    base = srv._perfil_base
    if nombre not in (base.get("activos") or {}):
        return None, "el equipo aún está pendiente: aplica su postura en Políticas tras completar el alta"
    if perfilm.cambio_afloja(base, "overrides_por_activo", nombre, valor):
        return None, "la política base ya exige analista en este equipo: la consola solo puede endurecer, no aflojar"
    lock = getattr(srv, "_politica_lock", None) or threading.Lock()
    with lock:
        ov_ant = politica_store.cargar_overlay(ruta_ov)
        ov_nuevo = politica_store.aplicar_cambio(ov_ant, "activo", nombre, valor)
        candidato = perfilm.fusionar_politicas(base, ov_nuevo)
        nuevos = [a for a in perfilm.validar(candidato) if a not in perfilm.validar(base)]
        if nuevos:
            return None, f"cambio de política descartado por validación ({nuevos[0]})"
        antes = ((ov_ant.get("overrides_por_activo") or {}).get(nombre) or {}).get("automatizacion")
        politica_store.guardar_overlay(ruta_ov, ov_nuevo)
        srv.perfil = candidato
        if getattr(srv, "ruta_auditoria", None):
            politica_store.registrar_auditoria(srv.ruta_auditoria, operador, "activo", nombre, antes, valor)
    _auditar(srv, operador, "politica_equipo", nombre, antes, valor)
    return valor, None


def _post_inventario(srv, cuerpo, operador):
    """Alta de un equipo nuevo (queda PENDIENTE) o cambio del papel, backend y reglas de uno existente."""
    nombre = cuerpo.get("nombre")
    cat = _catalogo(srv)
    try:
        reglas = inv.validar_reglas(cat, cuerpo)
    except ValueError as ex:
        return 400, {"error": str(ex)}
    prompt_hash = cuerpo.get("prompt_hash")
    if isinstance(prompt_hash, str) and prompt_hash.startswith("sha256:") and len(prompt_hash) <= 32:
        prompt_hash_ok = prompt_hash
    else:
        prompt_hash_ok = None
    with _lock:
        inventario = _inventario(srv)
        previo = inventario["equipos"].get(nombre)
        existente = _equipo(srv, nombre)
        if existente and existente["protegido"]:
            return 400, {"error": "equipo protegido (canal de gestión del MDR): no se configura desde aquí"}
        if existente and not (previo or {}).get("nuevo"):
            nuevo = {**reglas, "nuevo": False, "ip": existente.get("ip")}   # equipo del perfil: su papel (y su IP: lo sigue)
        elif previo and previo.get("nuevo") and previo.get("estado") == "activo":
            nuevo = {**previo, **reglas}                               # ya dado de alta: solo su papel
        else:
            otros = {"equipos": {k: v for k, v in inventario["equipos"].items() if k != nombre}}
            try:
                datos = inv.validar_alta(srv._perfil_canonico, otros, cuerpo)
            except ValueError as ex:
                return 400, {"error": str(ex)}
            nuevo = {**datos, **reglas, "nuevo": True, "estado": "pendiente"}
        nuevo = {**nuevo, "actualizado_por": operador, "actualizado_en": _ahora(),
                 **({"prompt_hash": prompt_hash_ok} if prompt_hash_ok else {})}
        inventario["equipos"][nombre] = nuevo
        inv.guardar(srv.ruta_inventario, inventario)
        _auditar(srv, operador, "inventario", nombre, previo, nuevo)
        _olvidar_prueba(srv, (existente or {}).get("ip") or nuevo.get("ip"))
    if getattr(srv, "puente_db", None) is not None:
        srv.puente_db.sincronizar_equipo(nombre, nuevo, operador=operador)
    _reaplicar_perfil(srv)
    pol_aplicada, pol_aviso = (None, None)
    if cuerpo.get("aplicar_politica") is True and cuerpo.get("automatizacion_equipo"):
        pol_aplicada, pol_aviso = _aplicar_politica_equipo(srv, nombre, cuerpo.get("automatizacion_equipo"), operador)
    resp = {"equipo": nombre, "alta": "pendiente" if nuevo.get("nuevo") and nuevo.get("estado") != "activo" else None}
    if pol_aplicada:
        resp["politica_aplicada"] = pol_aplicada
    if pol_aviso:
        resp["politica_aviso"] = pol_aviso
    return 200, resp


def _post_quitar(srv, cuerpo, operador):
    """Quita un alta pendiente, o el papel de un equipo (vuelve al catálogo completo)."""
    nombre = cuerpo.get("nombre")
    with _lock:
        inventario = _inventario(srv)
        previo = inventario["equipos"].get(nombre)
        if not previo:
            return 400, {"error": "ese equipo no tiene nada en el inventario operativo"}
        if previo.get("nuevo") and previo.get("estado") == "activo":
            return 409, {"error": "un equipo ya dado de alta no se borra desde aquí: quita su papel, o bórralo de "
                                  f"{os.path.basename(srv.ruta_inventario or 'inventario-operativo.yml')} y reinicia el daemon"}
        del inventario["equipos"][nombre]
        inv.guardar(srv.ruta_inventario, inventario)
        _auditar(srv, operador, "inventario", nombre, previo, None)
        _olvidar_prueba(srv, ((_equipo(srv, nombre) or {}).get("ip")) or previo.get("ip"))
    _reaplicar_perfil(srv)
    return 200, {"equipo": nombre, "quitado": True}


def _post_alta(srv, modo, cuerpo, operador):
    """Pendiente -> activo: exige su clave del host fijada (la huella que se confirma aquí) y la prueba
    completa en verde. Solo entonces el motor puede contener en el equipo."""
    nombre = cuerpo.get("equipo")
    e = _equipo(srv, nombre)
    if not e or e.get("alta") != "pendiente":
        return 400, {"error": "no hay un alta pendiente de ese equipo"}
    if e.get("transporte") != "api_https":
        correr = srv.conectividad_correr(modo)
        rc, kh = correr(["cat", conector.SSH_KNOWN_HOSTS])
        fijada = (cx.huellas_fijadas(kh) if rc == 0 else {}).get(e["ip"])
        if not fijada or fijada != cuerpo.get("huella"):
            return 409, {"error": "fija antes la clave del host del equipo con la huella que imprimió el paquete"}
    _, usuario, puerto = _candidatos(srv, e, {})
    prueba = _probar(srv, modo, e, usuario, puerto, operador)
    _auditar(srv, operador, "prueba", e["nombre"], None, {"estado": prueba["estado"], "reglas": (prueba.get("reglas") or {}).get("estado")})
    if not prueba["ok"]:
        return 409, {"error": "la prueba no pasa: el alta no se completa", "prueba": prueba}
    with _lock:
        inventario = _inventario(srv)
        previo = inventario["equipos"][nombre]
        inventario["equipos"][nombre] = {**previo, "estado": "activo", "alta_por": operador, "alta_en": _ahora()}
        inv.guardar(srv.ruta_inventario, inventario)
        _auditar(srv, operador, "alta", nombre, "pendiente", "activo")
    _reaplicar_perfil(srv)
    return 200, {"equipo": nombre, "alta": "activo", "prueba": prueba}


def paquete(srv, equipo, formato, operador):
    """GET /api/conectividad/paquete: el paquete de alta (o de corrección) de un equipo."""
    if _desactivada():
        return 403, {"error": DESACTIVADA}
    modo = srv.conectividad_modo()
    if modo not in _MODOS_EDITABLES:
        return 409, {"error": _motivo_no_editable(modo)}
    e = _equipo(srv, equipo)
    if not e or e["protegido"]:
        return 400, {"error": "equipo desconocido o protegido"}
    rc, pub = srv.conectividad_correr(modo)(["cat", conector.SSH_CLAVE + ".pub"])
    ajustes = cx.cargar(srv.ruta_conectividad) if srv.ruta_conectividad else {"usuario_defecto": None, "equipos": {}}
    usuario = (ajustes["equipos"].get(e["ip"]) or {}).get("usuario") or ajustes.get("usuario_defecto") or conector.SSH_USUARIO
    cat = _catalogo(srv)
    backend = e.get("backend") or backends.BACKEND_DEFECTO
    generado = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC") + (f" por {operador}" if operador else "")
    b_info = backends.BACKENDS.get(backend) or {}
    if b_info.get("familia") in ("windows", "red", "api"):
        nombre, contenido = backends.paquete_no_posix(
            backend, e, usuario, (pub or "").strip() if rc == 0 else "", generado,
            ip_gestion=(srv.perfil or {}).get("ip_gestion"),
        )
        return 200, {"nombre": nombre, "contenido": contenido, "formato": formato}
    reglas = catalogom.reglas_de_equipo(cat, e.get("acciones") if e.get("papel") else None, e.get("servicios"), e.get("cuentas"),
                                        e.get("cuentas_cualquiera") is True, backend=backend)
    try:
        env = catalogom.envoltorio_de_equipo(cat, e.get("acciones") if e.get("papel") else None, e.get("servicios"),
                                             e.get("cuentas"), e.get("cuentas_cualquiera") is True, usuario=usuario,
                                             backend=backend,
                                             puertos_bloqueables=e.get("puertos_bloqueables") or (),
                                             puertos_protegidos=e.get("puertos_protegidos") or ())
        init_sh = backends.init_script(backend, (srv.perfil or {}).get("ip_gestion"))
        nombre, contenido = cx.paquete(formato, e, usuario, pub if rc == 0 else "", reglas, generado, envoltorio=env,
                                       init_sh=init_sh)
    except ValueError as ex:
        return 400, {"error": str(ex)}
    return 200, {"nombre": nombre, "contenido": contenido, "formato": formato}


# --------------------------------------------------------------------------- rotación --
def _contenibles(srv):
    return [e for e in resumen_equipos_con_huella(srv) if not e["protegido"] and e.get("alta") != "pendiente" and e.get("huella_fijada")]


def resumen_equipos_con_huella(srv):
    modo = srv.conectividad_modo()
    rc, kh = srv.conectividad_correr(modo)(["cat", conector.SSH_KNOWN_HOSTS])
    huellas = cx.huellas_fijadas(kh) if rc == 0 else {}
    return [{**e, "huella_fijada": huellas.get(e["ip"])} for e in _equipos(srv)]


def _post_rotacion(srv, modo, cuerpo, operador):
    accion = cuerpo.get("accion")
    correr = srv.conectividad_correr(modo)
    actual, nueva = conector.SSH_CLAVE, conector.SSH_CLAVE + ".nueva"
    estado = cx.cargar_rotacion(srv.ruta_rotacion)
    if accion == "iniciar":
        if estado:
            return 409, {"error": "ya hay una rotación en curso"}
        rc, pub = correr(["cat", actual + ".pub"])
        pub_actual = cx.clave_publica_valida((pub or "").strip().splitlines()[-1] if rc == 0 and pub else "")
        if not pub_actual:
            return 409, {"error": "no se pudo leer la clave pública actual del conector"}
        correr(["rm", "-f", nueva, nueva + ".pub"])
        tipo = ["-t", "ed25519"] if pub_actual.startswith("ssh-ed25519") else ["-t", "rsa", "-b", "3072"]
        rc, out = correr(["ssh-keygen", "-q", *tipo, "-N", "", "-C", "mdr-conector", "-f", nueva])
        rc2, pub2 = correr(["cat", nueva + ".pub"])
        pub_nueva = cx.clave_publica_valida((pub2 or "").strip()) if rc == 0 and rc2 == 0 else None
        if not pub_nueva:
            correr(["rm", "-f", nueva, nueva + ".pub"])
            return 500, {"error": "no se pudo generar el par nuevo en el nodo del conector (¿falta ssh-keygen?)"}
        estado = {"estado": "en_curso", "iniciada_por": operador, "en": _ahora(), "publica_actual": pub_actual,
                  "publica_nueva": pub_nueva, "equipos": {e["nombre"]: {} for e in _contenibles(srv)}}
        cx.guardar_rotacion(srv.ruta_rotacion, estado)
        _auditar(srv, operador, "rotacion", "iniciar", cx.huella_de(pub_actual)[0], cx.huella_de(pub_nueva)[0])
        return 200, {"rotacion": _rotacion_vista(srv)}
    if not estado:
        return 409, {"error": "no hay ninguna rotación en curso"}
    equipos = {e["nombre"]: e for e in _contenibles(srv)}
    filas = estado.setdefault("equipos", {})
    viejo, nuevo = cx.cuerpo_clave(estado["publica_actual"]), cx.cuerpo_clave(estado["publica_nueva"])
    if accion == "preparar":
        for n, e in equipos.items():
            f = filas.setdefault(n, {})
            if f.get("retirada"):
                continue
            _, usuario, puerto = _candidatos(srv, e, {})
            u = _efectivo(srv, usuario)
            if not f.get("anadida"):
                rc, out = srv.conectividad_ejecutor(modo, usuario=u, puerto=puerto or 22, sudo=False, claves=[actual])(
                    e["ip"], cx.cmd_anadir_clave(estado["publica_nueva"]))
                f.update({"anadida": rc == 0, "error": None if rc == 0 else "no se pudo añadir la clave nueva"})
            if f.get("anadida"):
                rc, _ = srv.conectividad_ejecutor(modo, usuario=u, puerto=puerto or 22, claves=[nueva])(
                    e["ip"], _permitido(_esperadas(srv, e)) or cx.COMANDO_PERMITIDO)
                f.update({"probada": rc == 0, "error": None if rc == 0 else "la clave nueva no entra"})
        cx.guardar_rotacion(srv.ruta_rotacion, estado)
        _auditar(srv, operador, "rotacion", "preparar", None, {n: f for n, f in filas.items()})
        return 200, {"rotacion": _rotacion_vista(srv)}
    if accion == "retirar":
        for n, e in equipos.items():
            f = filas.setdefault(n, {})
            if f.get("probada") and not f.get("retirada"):
                _, usuario, puerto = _candidatos(srv, e, {})
                rc, _ = srv.conectividad_ejecutor(modo, usuario=_efectivo(srv, usuario), puerto=puerto or 22, sudo=False,
                                                  claves=[nueva])(e["ip"], cx.cmd_quitar_clave(viejo, nuevo))
                f.update({"retirada": rc == 0, "error": None if rc == 0 else "no se pudo retirar la clave vieja"})
        cx.guardar_rotacion(srv.ruta_rotacion, estado)
        _auditar(srv, operador, "rotacion", "retirar", None, {n: f for n, f in filas.items()})
        return 200, {"rotacion": _rotacion_vista(srv)}
    if accion == "finalizar":
        faltan = [n for n in equipos if not (filas.get(n) or {}).get("retirada")]
        if faltan:
            return 409, {"error": "la clave vieja sigue en algunos equipos: si se finaliza, el conector dejaría de entrar en ellos",
                         "faltan": faltan}
        for a, b in ((actual, actual + ".anterior"), (actual + ".pub", actual + ".anterior.pub"),
                     (nueva, actual), (nueva + ".pub", actual + ".pub")):
            rc, out = correr(["mv", "-f", a, b])
            if rc != 0:
                return 500, {"error": f"no se pudo mover {a}: revisa el nodo del conector"}
        cx.guardar_rotacion(srv.ruta_rotacion, None)
        _auditar(srv, operador, "rotacion", "finalizar", cx.huella_de(estado["publica_actual"])[0], cx.huella_de(estado["publica_nueva"])[0])
        return 200, {"rotacion": None}
    if accion == "cancelar":
        retiradas = [n for n, f in filas.items() if f.get("retirada")]
        if retiradas:
            return 409, {"error": "en algunos equipos ya solo queda la clave nueva: termina la rotación", "retiradas": retiradas}
        for n, e in equipos.items():
            if (filas.get(n) or {}).get("anadida"):
                _, usuario, puerto = _candidatos(srv, e, {})
                srv.conectividad_ejecutor(modo, usuario=_efectivo(srv, usuario), puerto=puerto or 22, sudo=False, claves=[actual])(
                    e["ip"], cx.cmd_quitar_clave(nuevo, viejo))
        correr(["rm", "-f", nueva, nueva + ".pub"])
        cx.guardar_rotacion(srv.ruta_rotacion, None)
        _auditar(srv, operador, "rotacion", "cancelar", None, None)
        return 200, {"rotacion": None}
    return 400, {"error": "accion desconocida"}
