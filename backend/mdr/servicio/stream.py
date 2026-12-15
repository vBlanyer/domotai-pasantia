"""Runner en streaming (daemon / listener MDR): escucha alertas de Wazuh sin cerrarse y las pasa
por el pipeline existente (ingesta -> agrupacion -> triaje -> explicabilidad -> validacion ->
mitigacion -> traza) en tiempo real. Es una capa de orquestacion: no reimplementa logica del motor.

La fuente de lineas es inyectable (fichero seguido estilo `tail -f`, o stdin), lo que hace el bucle
testeable con una lista y resuelve que en el laboratorio el `alerts.json` de Wazuh vive dentro del
contenedor: se canaliza `docker exec ... tail -F ... | python3 -m mdr.servicio.stream -`.
"""
import collections, hashlib, io, json, os, select, sys, threading, time
import yaml
from mdr.entrada import ingesta, adaptador_wazuh
from mdr.motor import analisis, agrupacion, correlacion, rafaga
from mdr.motor import perfil as perfilm
from mdr.servicio import casos, lazo, traza, validacion
from mdr.accion import fallos
from mdr.explicacion import analisis_ampliado, rag
from mdr.servicio import identificador

_ADAPTADOR = adaptador_wazuh.adaptador("tiempo-real")

# ------------------------------------------------------------------ parseo/UX --

def _parsear(linea):
    """Linea cruda JSON -> alerta normalizada, o None si vacia/corrupta (RNF-07: no inventar)."""
    cruda = ingesta.parsear_linea(linea)
    if not isinstance(cruda, dict):          # JSON válido pero no es una alerta: [1,2], null, "x"
        return None
    try:
        return ingesta.normalizar(cruda, _ADAPTADOR)
    except Exception as e:                   # campos con el tipo que no toca ({"rule": null}, data lista…)
        print(f"[aviso] alerta descartada, no se pudo normalizar: {type(e).__name__}: {e}", file=sys.stderr)
        return None

def _resumen_incidente(inc):
    c = inc["clave"]
    reglas = ", ".join(f"{k}x{v}" for k, v in inc["reglas"].items())
    # texto_terminal: estos campos vienen del log del atacante (B3: sin él, una secuencia ANSI
    # podía alterar u ocultar lo que ve el analista en la terminal).
    v = validacion.texto_terminal
    return (f"⚠ Incidente: {inc['conteo']} alerta(s) · {v(c['origen_ip'])} -> {v(c['activo'])} "
            f"({v(c['servicio'])}) · reglas [{v(reglas)}]")

def _linea_decision(d):
    base = (f"  Clase: {d['clase']} · Prioridad: {d['prioridad']} · Confianza: {d['confianza']} · "
            f"accion {d['accion_propuesta']} -> {d['accion_final']} (filtro: {validacion.filtro_legible(d)}) · "
            f"justificador {d.get('version_justificador')}")
    det = d.get("impacto_determinado") or {}
    motivo = det.get("motivo")
    if motivo:
        if d.get("accion_final") is None:   # veto duro: la consecuencia no llegó a ejecutarse
            motivo = f"(vetada) {motivo}"
        base += f"\n  Consecuencia: {motivo}"
    mit = d.get("mitigacion_agente")
    if mit:
        base += (f"\n  Agente: {mit.get('resultado')} · ejecutor {mit.get('dispositivo_ejecutor')} · "
                 f"escalado {mit.get('escalado')}")
    esc = d.get("escalada")
    if esc:
        base += (f"\n  Escalada (el activo no respondio): {esc.get('resultado')} · "
                 f"contenido en {esc.get('dispositivo_ejecutor')}")
    if d.get("clase") == "amenaza_enrutada":
        base += f"\n  Enrutado a: {d.get('ruta')} (triaje sin contencion automatica)"
    return base


def _linea_veredicto(d):
    """El gesto del humano narrado (quién decidió y qué): aprobar/rechazar/reclasificar la tarjeta,
    o el veredicto de un salto de escalada (el último gesto manda: la aprobación previa quedó
    diferida al escalar). Formateador PURO sobre el registro; None en el camino automático.
    texto_terminal en lo que puede venir del cuerpo HTTP (B3): el nombre del operador."""
    v = validacion.texto_terminal
    i = d.get("id_decision", "")
    quien = f" por {v(str(d['veredicto_por']))}" if d.get("veredicto_por") else ""
    ve = d.get("veredicto_escalada")
    if ve:
        return (f"✓ {i} escalada aprobada{quien}" if ve == "aprobar"
                else f"✋ {i} escalada rechazada{quien} — el salto no se ejecuta")
    vh = d.get("veredicto_humano")
    if vh == "aprobar":
        acc = d.get("accion_final")
        return f"✓ {i} aprobada{quien}" + (f" → ejecutando {acc}" if acc else "")
    if vh == "rechazar":
        return f"✋ {i} rechazada{quien} — retenida sin ejecutar"
    if vh == "reclasificar":
        return (f"↻ {i} reclasificada{quien}: {d.get('clase')} → "
                f"{v(str(d.get('clase_reclasificada')))} — retenida sin ejecutar")
    return None

# --------------------------------------------------------------------- bucle --

def _clave_supresion(fuente):
    """(origen_ip, activo, familia) de un incidente (su `clave`) o de una alerta. El activo cuenta:
    un bloqueo en el host (INPUT) no protege a otro activo, así que el mismo atacante contra otro
    objetivo es otra decisión."""
    c = fuente["clave"] if isinstance(fuente.get("clave"), dict) else fuente
    return (c.get("origen_ip"), c.get("activo"), c.get("familia"))


# Acciones `reversion: transitoria` del catálogo: actúan sobre lo de ahora (cortar la sesión abierta) y no
# impiden que se repita. No se recuerdan para suprimir: el siguiente acceso del mismo origen se vuelve a decidir.
_TRANSITORIAS = {"MATAR_CONEXION"}


def _desenlace(d, perfil):
    """(texto, perimetral) de una decisión cerrada, o (None, False) si no está cerrada: una contención
    que no se aplicó ni se verificó no se recuerda, para que la repetición se vuelva a decidir en vez
    de quedar silenciada como «ya decidido». `perimetral`: contuvo un cortafuegos perimetral, que
    corta al atacante hacia todo lo que hay detrás, no solo hacia este activo."""
    if (d.get("ejecucion") or {}).get("error"):   # la ejecución lanzó: no hay nada cerrado
        return None, False
    v = d.get("veredicto_humano")
    if v == "rechazar":
        return "rechazada por el analista", False
    if v == "reclasificar":
        return f"reclasificada a {d.get('clase_reclasificada')}", False
    for plan in (d.get("escalada"), d.get("mitigacion_agente")):
        plan = plan or {}
        if plan.get("resultado") == "mitigado":
            disp = plan.get("dispositivo_ejecutor")
            rol = (((perfil or {}).get("topologia") or {}).get(disp) or {}).get("rol")
            return f"contenida en {disp}", rol == "firewall_perimetral"
        if plan.get("resultado") == "cancelado_por_humano":
            return "escalada rechazada por el analista", False
    orden = d.get("orden")
    if orden and orden.get("accion_id") in _TRANSITORIAS:
        return None, False                     # cortó la sesión de entonces; la siguiente se vuelve a cortar
    if orden:
        if (d.get("ejecucion") or {}).get("exito") and (d.get("verificacion") or {}).get("verificado"):
            return f"contenida en {orden.get('nodo_objetivo')}", False
        return None, False
    if d.get("ruta"):
        return f"enrutada a {d['ruta']}", False
    clase = d.get("clase") or ""
    return (f"descartada ({clase})" if clase.startswith("fp_") else f"sin contención ({clase or 'sin clase'})"), False


def _ordenar_por_severidad(incidentes):
    """Incidentes por severidad del SIEM (nivel_wazuh del representante) descendente; estable.

    E-minimo bajo carga: cuando llegan muchos ataques distintos a la vez, se procesan los mas graves
    primero. La prioridad fina se calcula al decidir, aqui usamos el nivel de la regla como proxy."""
    return sorted(incidentes, key=lambda inc: inc["representante"].get("nivel_wazuh") or 0, reverse=True)


class MemoriaDecisiones:
    """Recuerda las decisiones cerradas de la sesión por (origen_ip, activo, familia), para suprimir
    sus repeticiones (RF-11): una vez decidido un ataque, las alertas siguientes no se re-justifican
    ni se vuelven a preguntar. La traza recibe un registro-resumen 'actividad_suprimida' que referencia
    la decisión original. Es memoria de sesión: se pierde al reiniciar.

    - Lo resuelto por el analista en la web se recuerda igual que en la terminal.
    - Una contención que no se aplicó no se recuerda (la repetición se vuelve a decidir).
    - Contenido en un cortafuegos perimetral: cubre al atacante contra cualquier activo detrás.
    - Sin IP de origen no hay a quién atribuir la repetición: nunca se suprime (sí se suma a su tarjeta
      mientras espera al analista: eso lo decide la cola, no esta memoria).
    - Cada entrada guarda la orden efectiva y el índice de la decisión en la traza, para poder comprobar
      más tarde que la contención sigue en el equipo (`recordada_en`: cuándo se verificó por última vez,
      None si viene de la traza y no se sabe).
    - Se usa desde el lazo y desde el hilo HTTP (resolutor): lock."""
    MAX_ENTRADAS = 50000   # cota LRU: un flood de orígenes falsificados no agota memoria

    def __init__(self, perfil=None, max_entradas=MAX_ENTRADAS):
        self._decididas = collections.OrderedDict()
        self._perfil = perfil
        self._lock = threading.Lock()
        self.suprimidas = 0
        self.max_entradas = max_entradas

    @classmethod
    def desde_traza(cls, registros, perfil=None, max_entradas=MAX_ENTRADAS):
        """Reconstruye la memoria reproduciendo las decisiones cerradas de la traza (#4): tras
        reiniciar, la repetición de un ataque ya decidido sigue suprimida. Excluye las revertidas
        (vuelven a ser decidibles) y las que no se pueden re-clavar (sin `contexto`, falta
        origen_ip/familia). La fuente es la propia traza (RF-09), no un estado paralelo."""
        from mdr.accion import contenciones
        mem = cls(perfil, max_entradas)
        rev_idx, rev_id = contenciones.revertidas(registros)   # por índice (único en traza multi-sesión)
        for i, reg in enumerate(registros):
            if reg.get("tipo") not in (None, "decision") or i in rev_idx or reg.get("id_decision") in rev_id:
                continue
            ctx = reg.get("contexto") or {}
            ip, familia = ctx.get("origen_ip"), ctx.get("familia")
            if ip is None or familia is None:
                continue
            mem.recordar((ip, reg.get("activo"), familia), reg, indice=i)
        return mem

    def buscar(self, clave):
        ip, _activo, familia = clave
        if ip is None:
            return None
        with self._lock:
            return self._decididas.get(clave) or self._decididas.get((ip, "*", familia))

    def recordar(self, clave, d, indice=None, ahora=None):
        if clave[0] is None:
            return
        desenlace, perimetral = _desenlace(d, self._perfil)
        if desenlace is None:
            return
        from mdr.accion import contenciones
        previa = {"id_decision": d.get("id_decision"), "veredicto": d.get("veredicto_humano"),
                  "clase": d.get("clase"), "desenlace": desenlace,
                  "orden": contenciones.orden_efectiva(d)[0], "indice": indice, "recordada_en": ahora}
        with self._lock:
            self._decididas[clave] = previa
            if perimetral:
                self._decididas[(clave[0], "*", clave[2])] = previa
            while len(self._decididas) > self.max_entradas:
                self._decididas.popitem(last=False)   # evicta la entrada menos reciente

    def olvidar(self, ids):
        """Olvida las decisiones `ids` (su contención se revirtió en la consola): sus repeticiones se
        vuelven a decidir. Sin esto, el mismo atacante quedaba «ya decidido» sin bloqueo alguno."""
        ids = set(ids or [])
        with self._lock:
            for k in [k for k, v in self._decididas.items() if v.get("id_decision") in ids]:
                del self._decididas[k]

    def olvidar_origen(self, indicador):
        """Olvida decisiones cuyo origen coincide con una IP o CIDR añadida a la watchlist, para que
        el siguiente ataque del origen vigilado pase a Aprobaciones en vez de quedar suprimido."""
        if not indicador:
            return
        import ipaddress
        texto = str(indicador).strip()
        red = None
        try:
            red = ipaddress.ip_network(texto, strict=False) if "/" in texto else None
            ip_ind = None if red is not None else ipaddress.ip_address(texto)
        except ValueError:
            ip_ind = None

        def _coincide(ip_clave):
            if not ip_clave:
                return False
            if str(ip_clave) == texto:
                return True
            try:
                addr = ipaddress.ip_address(str(ip_clave))
            except ValueError:
                return False
            if red is not None:
                return addr.version == red.version and addr in red
            return ip_ind is not None and addr == ip_ind

        with self._lock:
            for k in [k for k in self._decididas if _coincide(k[0])]:
                del self._decididas[k]

    def olvidar_activo(self, activo):
        """Olvida decisiones cuyo activo objetivo coincide con un equipo marcado como comprometido,
        para que ninguna alerta posterior sobre ese equipo quede suprimida en silencio."""
        if not activo:
            return
        with self._lock:
            for k in [k for k in self._decididas if k[1] == activo]:
                del self._decididas[k]

    def registro_supresion(self, inc, previa):
        ip, activo, familia = _clave_supresion(inc)
        with self._lock:
            self.suprimidas += inc["conteo"]
        ts = inc.get("ultima_ts") or inc.get("primera_ts") or _ahora_iso()
        return {"id_decision": f"{previa['id_decision']}~sup", "tipo": "actividad_suprimida",
                "timestamp": ts,
                "referencia": previa["id_decision"],
                "clave": {"origen_ip": ip, "activo": activo, "familia": familia},
                "alertas_suprimidas": inc["conteo"],
                "primera_ts": inc.get("primera_ts"), "ultima_ts": inc.get("ultima_ts"),
                "veredicto_previo": previa.get("veredicto"), "desenlace": previa.get("desenlace")}


class ActividadMDR:
    """Nodos en los que el MDR acaba de ejecutar algo (aplicar/verificar una contención). Para eso el
    conector entra por SSH desde el nodo de gestión y Wazuh registra ese login como una alerta: sin
    esto, cada contención generaba una decisión fantasma («no_soportada») en la consola."""
    VENTANA_SEG = 120

    def __init__(self, reloj=time.monotonic):
        self._reloj, self._ultima = reloj, {}

    def envolver(self, ejecutor):
        def _ejecutor(nodo_ip, comando):
            self._ultima[nodo_ip] = self._reloj()
            return ejecutor(nodo_ip, comando)
        return _ejecutor

    def reciente(self, ip):
        t = self._ultima.get(ip)
        return t is not None and self._reloj() - t <= self.VENTANA_SEG


def rutas_instalacion(cfg, entorno):
    """De dónde lee ESTE MDR su perfil, su postura y su política: el asistente de red las enseña en «Siguientes
    pasos» (antes decía /etc/mdr/… también en el laboratorio). La política, la de TRIAJE_POLITICA o, sin ella,
    junto al perfil."""
    return {"perfil": cfg["perfil"], "postura": cfg["hallazgos"],
            "politica": entorno.get("TRIAJE_POLITICA") or os.path.join(os.path.dirname(cfg["perfil"]), "politica.yml")}


def marcar_conectividad(servidor, actividad):
    """Los SSH que lanza la vista Conectividad (probar, leer reglas, rotar la clave) también son actividad del
    MDR: su login llega a Wazuh como cualquier otro. Sin esto, cada «Probar» dejaba una decisión «no
    soportada» del equipo probado (24/11, alta del banco como cliente nuevo)."""
    if servidor is None or not hasattr(servidor, "conectividad_ejecutor"):
        return
    fabrica = servidor.conectividad_ejecutor
    servidor.conectividad_ejecutor = lambda *a, **kw: actividad.envolver(fabrica(*a, **kw))


class Latido:
    """Señal de vida del daemon para el healthcheck (#5). El lazo principal llama a `tick()` en cada
    iteración (incluidos los ticks de reposo), así que `lazo_quietud_s` mide si el lazo sigue vivo:
    un lazo colgado deja de iterar y `estado()` pasa a `ok=false`, un fallo que «el proceso existe»
    no detecta. `alerta()` (por alerta procesada) alimenta el silencio de ingesta y el conteo. Un
    monitor local sondea /healthz (el daemon liga solo a 127.0.0.1)."""
    def __init__(self, reloj=time.monotonic):
        self._reloj = reloj
        self._desde = _ahora_iso()
        self._ultimo_tick = reloj()
        self._ultima_alerta = None
        self._alertas = 0

    def tick(self):
        self._ultimo_tick = self._reloj()

    def alerta(self):
        self._ultima_alerta = self._ultimo_tick = self._reloj()
        self._alertas += 1

    def estado(self, umbral_s=120):
        ahora = self._reloj()
        sil = None if self._ultima_alerta is None else round(ahora - self._ultima_alerta, 1)
        return {"ok": (ahora - self._ultimo_tick) < umbral_s, "desde": self._desde,
                "lazo_quietud_s": round(ahora - self._ultimo_tick, 1),
                "ingesta_silencio_s": sil, "alertas": self._alertas}


def _es_actividad_propia(rep, perfil, actividad):
    """El login de gestión contra un nodo que el MDR acaba de tocar. Tres condiciones a la vez: origen
    = ip_gestion, fuera de toda familia de amenaza (un login correcto, no fallos: si el nodo de gestión
    estuviera comprometido y atacara, se triaría) y el MDR ejecutó en ese nodo hace poco."""
    from mdr.motor import actores, familias, perfil as perfilm
    gestion = (perfil or {}).get("ip_gestion")
    if (not gestion or not actores._coincide(rep.get("origen_ip"), gestion)
            or rep.get("familia") in familias.registro()):
        return False
    ip = perfilm.ip_de(perfil, rep.get("activo"))
    return bool(ip) and actividad.reciente(ip)


def _registro_propio(inc, id_registro):
    rep = inc["representante"]
    return {"id_decision": id_registro, "tipo": "actividad_propia", "timestamp": rep.get("timestamp"),
            "activo": rep.get("activo"), "origen_ip": rep.get("origen_ip"), "alertas": inc["conteo"],
            "reglas": dict(inc["reglas"]),
            "motivo": "login del nodo de gestión del MDR al aplicar o verificar una orden en el activo"}


def _ahora_iso():
    from mdr.accion import conector
    return conector.ahora_iso()


def _registro_error(inc, id_decision, error):
    rep = inc["representante"]
    return {"id_decision": id_decision, "tipo": "error", "timestamp": rep.get("timestamp"),
            "activo": rep.get("activo"), "origen_ip": rep.get("origen_ip"), "familia": rep.get("familia"),
            "alertas": inc.get("conteo"), "error": f"{type(error).__name__}: {error}"}


def _registro_descarte(entrada):
    """Registro encadenado del desalojo por tope de la cola de pendientes (M3): una tarjeta que el
    analista nunca verá no puede desaparecer del rastro auditado (RF-09). Tipo `error` a propósito:
    es un suceso operativo, no una decisión, y el visor ya trata ese tipo (NO_DECISIONES)."""
    d, a = entrada.get("decision") or {}, entrada.get("alerta") or {}
    base = d.get("id_decision") or entrada.get("id") or "?"
    return {"id_decision": f"{base}~tope", "tipo": "error", "timestamp": a.get("timestamp"),
            "activo": a.get("activo"), "origen_ip": a.get("origen_ip"), "familia": a.get("familia"),
            "alertas": 1 + (entrada.get("suprimidas") or 0),
            "error": "desalojada de la cola de pendientes al llegar al tope: quedó SIN veredicto "
                     f"humano (proponía {d.get('accion_final') or 'ninguna acción'})"}


def _linea_error(reg):
    # también estos campos vienen del log del atacante (y el error puede arrastrarlos) — B3
    v = validacion.texto_terminal
    return (f"✗ {reg['id_decision']}: no se pudo procesar el incidente de {v(reg['origen_ip'])} "
            f"-> {v(reg['activo'])}: {v(reg['error'])}")


def _linea_propia(reg):
    return (f"↺ actividad propia del MDR en {validacion.texto_terminal(reg['activo'])} "
            f"({reg['alertas']} alerta(s)): no es un ataque")


# --- narración de la caja negra (vista «Consola») -------------------------------------------------
# Formateadores PUROS sobre el registro estructurado: la traza sigue siendo la verdad; estas líneas
# son la narración operativa (post-hoc: se emiten al completarse cada fase, en pasado).

def _lineas_porque(d):
    """El porqué: las señales que produjeron la clase y, si el filtro no permitió en automático,
    la política aplicada con su motivo (D16 visible)."""
    idd, lineas = d.get("id_decision"), []
    ctx = d.get("contexto") or {}
    if ctx:
        partes = []
        if ctx.get("rafaga_60s") is not None:
            partes.append(f"ráfaga {ctx['rafaga_60s']}/60 s (umbral {ctx.get('umbral_rafaga')})")
        if (ctx.get("postura") or {}).get("expuesto"):
            partes.append(f"{ctx.get('servicio')} expuesto (auditor)")
        partes.append(f"origen legítimo: {'sí' if ctx.get('origen_legitimo') else 'no'}")
        if ctx.get("criticidad"):
            partes.append(f"criticidad {ctx['criticidad']}")
        lineas.append(f"· {idd} señales: " + " · ".join(partes))
    if d.get("resultado_filtro") not in (None, "permite") or d.get("requiere_humano"):
        motivo = (d.get("impacto_determinado") or {}).get("motivo")
        linea = f"· {idd} política: {validacion.filtro_legible(d)}"
        if motivo:
            linea += f" — {validacion.texto_terminal(motivo)}"
        lineas.append(linea)
    return lineas


def _lineas_ejecucion(d):
    """La respuesta, paso a paso: la orden ejecutada con su comando, la idempotencia, la
    verificación posterior (honesta: NO verificada se dice) y la escalada si la hubo."""
    idd, lineas = d.get("id_decision"), []
    ej, orden = d.get("ejecucion") or {}, d.get("orden") or {}
    if ej:
        v = validacion.texto_terminal
        comando = ej.get("comando_ejecutado")
        hecho = (v(comando) if comando else "no se intentó" if ej.get("omitido")
                 else "no se llegó a entrar en el equipo" if ej.get("sin_entrar") else "sin comando")
        lineas.append(f"▶ {idd} {orden.get('accion_id')} en {v(orden.get('nodo_objetivo'))} "
                      f"({orden.get('nodo_ip') or 'sin IP'}): {hecho}")
        if ej.get("idempotente"):
            lineas.append(f"· {idd} ya estaba aplicada (idempotente): no se repitió")
        verif, causa = d.get("verificacion") or {}, d.get("causa_fallo")
        nodo = v(orden.get('nodo_objetivo'))
        if verif.get("verificado"):
            lineas.append(f"✔ {idd} verificada — contenida en {nodo}")
        elif causa:
            # «NO verificada» solo si la orden llegó a ejecutarse; si no, se dice que no se ejecutó y por qué
            que = "NO verificada en" if fallos.se_ejecuto(causa) else "no se ejecutó en"
            lineas.append(f"✗ {idd} {que} {nodo} — {v(fallos.texto(causa))}")
            if causa.get("evidencia"):
                lineas.append(f"· {idd} evidencia: {v(causa['evidencia'])}")
        elif verif:
            lineas.append(f"✗ {idd} NO verificada: la contención no se confirmó en el activo")
    esc = d.get("escalada") or {}
    if esc:
        lineas.extend(_lineas_escalada(idd, esc))
    return lineas


def un_sondeo_memoria(ejecutor, sondear=None, ahora=None):
    """Fase 5: reprueba los equipos a los que el MDR perdió el acceso (memoria de fallos abierta) con un
    comando inocuo; al primer acceso se cierra. `sondear(ip)` es el de la consola (SSH sin sudo, `true`);
    sin consola, el listado de las verificaciones con el ejecutor del lazo. Ante una respuesta que no se
    reconoce como «no entró», se cierra: volver a intentar como siempre es lo seguro."""
    from mdr.accion import memoria_fallos
    for ip in memoria_fallos.por_sondear(ahora):
        try:
            r = sondear(ip) if sondear else None
            rc, out = r if r is not None else ejecutor(ip, "iptables -L -n")
        except Exception as e:
            rc, out = 255, f"sin respuesta en 0 s ({type(e).__name__})"
        memoria_fallos.sondeo(ip, not fallos.no_entro(rc, out), ahora)


def _bucle_sondeo_memoria(ejecutor, sondear, pausa=15):
    while True:
        time.sleep(pausa)
        try:
            un_sondeo_memoria(ejecutor, sondear)
        except Exception as e:
            print(f"[aviso] sondeo de la memoria de fallos: {type(e).__name__}: {e}")


_RESULTADO_ESCALADA = {"fallido": "fallida", "cancelado_por_humano": "cancelada por el analista",
                       "degradado": "degradada"}


def _lineas_escalada(idd, esc):
    """La escalada: dónde contuvo o, si no, en qué equipos falló y por qué (nunca «None: None»)."""
    v = validacion.texto_terminal
    pasos = [p for p in (esc.get("pasos") or []) if isinstance(p, dict)]
    # perfil a medias: la cadena se cortaba en un gateway que ya no existe y se sigue al perímetro
    respaldo = [f"⇪ {idd} {v(p.get('observacion'))}" for p in pasos if p.get("tipo") == "respaldo"]
    if esc.get("resultado") == "mitigado":
        efectiva = (esc.get("orden_efectiva") or {}).get("accion_id")
        return respaldo + [f"⇪ {idd} escalada: contenida en {v(esc.get('dispositivo_ejecutor'))} con {efectiva}"]
    con_causa = [p for p in pasos if p.get("causa")]
    if con_causa:
        motivo = "; ".join(f"{v(p.get('dispositivo'))} ({p['causa'].get('descripcion')})" for p in con_causa)
    elif not any(p.get("tipo") == "accion" for p in pasos):
        motivo = "no había más equipos a los que subir"
    else:
        motivo = "ningún salto la confirmó"
    resultado = _RESULTADO_ESCALADA.get(esc.get("resultado"), v(esc.get("resultado")))
    lineas = respaldo + [f"⇪ {idd} escalada {resultado}: {motivo}"]
    # lo que puede ser un ataque, en su propia línea (empieza por «POSIBLE ATAQUE»)
    lineas += [f"⇪ {idd} {v(fallos.texto(p['causa'], p.get('dispositivo')))}" for p in con_causa if p["causa"].get("posible_ataque")]
    return lineas


# Al repetirse un ataque «contenido», la regla se vuelve a comprobar en el equipo como mucho cada 5 min
# por decisión (y no en los 5 min siguientes a verificarla al contener: la ráfaga que sigue llegando).
REVERIFICAR_CONTENCION_S = 300.0


def registro_contencion_perdida(previa, orden, rc, salida, ts):
    """La contención de `previa` ya no está en el equipo (lo comprobó el MDR): se anota como una reversión
    SIN comando (mismo registro que `revertir.anotar_desaparecidas`), así deja de listarse como activa, la
    memoria la olvida y el visor la enseña en la historia de su decisión. `perdida` la distingue de la que
    pide un operador."""
    nodo, accion = orden.get("nodo_objetivo"), orden.get("accion_id")
    params = orden.get("params") or {}
    objetivo = params.get("ip") or params.get("ip_nodo") or params.get("usuario") or params.get("servicio") or ""
    r = {"tipo": "reversion", "perdida": True, "id_decision_revertida": previa.get("id_decision"),
         "accion_id": accion, "nodo": nodo, "comando_ejecutado": None, "codigo_salida": rc,
         "salida": (salida or "")[:500], "exito": True, "timestamp": ts,
         "motivo": (f"contención perdida: {accion} {objetivo} ya no está en {nodo} "
                    "(lo comprobó el MDR al repetirse el ataque)").replace("  ", " ")}
    if previa.get("indice") is not None:
        r["indice_revertido"] = previa["indice"]
    return r


def _linea_perdida(reg):
    v = validacion.texto_terminal
    return f"↶ {v(reg.get('id_decision_revertida'))} {v(reg.get('motivo'))}; se decide de nuevo"


def _linea_supresion(reg):
    c = reg["clave"]
    v = validacion.texto_terminal
    return (f"↩ {v(c['origen_ip'] or 'sin IP')} → {v(c.get('activo'))} · {c['familia']} — ya decidido "
            f"({reg.get('desenlace') or reg['veredicto_previo'] or 'auto'}) "
            f"· +{reg['alertas_suprimidas']} suprimida(s) [ref {reg['referencia']}]")


def perfil_con_vigilancia(perfil, ruta_watchlist, ruta_compromisos=None, puente_db=None):
    """El perfil con la watchlist en `origenes_vigilados` y el estado vivo de `activos_comprometidos`:
    el motor no lee ficheros ni BD, así que el servicio se los entrega en cada incidente."""
    from mdr.servicio import watchlist
    out = {**(perfil or {}), "origenes_vigilados": watchlist.cargar(ruta_watchlist) if ruta_watchlist else []}
    from mdr.servicio import compromisos
    # Respuesta lateral (D8): el motor no lee el entorno; TRIAJE_CORRELACION_LATERAL=0 la apaga aquí.
    out["respuesta_lateral"] = compromisos.habilitado()
    if (ruta_compromisos or puente_db is not None) and compromisos.habilitado():
        out["activos_comprometidos"] = compromisos.mapa_activos_comprometidos(
            ruta=ruta_compromisos, puente_db=puente_db, perfil=perfil,
        )
    return out


def _alerta_toca_comprometido(alerta, perfil):
    """True si el activo destino o la IP origen pertenecen a un equipo comprometido o en vigilancia."""
    mapa = (perfil or {}).get("activos_comprometidos")
    if not isinstance(mapa, dict) or not mapa:
        return False
    activo = (alerta or {}).get("activo")
    if activo and activo in mapa:
        return True
    origen_ip = (alerta or {}).get("origen_ip")
    if origen_ip:
        from mdr.motor import actores
        for info in mapa.values():
            ip = (info or {}).get("ip")
            if ip and actores._coincide(origen_ip, ip):
                return True
    return False


def _corte_de_remediacion(alerta, perfil, ruta_compromisos=None, puente_db=None):
    """La hora más reciente en que dejó de estar comprometido un equipo que la alerta toca (activo destino
    o IP origen), si está cerrado o en vigilancia; None si ninguno o sin seguimiento de compromisos."""
    from mdr.servicio import compromisos
    if not (ruta_compromisos or puente_db is not None) or not compromisos.habilitado():
        return None
    activo, origen_ip = (alerta or {}).get("activo"), (alerta or {}).get("origen_ip")
    cortes = []
    for nombre, info in compromisos.cortes_de_remediacion(ruta=ruta_compromisos, puente_db=puente_db,
                                                          perfil=perfil).items():
        if activo == nombre:
            cortes.append(info["corte"])
        elif origen_ip and info.get("ip"):
            from mdr.motor import actores
            if actores._coincide(origen_ip, info["ip"]):
                cortes.append(info["corte"])
    return max(cortes) if cortes else None


def _linea_compromiso(cambio):
    v = validacion.texto_terminal
    ev = cambio.get("evento")
    activo = v(cambio.get("activo"))
    reg = cambio.get("registro") or {}
    motivo = v(reg.get("motivo_inicial") or reg.get("descripcion_inicial") or "post-explotación")
    if ev == "reapertura_automatica":
        return f"⚠ REAPERTURA de compromiso en {activo} (durante vigilancia) · {motivo}"
    if ev == "apertura_automatica":
        return f"⚠ Equipo marcado como posiblemente comprometido: {activo} · {motivo}"
    return f"⚠ Nueva señal de post-explotación en equipo ya comprometido: {activo} · {motivo}"


def _linea_vigilado(inc, perfil):
    c = inc.get("clave") or {}
    vig = perfilm.origen_vigilado(c.get("origen_ip"), perfil)
    if not vig:
        return None
    v = validacion.texto_terminal
    return (f"⚑ origen en vigilancia: {v(c.get('origen_ip'))} → {v(c.get('activo'))}"
            + (f" · {v(vig['nota'])}" if vig.get("nota") else "")
            + (f" (desde {vig['agregado_en']})" if vig.get("agregado_en") else ""))


def _procesar_incidente(inc, hallazgos, perfil, perfil_nombre, catalogo, ejecutor, justificar_fn,
                        id_decision, cadena, escribir, leer, mitigar_fn=None, encolar=None,
                        escribir_traza=None, diferir_escalada=None, pausa=None):
    from mdr.accion import conector
    rep = inc["representante"]
    escribir(_resumen_incidente(inc))
    vig = _linea_vigilado(inc, perfil)          # «Revertir y vigilar»: que salte a la vista en la Consola
    if vig:
        escribir(vig)
    # Qué agrupa esta decisión (RF-11): va en el registro también si pasa por la cola.
    meta = {"incidente": {"conteo": inc.get("conteo"), "primera_ts": inc.get("primera_ts"),
                          "ultima_ts": inc.get("ultima_ts")}}
    kw = {} if justificar_fn is None else {"justificar_fn": justificar_fn}
    if mitigar_fn is not None:
        kw["mitigar_fn"] = mitigar_fn
    suprimida = []
    if encolar is not None:
        def _encolar(decision, alerta):
            # False: no se encoló, se trazó como repetición suprimida (D8, el origen ya está aislado)
            if encolar({**decision, **meta}, alerta) is False:
                suprimida.append(True)
        kw["encolar"] = _encolar
    if diferir_escalada is not None:
        kw["diferir_escalada"] = (lambda parcial, alerta, desde, lineas:
                                  diferir_escalada({**parcial, **meta}, alerta, desde, lineas))
    if pausa is not None:
        kw["pausa"] = pausa
    d = lazo.procesar_lazo(rep, hallazgos, perfil, perfil_nombre, catalogo, ejecutor,
                           id_decision, rep.get("timestamp", ""), leer=leer, escribir=escribir, **kw)
    if suprimida:                   # ya trazada como repetición: ni tarjeta, ni decisión, ni recuento
        return None
    d = {**d, **meta, "decidido_en": conector.ahora_iso()}
    operador = getattr(leer, "ultimo_operador", None)
    if operador and (d.get("veredicto_humano") or d.get("veredicto_escalada")) and not d.get("veredicto_por"):
        d["veredicto_por"] = operador
    if d.get("en_cola"):            # modo web no bloqueante: se resolverá y trazará al aprobar
        escribir(_linea_en_cola(d))
        for l in _lineas_porque(d):              # el porqué espera CON la tarjeta (caja negra)
            escribir(l)
        return d
    lv = _linea_veredicto(d)          # camino bloqueante: el veredicto del terminal también se narra
    if lv:
        escribir(lv)
    escribir(_linea_decision(d))
    for l in _lineas_porque(d) + _lineas_ejecucion(d):   # señales, política y respuesta narradas
        escribir(l)
    if cadena is not None:
        (escribir_traza or cadena.escribir)(d)   # traza.Cadena: cada registro encadenado al anterior
    return d


def _linea_en_cola(d):
    return f"⏸ En cola (espera al analista) · {d.get('clase')} · confianza {d.get('confianza')}"


# ------------------------------------------------- aprobaciones pendientes en la traza (#1) --
# La cola de Aprobaciones vive en memoria: sin rastro, un reinicio la vaciaba en silencio. Al encolar se
# encadena un registro `pendiente`; al resolver, la decisión lleva el mismo id_decision; al arrancar, las
# pendientes que nadie resolvió se anotan como `pendiente_perdida` y se avisan.
_CAMPOS_PENDIENTE = ("activo", "origen_ip", "clase", "accion_final", "prioridad")


def registro_pendiente(decision, id_cola, ts, restaurar=None):
    """`restaurar`: lo necesario para reconstruir la tarjeta tras un reinicio ({tipo: menu|escalada,
    decision, alerta, [desde, lineas], encolado_en}). Si no es serializable, no se guarda (se perdería)."""
    r = {"id_decision": decision.get("id_decision"), "tipo": "pendiente", "timestamp": ts, "id_cola": id_cola,
         **{k: decision.get(k) for k in _CAMPOS_PENDIENTE}}
    if not r.get("origen_ip"):          # la decisión lo guarda en su contexto
        r["origen_ip"] = (decision.get("contexto") or {}).get("origen_ip")
    if restaurar:
        try:
            json.dumps(restaurar)
            r["restaurar"] = {**restaurar, "encolado_en": restaurar.get("encolado_en") or ts}
        except (TypeError, ValueError):
            pass
    return r


def pendientes_sin_resolver(registros):
    """Los `pendiente` sin un registro posterior que los cierre: la decisión resuelta (mismo
    id_decision), el desalojo por el tope (`<id>~tope`) o un aviso de pérdida anterior."""
    abiertas = {}
    for r in registros:
        idd = r.get("id_decision")
        if not idd:
            continue
        if r.get("tipo") == "pendiente":
            abiertas.setdefault(idd, r)
        else:
            abiertas.pop(idd, None)
            if str(idd).endswith("~tope"):
                abiertas.pop(str(idd)[:-len("~tope")], None)
    return list(abiertas.values())


def pendientes_restaurables(registros):
    """(restaurables, perdidas) de las pendientes sin resolver: restaurable si su registro guarda la
    tarjeta (`restaurar`); las antiguas, sin ella, se siguen anotando como perdidas."""
    restaurables, perdidas = [], []
    for p in pendientes_sin_resolver(registros):
        r = p.get("restaurar") or {}
        ok = (r.get("tipo") in ("menu", "escalada") and isinstance(r.get("decision"), dict)
              and isinstance(r.get("alerta"), dict))
        (restaurables if ok else perdidas).append(p)
    return restaurables, perdidas


def restaurar_al_arrancar(registros, web=True):
    """(restaurables, perdidas) al arrancar. Solo se restaura con la consola web (la cola a la que volver)
    y desde una traza íntegra: una cadena que no verifica podría colar una tarjeta manipulada que alguien
    aprobara, así que entonces todas se anotan como perdidas (fail-closed)."""
    restaurables, perdidas = pendientes_restaurables(registros)
    if not restaurables:
        return [], perdidas
    if not web or not traza.verificar(registros)["valida"]:
        return [], perdidas + restaurables
    return restaurables, perdidas


def linea_pendientes_recuperadas(recuperadas):
    cuales = ", ".join(f"{p.get('activo')} ← {p.get('origen_ip')}" for p in recuperadas[:5])
    mas = f" y {len(recuperadas) - 5} más" if len(recuperadas) > 5 else ""
    return f"[inicio] {len(recuperadas)} aprobación(es) pendiente(s) recuperada(s) tras el reinicio ({cuales}{mas})"


def _epoch(iso):
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(iso).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return time.time()


def registro_pendiente_perdida(p, ts):
    return {"id_decision": p.get("id_decision"), "tipo": "pendiente_perdida", "timestamp": ts,
            "motivo": "el servicio se reinició antes de que nadie la resolviera",
            **{k: p.get(k) for k in _CAMPOS_PENDIENTE}}


def linea_pendientes_perdidas(perdidas):
    cuales = ", ".join(f"{p.get('activo')} ← {p.get('origen_ip')}" for p in perdidas[:5])
    mas = f" y {len(perdidas) - 5} más" if len(perdidas) > 5 else ""
    return (f"[inicio] {len(perdidas)} aprobación(es) pendiente(s) se perdieron al reiniciar ({cuales}{mas}): "
            "revísalas en Trazas; si el ataque sigue, volverán a la cola")


def _entrada_cola(decision, alerta, ampliado=None):
    """Construye la entrada de la cola: contexto para resolver + líneas para mostrar (mismas que el
    prompt de la terminal, para que el visor las presente igual). `ampliado`: el análisis ampliado
    (contexto por reglas para el analista; no cambia la decisión)."""
    from mdr.servicio import validacion
    etiquetas = validacion.etiquetas_veredicto(decision)   # con `lateral` aislable, la opción 4 (D8)
    menu = "¿Qué hacer con este incidente?\n" + "\n".join(
        f"  {i}) {e}" for i, e in enumerate(etiquetas, 1))
    incid = (f"⚠ Incidente: {alerta.get('origen_ip')} -> {alerta.get('activo')} "
             f"({alerta.get('servicio')})")
    return {"clave": _clave_supresion(alerta),
            "severidad": decision.get("prioridad") or 0,
            "decision": decision, "alerta": alerta, "recibido_en": time.time(),
            "tipo": "menu", "prompt": f"Elige [1-{len(etiquetas)}]: ",
            # None = vetada sin sustituta (p. ej. el canal de gestión): aprobar no ejecuta nada, y el
            # visor no debe prometer una contención
            "accion_final": decision.get("accion_final"),
            "analisis_ampliado": ampliado,
            "lineas": [incid, validacion.mostrar(decision, alerta), menu]}


def _entrada_escalada(parcial, alerta, desde, lineas, ampliado=None):
    """Entrada de cola para una escalada que pide humano (modo web): el activo no respondió y la
    contención debe subir al perímetro. El visor la pinta como tarjeta «escalada» (s / vacío)."""
    incid = (f"⚠ Incidente: {alerta.get('origen_ip')} -> {alerta.get('activo')} "
             f"({alerta.get('servicio')})")
    return {"clave": ("escalada", *_clave_supresion(alerta)),
            "severidad": parcial.get("prioridad") or 0,
            "decision": parcial, "alerta": alerta, "desde": desde,
            "recibido_en": parcial.get("recibido_en") or time.time(),
            "tipo": "escalada", "prompt": "¿aprobar la ejecución? [s/N] ",
            "accion_final": parcial.get("accion_final"),
            "analisis_ampliado": ampliado,
            "lineas": [incid, f"{desde} no respondió al MDR: la contención escala al perímetro.",
                       *(_legible(l) for l in lineas)]}


def _legible(linea):
    """«── Validación humana ── ACCION en DISPOSITIVO …» -> «Acción: ACCION en DISPOSITIVO …»: el visor
    descarta las líneas «──» (son separadores en la terminal) y esta dice qué se va a aprobar."""
    prefijo = "── Validación humana ── "
    return "Acción: " + linea[len(prefijo):] if linea.startswith(prefijo) else linea


def _construir_resolutor(estado, perfil, catalogo, ejecutor, escribir_traza, escribir, diferir_escalada=None,
                         al_resolver=None):
    """Devuelve resolver(pid, respuesta)->bool: aplica el veredicto del analista a una decisión en
    cola (ejecuta la contención + escribe la traza), sin bloquear el lazo. Reclasificar es en dos
    pasos: '3' pasa al submenú de clases; el número de clase finaliza.

    Si la contención aprobada tiene que escalar y el salto pide humano, no se aprueba solo: se
    encola una tarjeta de escalada (`diferir_escalada`) y el registro se traza cuando se resuelva."""
    from mdr.motor import analisis
    def _cerrar(r, entrada, alerta, operador=None):
        # Marcas de tiempo para el MTTR (tiempo de respuesta del analista) en el panel de métricas.
        # `veredicto_por`: quién aprobó, para el no repudio en la traza.
        r = {**r, "recibido_en": entrada.get("recibido_en"), "resuelto_en": time.time(),
             "decidido_en": _ahora_iso(), "veredicto_por": operador or None}
        lv = _linea_veredicto(r)         # quién decidió y qué, antes del resumen de la decisión
        if lv:
            escribir(lv)
        escribir(_linea_decision(r))
        for l in _lineas_ejecucion(r):   # la respuesta narrada (el porqué ya se emitió al encolar)
            escribir(l)
        escribir_traza(r)
        if al_resolver is not None:
            al_resolver(r, alerta)

    def _resolver_escalada(entrada, respuesta, operador=None):
        alerta = entrada["alerta"]
        # La espera cuenta desde la primera tarjeta aunque la escalada se difiera varias veces.
        decision = {**entrada["decision"], "recibido_en": entrada.get("recibido_en")}
        try:
            r = lazo.reanudar_escalada(decision, alerta, perfil, catalogo, ejecutor, respuesta,
                                       entrada.get("desde"), alerta.get("timestamp", ""),
                                       diferir_escalada=diferir_escalada, pausa=estado.pausada)
        except Exception as e:               # la decisión no se pierde: se traza con el fallo
            r = {**decision, "escalada": {"resultado": "fallido", "error": f"{type(e).__name__}: {e}"}}
            r.pop("en_cola", None)
        if r.get("en_cola"):                           # el salto siguiente también pide humano
            return
        _cerrar({**r, "veredicto_escalada": "aprobar" if respuesta.lower().startswith("s") else "rechazar"},
                entrada, alerta, operador)

    def _resolver_menu(entrada, veredicto, clase, operador=None, alternativa=False):
        decision = {**entrada["decision"], "recibido_en": entrada.get("recibido_en")}
        alerta = entrada["alerta"]
        try:
            r = lazo.aplicar_veredicto(decision, alerta, perfil, catalogo, ejecutor,
                                       decision.get("id_decision", ""), alerta.get("timestamp", ""),
                                       veredicto=veredicto, clase_reclasificada=clase,
                                       diferir_escalada=diferir_escalada, leer=lambda *_: "",
                                       pausa=estado.pausada, alternativa=alternativa)
        except Exception as e:
            # No se reencola (podría reejecutar a medias): se traza la decisión con el fallo, en vez
            # de un 500 que la hacía desaparecer sin rastro.
            r = {**decision, "veredicto_humano": veredicto, "clase_reclasificada": clase,
                 "ejecucion": {"exito": False, "error": f"{type(e).__name__}: {e}"}}
        if r.get("en_cola"):                           # escala y el salto pide humano: su tarjeta trazará
            return
        _cerrar(r, entrada, alerta, operador)

    def _con_la_tarjeta_tomada(pid, fn):
        # La tarjeta sigue en la cola, marcada en curso, mientras se ejecuta la respuesta (SSH de
        # varios segundos): una repetición que llega entonces se suma a ella en vez de abrir otra.
        # Sale de la cola al terminar, cuando la decisión ya está trazada y recordada.
        if estado.tomar_decision(pid) is None:         # otra respuesta ya la está resolviendo
            return False
        try:
            fn()
            return True
        finally:
            estado.sacar_decision(pid)

    def resolver(pid, respuesta, paso=None, operador=None):
        entrada = estado.ver_decision(pid)
        if entrada is None or entrada.get("en_curso"):
            return False
        # Una respuesta dada a un menú ya superado (p. ej. «Aprobar» pulsado justo después de
        # «Reclasificar», antes de que el visor refresque) no se reinterpreta en el menú nuevo.
        if paso is not None:
            try:
                if int(paso) != entrada.get("paso", 0):
                    return False
            except (TypeError, ValueError):
                return False
        respuesta = (respuesta or "").strip()
        if entrada.get("tipo") == "escalada":          # escalada diferida: se retoma con la respuesta
            return _con_la_tarjeta_tomada(pid, lambda: _resolver_escalada(entrada, respuesta, operador))
        if not entrada.get("esperando_clase"):
            if respuesta == "3":                       # reclasificar -> submenú de clases (no finaliza)
                clases = [c for c in analisis.CLASES if c != entrada["decision"].get("clase")]
                menu = "Nueva clase:\n" + "\n".join(f"  {i}) {c}" for i, c in enumerate(clases, 1))
                estado.actualizar_decision(pid, {"esperando_clase": True, "clases": clases,
                                                 "lineas": entrada["lineas"][:1] + [menu],
                                                 "prompt": f"Elige [1-{len(clases)}]: ",
                                                 "paso": entrada.get("paso", 0) + 1,
                                                 # para «Volver»: el menú de veredicto tal como estaba
                                                 "menu_previo": {"lineas": entrada["lineas"],
                                                                 "prompt": entrada.get("prompt")}})
                return True
            if respuesta == "4":
                # D8: la alternativa lateral («solo bloquear su IP»). En una tarjeta sin ella, un «4» no es
                # un rechazo: no se toca nada y la API responde 409 «pendiente no vigente».
                if not validacion.etiqueta_alternativa(entrada["decision"]):
                    return False
                return _con_la_tarjeta_tomada(
                    pid, lambda: _resolver_menu(entrada, "aprobar", None, operador, alternativa=True))
            veredicto, clase = {"1": "aprobar", "2": "rechazar"}.get(respuesta, "rechazar"), None
        else:
            previo = entrada.get("menu_previo")
            if respuesta == "0" and previo:            # «Volver»: deshace el «Reclasificar», sin trazar
                estado.actualizar_decision(pid, {"esperando_clase": False, "clases": None, "menu_previo": None,
                                                 "lineas": previo["lineas"], "prompt": previo["prompt"],
                                                 "paso": entrada.get("paso", 0) + 1})
                return True
            clases = entrada.get("clases", [])
            if respuesta.isdigit() and 1 <= int(respuesta) <= len(clases):
                veredicto, clase = "reclasificar", clases[int(respuesta) - 1]
            else:
                veredicto, clase = "rechazar", None
        return _con_la_tarjeta_tomada(pid, lambda: _resolver_menu(entrada, veredicto, clase, operador))
    return resolver

def _contar(resumen, d, incidente=True):
    """Suma una decisión al resumen. `incidente=False` al resolver una tarjeta: el incidente ya se
    contó cuando entró en la cola; ahora se suma su desenlace."""
    if incidente:
        resumen["incidentes"] += 1
    v = d.get("veredicto_humano")
    if v == "aprobar": resumen["aprobadas"] += 1
    elif v == "reclasificar": resumen["reclasificadas"] += 1
    elif v == "rechazar": resumen["rechazadas"] += 1
    if (d.get("ejecucion") or {}).get("exito"):                    # camino determinista
        resumen["ejecutadas"] += 1
    elif (d.get("escalada") or {}).get("resultado") == "mitigado":   # el activo no respondio: escalada
        resumen["ejecutadas"] += 1
    if (d.get("mitigacion_agente") or {}).get("resultado") == "mitigado":   # camino agente
        resumen["ejecutadas"] += 1

# Tope de hilos del agente en modo web (#2 / pentest #13b): el modo agente lanza un hilo por
# incidente; sin cota, un aluvión de incidentes distintos agota los hilos. Se acota con un semáforo
# que se adquiere ANTES de arrancar (backpressure: el bucle de ingesta espera si el pool está lleno).
# Parseo defensivo: una mala config (no entero, 0, negativo) no debe romper el import ni colgar el lazo.
try:
    _MAX_HILOS_AGENTE = max(1, int(os.environ.get("TRIAJE_MAX_HILOS_AGENTE") or "8"))
except ValueError:
    _MAX_HILOS_AGENTE = 8


def _lanzar_acotado(pool, fn, latido=None, espera_tick=5.0):
    """Lanza fn() en un hilo demonio acotado por `pool` (BoundedSemaphore): adquiere en el hilo que
    llama (backpressure si está lleno) y libera al terminar, pase lo que pase. Mientras espera un
    permiso, tickea el `latido` para que el healthcheck NO confunda el backpressure con un lazo
    colgado y reinicie el daemon justo en el aluvión que esto defiende (revisión V1.1)."""
    while not pool.acquire(timeout=espera_tick):
        if latido is not None:
            latido.tick()
    def _correr():
        try:
            fn()
        finally:
            pool.release()
    try:
        threading.Thread(target=_correr, daemon=True).start()
    except Exception:          # si start() falla (p. ej. agotamiento global de hilos), no fugar el permiso
        pool.release()
        raise


def ejecutar(fuente_lineas, hallazgos, perfil, perfil_nombre, catalogo, ejecutor,
             justificar_fn=None, ventana_agrupacion=0, salida_traza=None,
             escribir=print, leer=input, reloj=time.monotonic, mitigar_fn=None, suprimir=True,
             hash_previo=traza.GENESIS, n_previos=0, nombre_traza="", linaje=None, estado_web=None,
             resumen=None, ruta_traza=None, lector_incidente=None, silencio_s=120, memoria=None,
             latido=None, actividad=None, perfil_fn=None, al_arrancar=(), numerador=None, restaurar=(),
             reloj_comprobacion=time.monotonic, estado_tablero=None, puente_db=None, ruta_compromisos=None,
             cadena_origen=None):
    """Consume `fuente_lineas` (iterable de str crudas o None en reposo) y triaja cada incidente.

    `salida_traza` es un objeto fichero; los registros se escriben encadenados por hash (RF-09)
    a partir de `hash_previo`, que es el ultimo hash del fichero si se retoma uno existente.

    ventana_agrupacion == 0  -> cada alerta se procesa al instante (un incidente por alerta).
    ventana_agrupacion  > 0  -> se acumulan las alertas y, cuando pasan N segundos de pared desde la
                                primera (o al agotarse la fuente), se agrupan (RF-11) y se emiten los
                                incidentes; los ticks None permiten vencer la ventana sin lineas nuevas.
    """
    # `resumen` puede venir de fuera (main): el daemon se cierra con Ctrl+C, que sale de aquí con una
    # excepción, y quien lo llama necesita las cifras igualmente.
    resumen = _resumen_nuevo() if resumen is None else resumen
    for k, v in _resumen_nuevo().items():
        resumen.setdefault(k, v)
    # Toda ejecución del MDR (lazo, resolutor web, escalada) pasa por aquí: se anota el nodo tocado
    # para reconocer después el eco de su propio login. `actividad` puede venir COMPARTIDA del main
    # (B7): el servidor web usa la misma instancia para que los SSH de /api/revertir-todo también
    # se reconozcan y no se triajen como alertas fantasma.
    actividad = actividad or ActividadMDR()   # tiempo de pared propio: no consume el reloj de la ventana
    ejecutor = actividad.envolver(ejecutor)
    # Con `ruta_traza`, la cadena bloquea y relee el fichero en cada escritura: la CLI de revertir
    # puede anotar una reversión en él con el daemon en marcha sin romper la cadena.
    cadena = (traza.Cadena(salida_traza, hash_previo, n=n_previos, nombre=nombre_traza, linaje=linaje,
                           ruta=ruta_traza, puente_db=puente_db)
              if salida_traza is not None else None)
    # La traza puede escribirse desde dos hilos (el lazo y el servidor web al resolver una decisión
    # en cola): un lock serializa la cadena de hashes.
    _traza_lock = threading.Lock()
    # Posición en la cadena de cada decisión escrita: la memoria la guarda para que una contención
    # perdida se anote contra SU decisión (el visor casa reversión y decisión por índice).
    _indices = collections.OrderedDict()
    def escribir_traza(reg):
        with _traza_lock:
            if cadena is not None:
                try:
                    cadena.escribir(reg)
                except ValueError:
                    # Fichero ya cerrado en el apagado (un hilo del agente aprobado justo al salir):
                    # ese registro se pierde, pero la cadena no se corrompe (falla antes de escribir).
                    return
                if reg.get("tipo") in (None, "decision") and reg.get("id_decision"):
                    _indices[reg["id_decision"]] = cadena.n - 1
                    while len(_indices) > MemoriaDecisiones.MAX_ENTRADAS:
                        _indices.popitem(last=False)
        if cadena_origen is not None:
            fase = correlacion.fase_de_registro(reg)
            if fase:
                cadena_origen.observar(*fase)
    def _recordar(clave, d):
        memoria.recordar(clave, d, indice=_indices.get(d.get("id_decision")), ahora=reloj_comprobacion())
    for reg in al_arrancar or ():          # p. ej. la política de la empresa cargada (politica_cargada)
        escribir_traza(reg)
    # `perfil_fn`: el perfil VIVO (el del servidor, que el editor de políticas reemplaza al editar).
    # Se lee al decidir cada incidente; sin él, el perfil estático de siempre.
    perfil_fn = perfil_fn or (lambda: perfil)
    if mitigar_fn is not None:
        # Respuesta lateral (D8) apagada con el agente: su mitigación solo sabe bloquear la IP, así que una
        # tarjeta «aislar el origen» aprobada ejecutaría otra cosa. Como TRIAJE_CORRELACION_LATERAL=0.
        _perfil_base = perfil_fn
        perfil_fn = lambda: {**(_perfil_base() or {}), "respuesta_lateral": False}
    memoria = memoria if memoria is not None else MemoriaDecisiones(perfil)
    _resumen_lock = threading.Lock()
    if ruta_compromisos or puente_db is not None:
        # el vencimiento de una vigilancia (que puede saltar al leer el estado) también va a la traza
        from mdr.servicio import compromisos as _comp
        _comp.fijar_auditor(escribir_traza)
    def _registrar_compromiso(decision, alerta):
        if not (ruta_compromisos or puente_db is not None):
            return
        try:
            from mdr.servicio import compromisos
            if not compromisos.habilitado():
                return
            if (decision.get("veredicto_humano") == "reclasificar"
                    and str(decision.get("clase_reclasificada") or "").startswith("fp_")):
                # el analista dijo «falso positivo»: se retira la señal que esa decisión dio (D2)
                for c in compromisos.anular_por_reclasificacion(
                        decision.get("id_decision"), operador=decision.get("veredicto_por"),
                        ruta=ruta_compromisos, puente_db=puente_db, escribir_traza=escribir_traza):
                    if c["evento"] == "anulado_por_reclasificacion":
                        escribir(f"✓ Compromiso anulado: {validacion.texto_terminal(c.get('activo'))}")
                return
            cambios = compromisos.registrar_desde_decision(
                decision, alerta=alerta, perfil=perfil_fn(),
                ruta=ruta_compromisos, puente_db=puente_db, escribir_traza=escribir_traza,
            )
            for c in cambios:
                escribir(_linea_compromiso(c))
                memoria.olvidar_activo(c.get("activo"))
                ip_c = (c.get("registro") or {}).get("ip")
                if ip_c:
                    memoria.olvidar_origen(ip_c)
        except Exception as e:
            print(f"[aviso] compromisos: no se pudo actualizar estado ({type(e).__name__}: {e})", file=sys.stderr)
    def al_resolver(r, alerta):
        # Lo que el analista resuelve en la web se recuerda y se cuenta igual que en la terminal.
        with _resumen_lock:
            _contar(resumen, r, incidente=False)
        _registrar_compromiso(r, alerta)
        if suprimir:
            _recordar(_clave_supresion(alerta), r)
    # Modo web no bloqueante: encolar en vez de bloquear, y registrar cómo se resuelve (ejecuta+traza).
    encolar = diferir_escalada = None
    pausa = estado_web.pausada if estado_web is not None else None   # kill switch (#8)
    # Análisis ampliado de las tarjetas (solo modo web): lo previo de cada origen, el escaneo, el perfil
    # y el playbook, por reglas. Solo informa; si falla, la tarjeta sale sin él (nunca bloquea la cola).
    recientes = analisis_ampliado.Recientes()
    corpus = []
    if estado_web is not None:
        try:
            corpus = rag.cargar_corpus()
        except (OSError, ValueError) as e:
            print(f"[aviso] análisis ampliado sin playbook: {type(e).__name__}: {e}", file=sys.stderr)
    def _ampliado(decision, alerta):
        try:
            return analisis_ampliado.construir(alerta, decision, recientes=recientes, hallazgos=hallazgos,
                                               perfil=perfil_fn(), corpus=corpus)
        except Exception as e:
            print(f"[aviso] análisis ampliado no disponible: {type(e).__name__}: {e}", file=sys.stderr)
            return None
    if estado_web is not None:
        trazadas = set()          # tarjetas ya anotadas: una repetición que se suma a la tarjeta no repite
        def _anotar_pendiente(decision, pid, tarjeta=None):
            if pid is not None and pid not in trazadas:
                trazadas.add(pid)
                escribir_traza(registro_pendiente(decision, pid, _ahora_iso(), restaurar=tarjeta))
        _aislamientos_mirados = {}     # id de la decisión que aisló -> cuándo se comprobó en el equipo
        def _aislamiento_del_origen(decision):
            # D8 (§5.2): la contención viva que ya aísla al origen interno de una decisión lateral, con la
            # forma de una entrada de la memoria (para `_contencion_perdida`), o None. Se lee de la traza (la
            # fuente de las contenciones); si no se puede leer, se encola como siempre.
            # Solo cuenta un aislamiento decidido contra el MISMO equipo atacado (revisión final I3): si el
            # origen aislado sigue llegando a otro equipo, la cuarentena no cubre ese camino y la alerta
            # abre su tarjeta (nunca más permisivo; medida lógica 2).
            origen = (decision.get("lateral") or {}).get("origen")
            atacado = decision.get("activo")
            if not origen or not atacado or not ruta_traza:
                return None
            from mdr.accion import contenciones
            try:
                with _traza_lock:
                    regs = traza.leer_registros(ruta_traza)
                vivas = contenciones.activas(regs, catalogo)
            except (OSError, ValueError):
                return None
            viva = next((c for c in vivas if c.get("accion_id") == "AISLAR_NODO" and c.get("nodo") == origen
                         and c.get("activo") == atacado), None)
            if viva is None:
                return None
            return {"id_decision": viva.get("id_decision"), "indice": viva.get("indice"), "veredicto": None,
                    "desenlace": f"contenida en {origen}", "orden": contenciones.orden_efectiva(regs[viva["indice"]])[0],
                    "recordada_en": _aislamientos_mirados.get(viva.get("id_decision"))}
        def _suprimir_origen_aislado(decision, alerta, aislada):
            # La misma forma que la supresión por (IP, familia): un `actividad_suprimida` que referencia la
            # decisión que aisló al origen.
            inc = {"origen_ip": alerta.get("origen_ip"), "activo": alerta.get("activo"),
                   "familia": alerta.get("familia"), "conteo": 1, **(decision.get("incidente") or {})}
            inc["conteo"] = inc.get("conteo") or 1
            _suprimir(inc, {**aislada, "desenlace": f"origen {decision['lateral']['origen']} ya aislado"})
        def encolar(decision, alerta, encolado_en=None):
            # Una tarjeta recuperada tras un reinicio (`encolado_en`) vuelve siempre: su `pendiente` sigue abierto.
            if encolado_en is None and decision.get("lateral"):
                aislada = _aislamiento_del_origen(decision)
                if aislada is not None:
                    # Como la supresión por (IP, familia): antes de suprimir se mira en el cortafuegos (como mucho
                    # cada REVERIFICAR_CONTENCION_S) que la cuarentena siga; si ya no está, se anota perdida y la
                    # alerta abre su tarjeta. Si no se pudo mirar, se suprime.
                    perdida = _contencion_perdida(aislada)
                    _aislamientos_mirados[aislada["id_decision"]] = aislada.get("recordada_en")
                    if not perdida:
                        _suprimir_origen_aislado(decision, alerta, aislada)
                        return False
            pid = estado_web.encolar_decision(_entrada_cola(decision, alerta, _ampliado(decision, alerta)))
            _conservar_hora(pid, encolado_en)
            _anotar_pendiente(decision, pid, {"tipo": "menu", "decision": decision, "alerta": alerta,
                                              "encolado_en": encolado_en})
            if encolado_en is None:
                _registrar_compromiso(decision, alerta)
        def _conservar_hora(pid, encolado_en):
            # una tarjeta recuperada conserva su hora de encolado: el SLA del analista no vuelve a cero
            if pid is not None and encolado_en:
                estado_web.actualizar_decision(pid, {"encolado_en": encolado_en, "recibido_en": _epoch(encolado_en)})
        # La escalada automática que pide humano tampoco puede bloquear el lazo: sin esto, la
        # pregunta esperaba sin plazo en una ruta que el visor no muestra y el daemon se congelaba.
        def diferir_escalada(parcial, alerta, desde, lineas, encolado_en=None):
            pid = estado_web.encolar_decision(_entrada_escalada(parcial, alerta, desde, lineas, _ampliado(parcial, alerta)))
            _conservar_hora(pid, encolado_en)
            _anotar_pendiente(parcial, pid, {"tipo": "escalada", "decision": parcial, "alerta": alerta,
                                             "desde": desde, "lineas": list(lineas or []), "encolado_en": encolado_en})
        estado_web.fijar_resolutor(
            _construir_resolutor(estado_web, perfil, catalogo, ejecutor, escribir_traza, escribir,
                                 diferir_escalada=diferir_escalada, al_resolver=al_resolver))
        # Las tarjetas que esperaban a un analista antes del reinicio vuelven a la cola, con su id y su hora.
        for p in restaurar or ():
            t = p["restaurar"]
            if t["tipo"] == "escalada":
                diferir_escalada(t["decision"], t["alerta"], t.get("desde"), t.get("lineas") or [], t.get("encolado_en"))
            else:
                encolar(t["decision"], t["alerta"], t.get("encolado_en"))
        if restaurar:
            aviso = linea_pendientes_recuperadas(list(restaurar))
            escribir(aviso)
    # Callbacks compartidos de la consola web (tanto en --web normal como en --web --agente):
    # ciclo de casos, auditoría de Conectividad, descartes, olvido tras reversión y watchlist.
    tablero_activo = estado_tablero if estado_tablero is not None else estado_web
    if tablero_activo is not None:
        def actualizar_caso(id_decision, estado=None, asignado=None, nota=None, operador=None):
            escribir_traza(casos.construir_actualizacion(
                id_decision, estado=estado, asignado=asignado, nota=nota, operador=operador, ts=_ahora_iso()))
            return True
        tablero_activo.fijar_actualizador(actualizar_caso)
        tablero_activo.fijar_auditor(escribir_traza)
        tablero_activo.fijar_descartador(lambda entrada: escribir_traza(_registro_descarte(entrada)))
        tablero_activo.fijar_olvido(memoria.olvidar)
        tablero_activo.fijar_olvido_origen(memoria.olvidar_origen)
        if hasattr(tablero_activo, "fijar_olvido_activo"):
            tablero_activo.fijar_olvido_activo(memoria.olvidar_activo)
    # ids PREFIJO-AAAAMMDD-NNNN; retomando una traza, `main` pasa el numerador que sigue su numeración del día
    if numerador is None:
        numerador = identificador.Numerador(identificador.prefijo_de(perfil))
    ventana_rafaga = rafaga.Ventana()
    ventana_larga = rafaga.Ventana(ventana_s=rafaga.VENTANA_LARGA_S)   # señal de vigilancia 'low-and-slow'
    # Login correcto tras fuerza bruta del mismo origen (motor/correlacion): se anota al llegar cada alerta,
    # antes de agrupar y suprimir. Encendida por defecto; TRIAJE_CORRELACION_LOGIN=0 la apaga. El nodo de
    # gestión no se correlaciona: sus logins son actividad propia.
    correlador = (correlacion.LoginTrasFuerzaBruta(excluir={(perfil or {}).get("ip_gestion")})
                  if os.environ.get("TRIAJE_CORRELACION_LOGIN", "1") != "0" else None)

    # Cadena del origen (motor/correlacion.CadenaOrigen): se alimenta de las decisiones que se escriben y anota
    # la alerta que continúa una fase. `cadena_origen` llega reconstruido de la traza al arrancar (main).
    # TRIAJE_CORRELACION_CADENA=0 la apaga. No se llama `cadena`: así se llama el escritor de la traza.
    if os.environ.get("TRIAJE_CORRELACION_CADENA", "1") == "0":
        cadena_origen = None
    elif cadena_origen is None:
        cadena_origen = correlacion.CadenaOrigen(excluir={(perfil or {}).get("ip_gestion")})

    def _al_llegar(alerta):
        if correlador is not None:
            correlador.anotar(alerta)
        if cadena_origen is not None:              # después del login: puede haberla hecho acceso_consumado
            cadena_origen.anotar(alerta)
            # y se recuerda al LLEGAR (fase provisional), para que otra alerta del mismo lote de agrupación
            # la vea antes de que se escriba su decisión; la decisión la actualiza luego con su desenlace real.
            cadena_origen.observar_alerta(alerta)
        ventana_rafaga.registrar(alerta)
        ventana_larga.registrar(alerta)
    def _suprimir(inc, previa):
        reg = memoria.registro_supresion(inc, previa)
        escribir(_linea_supresion(reg))
        escribir_traza(reg)
    def _contencion_perdida(previa):
        # ¿La contención que suprime esta repetición sigue en el equipo? Solo para lo «contenido», como
        # mucho cada REVERIFICAR_CONTENCION_S por decisión. Si la comprobación corre y no la encuentra, se
        # anota perdida, se olvida y la repetición se decide de nuevo; si no se pudo mirar, se suprime.
        from mdr.accion import contenciones
        orden = previa.get("orden")
        if not orden or not str(previa.get("desenlace") or "").startswith("contenida"):
            return False
        ahora = reloj_comprobacion()
        ultima = previa.get("recordada_en")
        if ultima is not None and ahora - ultima < REVERIFICAR_CONTENCION_S:
            return False
        previa["recordada_en"] = ahora           # la entrada es la de la memoria: cuenta para la próxima
        vigente, rc, salida = contenciones.comprobar_vigente(orden, catalogo, ejecutor)
        if vigente is not False:
            return False
        reg = registro_contencion_perdida(previa, orden, rc, salida, _ahora_iso())
        escribir_traza(reg)
        escribir(_linea_perdida(reg))
        memoria.olvidar([previa.get("id_decision")])
        return True
    def _misma_clase(rep_, previa, perfil_vivo=None):
        # La decisión recordada solo vale si el motor la volvería a tomar: con la ráfaga de ahora,
        # un origen legítimo que no para deja de ser FP (6.ª regla) y hay que decidir de nuevo.
        perf = perfil_vivo if perfil_vivo is not None else perfil_fn()
        return analisis.clasificar(rep_, analisis.enriquecer(rep_, hallazgos, perf))["clase"] == previa.get("clase")
    # Modo --agente web: cada incidente se resuelve en su propio hilo para que el agente, que
    # aprueba paso a paso, no congele el lazo (con `lector_incidente`, un lector con el contexto
    # propio de la tarjeta de ese incidente). `_en_vuelo` evita que una repetición lance un segundo
    # agente mientras el primero sigue pendiente del analista.
    _en_vuelo, _en_vuelo_lock = {}, threading.Lock()
    _pool_agente = threading.BoundedSemaphore(_MAX_HILOS_AGENTE)   # acota los hilos del modo agente (#2)
    def _procesar_incidente_async(inc, id_decision, clave):
        esc, lee = escribir, leer
        if lector_incidente is not None:
            buf = []
            def esc(t, _buf=buf):
                escribir(t); _buf.append(t)
            lee = lector_incidente(buf)
            if hasattr(lee, "fijar_espera"):
                lee.fijar_espera(_pool_agente.release, _pool_agente.acquire)
        try:
            try:
                d = _procesar_incidente(
                    inc, hallazgos, perfil_fn(), perfil_nombre, catalogo, ejecutor, justificar_fn,
                    id_decision, cadena, esc, lee, mitigar_fn=mitigar_fn,
                    encolar=encolar, escribir_traza=escribir_traza, diferir_escalada=diferir_escalada,
                    pausa=pausa)
            except Exception as e:
                # Barrera: un fallo con un incidente (un ejecutor que lanza, un dato inesperado) no
                # tumba el daemon ni el visor; queda un registro 'error' encadenado y se sigue.
                reg = _registro_error(inc, id_decision, e)
                escribir(_linea_error(reg))
                escribir_traza(reg)
                d = None
            if d is not None:
                with _resumen_lock:
                    _contar(resumen, d)
                if not d.get("en_cola"):
                    _registrar_compromiso(d, inc["representante"])
                # Las decisiones en cola aún no se deciden: se recuerdan al resolverlas (al_resolver).
                if suprimir and not d.get("en_cola"):
                    _recordar(clave, d)
        finally:
            # Quitar de `_en_vuelo` en finally (y DESPUÉS de recordar): sin esto, un fallo en el
            # apagado dejaría la clave atascada y suprimiría toda repetición futura como «en curso».
            if lector_incidente is not None:
                with _en_vuelo_lock:
                    _en_vuelo.pop(clave, None)
    def _procesa_lote(lote):
        # E-minimo: bajo carga (muchos ataques distintos a la vez) se decide primero lo mas grave.
        for inc in _ordenar_por_severidad(agrupacion.agrupar(lote, ventana_seg=max(ventana_agrupacion, 1))):
            if _es_actividad_propia(inc["representante"], perfil, actividad):
                resumen["propias"] += 1
                reg = _registro_propio(inc, numerador.siguiente("P"))
                escribir(_linea_propia(reg))
                escribir_traza(reg)
                continue
            # La rafaga del representante se toma al emitir el incidente, cuando la ventana ya
            # contiene toda la rafaga, no al llegar la primera alerta.
            inc["representante"][rafaga.CAMPO] = ventana_rafaga.contar(inc["representante"].get("origen_ip"))
            inc["representante"][rafaga.CAMPO_LARGO] = ventana_larga.contar(inc["representante"].get("origen_ip"))
            clave = _clave_supresion(inc)
            if suprimir and estado_web is not None:
                # un equipo remediado (vigilancia) o cerrado (normal) después de encolar su tarjeta: la señal
                # nueva se decide en su propia tarjeta (y lo vuelve a marcar), no se suma a la de antes
                corte = _corte_de_remediacion(inc["representante"], perfil_fn(), ruta_compromisos, puente_db)
                if corte is not None:
                    estado_web.jubilar_claves({clave, ("escalada", *clave)}, encoladas_hasta=corte)
            if suprimir and estado_web is not None:
                # Ya espera al analista: se suma a su tarjeta sin triar ni ejecutar otra vez (antes
                # cada repetición repetía el SSH contra el host caído antes de deduplicar). También sin
                # IP de origen (FIM, DoS, malware): la cola ya las sumaba a su tarjeta, pero después de
                # numerarlas y anunciarlas «En cola», sin dejar nada en la traza (tanda del 23/11).
                ref = estado_web.sumar_repeticion({clave, ("escalada", *clave)}, inc["conteo"])
                if ref is not None:
                    _suprimir(inc, {"id_decision": ref, "veredicto": None, "desenlace": "pendiente del analista"})
                    continue
            # El chequeo «en vuelo» va ANTES que la memoria: el hilo recuerda y LUEGO quita de
            # `_en_vuelo`, así que entre recordar y quitar la repetición aún se ve aquí (sin hueco).
            if lector_incidente is not None and suprimir and clave[0] is not None:
                with _en_vuelo_lock:
                    en_curso = _en_vuelo.get(clave)
                if en_curso is not None:          # un agente ya resuelve este (ip, activo, familia)
                    _suprimir(inc, {"id_decision": en_curso, "veredicto": None,
                                    "desenlace": "en curso (agente)"})
                    continue
            perfil_vivo = perfil_fn()
            previa = memoria.buscar(clave) if suprimir else None
            # Medida lógica 2: sin supresión silenciosa cuando el activo destino o el host origen
            # figuran comprometidos o en ventana de vigilancia.
            if previa is not None and _alerta_toca_comprometido(inc["representante"], perfil_vivo):
                previa = None
            if (previa is not None and _misma_clase(inc["representante"], previa, perfil_vivo)
                    and not _contencion_perdida(previa)):
                _suprimir(inc, previa)
                continue
            id_decision = numerador.siguiente()
            if lector_incidente is not None:
                with _en_vuelo_lock:
                    _en_vuelo[clave] = id_decision
                _lanzar_acotado(_pool_agente, lambda inc=inc, id_decision=id_decision, clave=clave:
                                _procesar_incidente_async(inc, id_decision, clave), latido=latido)
            else:
                _procesar_incidente_async(inc, id_decision, clave)

    buffer, t0 = [], None
    def _descargar():
        nonlocal buffer, t0
        if buffer:
            # Se vacía ANTES de procesar: si Ctrl+C corta a mitad del lote (p. ej. en la pregunta al
            # analista), el cierre no vuelve a procesar ni a preguntar lo mismo.
            lote, buffer, t0 = buffer, [], None
            _procesa_lote(lote)

    ultimo_evento = reloj()
    silencio_avisado = False
    def _latido(parsee, ahora):
        # Latido de la ingesta: si la fuente (Wazuh) deja de enviar, se avisa una vez; al volver una
        # alerta, se rearma. Un fallo silencioso de la ingesta es peor que uno ruidoso.
        nonlocal ultimo_evento, silencio_avisado
        if parsee:
            ultimo_evento = ahora; silencio_avisado = False
        elif silencio_s and not silencio_avisado and ahora - ultimo_evento >= silencio_s:
            escribir(f"[aviso] ingesta: sin alertas desde hace {int(ahora - ultimo_evento)} s; "
                     "¿sigue viva la fuente (Wazuh)?")
            silencio_avisado = True
    try:
        for linea in fuente_lineas:
            ahora = reloj()                            # una sola lectura del reloj por iteración
            if latido is not None:
                latido.tick()                          # vitalidad del lazo (cada iteración), para /healthz
            if ventana_agrupacion <= 0:                # modo inmediato
                if linea is None:
                    _latido(False, ahora)
                    continue
                alerta = _parsear(linea)
                if alerta is None:
                    continue
                _latido(True, ahora)
                if latido is not None:
                    latido.alerta()
                resumen["alertas"] += 1; _al_llegar(alerta)
                recientes.registrar(alerta)
                _procesa_lote([alerta])
                continue
            # modo con ventana
            if linea is not None:
                alerta = _parsear(linea)
                if alerta is not None:
                    _latido(True, ahora)
                    if latido is not None:
                        latido.alerta()
                    resumen["alertas"] += 1; _al_llegar(alerta)
                    recientes.registrar(alerta)
                    if t0 is None:
                        t0 = ahora
                    buffer.append(alerta)
            else:
                _latido(False, ahora)
            if t0 is not None and (ahora - t0) >= ventana_agrupacion:
                _descargar()
        _descargar()                               # fuente agotada: descarga lo pendiente
    except KeyboardInterrupt:
        _descargar()           # cierre ordenado: lo que esperaba en la ventana se decide y se traza
        raise
    finally:
        resumen["suprimidas"] = memoria.suprimidas
    return resumen

# ------------------------------------------------------------------ fuentes --

_MAX_LINEA = 1024 * 1024   # tope de una línea de la fuente (anti-OOM): una alerta real es < 64 KiB

def leer_lineas_stdin(stream=sys.stdin, intervalo=0.5):
    """Rinde líneas de stdin y, en reposo, `None` (tick) para que la ventana de agrupación pueda
    cerrarse aunque no lleguen alertas nuevas. Usa select sobre el descriptor; si no hay uno real
    (tests con StringIO), cae a iteración simple sin ticks."""
    try:
        fd = stream.fileno()
    except (OSError, ValueError, io.UnsupportedOperation):
        for linea in stream:
            yield linea
        return
    # Se lee el descriptor con os.read y un búfer propio, no con stream.readline(): readline se trae
    # un bloque entero al búfer de Python y devuelve una sola línea, y el resto queda invisible para
    # select (el descriptor ya está vacío) hasta que llega otro dato, a veces minutos después.
    pendiente = b""
    descartando = False                     # tras una línea sin fin sobredimensionada: resync al próximo \n
    while True:
        listos, _, _ = select.select([fd], [], [], intervalo)
        if not listos:
            yield None                      # reposo -> permite vencer la ventana
            continue
        datos = os.read(fd, 65536)
        if not datos:                       # EOF: lo que quede sin salto de línea también cuenta
            if pendiente and not descartando:
                yield pendiente.decode("utf-8", "replace")
            return
        buf = pendiente + datos
        if descartando:                     # venimos de una línea gigante: descartar hasta el \n
            nl = buf.find(b"\n")
            if nl == -1:
                pendiente = b""
                continue
            buf, descartando = buf[nl + 1:], False
        *completas, pendiente = buf.split(b"\n")
        for linea in completas:
            yield linea.decode("utf-8", "replace") + "\n"
        if len(pendiente) > _MAX_LINEA:     # línea sin salto demasiado larga -> descartar (anti-OOM)
            pendiente, descartando = b"", True

def leer_lineas_fichero(ruta, intervalo=0.5, desde_inicio=False, detener=None, dormir=time.sleep,
                        una_vez=False):
    """Sigue un fichero como `tail -f`. Tolera que no exista aun (espera activa). Reabre en
    rotacion/truncado. Rinde None en reposo para que la ventana pueda vencer sin lineas nuevas.
    Con `una_vez` lo lee desde el principio y PARA en EOF (procesa-y-sale, para un fichero finito:
    pruebas, demos, reproceso puntual) en vez de quedarse siguiendolo para siempre (#6)."""
    if una_vez:
        desde_inicio = True
    f, pos = None, 0
    try:
        while detener is None or not detener():
            if f is None:
                if not os.path.exists(ruta):
                    if una_vez:                    # nada que procesar y no se sigue: termina
                        return
                    yield None
                    dormir(intervalo)
                    continue
                f = open(ruta, encoding="utf-8", errors="replace")
                if not desde_inicio:
                    f.seek(0, os.SEEK_END)          # tail -f: solo lo nuevo
                pos = f.tell()
            try:
                if os.path.getsize(ruta) < pos:    # truncado/rotacion -> reabrir desde 0
                    f.close(); f, pos = None, 0
                    continue
            except OSError:
                f.close(); f = None
                continue
            linea = f.readline()
            if linea:
                pos = f.tell()
                yield linea
            elif una_vez:                          # EOF en modo una-vez: procesa y termina
                return
            else:
                yield None
                dormir(intervalo)
    finally:
        if f is not None:
            f.close()

# ---------------------------------------------------------------------- CLI --

_RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
_PERFIL_DEF = os.path.join(_RAIZ, "backend", "mdr", "perfiles", "empresarial.yml")
_HALLAZGOS_DEF = os.path.join(_RAIZ, "lab", "campañas", "2026-08-31-evaluacion", "hallazgos.json")

def parsear_args(argv):
    pos, con_llm, ventana, salida, sin_lab, agente = [], False, 5, "run/trazas-stream.jsonl", False, False
    web, web_puerto, sin_supresion = False, 8787, False
    una_vez = False
    escuchar, permitir, tls_cert, tls_clave, tls_ca = None, None, None, None, None   # permitir None = flag ausente
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--con-llm": con_llm = True
        elif a == "--sin-llm": con_llm = False
        elif a == "--sin-lab": sin_lab = True
        elif a == "--agente": agente = True
        elif a == "--sin-supresion": sin_supresion = True
        elif a == "--una-vez": una_vez = True            # lee un fichero finito hasta EOF y sale (#6)
        elif a == "--web":
            web = True
            if i + 1 < len(argv) and argv[i + 1].isdigit(): i += 1; web_puerto = int(argv[i])
        elif a == "--ventana-agrupacion": i += 1; ventana = int(argv[i])
        elif a == "--salida": i += 1; salida = argv[i]
        elif a == "--escuchar": i += 1; escuchar = argv[i]            # host:puerto (#1 receptor de red)
        elif a == "--permitir": i += 1; permitir = [x for x in argv[i].split(",") if x]
        elif a == "--tls-cert": i += 1; tls_cert = argv[i]
        elif a == "--tls-clave": i += 1; tls_clave = argv[i]
        elif a == "--tls-ca": i += 1; tls_ca = argv[i]
        else: pos.append(a)
        i += 1
    return {"ruta": pos[0] if pos else "-",
            "perfil": pos[1] if len(pos) > 1 else _PERFIL_DEF,
            "hallazgos": pos[2] if len(pos) > 2 else _HALLAZGOS_DEF,
            "con_llm": con_llm, "ventana": ventana, "salida": salida, "sin_lab": sin_lab,
            "agente": agente, "web": web, "web_puerto": web_puerto, "sin_supresion": sin_supresion,
            "una_vez": una_vez,
            "escuchar": escuchar, "permitir": permitir, "tls_cert": tls_cert, "tls_clave": tls_clave,
            "tls_ca": tls_ca}

_LOOPBACK = ("127.0.0.1", "localhost")

def validar_escucha(escuchar, permitir, tls_cert=None, tls_ca=None):
    """Valida --escuchar/--permitir/--tls-* al arrancar y devuelve (host, puerto). Fail-closed (M2):
    escuchar fuera de loopback EXIGE lista blanca — un receptor abierto en la red convierte el triaje
    en un arma de DoS por alertas falsas, y un aviso por consola no basta como única barrera."""
    host, _, puerto = escuchar.rpartition(":")
    if not puerto.isdigit():
        raise SystemExit(f"--escuchar: se esperaba host:puerto, no {escuchar!r}")
    host = host or "0.0.0.0"
    if ":" in host:
        raise SystemExit(f"--escuchar {escuchar}: el receptor es IPv4 (usa una dirección IPv4)")
    if permitir is not None and not permitir:
        raise SystemExit("--permitir vacío: indica las IPs del SIEM")
    if permitir is None and host not in _LOOPBACK:
        raise SystemExit(f"--escuchar {escuchar}: escuchar fuera de loopback exige --permitir "
                         "(la lista blanca con las IPs del SIEM)")
    if tls_ca and not tls_cert:
        raise SystemExit("--tls-ca sin --tls-cert: el mTLS exige el certificado del servidor "
                         "(un --tls-ca colgante no puede ignorarse en silencio)")
    return host, int(puerto)

def construir_mitigar_fn(agente, perfil, catalogo, ejecutor, escribir=print, hallazgos=None):
    """Modo --agente: devuelve un `mitigar_fn(decision, alerta, leer, escribir=..., ejecutor=...) -> plan` que delega en el agente
    ReAct (decide estrategia, ESCALA host->firewall, aprueba POR PASO, consulta ATT&CK/D3FEND). Usa el 1B
    para el ReAct; sin modelo/indice, bucle_react degrada al motor determinista (RNF-09)."""
    if not agente:
        return None
    from mdr.explicacion import agente_mitigacion as ag, justificador_llm, rag
    try:
        indice = rag.cargar_indice()
    except Exception as e:
        escribir(f"[aviso] indice RAG no disponible para el agente ({e}); sin herramienta de conocimiento.")
        indice = None
    base = justificador_llm.generador_por_defecto()
    def _fn(decision, alerta, leer, escribir=escribir, ejecutor=ejecutor):
        # El esquema se deriva del catalogo y de la topologia, y restringe el muestreo: el modelo
        # no puede nombrar una herramienta, un dispositivo ni una accion que no existan (RF-15). Se
        # construye POR INCIDENTE para limitar los dispositivos a la cadena de contencion del activo
        # atacado: al fallar un salto, el agente escala por la cadena, no hacia un equipo ajeno.
        esquema = ag.esquema_accion(catalogo, ag.resolver_topologia(perfil, hallazgos),
                                    activo=alerta.get("activo"))
        # Solo el generador por servidor entiende el esquema; con el subproceso se cae al formato
        # textual, que `parsear_accion` sigue aceptando.
        usa_esquema = base is justificador_llm.generador_servidor
        gen = (lambda p: base(p, esquema=esquema)) if usa_esquema else base
        # `escribir` llega del lazo: en la web es el que alimenta la tarjeta; con print, las preguntas
        # del agente solo salían por la terminal del daemon y la tarjeta quedaba sin contexto.
        ya_aprobado = alerta.get("activo") if decision.get("veredicto_humano") == "aprobar" else None
        return ag.bucle_react(alerta, decision.get("clase"), perfil, catalogo, ejecutor,
                              gen, leer=leer, autonomo=False,
                              timestamp=decision.get("timestamp", ""),
                              indice=indice, embedder=rag.embedder_por_defecto(), escribir=escribir,
                              hallazgos=hallazgos, confianza=decision.get("confianza", 1.0),
                              recomendacion=decision.get("recomendacion"), json_schema=usa_esquema,
                              ya_aprobado=ya_aprobado)
    return _fn

def _servidor_responde(url, plazo=5):
    import json as _json
    import urllib.error
    import urllib.request
    from mdr.explicacion import justificador_llm

    base = (url or "").rstrip("/")
    cab = justificador_llm._cabeceras_llm()
    ctx = justificador_llm._contexto_tls()
    modelo_api = justificador_llm._modelo_api_entorno()
    es_remoto = bool("Authorization" in cab or modelo_api)

    def _abrir(req, t):
        if ctx is not None:
            return urllib.request.urlopen(req, timeout=t, context=ctx)
        return urllib.request.urlopen(req, timeout=t)

    if not es_remoto:
        try:
            with _abrir(urllib.request.Request(base + "/health"), plazo) as r:
                return r.status == 200
        except Exception:
            return False

    # Endpoint remoto OpenAI-compatible (p. ej. Pepo https://10.8.0.8/v1):
    # prueba /models, luego /health sin /v1, y como último recurso un ping mínimo a /chat/completions.
    candidatos = [
        (base + "/models") if base.endswith("/v1") else (base + "/v1/models"),
        (base[:-3] if base.endswith("/v1") else base) + "/health",
    ]
    for u in candidatos:
        try:
            with _abrir(urllib.request.Request(u, headers=cab), plazo) as r:
                if r.status == 200:
                    return True
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                return False
        except Exception:
            pass
    try:
        cuerpo = _json.dumps({
            **({"model": modelo_api} if modelo_api else {}),
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 1,
        }).encode("utf-8")
        req = urllib.request.Request(justificador_llm._endpoint_chat(base), cuerpo, cab)
        with _abrir(req, max(plazo, 8)) as r:
            return r.status == 200
    except Exception:
        return False

def cargar_politica(perfil, catalogo, ruta):
    """politica.yml (TRIAJE_POLITICA): la política de la empresa fusionada con el perfil. Devuelve
    (perfil, info) — info None sin ruta, y el perfil intacto —. Con ruta, un fichero ausente, ilegible,
    inválido o que repite una regla del perfil PARA el arranque: es configuración de seguridad
    declarada a propósito, y arrancar con otra cosa sería engañar al operador."""
    from mdr.motor import politica_empresa as pe
    if not ruta:
        return perfil, None
    try:
        with open(ruta, "rb") as f:
            crudo = f.read()
        pol = yaml.safe_load(crudo.decode("utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise SystemExit(f"TRIAJE_POLITICA={ruta}: no se pudo leer la política ({type(e).__name__}: {e})")
    avisos = pe.validar_politica(pol, perfil, catalogo)
    if avisos:
        raise SystemExit(f"TRIAJE_POLITICA={ruta}: la política no es válida:\n  - " + "\n  - ".join(avisos))
    cab = pe.cabecera(pol)
    info = {"ruta": ruta, "version": cab.get("version"), "aprobada_por": cab.get("aprobada_por"),
            "fecha": str(cab["fecha"]) if cab.get("fecha") is not None else None,
            "hash": hashlib.sha256(crudo).hexdigest(), "politica": pol}
    return pe.fusionar_perfil_y_politica(perfil, pol), info


def registro_politica(info, timestamp):
    """Registro de arranque para la traza firmada: qué política se aplicó (versión, quién la aprobó,
    huella del fichero). El contenido no viaja: la huella lo identifica. Se llama `huella` y no `hash`:
    `hash` es el campo de la propia cadena de la traza."""
    return {"id_decision": f"politica~{timestamp}", "tipo": "politica_cargada", "timestamp": timestamp,
            **{k: info.get(k) for k in ("ruta", "version", "aprobada_por", "fecha")}, "huella": info.get("hash")}


def ajustar_modo_llm(cfg, sondear=_servidor_responde, escribir=print):
    """--con-llm y --agente necesitan el servidor del modelo. Sin él, cada alerta pagaba los plazos
    de espera antes de caer a la plantilla y el banner anunciaba «LLM+RAG»: se avisa y se arranca en
    modo determinista, que es con el que se decide igualmente (B4)."""
    if not (cfg.get("con_llm") or cfg.get("agente")):
        return cfg
    from mdr.explicacion import justificador_llm
    url_activa = justificador_llm._url_base_activa()
    if sondear(url_activa):
        if justificador_llm._api_key_entorno() or justificador_llm._modelo_api_entorno():
            escribir(f"[llm] servidor remoto activo: {justificador_llm._modelo_api_entorno() or 'openai'} @ {url_activa}")
        else:
            escribir("[aviso] modo con modelo local (experimental): sin GPU, cada alerta tarda minutos.")
        return cfg
    escribir(f"[aviso] el servidor del modelo no responde en {url_activa}: se arranca sin LLM "
             "(justificación de plantilla, contención determinista). Levántalo con lab/scripts/llm-server.sh o revisa .env.pepo.")
    return {**cfg, "con_llm": False, "agente": False}

def construir_justificar_fn(con_llm, escribir=print):
    if not con_llm:
        return None
    try:
        from mdr.explicacion import justificador_llm, rag
        indice = rag.cargar_indice()
        # RAG AGÉNTICO (Opción C): la consulta la decide el 1B y se excluyen las fichas regla-* del
        # conocimiento (palanca 3). La traza registra consulta_rag/recuperacion_agentica/pasajes_usados.
        gen = justificador_llm.generador_por_defecto()
        recuperar_fn = rag.recuperar_fn_agentico(indice, rag.embedder_por_defecto(), generador=gen, k=3)
        return justificador_llm.justificar_fn_rag(gen, recuperar_fn, estructurada=True)
    except Exception as e:                          # sin indice/modelo -> degradar a plantilla (RNF-09)
        escribir(f"[aviso] justificador LLM/RAG no disponible ({e}); se usara la plantilla.")
        return None

def lineas_avisos_red(perfil):
    """Los avisos de la sección `red` del perfil, listos para imprimir al arrancar (spec §3)."""
    from mdr.servicio import tablero
    return [f"[aviso] perfil, sección red: {a}" for a in tablero.estado_red(perfil, [])["avisos"]]

def fuente_salud():
    """De dónde lee Estado de servicios la salud de los servicios del cliente: el fichero JSONL local
    de TRIAJE_SALUD (una línea {"t": …, "estados": {servicio: "ok"|…}} por muestra, la escribe el
    monitor del cliente) o, con TRIAJE_SALUD_CONTENEDOR=<contenedor>:<ruta>, ese fichero dentro de un
    contenedor (el monitor del laboratorio). Sin ninguna, no hay fuente: «sin datos»."""
    ruta = os.environ.get("TRIAJE_SALUD")
    if ruta:
        return {"ruta": ruta}
    cont, _, fichero = (os.environ.get("TRIAJE_SALUD_CONTENEDOR") or "").partition(":")
    if cont and fichero:
        return {"contenedor": cont, "fichero_en_contenedor": fichero}
    return {}

def validar_ruta_conectividad(ruta, salida):
    """TRIAJE_CONECTIVIDAD decide qué ficheros lee el conector (ajustes por equipo, rotación). Tiene que
    estar en el directorio de estado, junto a la traza: si apunta a otro sitio, el servicio no arranca."""
    base = os.path.realpath(os.path.dirname(os.path.abspath(salida)))
    real = os.path.realpath(os.path.abspath(ruta))
    if os.path.dirname(real) != base:
        raise SystemExit(f"TRIAJE_CONECTIVIDAD={ruta} está fuera del directorio de estado ({base}); "
                         "el conector solo lee sus ajustes de ahí")
    return ruta


def lineas_geoip():
    """Carga las bases de IPs (país: TRIAJE_GEOIP; ASN: TRIAJE_ASN) y dice cómo quedaron, para el arranque."""
    from mdr.motor import geoip
    lineas = []
    for tipo, nombre, falta in (("pais", "geolocalización", "sin país"), ("asn", "ASN", "sin organización")):
        e = geoip.estado(tipo)
        if e["configurada"]:
            lineas.append(f"[inicio] {nombre}: {os.path.basename(e['ruta'])} · {e['rangos']:,} rangos".replace(",", "."))
        elif e["error"]:
            lineas.append(f"[aviso] {nombre}: no se pudo cargar la base ({e['error']}); los orígenes salen {falta}")
        else:
            lineas.append(f"[aviso] {nombre}: sin base ({geoip.VARIABLE[tipo]}); los orígenes salen {falta}")
    return lineas


def construir_web(cfg, perfil, catalogo=None, ejecutor=None, puente_db=None):
    """Arma el tablero para --web: EstadoTablero, el servidor (ligado a 127.0.0.1, SIN arrancar el
    hilo), y los `escribir`/`leer` web que se inyectan en ejecutar. Las dependencias salen del perfil.
    El `catalogo` sirve para reconstruir las contenciones activas de la traza (/api/contenciones)."""
    from mdr.servicio import tablero
    # La pausa de la automatización vive junto a la traza: sobrevive a reinicios y actualizaciones.
    estado = tablero.EstadoTablero(ruta_pausa=os.path.join(os.path.dirname(cfg["salida"]) or ".", "pausa.json"))
    if puente_db is not None:
        pausa_bd = puente_db.leer_pausa()
        if pausa_bd is not None:
            estado.pausar(pausa_bd)
    activos = perfil.get("activos") or {}
    deps = {n: (a or {}).get("depende_de", []) for n, a in activos.items()}
    # Cola de aprobación no bloqueante salvo en modo agente (que aprueba por paso, bloqueante).
    async_web = not cfg.get("agente")
    # Con BD activa (`puente_db`), los operadores y tokens viven únicamente en la BD (fail-closed + RBAC).
    # Sin BD (tests/modo legado), se mantienen TRIAJE_CONSOLA_TOKEN / TRIAJE_CONSOLA_OPERADORES.
    token = None
    operadores = {}
    if puente_db is None:
        token = os.environ.get("TRIAJE_CONSOLA_TOKEN") or None
        _ops = os.environ.get("TRIAJE_CONSOLA_OPERADORES")
        if _ops:
            try:
                operadores = json.loads(_ops)
            except (ValueError, TypeError):
                operadores = {}      # fail-safe: un JSON inválido no tumba el daemon ni abre la consola
            if not isinstance(operadores, dict):
                operadores = {}      # un JSON válido pero de otra forma ([..]/42) tampoco debe colarse
    # Ajustes del conector editables desde la vista «Conectividad»: el conector los lee de este fichero
    # (TRIAJE_CONECTIVIDAD) por encima de las variables de entorno. Si ya viene fijado, se respeta.
    ruta_conectividad = validar_ruta_conectividad(os.environ.setdefault(
        "TRIAJE_CONECTIVIDAD", os.path.join(os.path.dirname(cfg["salida"]) or ".", "conectividad-operativa.yml")),
        cfg["salida"])
    servidor = tablero.crear_servidor(estado, cfg["salida"], salud=fuente_salud(), dependencias=deps,
                                      puerto=cfg["web_puerto"], async_web=async_web, perfil=perfil,
                                      catalogo=catalogo, latido=Latido(),   # salud del daemon (/healthz, #5)
                                      # overlay operativo de políticas (editor del visor); perfil= es el canónico
                                      ruta_overlay=os.path.join(os.path.dirname(cfg["salida"]) or ".", "politica-operativa.yml"),
                                      ruta_auditoria=os.path.join(os.path.dirname(cfg["salida"]) or ".", "politica-auditoria.jsonl"),
                                      ruta_conectividad=ruta_conectividad,
                                      ruta_auditoria_conectividad=os.path.join(os.path.dirname(cfg["salida"]) or ".", "conectividad-auditoria.jsonl"),
                                      ejecutor=ejecutor,                     # des-bloqueo en masa (#8)
                                      token=token, operadores=operadores,    # auth de la consola (#6/#8)
                                      # watchlist/IoC local junto a la salida (anotación del analista)
                                      watchlist_ruta=os.path.join(os.path.dirname(cfg["salida"]) or ".", "watchlist.json"),
                                      compromisos_ruta=os.path.join(os.path.dirname(cfg["salida"]) or ".", "compromisos.json"),
                                      puente_db=puente_db)
    servidor.llm_habilitado = bool(cfg.get("con_llm"))
    # Lo que la consola sabe de cada equipo (aprovisionado, verificado, reglas que faltan) para clasificar
    # por qué falló una contención (accion/fallos). Solo informa: no decide nada.
    from mdr.accion import fallos
    from mdr.servicio import conectividad_web
    # Con --sin-lab el ejecutor es simulado y no hay equipos reales: lo que la consola sabe de ellos (sin
    # clave del host fijada) no debe omitir contenciones, o la demo saldría entera «fallida».
    if not cfg.get("sin_lab"):
        fallos.configurar_contexto(lambda ip, accion_id: conectividad_web.contexto_equipo(servidor, ip, accion_id))
    fallos.configurar_observador(lambda ip, causa: conectividad_web.registrar_operativo(servidor, ip, causa))
    return estado, servidor, tablero.escribir_web(estado), tablero.LectorWeb(estado)

_NOMBRE_EJECUTOR = {"ejecutor_ssh_clave": "conector SSH con clave (usuario dedicado, sudo acotado)",
                    "ejecutor_ssh_lab": "conector SSH del laboratorio (contrasena por defecto)"}

def _contexto_arranque(cfg, ejecutor=None):
    """(justificador, ejecutor legible, estado de la traza): lo que el banner dice en la terminal
    y la Consola del visor repite en el feed — con cuál credencial entra al nodo importa tanto
    como con qué perfil decide, y se vio un ensayo con la clave anunciando 'lab'."""
    just = "LLM+RAG" if cfg["con_llm"] else "plantilla"
    nombre = getattr(ejecutor, "__name__", "")
    lab = "simulado (--sin-lab)" if cfg["sin_lab"] else _NOMBRE_EJECUTOR.get(nombre, "conector SSH")
    ancla = f"anclada en {traza.ANCLA_DESTINO}" if traza.ANCLA_DESTINO else "SIN ancla (TRIAJE_ANCLA no definida)"
    # B4: sin la clave, la cadena corre SIN firma (quien reescriba el fichero puede recalcularla) —
    # una producción que olvide la variable no debe arrancar degradada en silencio.
    if not os.environ.get("TRIAJE_TRAZA_CLAVE"):
        ancla += " · SIN firma HMAC (TRIAJE_TRAZA_CLAVE no definida)"
    return just, lab, ancla


def _aviso_consola_abierta(cfg):
    """Con --web y sin BD ni tokens, cualquiera que llegue al puerto entra en la consola: el arranque lo dice
    (#15 de la revisión del 15/11), igual que dice si la traza va sin firma."""
    if not cfg.get("web"):
        return None
    if os.environ.get("MDR_DB_URL"):
        return None
    if not (os.environ.get("TRIAJE_CONSOLA_TOKEN") or os.environ.get("TRIAJE_CONSOLA_OPERADORES")):
        return ("[inicio] consola SIN autenticación (ni TRIAJE_CONSOLA_OPERADORES ni TRIAJE_CONSOLA_TOKEN): "
                "configura MDR_DB_URL y crea un admin con «mdr operador-db alta admin --rol admin»")
    return None


def _lineas_inicio(cfg, ejecutor=None):
    """El contexto del arranque para el feed de la Consola: sin esto, quien abre el visor no sabe
    con qué perfil se decide, qué ejecutor toca la red ni si la traza queda anclada y firmada."""
    just, lab, ancla = _contexto_arranque(cfg, ejecutor)
    lineas = [f"[inicio] monitor activo · perfil {os.path.basename(cfg['perfil'])} · "
              f"justificador {just} · ejecutor {lab}",
              f"[inicio] traza {ancla}"]
    aviso = _aviso_consola_abierta(cfg)
    return lineas + ([aviso] if aviso else [])


def banner(cfg, ejecutor=None):
    fuente = "stdin (canalizado)" if cfg["ruta"] == "-" else cfg["ruta"]
    just, lab, ancla = _contexto_arranque(cfg, ejecutor)
    return ("\n" + "=" * 72 +
            "\n  Monitor MDR en tiempo real — ACTIVO"
            f"\n  Perfil: {os.path.basename(cfg['perfil'])} · Justificador: {just} · Ejecutor: {lab}"
            f"\n  Escuchando: {fuente} · ventana de agrupacion: {cfg['ventana']}s · traza {ancla}"
            + (f"\n  {_aviso_consola_abierta(cfg)[len('[inicio] '):]}" if _aviso_consola_abierta(cfg) else "")
            + "\n  (Ctrl+C para detener)\n" + "=" * 72)

def _resumen_nuevo():
    return {"alertas": 0, "incidentes": 0, "aprobadas": 0, "rechazadas": 0,
            "reclasificadas": 0, "ejecutadas": 0, "suprimidas": 0, "propias": 0}

def _resumen_final(r):
    return ("\n── Resumen de la sesion ──\n"
            f"  Alertas vistas: {r['alertas']} · Incidentes: {r['incidentes']} · "
            f"Suprimidas: {r.get('suprimidas', 0)} · Actividad propia: {r.get('propias', 0)}\n"
            f"  Aprobadas: {r['aprobadas']} · Rechazadas: {r['rechazadas']} · "
            f"Reclasificadas: {r['reclasificadas']} · Ejecutadas: {r['ejecutadas']}")

def _leer_interactivo():
    """Lector de la respuesta del ANALISTA desde el terminal de control (/dev/tty), no de stdin.
    Imprescindible cuando las alertas llegan por stdin (pipe `… tail -F | stream -`): si se leyera de
    stdin, el input() consumiría líneas de alerta como si fueran la respuesta. Cae a input() si no hay
    tty (tests/CI/background)."""
    try:
        tty = open("/dev/tty")
    except OSError:
        return input
    def _leer(prompt=""):
        if prompt:
            print(prompt, end="", flush=True)
        linea = tty.readline()
        if not linea:
            raise EOFError
        return linea.rstrip("\n")
    return _leer


def _lector_terminal(ruta, stdin_es_tty=None):
    """Elige /dev/tty solo si las alertas llegan por stdin (`-`) o stdin es un terminal interactivo.
    Si las alertas vienen de un fichero y stdin está cerrado/redirigido (p. ej. `--una-vez </dev/null`
    o tests), devuelve `input` para respetar EOF sin bloquearse esperando el teclado."""
    if stdin_es_tty is None:
        try:
            stdin_es_tty = bool(sys.stdin and sys.stdin.isatty())
        except Exception:
            stdin_es_tty = False
    return _leer_interactivo() if (ruta == "-" or stdin_es_tty) else input


def _uso():
    return (
        "Uso: python3 -m mdr.servicio.stream [ruta|-] [perfil.yml] [hallazgos.json] [opciones]\n"
        "Opciones: --web [puerto]  --con-llm | --sin-llm  --agente  --sin-lab  --una-vez\n"
        "          --salida <traza.jsonl>  --ventana-agrupacion <s>  --sin-supresion\n"
        "          --escuchar <host:puerto>  --permitir <ips>  --tls-cert/--tls-clave/--tls-ca\n"
    )


def main(argv):
    if any(a in ("-h", "--help") for a in argv):
        print(_uso(), end="")
        return 0
    from mdr.motor import perfil as perfilm
    from mdr.accion import catalogo as catm, conector
    cfg = ajustar_modo_llm(parsear_args(argv))
    perfil = perfilm.cargar(cfg["perfil"])
    perfil_nombre = os.path.basename(cfg["perfil"]).replace(".yml", "")
    with open(cfg["hallazgos"], encoding="utf-8") as f:
        hallazgos = json.load(f)
    catalogo = catm.cargar_catalogo(os.path.join(_RAIZ, "backend", "mdr", "catalogo.yml"))
    # La política de la empresa (politica.yml), si la hay, ANTES de nada que lea el perfil.
    perfil, politica_info = cargar_politica(perfil, catalogo, os.environ.get("TRIAJE_POLITICA"))
    justificar_fn = construir_justificar_fn(cfg["con_llm"])
    ejecutor = lazo._EjecutorAuto() if cfg["sin_lab"] else conector.ejecutor_por_defecto()
    # Compartida por TODO lo que ejecuta SSH (lazo, servidor web, agente): su eco de login se
    # reconoce como actividad propia y no se triaja como alerta fantasma (B7).
    actividad = ActividadMDR()
    mitigar_fn = construir_mitigar_fn(cfg["agente"], perfil, catalogo, actividad.envolver(ejecutor),
                                      hallazgos=hallazgos)
    if cfg["escuchar"]:                                  # #1: recibir alertas por red del SIEM
        from mdr.entrada import receptor
        host, puerto = validar_escucha(cfg["escuchar"], cfg["permitir"],
                                       tls_cert=cfg["tls_cert"], tls_ca=cfg["tls_ca"])
        ctx = (receptor.contexto_tls(cfg["tls_cert"], cfg["tls_clave"], ca=cfg["tls_ca"])
               if cfg["tls_cert"] else None)
        fuente = receptor.escuchar(host, puerto, permitir=cfg["permitir"], contexto_tls=ctx)
        print(f"[red] escuchando alertas en {host}:{puerto}"
              + (((" · mTLS (exige cert de cliente)" if cfg["tls_ca"] else " · TLS")) if ctx else "")
              + (f" · permitidas {','.join(cfg['permitir'])}" if cfg["permitir"]
                 else " · sin lista blanca (solo loopback)"))
    else:
        fuente = (leer_lineas_stdin() if cfg["ruta"] == "-"
                  else leer_lineas_fichero(cfg["ruta"], una_vez=cfg["una_vez"]))
    print(banner(cfg, ejecutor))
    if politica_info:
        print(f"[política] versión {politica_info['version']} · aprobada por {politica_info['aprobada_por']} "
              f"· {politica_info['fecha']} · {politica_info['ruta']} · huella {politica_info['hash'][:12]}…")
    try:                                           # cordura del perfil al arrancar (B11), sin romper
        for aviso in perfilm.validar(perfil):
            print(f"[aviso] perfil: {aviso}")
    except Exception as e:
        print(f"[aviso] perfil: no se pudo validar ({type(e).__name__}: {e})")
    resumen = _resumen_nuevo()         # lo rellena ejecutar(); sobrevive a Ctrl+C
    servidor, estado_web = None, None
    lector_incidente = None
    from mdr.servicio import persistencia_db
    puente_db = persistencia_db.abrir_desde_entorno(ruta_traza=cfg["salida"])
    if puente_db is not None:
        drenadas = puente_db.drenar_spool()
        sal_bd = puente_db.estado_salud()
        print(f"[inicio] base de datos activa: {sal_bd.get('motor')} (migración v{sal_bd.get('migracion')})"
              + (f" · {drenadas} pendientes drenadas del spool" if drenadas else ""))
        print("[inicio] autenticación unificada por token en base de datos (RBAC: analista / operador / admin)")
        if not puente_db.tiene_operadores_db():
            print("[aviso] no hay operadores activos en la BD (acceso web bloqueado con 401). "
                  "Crea el primer administrador con: mdr operador-db alta admin --rol admin")
    if cfg["web"]:
        estado, servidor, escribir_fn, leer_fn = construir_web(cfg, perfil, catalogo,
                                                               actividad.envolver(ejecutor),
                                                               puente_db=puente_db)
        servidor.politica_info = politica_info      # la vista Políticas la enseña (versión, origen de cada valor)
        marcar_conectividad(servidor, actividad)    # sus SSH (probar, leer reglas…) también son actividad del MDR
        servidor.rutas_instalacion = rutas_instalacion(cfg, os.environ)
        for linea in lineas_avisos_red(perfil):
            print(linea)
        if not cfg["agente"]:
            estado_web = estado          # cola no bloqueante (fuera del modo agente)
        else:
            # Modo agente: cada incidente se resuelve en su hilo (no congela el daemon) y su tarjeta
            # lleva su propio contexto, no el buffer compartido del incidente en curso.
            from mdr.servicio import tablero
            lector_incidente = lambda buf: tablero.LectorWeb(estado, lineas=buf)
        threading.Thread(target=servidor.serve_forever, daemon=True).start()
        print(f"[web] tablero en http://127.0.0.1:{servidor.server_address[1]}")
        for linea in _lineas_inicio(cfg, ejecutor):   # el contexto del banner, también en el feed
            estado.anotar_linea(linea)

        def _cargar_geo():                              # ~5 s por base completa: sin bloquear el arranque
            for linea in lineas_geoip():
                print(linea)
                estado.anotar_linea(linea)
        threading.Thread(target=_cargar_geo, daemon=True).start()
    else:
        escribir_fn, leer_fn = print, _lector_terminal(cfg["ruta"])   # terminal (o input si stdin cerrado)
    if fallos.interruptor("TRIAJE_MEMORIA_FALLOS"):        # fase 5 del plan de fallos
        from mdr.accion import memoria_fallos
        from mdr.servicio import conectividad_web
        memoria_fallos.configurar_aviso((lambda t, e=estado: (print(t), e.anotar_linea(t))) if cfg["web"] else print)
        sondear = (lambda ip, s=servidor: conectividad_web.sondear_acceso(s, ip)) if servidor else None
        threading.Thread(target=_bucle_sondeo_memoria, args=(actividad.envolver(ejecutor), sondear), daemon=True).start()
        print("[inicio] memoria de fallos activa: 3 fallos seguidos de acceso a un equipo → se escala directo y se reprueba cada 60 s")
    try:
        os.makedirs(os.path.dirname(cfg["salida"]) or ".", exist_ok=True)  # crea run/ (u otro dir de --salida)
        # Se retoma la cadena del fichero si ya existe: el ultimo hash escrito es el primer
        # hash_previo de esta sesion, asi que la traza de varias sesiones es una sola cadena.
        hash_previo = traza.ultimo_hash(cfg["salida"])
        try:
            previos = traza.leer_registros(cfg["salida"])
        except FileNotFoundError:
            previos = []
        n_previos, linaje = len(previos), traza.linaje_de(previos)
        # #4: al reiniciar, la supresión se reconstruye de la traza que se retoma (para que
        # persista, en producción el daemon usa un --salida estable; ver integracion-en-produccion.md).
        # Lee el fichero activo (los índices de reversión son relativos a él). Leer la FAMILIA de
        # segmentos (traza.leer_familia) queda para la Opción B de #6, que además debe pasar la
        # exclusión de revertidas a basarse en el hash del registro (único al concatenar), no en el índice.
        memoria = MemoriaDecisiones.desde_traza(previos, perfil)
        # La cadena del origen también vuelve de la traza, pero solo de una íntegra: sin ella se empieza
        # vacía (perder correlación no relaja nada). TRIAJE_CORRELACION_CADENA=0 la apaga dentro de ejecutar.
        cadena_origen = (correlacion.CadenaOrigen.desde_registros(previos, excluir={perfil.get("ip_gestion")})
                         if previos and traza.verificar(previos)["valida"] else None)
        # #1: la cola vive en memoria; las tarjetas sin resolver vuelven a ella si la traza es íntegra
        restaurables, perdidas = restaurar_al_arrancar(previos, web=bool(cfg["web"]))
        if perdidas:
            aviso = linea_pendientes_perdidas(perdidas)
            print(aviso)
            if cfg["web"]:
                estado.anotar_linea(aviso)
        with traza.abrir_append(cfg["salida"]) as traza_f:   # permisos 0600 (integridad de la traza)
            from mdr.servicio import expiracion
            ruta_compromisos = (
                servidor.compromisos_ruta if servidor is not None
                else os.path.join(os.path.dirname(cfg["salida"]) or ".", "compromisos.json")
            )
            from mdr.servicio import compromisos as _comp
            if not _comp.habilitado():
                print("[inicio] seguimiento de equipos comprometidos: apagado (TRIAJE_CORRELACION_LATERAL=0)")
            _ttl_parar = threading.Event()
            expiracion.iniciar_monitor(cfg["salida"], catalogo, actividad.envolver(ejecutor),
                                       estado=(estado if cfg["web"] else None), intervalo_s=30, parar=_ttl_parar)
            try:
                ejecutar(fuente, hallazgos, perfil, perfil_nombre, catalogo, ejecutor,
                     justificar_fn=justificar_fn, ventana_agrupacion=cfg["ventana"],
                     salida_traza=traza_f, escribir=escribir_fn, leer=leer_fn,
                     mitigar_fn=mitigar_fn, suprimir=not cfg["sin_supresion"],
                     hash_previo=hash_previo, n_previos=n_previos, numerador=identificador.desde_traza(previos, identificador.prefijo_de(perfil)),
                     nombre_traza=os.path.basename(cfg["salida"]), linaje=linaje,
                     estado_web=estado_web, estado_tablero=(estado if cfg["web"] else None),
                     resumen=resumen, ruta_traza=cfg["salida"],
                     lector_incidente=lector_incidente, memoria=memoria, cadena_origen=cadena_origen,
                     latido=(servidor.latido if servidor else None), actividad=actividad,
                     # el perfil vivo con watchlist y activos comprometidos
                     perfil_fn=((lambda: perfil_con_vigilancia(servidor.perfil, servidor.watchlist_ruta,
                                                               servidor.compromisos_ruta, puente_db))
                                if servidor else (lambda: perfil_con_vigilancia(perfil, None, ruta_compromisos, puente_db))),
                     al_arrancar=(([registro_politica(politica_info, _ahora_iso())] if politica_info else [])
                                  + [registro_pendiente_perdida(p, _ahora_iso()) for p in perdidas]),
                     restaurar=restaurables, puente_db=puente_db, ruta_compromisos=ruta_compromisos)
            finally:
                _ttl_parar.set()
                if puente_db is not None:
                    puente_db.cerrar()
    except KeyboardInterrupt:                        # Ctrl+C / SIGINT: cierre limpio con resumen
        pass
    print(_resumen_final(resumen))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
