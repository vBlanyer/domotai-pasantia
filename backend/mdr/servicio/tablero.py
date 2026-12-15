"""Tablero web de observabilidad y aprobacion del prototipo (solo biblioteca estandar).

Este fichero NO importa nada de lab/: la salud se lee como JSONL generico y las dependencias
llegan desde el perfil. Contiene el estado compartido y la costura de aprobacion (Task 1), los
lectores de datos (Task 2) y el servidor HTTP (Task 3).
"""
import glob
import hashlib
import hmac
import itertools
import json
import os
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mdr.motor import actores, familias
from mdr.servicio import casos, red, traza

_MARCA_INCIDENTE = "⚠"   # el resumen de incidente de stream empieza por esta marca
# Cota del listado /api/trazas: el visor lo sondea cada 2 s, y sin ella cada tick releería y
# enviaría la traza entera. Los totales del periodo salen de /api/metricas (fichero completo).
LIMITE_TRAZAS = 500
# Umbral de SLA del tiempo de respuesta humano (segundos): decisiones de la cola resueltas por encima
# de esto cuentan como incumplidas en /api/metricas. Configurable con TRIAJE_SLA_SEG (def. 15 min).
try:
    _SLA_SEG = int(os.environ.get("TRIAJE_SLA_SEG") or 900)
except ValueError:
    _SLA_SEG = 900
# Tope de la cola de pendientes (M3 de la auditoría 20/10): a diferencia de la supresión (que deduplica
# por clave), un atacante que controla sus logs fabrica CLAVES infinitas (un srcip distinto por alerta,
# ni siquiera tiene que ser una IP) y cada una encola tarjeta nueva -> memoria sin límite y /api/pendientes
# ordenando todo en cada sondeo. Al tope se desaloja la MENOS severa y más vieja (la que el analista
# vería la última), nunca una en curso; el desalojo se cuenta y deja rastro.
MAX_PENDIENTES = 500
# Buffer circular de la vista «Consola» del visor: el registro vivo del daemon (lo que narra la
# terminal), acotado — el visor lo pide incremental (/api/consola?desde=N), nunca el histórico
# (para eso están Trazas y las métricas).
CONSOLA_MAX = 1000


def _encolada_hasta(encolado_en, corte):
    """¿Se encoló la tarjeta en el segundo de `corte` o antes? Sin hora legible, sí (es de antes)."""
    try:
        t = datetime.fromisoformat(str(encolado_en).replace("Z", "+00:00"))
    except ValueError:
        return True
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.replace(microsecond=0) <= corte


class EstadoTablero:
    """Estado en memoria del tablero, seguro entre hilos: pendientes de aprobacion y las lineas del
    incidente en curso. El feed de decisiones resueltas NO vive aqui (sale de la traza)."""
    def __init__(self, max_pendientes=MAX_PENDIENTES, consola_max=CONSOLA_MAX, ruta_pausa=None):
        self._lock = threading.Lock()
        self._pendientes = {}
        self._lineas = []
        import collections
        self._consola = collections.deque(maxlen=consola_max)   # feed vivo para la vista «Consola»
        self._consola_n = 0                                     # secuencia total (para ?desde=N)
        self._seq = itertools.count(1)
        self._cola = {}                    # cola de decisiones humanas (modo web no bloqueante)
        self._max_pendientes = max_pendientes
        self.descartadas_tope = 0          # desalojadas por el tope (M3); visible en el log
        self._ultimo_aviso_tope = None
        self._orden = itertools.count(1)   # orden de llegada, para desempatar por severidad
        self._resolutor = None             # fn(pid, respuesta, paso=None)->bool, la registra el daemon (ejecuta+traza)
        self._actualizador = None          # fn(id_decision, estado/asignado/nota, operador)->bool: añade un `actualizacion_caso` a la cadena
        self._descartador = None           # fn(entrada): traza el desalojo por tope (RF-09, nada en silencio)
        self._pausada = False              # kill switch (#8): con True, toda auto-ejecución pasa a esperar humano
        self._ruta_pausa = ruta_pausa      # si se da, la pausa sobrevive al reinicio (un freno no se suelta solo)
        self._recuperar_pausa()

    def _recuperar_pausa(self):
        """Al arrancar, la pausa que estaba puesta sigue puesta. Un fichero ilegible se toma como
        pausa (ante la duda, lo más grave) y se avisa."""
        if not self._ruta_pausa or not os.path.exists(self._ruta_pausa):
            return
        try:
            with open(self._ruta_pausa, encoding="utf-8") as f:
                d = json.load(f)
            self._pausada = bool(d.get("pausada"))
            if self._pausada:
                quien = f" por {d['por']}" if d.get("por") else ""
                self.anotar_linea(f"⏻ automatización EN PAUSA desde {d.get('en', '?')}{quien} (se mantiene tras el reinicio)")
        except (OSError, ValueError, AttributeError):
            self._pausada = True
            self.anotar_linea(f"⏻ automatización EN PAUSA: no se pudo leer {self._ruta_pausa}; reanúdala a mano si procede")

    def _guardar_pausa(self, valor, operador):
        if not self._ruta_pausa:
            return
        import tempfile
        d = os.path.dirname(os.path.abspath(self._ruta_pausa))
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".pausa-")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"pausada": valor, "por": operador,
                       "en": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, f)
        os.replace(tmp, self._ruta_pausa)

    def pausar(self, valor, operador=None):
        """Activa/desactiva la pausa global de la automatización (#8). Con `ruta_pausa` se guarda en
        disco y sobrevive al reinicio. Narra en la Consola solo el CAMBIO (quién pulsó el kill
        switch importa en el diario; un reenvío idempotente no hace ruido)."""
        with self._lock:
            antes, self._pausada = self._pausada, bool(valor)
            ahora = self._pausada
            if antes != ahora:
                self._guardar_pausa(ahora, operador)
        if antes != ahora:   # fuera del lock: anotar_linea lo toma
            self.anotar_linea(("⏻ automatización EN PAUSA — toda contención espera al humano"
                               if ahora else "⏻ automatización reanudada")
                              + (f" · por {operador}" if operador else ""))
        return ahora

    def pausada(self):
        with self._lock:
            return self._pausada

    def fijar_olvido(self, fn):
        """El daemon registra cómo olvidar decisiones cuya contención se revirtió en la consola, para que
        la memoria de supresión no siga dando por bloqueado a un atacante que ya no lo está."""
        self._olvido = fn

    def olvidar(self, ids):
        fn = getattr(self, "_olvido", None)
        if fn and ids:
            fn(list(ids))

    def fijar_olvido_origen(self, fn):
        """El daemon registra cómo olvidar decisiones por IP/CIDR cuando un origen entra en la watchlist."""
        self._olvido_origen = fn

    def olvidar_origen(self, indicador):
        fn = getattr(self, "_olvido_origen", None)
        if fn and indicador:
            fn(indicador)

    def fijar_olvido_activo(self, fn):
        """El daemon registra cómo olvidar decisiones por activo cuando un equipo se marca comprometido."""
        self._olvido_activo = fn

    def olvidar_activo(self, activo):
        fn = getattr(self, "_olvido_activo", None)
        if fn and activo:
            fn(activo)

    def fijar_descartador(self, fn):
        """El daemon registra cómo trazar un desalojo por tope (RF-09): una tarjeta que el analista
        nunca verá no puede desaparecer del rastro auditado."""
        self._descartador = fn

    def encolar_decision(self, entrada):
        """Encola una decisión que espera al humano (modo web no bloqueante). `entrada` lleva la
        `clave` (IP, familia) para deduplicar, `severidad` para ordenar, y el contexto para resolver.
        Si ya hay una en cola con la misma clave, incrementa su contador en vez de duplicar."""
        desalojada, avisar = None, False
        with self._lock:
            clave = entrada.get("clave")
            if clave is not None:
                for p in self._cola.values():
                    # Una tarjeta en curso ya tiene respuesta: lo que se encole ahora (la escalada que
                    # esa respuesta provoca) es una tarjeta nueva, no una repetición de aquella.
                    if p.get("clave") == clave and not p.get("en_curso"):
                        p["suprimidas"] += 1
                        return p["id"]
            if len(self._cola) >= self._max_pendientes:
                vivas = [p for p in self._cola.values() if not p.get("en_curso")]
                if vivas:                  # nunca se desaloja una en curso (su resolución ya se ejecuta)
                    # La severidad viene de la alerta (influenciable por quien controla sus logs):
                    # bajo un flood dirigido el desalojo puede tocar tarjetas legítimas — residual
                    # inevitable de toda cola acotada; la mitigación es que CADA desalojo se traza.
                    desalojada = min(vivas, key=lambda p: (p.get("severidad") or 0, p.get("orden", 0)))
                    del self._cola[desalojada["id"]]
                    self.descartadas_tope += 1
                    ahora = time.monotonic()
                    if self._ultimo_aviso_tope is None or ahora - self._ultimo_aviso_tope >= 60.0:
                        self._ultimo_aviso_tope = ahora
                        avisar = True
            pid = str(next(self._seq))
            # `paso` identifica el menú que se está mostrando; avanza al cambiar de menú (reclasificar)
            # para que una respuesta dada al menú anterior no se aplique al nuevo. `encolado_en` es la
            # hora de PARED al encolar (no la de la alerta, influenciable): el SLA del analista en el
            # visor («lleva esperando X»). Vive solo en esta cola en memoria, no en la traza auditada.
            self._cola[pid] = {**entrada, "id": pid, "orden": next(self._orden), "suprimidas": 0, "paso": 0,
                               "encolado_en": datetime.now(timezone.utc).isoformat()}
        # El aviso y la traza del desalojo van FUERA del lock: un stderr atascado (journald con
        # backpressure) o la E/S de la cadena no pueden congelar la cola entera.
        if desalojada is not None:
            if avisar:
                print(f"[aviso] cola de pendientes al tope ({self._max_pendientes}): desalojada la "
                      f"menos severa más vieja ({self.descartadas_tope} desalojadas en total)",
                      file=sys.stderr)
            if self._descartador is not None:
                try:
                    self._descartador(desalojada)
                except Exception as e:     # trazar el desalojo no puede romper el encolado
                    print(f"[aviso] no se pudo trazar el desalojo por tope: {type(e).__name__}: {e}",
                          file=sys.stderr)
        return pid

    def jubilar_claves(self, claves, encoladas_hasta=None):
        """Las tarjetas en cola con alguna de `claves` dejan de recoger repeticiones (su clave se aparta):
        lo que llegue después se decide aparte. Para un equipo remediado o cerrado mientras su tarjeta
        esperaba. Con `encoladas_hasta` (datetime UTC), solo las encoladas hasta ese segundo inclusive: la
        hora del cierre va al segundo, y ante la duda sobra una tarjeta antes que perder la señal."""
        with self._lock:
            for p in self._cola.values():
                if p.get("clave") in claves and (encoladas_hasta is None
                                                 or _encolada_hasta(p.get("encolado_en"), encoladas_hasta)):
                    p["clave"] = ("antes_de_remediar", p["id"], p.get("clave"))

    def sumar_repeticion(self, claves, n=1):
        """Si hay en cola una decisión con alguna de `claves`, suma `n` repeticiones a su contador y
        devuelve su id_decision (el `sN` que se trazará al resolverla); si no, None. El daemon lo
        consulta ANTES de triar una repetición: así no se vuelve a clasificar, justificar ni
        ejecutar (SSH) algo que ya espera al analista."""
        with self._lock:
            for p in self._cola.values():
                if p.get("clave") in claves:
                    p["suprimidas"] += n
                    return (p.get("decision") or {}).get("id_decision") or p["id"]
        return None

    def tomar_decision(self, pid):
        """Marca la decisión como en curso (el analista ya respondió y se está ejecutando) y la
        devuelve; None si no está o ya la tomó otra respuesta. Sigue en la cola hasta sacar_decision:
        así sumar_repeticion la encuentra mientras dura la ejecución."""
        with self._lock:
            p = self._cola.get(pid)
            if p is None or p.get("en_curso"):
                return None
            p["en_curso"] = True
            return dict(p)

    def decisiones_pendientes(self):
        """Las decisiones que esperan al analista (sin las que ya se están ejecutando), ordenadas por
        severidad (desc) y, a igualdad, por llegada."""
        with self._lock:
            return sorted((dict(p) for p in self._cola.values() if not p.get("en_curso")),
                          key=lambda p: (-(p.get("severidad") or 0), p.get("orden", 0)))

    def sacar_decision(self, pid):
        """Saca (y devuelve) la decisión de la cola, o None si no está o ya fue resuelta."""
        with self._lock:
            return self._cola.pop(pid, None)

    def ver_decision(self, pid):
        """Copia de la decisión en cola (sin quitarla), o None."""
        with self._lock:
            p = self._cola.get(pid)
            return dict(p) if p else None

    def actualizar_decision(self, pid, campos):
        """Mezcla `campos` en la decisión en cola (p. ej. pasar al submenú de clases al reclasificar)."""
        with self._lock:
            if pid in self._cola:
                self._cola[pid].update(campos)

    def fijar_resolutor(self, fn):
        """El daemon registra aquí cómo aplicar un veredicto (ejecuta la contención + escribe la traza)."""
        self._resolutor = fn

    def resolver_decision(self, pid, respuesta, paso=None, operador=None):
        """Aplica la respuesta del analista a la decisión en cola, vía el resolutor del daemon.
        `paso` es el del menú que vio el analista (None = no se comprueba). `operador` queda en la
        traza (no repudio: quién aprobó)."""
        return bool(self._resolutor and self._resolutor(pid, respuesta, paso=paso, operador=operador))

    def fijar_auditor(self, fn):
        """El daemon registra aquí cómo encadenar en la traza la auditoría de Conectividad."""
        self._auditor = fn

    def auditar_en_traza(self, registro):
        """Añade a la traza firmada un registro de auditoría (Conectividad). Sin auditor (tests, modo
        terminal) no hace nada: el registro de Conectividad sigue escribiéndose aparte."""
        fn = getattr(self, "_auditor", None)
        if fn:
            fn(registro)

    def fijar_actualizador(self, fn):
        """El daemon registra aquí cómo anotar un caso: añadir un `actualizacion_caso` a la cadena."""
        self._actualizador = fn

    def actualizar_caso(self, id_decision, estado=None, asignado=None, nota=None, operador=None):
        """Cambio de ciclo de vida del caso (estado/asignado/nota) de una decisión: lo añade a la
        traza como registro encadenado (ciclo de caso, NO muta la decisión). Propaga ValueError
        (estado inválido / actualización vacía) para que el handler responda 400. `operador` = no
        repudio (del token). Devuelve True si se anotó; False si no hay actualizador (ruta bloqueante)."""
        if not self._actualizador:
            return False
        return bool(self._actualizador(id_decision, estado=estado, asignado=asignado, nota=nota, operador=operador))

    def anotar_linea(self, linea):
        # texto_terminal también aquí (B3): la línea viaja al navegador y puede llevar campos del
        # log del atacante. React escapa el HTML, pero los controles no tienen por qué llegar.
        from mdr.servicio import validacion
        sana = validacion.texto_terminal(linea)
        with self._lock:
            if linea.startswith(_MARCA_INCIDENTE):
                self._lineas = []
            self._lineas.append(sana)   # ambas superficies viajan al navegador: ambas saneadas
            self._consola_n += 1
            self._consola.append({"n": self._consola_n, "t": datetime.now().strftime("%H:%M:%S"),
                                  "linea": sana})

    def consola(self, desde=0):
        """Las líneas del feed con secuencia > `desde` (incremental) y la secuencia más alta."""
        with self._lock:
            return self._consola_n, [dict(l) for l in self._consola if l["n"] > desde]

    def registrar_pendiente(self, tipo, prompt, lineas=None, meta=None):
        # `lineas`: contexto propio de la tarjeta (un agente por incidente trae el suyo); sin él, el
        # buffer compartido del incidente en curso (camino de un solo incidente a la vez).
        ev = threading.Event()
        with self._lock:
            pid = str(next(self._seq))
            entrada = dict(meta or {})
            entrada.update({"id": pid, "tipo": tipo, "prompt": prompt,
                            "lineas": list(self._lineas if lineas is None else lineas),
                            "respuesta": None, "_event": ev})
            self._pendientes[pid] = entrada
        return pid, ev

    def pendientes(self):
        with self._lock:
            return [{k: v for k, v in p.items() if not k.startswith("_")}
                    for p in self._pendientes.values()]

    def resolver(self, pid, respuesta, operador=None):
        with self._lock:
            p = self._pendientes.get(pid)
            if p is None or p["respuesta"] is not None:
                return False
            p["respuesta"] = respuesta
            p["operador"] = operador
            p["_event"].set()
            return True

    def respuesta_de(self, pid):
        with self._lock:
            p = self._pendientes.get(pid)
            return p["respuesta"] if p else None

    def operador_de(self, pid):
        with self._lock:
            p = self._pendientes.get(pid)
            return p.get("operador") if p else None

    def quitar(self, pid):
        with self._lock:
            self._pendientes.pop(pid, None)


class LectorWeb:
    """leer(prompt)->str respaldado por la web: registra una pendiente y bloquea hasta que la web
    responde. Clasifica el prompt igual que Lector (escalada si contiene '[s/N]', si no menu)."""
    def __init__(self, estado, timeout=None, lineas=None):
        self.estado = estado
        self.timeout = timeout
        self.lineas = lineas          # contexto propio de este incidente (agentes concurrentes); None = buffer compartido
        self.ultimo_operador = None
        self._meta = {}
        self._al_esperar = None
        self._al_reanudar = None

    def fijar_espera(self, al_esperar, al_reanudar):
        """Hooks para ceder/retomar un permiso del pool de hilos mientras se espera al analista,
        de modo que las tarjetas pendientes en Aprobaciones nunca congelen la ingesta."""
        self._al_esperar = al_esperar
        self._al_reanudar = al_reanudar

    def fijar_contexto(self, decision, alerta, perfil=None):
        """Adjunta metadatos estructurados a las tarjetas bloqueantes (modo --web --agente) para que
        Aprobaciones muestre origen, gravedad, SLA y filtros igual que la cola no bloqueante."""
        dec = decision or {}
        al = alerta or {}
        imp = dec.get("impacto_determinado") or {}
        origen_ip = al.get("origen_ip")
        est = dec.get("justificacion_estructurada") or {}
        self._meta = {
            "id_decision": dec.get("id_decision"),
            "clase": dec.get("clase"),
            "confianza": dec.get("confianza"),
            "severidad": dec.get("prioridad") or 0,
            "prioridad": dec.get("prioridad"),
            "accion_final": dec.get("accion_final"),
            "tecnica_mitre": est.get("tecnica_mitre") or al.get("mitre") or [],
            "motivo": imp.get("motivo"),
            "cascada": imp.get("activos_afectados_en_cascada") or [],
            "lateral": dec.get("lateral"),
            "activo": al.get("activo"),
            "origen_ip": origen_ip,
            "sla_seg": _SLA_SEG,
            "recibido_en": dec.get("recibido_en") or time.time(),
            "encolado_en": datetime.now(timezone.utc).isoformat(),
            "enriquecimiento_origen": (
                actores.enriquecer_origen(origen_ip, perfil, (al.get("contexto") or {}).get("origen_legitimo"))
                if origen_ip else None
            ),
        }

    @staticmethod
    def _tipo(prompt):
        return "escalada" if "[s/N]" in prompt else "menu"

    def __call__(self, prompt=""):
        with self.estado._lock:
            llena = len(self.estado._pendientes) >= self.estado._max_pendientes
        if llena:
            self.ultimo_operador = None
            return ""
        meta = dict(self._meta) if self._meta else None
        if meta is not None:
            meta["encolado_en"] = datetime.now(timezone.utc).isoformat()
        pid, ev = self.estado.registrar_pendiente(self._tipo(prompt), prompt, lineas=self.lineas, meta=meta)
        cedido = False
        try:
            if self._al_esperar is not None:
                self._al_esperar()
                cedido = True
            respondio = ev.wait(self.timeout)
        finally:
            if cedido and self._al_reanudar is not None:
                self._al_reanudar()
        respuesta = self.estado.respuesta_de(pid) if respondio else ""
        self.ultimo_operador = self.estado.operador_de(pid) if respondio else None
        self.estado.quitar(pid)
        return respuesta if respuesta is not None else ""


def escribir_web(estado, escribir=print):
    """Envuelve un `escribir`: imprime y acumula la linea en el incidente en curso (para la tarjeta)."""
    def _f(texto):
        escribir(texto)
        estado.anotar_linea(texto)
    return _f


def leer_salud(ruta=None, contenedor=None, fichero_en_contenedor=None, ejecutar=subprocess.run):
    """Ultima muestra {t, estados} del monitor: de un fichero local (ruta) o via docker exec a un
    contenedor. Devuelve None si no hay datos o no se puede leer. No conoce nada del banco."""
    linea = None
    if ruta is not None:
        try:
            with open(ruta, encoding="utf-8") as f:
                lineas = [l for l in f if l.strip()]
        except OSError:
            return None
        linea = lineas[-1] if lineas else None
    elif contenedor is not None:
        try:
            r = ejecutar(["docker", "exec", contenedor, "tail", "-n1", fichero_en_contenedor],
                         capture_output=True, text=True, timeout=3)
        except (OSError, subprocess.TimeoutExpired):     # sin docker, o un contenedor pausado
            return None
        if r.returncode != 0 or not r.stdout.strip():
            return None
        linea = r.stdout.strip().splitlines()[-1]
    if not linea:
        return None
    try:
        return json.loads(linea)
    except json.JSONDecodeError:
        return None


def estado_salud(muestra, dependencias=None):
    """Convierte una muestra {t, estados} en el JSON del panel de salud, decorando dependencias."""
    if muestra is None:
        return {"sin_datos": True}
    dependencias = dependencias or {}
    estados = muestra["estados"]
    servicios = [{"nombre": n, "estado": e, "depende_de": dependencias.get(n, [])}
                 for n, e in sorted(estados.items())]
    caidos = sum(1 for e in estados.values() if e != "ok")
    return {"t": muestra.get("t"), "servicios": servicios, "caidos": caidos, "total": len(estados)}


def _espera_humana(reg):
    """Segundos entre que la decisión llegó a la cola y el veredicto del analista, o None."""
    ini, fin = reg.get("recibido_en"), reg.get("resuelto_en")
    if isinstance(ini, (int, float)) and isinstance(fin, (int, float)) and reg.get("veredicto_humano"):
        return round(max(0.0, fin - ini), 1)
    return None


def _resumen_traza(reg, ips=None, externos=(), perfil=None):
    imp = reg.get("impacto_determinado") or {}
    est = reg.get("justificacion_estructurada") or {}
    _conten = contencion_de(reg)                 # una sola vez (desenlace + dispositivo)
    _clave = reg.get("clave") if isinstance(reg.get("clave"), dict) else {}
    # el de la evidencia en las decisiones; los registros de sistema (pendiente, perdida, supresion) lo llevan arriba o en clave
    _origen_ip = (est.get("evidencia") or {}).get("origen_ip") or reg.get("origen_ip") or _clave.get("origen_ip")
    return {"id_decision": reg.get("id_decision"),
            "timestamp": reg.get("timestamp") or reg.get("ultima_ts") or reg.get("primera_ts"),
            "activo": reg.get("activo") or _clave.get("activo"), "clase": reg.get("clase"), "confianza": reg.get("confianza"),
            "accion_final": reg.get("accion_final"), "requiere_humano": reg.get("requiere_humano"),
            # gravedad (ordena la cola), propuesta vs final y cómo la trató el filtro del perfil
            # (veta/degrada/permite), y qué decidió el analista y a qué clase corrigió
            "prioridad": reg.get("prioridad"), "accion_propuesta": reg.get("accion_propuesta"),
            "resultado_filtro": reg.get("resultado_filtro"),
            "recomendacion": reg.get("recomendacion"),   # respuesta dirigida recomendada (asesora)
            "veredicto_humano": reg.get("veredicto_humano"),
            # quién decidió (no repudio; el nombre que llegó con el veredicto, verificado o no por token)
            # y cuánto esperó en la cola hasta su decisión
            "veredicto_por": reg.get("veredicto_por"),
            "espera_humana_s": _espera_humana(reg),
            "clase_reclasificada": reg.get("clase_reclasificada"),
            "impacto": reg.get("impacto") or imp.get("nivel"), "motivo": imp.get("motivo"),
            # activos que caerían en cascada por la acción: se marca en la fila (aviso de seguridad)
            "cascada": imp.get("activos_afectados_en_cascada") or [],
            "origen_ip": _origen_ip,
            # enriquecimiento de la IP de origen (additivo): reusa el actor del motor + ipaddress;
            # la geo es un seam offline (hoy None). Ver actores.enriquecer_origen.
            "enriquecimiento_origen": actores.enriquecer_origen(
                _origen_ip, perfil, (reg.get("contexto") or {}).get("origen_legitimo")),
            # de dónde viene la justificación (plantilla vs LLM), la técnica y si consultó el RAG:
            # el detalle completo (texto + pasajes) sale por /api/traza/<id>.
            "version_justificador": reg.get("version_justificador"),
            "tecnica_mitre": est.get("tecnica_mitre") or [],
            "con_rag": bool(reg.get("pasajes_usados")),
            # cadena de hashes (RF-09) para el registro auditable del panel Trazas
            "hash": reg.get("hash"), "hash_previo": reg.get("hash_previo"),
            # discriminador de los resumenes de supresion (RF-11) para que el visor los marque
            "tipo": reg.get("tipo"), "alertas_suprimidas": reg.get("alertas_suprimidas"),
            # reversión: qué decisión deshizo, dónde y si se aplicó; error: por qué no se procesó
            "id_decision_revertida": reg.get("id_decision_revertida"),
            "indice_revertido": reg.get("indice_revertido"), "exito": reg.get("exito"),
            "accion_id": reg.get("accion_id"), "nodo": reg.get("nodo"), "error": reg.get("error"),
            # relación evento-equipo y desenlace de la contención, para la vista Red
            "relaciones": relaciones(reg, ips or {}, externos),
            "contencion": _conten[0], "dispositivo": _conten[1],
            # por qué no quedó contenida en el activo (accion/fallos); None si no hubo fallo
            "causa": causa_de(reg),
            # ciclo de vida del caso (registro `actualizacion_caso`): el visor pliega estos campos
            # (datos.estadoDeCasos). None en una decisión normal (no estorba).
            "estado": reg.get("estado"), "asignado": reg.get("asignado"), "nota": reg.get("nota"),
            "operador": reg.get("operador"), "decidido_en": reg.get("decidido_en"),
            # reversión: su registro completo para el inspector de Trazas (por qué, comando y resultado;
            # la salida acotada para que la fila no cargue megas)
            **({"motivo_reversion": reg.get("motivo"), "comando_ejecutado": reg.get("comando_ejecutado"),
                "codigo_salida": reg.get("codigo_salida"), "salida": (reg.get("salida") or "")[:500],
                # la anotó el MDR al ver que la regla ya no estaba (no la pidió un operador)
                "perdida": bool(reg.get("perdida"))}
               if reg.get("tipo") == "reversion" else {}),
            # cambio de estado de un equipo comprometido (servicio/compromisos): qué pasó y por qué decisión
            **({k: reg.get(k) for k in ("evento", "estado_anterior", "estado_nuevo", "criterio", "id_decision_origen")}
               if reg.get("tipo") == "compromiso_activo" else {})}


def _anotar_reversiones(resumenes):
    """A cada decisión revertida (con éxito) le añade `reversion` {timestamp, operador, motivo, indice}: la
    decisión cuenta su historia entera en Decisiones. Se casa por el índice de la cadena (los id_decision se
    repiten entre reinicios). No toca `contencion`: el desenlace del motor y las métricas no cambian."""
    revs = {}
    for s in resumenes:
        if s.get("tipo") == "reversion" and s.get("exito") and s.get("indice_revertido") is not None:
            revs[s["indice_revertido"]] = {"timestamp": s.get("timestamp"), "operador": s.get("operador"),
                                           "motivo": s.get("motivo_reversion"), "indice": s.get("indice"),
                                           "comando": s.get("comando_ejecutado"), "nodo": s.get("nodo"),
                                           "codigo": s.get("codigo_salida"),
                                           **({"perdida": True} if s.get("perdida") else {})}
    for s in resumenes:
        if s.get("indice") in revs and s.get("tipo") in (None, "decision"):
            s["reversion"] = revs[s["indice"]]
    return resumenes


# Registros de la traza que no son decisiones: repeticiones suprimidas, el eco de gestión del MDR,
# fallos al procesar un incidente y reversiones de una contención ya decidida.
_NO_DECISIONES = ("actividad_suprimida", "actividad_propia", "error", "reversion", "actualizacion_caso",
                  "auditoria_conectividad", "politica_cargada", "auditoria_asistente", "pendiente", "pendiente_perdida",
                  "compromiso_activo")   # cambio de estado de un equipo comprometido (servicio/compromisos)


_ESTADO_PLAN = {"mitigado": "contenida", "fallido": "fallida", "cancelado_por_humano": "cancelada",
                "degradado": "degradada"}


def causa_de(reg):
    """La causa que el analista tiene que ver de una contención con fallos: lo que puede ser un ataque
    primero (en el activo o en cualquier salto de la escalada); si no, la del activo. None sin fallo."""
    candidatas = []
    if reg.get("causa_fallo"):
        candidatas.append({**reg["causa_fallo"], "dispositivo": (reg.get("orden") or {}).get("nodo_objetivo")})
    esc = reg.get("escalada")
    for p in ((esc.get("pasos") if isinstance(esc, dict) else None) or []):
        if isinstance(p, dict) and p.get("causa"):
            candidatas.append({**p["causa"], "dispositivo": p.get("dispositivo")})
    if not candidatas:
        return None
    return next((c for c in candidatas if c.get("posible_ataque")), candidatas[0])


def contencion_de(reg):
    """(estado, dispositivo) del desenlace de una decisión; misma lógica que datos.contencionDe del
    visor, que la muestra en el detalle. `dispositivo` es donde quedó contenida (o la ruta si se
    enrutó)."""
    agente = reg.get("mitigacion_agente")
    if isinstance(agente, dict) and agente:
        return _ESTADO_PLAN.get(agente.get("resultado"), "fallida"), agente.get("dispositivo_ejecutor")
    orden = reg.get("orden")
    if not orden:
        if reg.get("ruta"):
            return "enrutada", reg.get("ruta")
        return ("retenida" if reg.get("veredicto_humano") in ("rechazar", "reclasificar") else "sin_accion"), None
    if (reg.get("ejecucion") or {}).get("exito") and (reg.get("verificacion") or {}).get("verificado"):
        return "contenida", orden.get("nodo_objetivo")
    esc = reg.get("escalada")
    if isinstance(esc, dict) and esc:
        estado = _ESTADO_PLAN.get(esc.get("resultado"), "fallida")
        return estado, esc.get("dispositivo_ejecutor") if estado == "contenida" else None
    return "fallida", None


def _red_segura(perfil):
    """red.red_de que nunca lanza por culpa de la sección `red` (solo presentación): si algo
    inesperado revienta, se reconstruye sin ella y se avisa. Devuelve (mapa, avisos_extra)."""
    try:
        return red.red_de(perfil), []
    except Exception as e:
        sin_red = {k: v for k, v in (perfil or {}).items() if k != "red"}
        return red.red_de(sin_red), [f"sección red inutilizable ({type(e).__name__}: {e}), se ignora"]


def ips_de(perfil):
    return {n: v.get("ip") for n, v in _red_segura(perfil)[0]["nodos"].items() if v.get("ip")}


def relaciones(reg, ips, externos=()):
    """{equipo: [etiquetas]} de un registro: `objetivo` (el activo atacado), `origen` (la IP de origen
    es la del equipo) y `contuvo_aqui` (el dispositivo donde quedó contenida). Solo decisiones.

    `externos`: nodos de tipo `externo` (p. ej. internet). La IP de un atacante de fuera no coincide
    con ningún equipo inventariado, así que se atribuye su origen a esos nodos: «entra desde internet»."""
    if reg.get("tipo") in _NO_DECISIONES:
        return {}
    rel = {}
    def _anadir(nombre, etiqueta):
        if nombre and etiqueta not in rel.setdefault(nombre, []):
            rel[nombre].append(etiqueta)
    _anadir(reg.get("activo"), "objetivo")
    ip = ((reg.get("contexto") or {}).get("origen_ip")
          or (((reg.get("justificacion_estructurada") or {}).get("evidencia")) or {}).get("origen_ip"))
    if ip:
        internos = [n for n, ip_nodo in ips.items() if actores._coincide(ip, ip_nodo)]
        for nombre in internos:
            _anadir(nombre, "origen")
        if not internos:                       # fuente no inventariada -> viene de internet
            for nombre in externos:
                _anadir(nombre, "origen")
    estado, dispositivo = contencion_de(reg)
    if estado == "contenida":
        _anadir(dispositivo, "contuvo_aqui")
    return rel


def _estado_nodo(salud, a):
    if salud and salud != "ok":
        return "caido"
    if a["pendientes"]:
        return "pendiente"
    ultima = a["_ultima_objetivo"]
    if ultima is not None:
        clase = ultima.get("clase_reclasificada") or ultima.get("clase") or ""
        estado, _ = contencion_de(ultima)
        if ((clase.startswith("vp_") or clase == "amenaza_enrutada") and estado != "contenida"
                and ultima.get("veredicto_humano") != "rechazar"):
            return "atacado"
    if a["_contenido"]:
        return "contenido"
    if a.get("origen"):                        # solo originó ataques (p. ej. internet): se señala, no es «sin actividad»
        return "origen"
    return "sin_actividad"


def estado_red(perfil, registros, pendientes=(), salud=None, compromisos_mapa=None):
    """El mapa de la red con la actividad de cada equipo, para /api/red (ver backend/mdr/servicio/red.py)."""
    r, extra_avisos = _red_segura(perfil)
    ips = {n: v.get("ip") for n, v in r["nodos"].items() if v.get("ip")}
    externos = [n for n, v in r["nodos"].items() if v.get("tipo") == "externo"]
    salud_de = {s["nombre"]: s["estado"] for s in (salud or {}).get("servicios", [])}
    act = {n: {"objetivo": 0, "origen": 0, "contuvo_aqui": 0, "pendientes": 0, "ultima": None,
               "_ultima_objetivo": None, "_contenido": False} for n in r["nodos"]}
    for reg in registros:
        for nombre, etiquetas in relaciones(reg, ips, externos).items():
            a = act.get(nombre)
            if a is None:
                continue
            for e in etiquetas:
                a[e] += 1
            ts = reg.get("timestamp")
            if ts and (a["ultima"] is None or ts > a["ultima"]):
                a["ultima"] = ts
            if "objetivo" in etiquetas:
                a["_ultima_objetivo"] = reg            # la traza está en orden de escritura
            if ("objetivo" in etiquetas or "contuvo_aqui" in etiquetas) and contencion_de(reg)[0] == "contenida":
                a["_contenido"] = True
    for p in pendientes or ():
        alerta = p.get("alerta") or p
        for nombre, ip in ips.items():
            if alerta.get("activo") == nombre or (alerta.get("origen_ip")
                                                   and actores._coincide(alerta["origen_ip"], ip)):
                act[nombre]["pendientes"] += 1
        if alerta.get("activo") in act and alerta.get("activo") not in ips:
            act[alerta["activo"]]["pendientes"] += 1
    comp_map = compromisos_mapa if isinstance(compromisos_mapa, dict) else {}
    nodos = []
    for nombre, n in r["nodos"].items():
        a = act[nombre]
        visible = {k: v for k, v in a.items() if not k.startswith("_")}
        visible["estado"] = _estado_nodo(salud_de.get(nombre), a)
        comp = comp_map.get(nombre)
        nodo_out = {**n, "salud": salud_de.get(nombre), "actividad": visible}
        if isinstance(comp, dict) and comp.get("estado") in ("posiblemente_comprometido", "en_investigacion", "vigilancia"):
            nodo_out["compromiso"] = comp
        nodos.append(nodo_out)
    return {"nodos": nodos, "enlaces": [[h, p] for h, p in r["enlaces"].items()],
            "dependencias": [[n["nombre"], d] for n in r["nodos"].values() for d in n["depende_de"]
                             if d in r["nodos"]],
            "zonas": [{"nombre": z, "nodos": ms} for z, ms in r["zonas"]], "avisos": r["avisos"] + extra_avisos}

def _mediana(xs):
    s = sorted(xs)
    n = len(s)
    if not n:
        return None
    m = n // 2
    return s[m] if n % 2 else (s[m - 1] + s[m]) / 2


def metricas(regs, desde=None, hasta=None):
    """Indicadores del periodo (vista SLA) calculados de la traza: tasa de FP, % automatizado, MTTR
    (tiempo medio de respuesta humana, de recibido_en/resuelto_en), ruido evitado (suprimidas), y
    distribuciones por clase, veredicto, día, activo y técnica MITRE.

    Con `desde`/`hasta` (YYYY-MM-DD) acota al periodo por el día del `timestamp` (para el informe
    exportable). Sin ellos, sobre todo el fichero (comportamiento de siempre)."""
    if desde or hasta:
        def _en_rango(r):
            dia = (r.get("timestamp") or "")[:10]
            return bool(dia) and (not desde or dia >= desde) and (not hasta or dia <= hasta)
        regs = [r for r in regs if _en_rango(r)]
    # Ni los resúmenes de supresión ni el eco del login del propio MDR son decisiones.
    dec = [r for r in regs if r.get("tipo") not in _NO_DECISIONES]
    total = len(dec)
    por_clase, veredictos, por_dia, activos, mitre = {}, {}, {}, {}, {}
    por_familia, por_pais, _geo = {}, {}, {}   # ranking por familia de amenaza y por país (geo OFFLINE)
    fp = auto = 0
    tiempos = []
    analistas = {}      # quién decidió en la cola humana: veredictos y tiempos por analista
    reg_familias = familias.registro()
    for r in dec:
        c = r.get("clase") or "otra"
        por_clase[c] = por_clase.get(c, 0) + 1
        if c.startswith("fp_"):
            fp += 1
        if not r.get("requiere_humano"):
            auto += 1
        v = r.get("veredicto_humano")
        if v:
            veredictos[v] = veredictos.get(v, 0) + 1
            fila = analistas.setdefault(r.get("veredicto_por") or None, {"veredictos": {}, "tiempos": []})
            fila["veredictos"][v] = fila["veredictos"].get(v, 0) + 1
            espera = _espera_humana(r)
            if espera is not None:
                fila["tiempos"].append(espera)
        dia = (r.get("timestamp") or "")[:10]
        if dia:
            por_dia[dia] = por_dia.get(dia, 0) + 1
        a = r.get("activo")
        if a:
            activos[a] = activos.get(a, 0) + 1
        # Matriz ATT&CK = COBERTURA POR FAMILIA: cada decisión cuenta por TODAS las técnicas que su
        # familia declara en familias.yml, no solo la que trajo la regla (una regla etiqueta menos
        # técnicas que su familia: fuerza bruta solo T1110, pero acceso_credenciales cubre T1110+T1078).
        # Así un ataque por familia enciende la columna entera y el visor refleja la cobertura real del
        # MDR, no el ruido de qué subtécnica concreta puso Wazuh. La traza por incidente conserva la
        # técnica cruda (justificacion_estructurada.tecnica_mitre); esto es solo el agregado de cobertura.
        familia = (r.get("contexto") or {}).get("familia")
        for t in (reg_familias.get(familia) or {}).get("mitre") or []:
            mitre[t] = mitre.get(t, 0) + 1
        # Ranking por familia de amenaza y por país de origen (resumen ejecutivo). El país sale de
        # geolocalizar OFFLINE (sin egreso), memoizado por IP; sin IP o sin geo -> "Sin geolocalizar".
        if familia:
            por_familia[familia] = por_familia.get(familia, 0) + 1
        ip = (r.get("origen_ip")
              or ((r.get("justificacion_estructurada") or {}).get("evidencia") or {}).get("origen_ip")
              or (r.get("contexto") or {}).get("origen_ip"))
        if ip not in _geo:
            _geo[ip] = actores.geolocalizar(ip) if ip else None
        por_pais[(_geo[ip] or {}).get("pais") or "Sin geolocalizar"] = \
            por_pais.get((_geo[ip] or {}).get("pais") or "Sin geolocalizar", 0) + 1
        ini, fin = r.get("recibido_en"), r.get("resuelto_en")
        if isinstance(ini, (int, float)) and isinstance(fin, (int, float)):
            tiempos.append(fin - ini)
    ranking = lambda d, k: sorted(({k: n, "n": c} for n, c in d.items()), key=lambda x: -x["n"])[:8]
    # Métricas de valor: cuánta carga va al humano (lo que el MDR NO resuelve solo) y con qué
    # frecuencia el analista corrige al motor (rechazar o reclasificar una decisión).
    escalado_humano = total - auto
    resueltos_humano = sum(veredictos.values())
    override = veredictos.get("rechazar", 0) + veredictos.get("reclasificar", 0)
    return {
        "total": total, "fp": fp, "tasa_fp": round(fp / total, 3) if total else 0.0,
        "auto": auto, "pct_auto": round(auto / total, 3) if total else 0.0,
        "escalado_humano": escalado_humano, "pct_humano": round(escalado_humano / total, 3) if total else 0.0,
        "resueltos_humano": resueltos_humano, "override": override,
        "tasa_override": round(override / resueltos_humano, 3) if resueltos_humano else 0.0,
        "suprimidas": sum((r.get("alertas_suprimidas") or 0) for r in regs if r.get("tipo") == "actividad_suprimida"),
        "mttr_seg": round(sum(tiempos) / len(tiempos), 1) if tiempos else None,
        # Tiempos de respuesta / SLA (de la cola humana): mediana + % dentro del umbral e incumplidos.
        "mttr_mediano_seg": round(_mediana(tiempos), 1) if tiempos else None,
        "sla_umbral_seg": _SLA_SEG, "sla_resueltos": len(tiempos),
        "sla_dentro": sum(1 for x in tiempos if x <= _SLA_SEG),
        "sla_incumplidos": sum(1 for x in tiempos if x > _SLA_SEG),
        "sla_pct": round(sum(1 for x in tiempos if x <= _SLA_SEG) / len(tiempos), 3) if tiempos else None,
        "por_clase": por_clase, "veredictos": veredictos,
        "por_dia": [{"dia": d[5:], "n": n} for d, n in sorted(por_dia.items())],
        "top_activos": ranking(activos, "nombre"), "mitre": ranking(mitre, "tecnica"),
        "por_familia": ranking(por_familia, "familia"), "por_pais": ranking(por_pais, "pais"),
        "por_analista": _por_analista(analistas),
        "desde": desde, "hasta": hasta,
    }


def _por_analista(analistas):
    """Filas por analista (más decisiones primero; las sin nombre registrado al final, con analista None):
    veredictos, total, respuesta mediana y cuántas pasaron el SLA."""
    filas = []
    for nombre, f in analistas.items():
        v, t = f["veredictos"], f["tiempos"]
        filas.append({"analista": nombre, "aprobar": v.get("aprobar", 0), "rechazar": v.get("rechazar", 0),
                      "reclasificar": v.get("reclasificar", 0), "total": sum(v.values()),
                      "mediana_seg": round(_mediana(t), 1) if t else None,
                      "fuera_sla": sum(1 for x in t if x > _SLA_SEG)})
    return sorted(filas, key=lambda x: (x["analista"] is None, -x["total"], x["analista"] or ""))


def _entero(path, nombre):
    """El parámetro `nombre` de la consulta como entero, o None si falta o no lo es."""
    valor = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query).get(nombre, [""])[0]
    try:
        return int(valor)
    except ValueError:
        return None


def _limite(path):
    """`?limite=N` (entero > 0) de la consulta, o la cota por defecto si falta o no es válido."""
    n = _entero(path, "limite")
    return n if n is not None and n > 0 else LIMITE_TRAZAS


def _fecha(path, nombre):
    """El parámetro `nombre` de la consulta como fecha YYYY-MM-DD válida (solo dígitos y guiones), o
    None. Se usa para comparar con `timestamp[:10]`; no llega a ningún comando."""
    v = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query).get(nombre, [""])[0]
    p = v.split("-")
    return v if len(p) == 3 and len(p[0]) == 4 and all(t.isdigit() for t in p) else None


_cache_traza = {"ruta": None, "firma": None, "regs": []}
_cache_traza_lock = threading.Lock()

def _registros_cacheados(ruta):
    """Registros de la traza, releídos solo si el fichero cambió (mtime+tamaño). El visor sondea
    cada 2 s cinco endpoints que releían la traza entera cada vez; con la caché, mientras no llegue
    una decisión nueva la lectura es gratis. [] si el fichero no existe aún."""
    try:
        st = os.stat(ruta)
        firma = (st.st_mtime_ns, st.st_size)
    except OSError:
        return []
    with _cache_traza_lock:
        c = _cache_traza
        if c["ruta"] == ruta and c["firma"] == firma:
            return c["regs"]
        regs = traza.leer_registros(ruta)
        c.update(ruta=ruta, firma=firma, regs=regs)
        return regs


def _registros_periodo(ruta):
    """Registros de TODAS las trazas del directorio (hay una por ejecución del daemon: trazas-*.jsonl),
    incluyendo siempre la propia `ruta` activa aunque tenga otro nombre (--salida personalizado),
    para que Panel e Informe por periodo cubran también la ejecución en curso."""
    carpeta = os.path.dirname(ruta) or "."
    candidatos = {os.path.abspath(f): f for f in glob.glob(os.path.join(carpeta, "trazas-*.jsonl"))}
    if ruta and os.path.exists(ruta):
        candidatos.setdefault(os.path.abspath(ruta), ruta)
    regs = []
    for f in sorted(candidatos.values()):
        try:
            regs.extend(traza.leer_registros(f))
        except OSError:
            pass
    return regs


def lista_trazas(ruta, n=None, perfil=None):
    regs = _registros_cacheados(ruta)
    if not regs and not os.path.exists(ruta):
        return []
    # `indice` es la posición del registro en la cadena completa: identifica cada fila en el visor
    # (los id_decision se repiten entre relanzamientos) y casa con el roto_en de /api/verificar.
    inicio = max(0, len(regs) - n) if n else 0
    ips, externos = {}, []
    if perfil:
        ips = ips_de(perfil)
        externos = [nm for nm, v in _red_segura(perfil)[0]["nodos"].items() if v.get("tipo") == "externo"]
    return _anotar_reversiones(
        [{**_resumen_traza(r, ips, externos, perfil), "indice": inicio + k} for k, r in enumerate(regs[inicio:])])


_CORPUS_POR_ID = None


def _corpus_por_id():
    """Corpus del RAG indexado por id (cacheado). Vacío si el corpus no está disponible."""
    global _CORPUS_POR_ID
    if _CORPUS_POR_ID is None:
        try:
            from mdr.explicacion import rag
            _CORPUS_POR_ID = {d["id"]: d for d in rag.cargar_corpus()}
        except Exception:
            _CORPUS_POR_ID = {}
    return _CORPUS_POR_ID


def _hidratar_pasajes(reg, corpus):
    """La traza guarda `pasajes_usados` como IDs; los resolvemos a {id, titulo, texto} del corpus
    (en el campo `pasajes`) para que el visor muestre el conocimiento recuperado, no los IDs."""
    ids = reg.get("pasajes_usados") or []
    reg["pasajes"] = [{"id": i, "titulo": corpus[i].get("titulo"), "texto": corpus[i].get("texto")}
                      for i in ids if isinstance(i, str) and i in corpus]
    return reg


def traza_detalle(ruta, id_decision, indice=None):
    regs = _registros_cacheados(ruta)
    # Los id_decision se repiten si se relanzó el daemon sobre la misma traza. Con `indice` (la
    # posición que la fila conoce, ver lista_trazas) se toma ESE registro si es del id pedido; si no,
    # la última coincidencia, que es la vigente.
    hallado = None
    if indice is not None and 0 <= indice < len(regs) and regs[indice].get("id_decision") == id_decision:
        hallado = regs[indice]
    else:
        for r in regs:
            # Las actualizaciones de caso comparten el id_decision de la decisión; en el fallback (sin
            # índice o desfasado) solo interesa la DECISIÓN, no un `actualizacion_caso`/reversión que
            # no trae justificacion/ejecucion. Se saltan los que no son decisión.
            if r.get("id_decision") == id_decision and r.get("tipo") in (None, "decision"):
                hallado = r
    return _hidratar_pasajes(dict(hallado), _corpus_por_id()) if hallado is not None else None


def verificar_traza(ruta):
    regs = _registros_cacheados(ruta)
    v = traza.verificar(regs)
    return {"ok": v["valida"], "roto_en": v["primer_fallo"], "motivo": v["motivo"], "n": v["n"]}


_TIPOS = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
          ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".json": "application/json",
          ".ico": "image/x-icon", ".png": "image/png", ".woff2": "font/woff2", ".woff": "font/woff",
          ".map": "application/json"}
_DIR_ESTATICOS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))), "frontend", "dist")


# Solo estos hostnames son el propio tablero. Ligamos a 127.0.0.1, así que un `Host` u `Origin` con
# otro hostname es un navegador ajeno (ataque entre-sitios) o un DNS-rebinding que apunta a nuestra IP
# con un nombre de dominio del atacante. En ambos casos se rechaza. (El puerto no se compara: el
# hostname basta para distinguir al propio tablero del navegador de evil.com.)
_HOSTS_OK = frozenset({"127.0.0.1", "localhost", "::1"})
_revertir_todo_lock = threading.Lock()  # un solo des-bloqueo en masa a la vez (B2)


def _origen_permitido(origen, puerto_srv):
    """El Origin exacto que puede leer la API: el propio tablero (host loopback Y su puerto) y, solo
    como OPT-IN (`TRIAJE_CORS_DEV=5173`), el visor en desarrollo — con el puerto dev siempre abierto,
    cualquier proceso local podía ligarlo en producción y heredar el CORS. Comparar solo el host (B1)
    dejaba a cualquier página en localhost:<otro> leer y forzar toda la API."""
    try:
        u = urllib.parse.urlsplit(origen)
        if u.scheme not in ("http", "https") or u.hostname not in _HOSTS_OK:
            return False
        # dentro del try: urlsplit valida PEREZOSAMENTE y u.port lanza ValueError con un puerto
        # malformado («:evil», fuera de rango) — el guard niega, no revienta el handler.
        puerto = u.port if u.port is not None else (80 if u.scheme == "http" else 443)
    except ValueError:
        return False
    dev = os.environ.get("TRIAJE_CORS_DEV", "")
    return puerto == puerto_srv or (dev.isdigit() and puerto == int(dev))
_MAX_CUERPO = 64 * 1024   # tope del cuerpo de un POST (anti-DoS por memoria): los legítimos son < 1 KiB


def _host_de(valor):
    """Hostname (sin esquema ni puerto), en minúsculas, de una cabecera Host u Origin. '' si no hay."""
    if not valor:
        return ""
    v = valor.strip().lower()
    if "://" in v:
        v = v.split("://", 1)[1]
    if v.startswith("["):                       # IPv6 entre corchetes: [::1]:puerto -> ::1
        return v[1:v.index("]")] if "]" in v else v[1:]
    return v.split(":", 1)[0]


_NIVEL_ROL = {"analista": 1, "operador": 2, "admin": 3}

# Rutas POST permitidas al rol `operador` (operación SOC diaria). Cualquier otro POST de
# configuración (políticas, asistente de red, conectividad de escritura, operadores) exige `admin`.
_POST_ANALISTA = frozenset({"/api/asistente-ia/preguntar"})
_POST_OPERADOR = frozenset({
    "/api/aprobar",
    "/api/pausa",
    "/api/revertir",
    "/api/revertir-todo",
    "/api/watchlist",
    "/api/caso",
    "/api/compromisos",
    "/api/conectividad/probar",
    "/api/conectividad/simular-politica",
    "/api/politica/interpretar-prompt",
})


def rol_requerido(metodo, ruta):
    """Devuelve el rol mínimo requerido ('analista', 'operador' o 'admin') para `(metodo, ruta)`."""
    if ruta == "/api/operadores" or ruta.startswith("/api/operadores/"):
        return "admin"
    if metodo == "GET":
        return "analista"
    if ruta in _POST_ANALISTA:
        return "analista"
    if ruta in _POST_OPERADOR:
        return "operador"
    return "admin"


def rol_autorizado(rol_actual, metodo, ruta):
    """Comprueba si `rol_actual` satisface el mínimo exigido por `(metodo, ruta)`."""
    return _NIVEL_ROL.get(rol_actual, 0) >= _NIVEL_ROL[rol_requerido(metodo, ruta)]


def _token_de(cabecera):
    """El token de una cabecera 'Authorization: Bearer <token>'; '' si no hay o no es Bearer
    (el esquema es case-insensitive, RFC 6750)."""
    c = (cabecera or "").strip()
    return c[7:].strip() if c[:7].lower() == "bearer " else ""


def autorizado(tokens_validos, cabecera_authorization):
    """Auth OPCIONAL de la consola (#6). `tokens_validos` es el token compartido (str) o la colección
    de tokens válidos (uno por persona, #8). Vacío/None -> True (consola abierta, como hoy). Si hay
    tokens, exige 'Bearer <token>' con uno de ellos (compare_digest sobre bytes: tiempo constante y
    admite no-ASCII sin reventar)."""
    if isinstance(tokens_validos, str):
        tokens_validos = [tokens_validos]
    tokens = [t for t in (tokens_validos or []) if t]
    if not tokens:
        return True
    presentado = _token_de(cabecera_authorization)
    if not presentado:
        return False
    pb = presentado.encode("utf-8")
    return any(hmac.compare_digest(pb, t.encode("utf-8")) for t in tokens)


class Intentos:
    """Límite de intentos de token por origen (pantalla de acceso). Cuenta TOKENS DISTINTOS fallidos en
    una ventana, no peticiones: el visor sondea varias rutas con el mismo token caducado y eso no debe
    bloquear; probar tokens a ciegas sí. Tras `maximo` distintos en `ventana_s`, el origen queda
    bloqueado `bloqueo_s`: mientras dura no se evalúa ningún token suyo (ni el bueno), así el bloqueo
    frena de verdad la prueba a ciegas. La consola liga a 127.0.0.1: el origen es casi siempre el
    propio equipo, así que el bloqueo es corto. Solo guarda huellas truncadas de los tokens."""

    def __init__(self, maximo=5, ventana_s=60.0, bloqueo_s=30.0, reloj=time.monotonic):
        self.maximo, self.ventana_s, self.bloqueo_s, self._reloj = maximo, ventana_s, bloqueo_s, reloj
        self._fallos = {}          # origen -> {huella: instante}
        self._hasta = {}           # origen -> fin del bloqueo
        self._lock = threading.Lock()

    def restante(self, origen):
        """Segundos de bloqueo que le quedan a `origen` (0 si no está bloqueado)."""
        with self._lock:
            fin = self._hasta.get(origen, 0.0)
            ahora = self._reloj()
            if fin <= ahora:
                self._hasta.pop(origen, None)
                return 0
            return max(1, int(fin - ahora + 0.999))

    def fallo(self, origen, token):
        """Anota un token fallido; devuelve True si con él el origen queda bloqueado."""
        huella = hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()[:16]
        with self._lock:
            ahora = self._reloj()
            vistos = {h: t for h, t in self._fallos.get(origen, {}).items() if ahora - t < self.ventana_s}
            vistos[huella] = ahora
            if len(self._fallos) > 1000 and origen not in self._fallos:   # tope de memoria
                self._fallos.clear()
            if len(vistos) >= self.maximo:
                self._hasta[origen] = ahora + self.bloqueo_s
                self._fallos.pop(origen, None)
                return True
            self._fallos[origen] = vistos
            return False


def operador_de(operadores, cabecera_authorization):
    """El operador que identifica el token presentado (no repudio, #8), o None. `operadores` mapea
    token->nombre: un token por persona da atribución real; el token compartido simple no mapea."""
    if not isinstance(operadores, dict):
        return None
    return operadores.get(_token_de(cabecera_authorization)) or None


def resolver_operador(operadores, cabecera_authorization, cuerpo):
    """Quién firma la acción (no repudio, #8). CON mapa de operadores, SOLO el token identifica:
    el campo `operador` del cuerpo es falseable, y aceptarlo dejaba al usuario del token compartido
    atribuir su veredicto a cualquier nombre (M5). Sin mapa (None o VACÍO: construir_web normaliza
    la config ausente/ilegible a {}), se cae al cuerpo (compat con la consola abierta), acotado."""
    if isinstance(operadores, dict) and operadores:
        return operador_de(operadores, cabecera_authorization)
    del_cuerpo = cuerpo.get("operador") if isinstance(cuerpo, dict) else None
    # Una sola regla de saneo/tope para el nombre del operador en toda la cadena (la de casos).
    return (casos._limpiar(str(del_cuerpo), casos._TOPE_CAMPO) or None) if del_cuerpo else None


class _Manejador(BaseHTTPRequestHandler):
    def log_message(self, *a):        # silencioso: el daemon ya imprime lo suyo
        pass

    def end_headers(self):
        # Anti-clickjacking (#14 de la revisión del 15/11): ninguna página ajena puede cargar la consola
        # en un iframe para que el analista pulse «aprobar» o el kill switch sin saberlo. En TODA respuesta.
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
        super().end_headers()

    def _host_ok(self):
        # Anti DNS-rebinding: el navegador manda el hostname que escribió el usuario; si no es el
        # propio tablero (localhost), la petición viene de un dominio ajeno que resuelve a nuestra IP.
        return _host_de(self.headers.get("Host")) in _HOSTS_OK

    def _operador_bd(self):
        if getattr(self, "_cache_op_bd_resuelto", False):
            return self._cache_op_bd
        puente = getattr(self.server, "puente_db", None)
        res = None
        if puente is not None:
            presentado = _token_de(self.headers.get("Authorization"))
            res = puente.validar_token(presentado) if presentado else None
        self._cache_op_bd = res
        self._cache_op_bd_resuelto = True
        return res

    def _auth_ok(self):
        # Con BD activa (`puente_db`), la única fuente de verdad son los tokens de `operador_tokens`
        # (fail-closed: nunca abierta, nunca token compartido ni fichero paralelo).
        # Sin `puente_db`, se conserva la compatibilidad con tests aislados.
        s = self.server
        if getattr(s, "puente_db", None) is not None:
            return self._operador_bd() is not None
        if not self._requiere_token():
            return True
        ops = getattr(s, "operadores", None)
        claves = [k for k in (ops.keys() if isinstance(ops, dict) else []) if k]
        tok_est = getattr(s, "token", None)
        candidatos = ([tok_est] if tok_est else []) + claves
        return bool(candidatos and autorizado(candidatos, self.headers.get("Authorization")))

    def _requiere_token(self):
        s = self.server
        if getattr(s, "puente_db", None) is not None:
            return True
        return bool(getattr(s, "token", None) or getattr(s, "operadores", None))

    def _rechazo_permiso(self, metodo, ruta):
        """Aplica RBAC cuando la sesión está autenticada contra la BD. Devuelve True si respondió 403."""
        if getattr(self.server, "puente_db", None) is None:
            return False
        op = self._operador_bd()
        if not op:
            return False
        rol = op.get("rol")
        req = rol_requerido(metodo, ruta)
        if not rol_autorizado(rol, metodo, ruta):
            self._responder({
                "error": f"permiso insuficiente (requiere rol {req})",
                "rol_requerido": req,
                "tu_rol": rol,
            }, 403)
            return True
        return False

    def _rechazo_auth(self):
        """None si la petición pasa la auth; si no, responde 401 (o 429 durante un bloqueo por intentos)
        y devuelve True. Solo un token PRESENTADO y erróneo cuenta como intento: sin cabecera no se
        está adivinando nada (es la primera carga de la SPA)."""
        intentos = getattr(self.server, "intentos", None)
        origen = self.client_address[0] if self.client_address else "?"
        if intentos and self._requiere_token():
            quedan = intentos.restante(origen)
            if quedan:
                return self._responder_bloqueo(quedan)
        if self._auth_ok():
            return None
        presentado = _token_de(self.headers.get("Authorization"))
        if intentos and presentado and intentos.fallo(origen, presentado):
            print(f"[tablero] demasiados tokens fallidos desde {origen}: bloqueo de {int(intentos.bloqueo_s)} s",
                  file=sys.stderr)
            return self._responder_bloqueo(intentos.restante(origen))
        self._responder({"error": "no autorizado"}, 401)
        return True

    def _responder_bloqueo(self, segundos):
        cuerpo = json.dumps({"error": "demasiados intentos", "reintentar_en": segundos}).encode("utf-8")
        self.send_response(429)
        self._cors()
        self.send_header("Retry-After", str(segundos))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)
        return True

    def _origen_ok(self):
        # Anti-CSRF para las acciones: un POST desde el navegador SIEMPRE trae Origin; si viene de un
        # sitio que no es localhost, es una web de terceros forzando una acción. Sin Origin = cliente
        # no-navegador (curl, la propia herramienta): no es el vector entre-sitios, se permite.
        o = self.headers.get("Origin")
        return o is None or _origen_permitido(o, self.server.server_address[1])

    def _cors(self):
        # NO '*': se refleja el Origin solo si es el propio tablero (su host loopback Y su puerto,
        # más el visor en dev :5173). Así ni una web de terceros ni otra página LOCAL en otro
        # puerto (B1) puede LEER las respuestas de la API (fuga del estado del SOC).
        o = self.headers.get("Origin")
        if o and _origen_permitido(o, self.server.server_address[1]):
            self.send_header("Access-Control-Allow-Origin", o)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            # El visor ancla el SLA a la hora del daemon (cabecera Date): en dev (origen :5173) el
            # navegador solo deja leerla si se expone explícitamente.
            self.send_header("Access-Control-Expose-Headers", "Date, Retry-After")

    def do_OPTIONS(self):
        if not self._host_ok():
            return self._responder({"error": "host no permitido"}, 403)
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _responder(self, obj, codigo=200):
        cuerpo = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(codigo)
        self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def _servir_archivo(self, rel):
        # Sirve cualquier fichero bajo la raiz de estaticos (el build de Vite: index.html + assets/),
        # resolviendo la ruta y rechazando la travesia con realpath (no escapa de la raiz).
        rel = rel.lstrip("/") or "index.html"
        raiz = os.path.realpath(self.server.estaticos)
        ruta = os.path.realpath(os.path.join(raiz, rel))
        if not (ruta == raiz or ruta.startswith(raiz + os.sep)) or not os.path.isfile(ruta):
            return self._responder({"error": "no encontrado"}, 404)
        try:
            with open(ruta, "rb") as f:
                datos = f.read()
        except OSError:
            return self._responder({"error": "no encontrado"}, 404)
        self.send_response(200)
        self._cors()
        self.send_header("Content-Type", _TIPOS.get(os.path.splitext(ruta)[1], "application/octet-stream"))
        self.send_header("Content-Length", str(len(datos)))
        self.end_headers()
        self.wfile.write(datos)

    def do_GET(self):
        if not self._host_ok():
            return self._responder({"error": "host no permitido"}, 403)
        # La API va protegida; los estáticos no, para que la SPA cargue y pida el token al operador.
        ruta = self.path.split("?", 1)[0]
        if self.path.startswith("/api/") and self._rechazo_auth():
            return
        if self.path.startswith("/api/") and self._rechazo_permiso("GET", ruta):
            return
        s = self.server
        try:
            if ruta == "/api/sesion":   # pantalla de acceso: si se exige token y quién firma con el presentado
                op_bd = self._operador_bd()
                if op_bd is not None:
                    return self._responder({
                        "requiere_token": True,
                        "operador": op_bd["nombre"],
                        "rol": op_bd["rol"],
                        "operador_id": op_bd["operador_id"],
                        "gestion_operadores": op_bd["rol"] == "admin",
                    })
                op_nombre = operador_de(getattr(s, "operadores", None), self.headers.get("Authorization"))
                return self._responder({
                    "requiere_token": self._requiere_token(),
                    "operador": op_nombre,
                    "rol": "admin" if op_nombre else None,
                    "operador_id": None,
                    "gestion_operadores": False,
                })
            if ruta == "/api/operadores":
                puente = getattr(s, "puente_db", None)
                if puente is None:
                    return self._responder({"error": "gestión de operadores requiere base de datos activa"}, 503)
                return self._responder({"operadores": puente.listar_operadores(incluir_inactivos=True)})
            if ruta == "/api/pausa":   # estado del kill switch (#8)
                return self._responder({"pausada": s.estado.pausada()})
            if ruta == "/healthz":    # salud del PROPIO daemon (#5), distinto de /api/salud (servicios del cliente)
                res_hz = (s.latido.estado() if s.latido
                          else {"ok": True, "alertas": 0, "lazo_quietud_s": 0.0, "ingesta_silencio_s": None})
                if getattr(s, "puente_db", None) is not None:
                    res_hz = {**res_hz, "bd": s.puente_db.estado_salud()}
                return self._responder(res_hz)
            if ruta == "/api/bd/estado":
                if getattr(s, "puente_db", None) is not None:
                    return self._responder(s.puente_db.estado_salud())
                return self._responder({"activa": False, "motor": None, "ok": True, "migracion": 0, "spool_pendientes": 0})
            if ruta == "/api/conectividad":   # conectividad del conector con cada equipo (sin claves privadas)
                from mdr.servicio import conectividad_web
                op_bd = self._operador_bd()
                if op_bd is not None:
                    return self._responder(conectividad_web.resumen(s, op_bd["nombre"], rol=op_bd["rol"]))
                ops = getattr(s, "operadores", None)
                quien = operador_de(ops, self.headers.get("Authorization")) if isinstance(ops, dict) and ops else (
                    "consola" if os.environ.get("TRIAJE_CONECTIVIDAD_ABIERTA") == "1" else None)
                return self._responder(conectividad_web.resumen(s, quien))
            if ruta == "/api/asistente":   # asistente de red: estado del escaneo, borrador y nombres del SIEM
                from mdr.servicio import asistente_web
                pend = s.estado.decisiones_pendientes() if getattr(s, "async_web", False) else []
                return self._responder(asistente_web.resumen(s, list(_registros_cacheados(s.ruta_traza)) + pend))
            if ruta == "/api/asistente/sugerencias-rangos":   # detección pasiva (rutas locales + SIEM + perfil)
                from mdr.servicio import asistente_web
                pend = s.estado.decisiones_pendientes() if getattr(s, "async_web", False) else []
                codigo, resp = asistente_web.sugerencias_rangos(s, list(_registros_cacheados(s.ruta_traza)) + pend)
                return self._responder(resp, codigo)
            if ruta == "/api/asistente/propuesta":   # perfil, postura y política propuestos; NO escribe nada
                from mdr.servicio import asistente_web
                codigo, resp = asistente_web.propuesta(s, estado_red, list(_registros_cacheados(s.ruta_traza)))
                return self._responder(resp, codigo)
            if ruta == "/api/conectividad/paquete":   # paquete de alta de un equipo (solo la clave PÚBLICA)
                from mdr.servicio import conectividad_web
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                op_bd = self._operador_bd()
                ops = getattr(s, "operadores", None)
                quien = (op_bd["nombre"] if op_bd is not None else
                         (operador_de(ops, self.headers.get("Authorization")) if isinstance(ops, dict) and ops else None))
                codigo, resp = conectividad_web.paquete(s, (q.get("equipo") or [""])[0], (q.get("formato") or ["script"])[0], quien)
                return self._responder(resp, codigo)
            if ruta == "/api/salud":
                return self._responder(estado_salud(leer_salud(ejecutar=s.salud_ejecutar, **s.salud),
                                                    s.dependencias))
            if ruta == "/api/red":
                salud = estado_salud(leer_salud(ejecutar=s.salud_ejecutar, **s.salud), s.dependencias)
                regs = _registros_cacheados(s.ruta_traza)
                pend = s.estado.decisiones_pendientes() if getattr(s, "async_web", False) else []
                comp_map = _mapa_compromisos_srv(s)
                return self._responder(estado_red(s.perfil, regs, pend, salud, compromisos_mapa=comp_map))
            if ruta == "/api/decisiones":
                # La misma ventana que /api/trazas (Red cuenta sobre ella y pivota aquí): con 50, faltaban
                # ataques de un equipo al pivotar desde Red.
                return self._responder(lista_trazas(s.ruta_traza, n=_limite(self.path), perfil=s.perfil))
            if ruta == "/api/pendientes":
                if getattr(s, "async_web", False):     # cola no bloqueante: lista ordenada por severidad
                    comp_map = _mapa_compromisos_srv(s)
                    return self._responder([_vista_pendiente(p, s.perfil, compromisos_mapa=comp_map)
                                            for p in s.estado.decisiones_pendientes()])
                return self._responder(s.estado.pendientes())
            if ruta == "/api/compromisos":
                from mdr.servicio import compromisos
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                solo_activos = (q.get("solo_activos") or [""])[0] in ("1", "true", "si")
                return self._responder(compromisos.listar(
                    ruta=getattr(s, "compromisos_ruta", None),
                    puente_db=getattr(s, "puente_db", None),
                    incluir_cerrados=not solo_activos,
                ))
            if ruta == "/api/trazas":
                return self._responder(lista_trazas(s.ruta_traza, n=_limite(self.path), perfil=s.perfil))
            if ruta.startswith("/api/traza/"):
                d = traza_detalle(s.ruta_traza, ruta[len("/api/traza/"):], indice=_entero(self.path, "indice"))
                return self._responder(d) if d is not None else self._responder({"error": "no encontrada"}, 404)
            if ruta == "/api/consola":    # feed vivo del daemon (vista «Consola»), incremental
                hasta, lineas = s.estado.consola(desde=_entero(self.path, "desde") or 0)
                return self._responder({"hasta": hasta, "lineas": lineas})
            if ruta == "/api/watchlist":  # watchlist/IoC local (anotación del analista; no toca el motor)
                if getattr(s, "puente_db", None) is not None:
                    return self._responder(s.puente_db.watchlist_listar())
                from mdr.servicio import watchlist
                return self._responder(watchlist.cargar(s.watchlist_ruta) if s.watchlist_ruta else [])
            if ruta == "/api/rdns":       # DNS inverso (opt-in TRIAJE_RDNS; apagado por defecto = sin egreso)
                from mdr.motor import actores
                ip = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("ip", [""])[0]
                if not actores._canon(ip):
                    return self._responder({"error": "ip no válida"}, 400)
                return self._responder({"ip": ip, "rdns": actores.rdns(ip)})
            if ruta.startswith("/api/caso/"):
                # Ciclo de caso plegado sobre el fichero COMPLETO (o consultado directo en BD si hay MDR_DB_URL).
                idd = urllib.parse.unquote(ruta[len("/api/caso/"):])
                if getattr(s, "puente_db", None) is not None:
                    c_bd = s.puente_db.obtener_caso(idd)
                    if c_bd and (c_bd.get("actualizado_en") or c_bd.get("notas")):
                        return self._responder(c_bd)
                c = casos.estado_de_casos(_registros_cacheados(s.ruta_traza)).get(idd)
                return self._responder(c or {"estado": "nuevo", "asignado": None, "notas": []})
            if ruta == "/api/verificar":
                res_ver = verificar_traza(s.ruta_traza)
                if getattr(s, "puente_db", None) is not None:
                    res_ver = {**res_ver, "bd_cadena": s.puente_db.verificar_cadena()}
                return self._responder(res_ver)
            if ruta == "/api/contenciones":
                from mdr.accion import contenciones
                return self._responder(contenciones.activas(_registros_cacheados(s.ruta_traza), s.catalogo))
            if ruta == "/api/metricas":
                desde, hasta = _fecha(self.path, "desde"), _fecha(self.path, "hasta")
                # El informe (con periodo) agrega TODAS las trazas; las métricas en vivo, la ejecución actual.
                regs = _registros_periodo(s.ruta_traza) if (desde or hasta) else _registros_cacheados(s.ruta_traza)
                return self._responder(metricas(regs, desde=desde, hasta=hasta))
            if ruta == "/api/politica":   # playbook estático por familia (solo lectura)
                return self._responder(politica_con_origenes(s))
            if ruta == "/api/politica/explicar":   # la política efectiva en frases (lo que firma Seguridad)
                from mdr.motor import politica_empresa as pe
                return self._responder({"frases": pe.explicar(s.perfil, s.catalogo)})
            if ruta == "/api/politica/propuesta":  # versión siguiente con los cambios de consola; NO escribe nada
                return self._responder(politica_propuesta(s))
            if ruta == "/api/asistente-ia/estado":  # estado del modelo LLM y conteo de telemetría (solo lectura)
                from mdr.servicio import asistente_ia
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                forzar = (q.get("comprobar") or [""])[0] in ("1", "true", "si")
                est_llm = asistente_ia.estado_llm(s, forzar=forzar)
                _, resumen_datos = asistente_ia.recopilar_contexto(s)
                return self._responder({**est_llm, "resumen_datos": resumen_datos})
            if ruta.startswith("/api/"):
                return self._responder({"error": "no encontrado"}, 404)
            return self._servir_archivo(ruta)          # el build de React (index.html + assets/)
        except Exception as e:            # nunca tumbar el servidor por un handler
            # B5: el detalle de la excepción va al stderr del operador, no al cliente HTTP.
            print(f"[aviso] tablero: error interno en {self.path}: {type(e).__name__}: {e}", file=sys.stderr)
            return self._responder({"error": "error interno"}, 500)

    def _post_politica(self, s, cuerpo, operador):
        """POST /api/politica. FAIL-CLOSED: solo un operador identificado (mapa token->nombre) puede
        cambiar la postura; sin mapa, 403 salvo opt-in de laboratorio TRIAJE_POLITICA_ABIERTA=1. Las
        posturas solo DEGRADAN (nunca elevan la automatización de una acción nunca_automatica)."""
        from mdr.motor import perfil as perfilm
        from mdr.servicio import politica_store as ps
        if not getattr(s, "ruta_overlay", None):
            return self._responder({"error": "edición de políticas no configurada"}, 503)
        hay_mapa = bool(getattr(s, "operadores", None)) or (self._operador_bd() is not None)
        if not operador or not (hay_mapa or os.environ.get("TRIAJE_POLITICA_ABIERTA") == "1"):
            return self._responder({"error": "operador no identificado"}, 403)
        if not isinstance(cuerpo, dict):
            return self._responder({"error": "cuerpo invalido"}, 400)
        dim, clave, valor = cuerpo.get("dimension"), cuerpo.get("clave"), cuerpo.get("automatizacion")
        if dim not in ps.DIMENSIONES or not isinstance(clave, str):
            return self._responder({"error": "dimension/clave invalidas"}, 400)
        if valor not in ("automatica_si_confianza", "humano_siempre", None):
            return self._responder({"error": "automatizacion invalida"}, 400)
        base = s._perfil_base
        conocidas = {"familia": set(familias.registro()),
                     "zona": set(((base.get("red") or {}).get("zonas") or {})),
                     "activo": set(base.get("activos") or {})}[dim]
        if clave not in conocidas:
            return self._responder({"error": f"{dim} desconocida"}, 400)
        if dim == "familia" and valor == "automatica_si_confianza":
            fila = next((f for f in politica_resumen(s.catalogo, base) if f["familia"] == clave), None)
            if fila and fila["automatizacion"] == "nunca_automatica":
                return self._responder({"error": "familia con acción nunca_automatica: no admite automatización"}, 400)
        if perfilm.cambio_afloja(base, ps.DIMENSIONES[dim], clave, valor):
            return self._responder({"error": "la política lo deja en manos de un analista: la consola solo puede "
                                             "endurecerla, no abrirla"}, 400)
        with s._politica_lock:
            overlay_ant = ps.cargar_overlay(s.ruta_overlay)
            overlay = ps.aplicar_cambio(overlay_ant, dim, clave, valor)
            candidato = perfilm.fusionar_politicas(base, overlay)
            nuevos = [a for a in perfilm.validar(candidato) if a not in perfilm.validar(base)]
            if nuevos:
                return self._responder({"error": "política invalida", "avisos": nuevos}, 400)
            antes = ((overlay_ant.get(ps.DIMENSIONES[dim]) or {}).get(clave) or {}).get("automatizacion")
            ps.guardar_overlay(s.ruta_overlay, overlay)
            s.perfil = candidato
            if getattr(s, "ruta_auditoria", None):
                ps.registrar_auditoria(s.ruta_auditoria, operador, dim, clave, antes, valor)
            if getattr(s, "puente_db", None) is not None:
                s.puente_db.sincronizar_politica_operativa(dim, clave, antes, valor, operador=operador)
        return self._responder({"ok": True, "dimension": dim, "clave": clave, "automatizacion": valor})

    def _post_politica_interpretar_prompt(self, s, cuerpo, operador):
        """POST /api/politica/interpretar-prompt: traduce lenguaje natural a cambios de política
        (overlay operativo en vivo + propuesta descargable de politica.yml) sin escribir nada."""
        from mdr.servicio import traductor_politica_respuesta as tpr
        from mdr.servicio import politica_store as ps
        hay_mapa = bool(getattr(s, "operadores", None)) or (self._operador_bd() is not None)
        if not operador or not (hay_mapa or os.environ.get("TRIAJE_POLITICA_ABIERTA") == "1"):
            return self._responder({"error": "operador no identificado"}, 403)
        prompt = cuerpo.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            return self._responder({"error": "describe qué reglas quieres cambiar por zona, tipo de ataque o equipo"}, 400)
        usar_llm = cuerpo.get("usar_llm", True) is not False
        base = getattr(s, "_perfil_base", None) or {}
        overlay = ps.cargar_overlay(s.ruta_overlay) if getattr(s, "ruta_overlay", None) else {}
        try:
            res = tpr.interpretar_y_compilar(
                prompt, base, s.perfil, s.catalogo,
                resumen_familias=politica_resumen(s.catalogo, base),
                politica_info=getattr(s, "politica_info", None),
                overlay_actual=overlay,
                usar_llm=usar_llm,
                generador=getattr(s, "generador_prompt", None),
            )
        except ValueError as ex:
            return self._responder({"error": str(ex)}, 400)
        return self._responder(res, 200)

    def _post_politica_aplicar_lote(self, s, cuerpo, operador):
        """POST /api/politica/aplicar-lote: aplica atómicamente una lista de cambios validados
        al overlay operativo (politica-operativa.yml), con los mismos frenos duros que POST /api/politica."""
        from mdr.motor import perfil as perfilm
        from mdr.servicio import politica_store as ps
        if not getattr(s, "ruta_overlay", None):
            return self._responder({"error": "edición de políticas no configurada"}, 503)
        hay_mapa = bool(getattr(s, "operadores", None)) or (self._operador_bd() is not None)
        if not operador or not (hay_mapa or os.environ.get("TRIAJE_POLITICA_ABIERTA") == "1"):
            return self._responder({"error": "operador no identificado"}, 403)
        cambios = cuerpo.get("cambios")
        if not isinstance(cambios, list) or not cambios:
            return self._responder({"error": "se requiere una lista no vacía de cambios"}, 400)
        base = s._perfil_base
        conocidas = {
            "familia": set(familias.registro()),
            "zona": set(((base.get("red") or {}).get("zonas") or {})),
            "activo": set(base.get("activos") or {}),
        }
        res_fams = {f["familia"]: f for f in politica_resumen(s.catalogo, base)}
        validados = []
        for item in cambios[:40]:
            if not isinstance(item, dict):
                return self._responder({"error": "cambio inválido en el lote"}, 400)
            dim, clave, valor = item.get("dimension"), item.get("clave"), item.get("automatizacion")
            if dim not in ps.DIMENSIONES or not isinstance(clave, str) or clave not in conocidas[dim]:
                return self._responder({"error": f"dimensión/clave inválida: {dim}:{clave}"}, 400)
            if valor not in ("automatica_si_confianza", "humano_siempre", None):
                return self._responder({"error": f"automatización inválida para {clave}"}, 400)
            if dim == "familia" and valor == "automatica_si_confianza":
                fila = res_fams.get(clave)
                if fila and (fila["automatizacion"] == "nunca_automatica" or fila.get("accion") is None):
                    return self._responder({"error": f"familia «{clave}» no admite automatización"}, 400)
            if perfilm.cambio_afloja(base, ps.DIMENSIONES[dim], clave, valor):
                return self._responder({"error": f"«{clave}» exige analista en politica.yml: la consola solo endurece"}, 400)
            validados.append((dim, clave, valor))
        with s._politica_lock:
            overlay_ant = ps.cargar_overlay(s.ruta_overlay)
            overlay = overlay_ant
            previos = []
            for dim, clave, valor in validados:
                antes = ((overlay.get(ps.DIMENSIONES[dim]) or {}).get(clave) or {}).get("automatizacion")
                previos.append((dim, clave, antes, valor))
                overlay = ps.aplicar_cambio(overlay, dim, clave, valor)
            candidato = perfilm.fusionar_politicas(base, overlay)
            nuevos = [a for a in perfilm.validar(candidato) if a not in perfilm.validar(base)]
            if nuevos:
                return self._responder({"error": "política inválida", "avisos": nuevos}, 400)
            ps.guardar_overlay(s.ruta_overlay, overlay)
            s.perfil = candidato
            if getattr(s, "ruta_auditoria", None):
                for dim, clave, antes, valor in previos:
                    ps.registrar_auditoria(s.ruta_auditoria, operador, dim, clave, antes, valor)
            if getattr(s, "puente_db", None) is not None:
                for dim, clave, antes, valor in previos:
                    s.puente_db.sincronizar_politica_operativa(dim, clave, antes, valor, operador=operador)
        return self._responder({"ok": True, "aplicados": len(validados)})

    def _post_operadores(self, s, ruta, cuerpo, operador):
        puente = getattr(s, "puente_db", None)
        if puente is None:
            return self._responder({"error": "gestión de operadores requiere base de datos activa"}, 503)
        try:
            if ruta == "/api/operadores":
                res = puente.crear_operador_con_token(
                    cuerpo.get("nombre"),
                    rol=cuerpo.get("rol") or "operador",
                    etiqueta=cuerpo.get("etiqueta") or "principal",
                    expira_en=cuerpo.get("expira_en"),
                    dias=cuerpo.get("dias"),
                    por_operador=operador or "admin",
                )
                return self._responder(res, 201)
            if ruta == "/api/operadores/token":
                if cuerpo.get("operador_id") is None:
                    return self._responder({"error": "falta operador_id"}, 400)
                res = puente.emitir_token_operador(
                    int(cuerpo["operador_id"]),
                    etiqueta=cuerpo.get("etiqueta") or "rotacion",
                    expira_en=cuerpo.get("expira_en"),
                    dias=cuerpo.get("dias"),
                    por_operador=operador or "admin",
                )
                return self._responder(res, 201)
            if ruta == "/api/operadores/revocar":
                if cuerpo.get("token_id") is None:
                    return self._responder({"error": "falta token_id"}, 400)
                ok = puente.revocar_token_operador(int(cuerpo["token_id"]), por_operador=operador or "admin")
                if not ok:
                    return self._responder({"error": "token no encontrado o ya revocado"}, 404)
                return self._responder({"ok": True, "token_id": int(cuerpo["token_id"])})
            if ruta == "/api/operadores/actualizar":
                if cuerpo.get("operador_id") is None:
                    return self._responder({"error": "falta operador_id"}, 400)
                rol = cuerpo.get("rol") if "rol" in cuerpo else None
                activo = cuerpo.get("activo") if "activo" in cuerpo else None
                if rol is None and activo is None:
                    return self._responder({"error": "indica rol o activo"}, 400)
                act = puente.actualizar_operador(
                    int(cuerpo["operador_id"]), rol=rol, activo=activo, por_operador=operador or "admin",
                )
                if act is None:
                    return self._responder({"error": "operador no encontrado"}, 404)
                return self._responder({"operador": act})
        except LookupError as e:
            return self._responder({"error": str(e)}, 404)
        except (ValueError, TypeError) as e:
            return self._responder({"error": str(e)}, 400)
        return self._responder({"error": "no encontrado"}, 404)

    def do_POST(self):
        # Guardia de seguridad ANTES de resolver nada (el POST ejecuta una contención real): Host del
        # propio tablero (anti-rebinding) y Origin de confianza (anti-CSRF entre-sitios).
        if not self._host_ok():
            return self._responder({"error": "host no permitido"}, 403)
        if not self._origen_ok():
            return self._responder({"error": "origen no permitido"}, 403)
        if self._rechazo_auth():       # un POST ejecuta una contención real: exige auth si hay token
            return
        try:
            s = self.server
            ruta = self.path.split("?", 1)[0]
            if ruta not in ("/api/aprobar", "/api/pausa", "/api/revertir-todo", "/api/revertir", "/api/caso", "/api/watchlist", "/api/compromisos", "/api/politica",
                            "/api/politica/interpretar-prompt", "/api/politica/aplicar-lote",
                            "/api/asistente/escanear", "/api/asistente/borrador",
                            "/api/asistente/interpretar-prompt", "/api/asistente/borrador-desde-perfil",
                            "/api/asistente-ia/preguntar",
                            "/api/conectividad", "/api/conectividad/probar", "/api/conectividad/leer-clave-host",
                            "/api/conectividad/clave-host", "/api/conectividad/inventario",
                            "/api/conectividad/inventario/quitar", "/api/conectividad/alta", "/api/conectividad/rotacion",
                            "/api/conectividad/clave-conector", "/api/conectividad/interpretar-prompt",
                            "/api/conectividad/maniobra", "/api/conectividad/simular-politica",
                            "/api/operadores", "/api/operadores/token", "/api/operadores/revocar", "/api/operadores/actualizar"):
                return self._responder({"error": "no encontrado"}, 404)
            if self._rechazo_permiso("POST", ruta):
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._responder({"error": "Content-Length invalido"}, 400)
            # Un Content-Length NEGATIVO no es > max y haría `rfile.read(n<0)` leer hasta EOF (sin
            # tope): se rechaza explícitamente. Los cuerpos legítimos (id/respuesta/paso) son < 1 KiB.
            if not 0 <= n <= _MAX_CUERPO:
                return self._responder({"error": "Content-Length fuera de rango"}, 413)
            try:
                cuerpo = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._responder({"error": "el cuerpo no es JSON válido"}, 400)
            if not isinstance(cuerpo, dict):      # #22: una lista o un número daban 500 en vez de 400
                return self._responder({"error": "el cuerpo debe ser un objeto JSON"}, 400)
            op_bd = self._operador_bd()
            rol_bd = op_bd["rol"] if op_bd else None
            operador = (op_bd["nombre"] if op_bd else
                        resolver_operador(getattr(s, "operadores", None),
                                          self.headers.get("Authorization"), cuerpo))
            if ruta == "/api/operadores" or ruta.startswith("/api/operadores/"):
                return self._post_operadores(s, ruta, cuerpo, operador)
            if ruta == "/api/politica":   # edita la postura de automatización (overlay operativo, fail-closed)
                return self._post_politica(s, cuerpo, operador)
            if ruta == "/api/politica/interpretar-prompt":
                return self._post_politica_interpretar_prompt(s, cuerpo, operador)
            if ruta == "/api/politica/aplicar-lote":
                return self._post_politica_aplicar_lote(s, cuerpo, operador)
            if ruta == "/api/asistente-ia/preguntar":  # consulta IA de solo lectura (sin plantilla)
                from mdr.servicio import asistente_ia
                codigo, resp = asistente_ia.preguntar(
                    s, cuerpo.get("pregunta"), historial=cuerpo.get("historial"),
                )
                return self._responder(resp, codigo)
            if ruta.startswith("/api/asistente/"):   # asistente de red: escanear y borrador (fail-closed, auditado)
                from mdr.servicio import asistente_web
                codigo, resp = asistente_web.post(s, ruta, cuerpo, operador)
                return self._responder(resp, codigo)
            if ruta.startswith("/api/conectividad"):   # ajustes del conector por equipo (fail-closed)
                from mdr.servicio import conectividad_web
                codigo, resp = conectividad_web.post(s, ruta, cuerpo, operador, rol=rol_bd)
                return self._responder(resp, codigo)
            if ruta == "/api/pausa":      # kill switch (#8): fija la pausa global de la automatización
                pausada = s.estado.pausar(bool(cuerpo.get("pausar")), operador=operador)
                if getattr(s, "puente_db", None) is not None:
                    s.puente_db.sincronizar_pausa(pausada, operador=operador)
                return self._responder({"pausada": pausada})
            if ruta == "/api/revertir-todo":   # des-bloqueo en masa (#8)
                # B2: levanta TODOS los bloqueos del atacante — exige el gesto explícito
                # (`confirmar`) y solo UNO a la vez (dos concurrentes duplicaban los iptables -D).
                if (cuerpo.get("confirmar") if isinstance(cuerpo, dict) else None) is not True:
                    return self._responder({"error": "falta confirmar: true"}, 400)
                if not _revertir_todo_lock.acquire(blocking=False):
                    return self._responder({"error": "ya hay un des-bloqueo en curso"}, 409)
                try:
                    from mdr.accion import revertir, conector
                    ejecutor = getattr(s, "ejecutor", None) or conector.ejecutor_por_defecto()
                    res = revertir.revertir_todas(s.ruta_traza, s.catalogo, ejecutor,
                                                  motivo="des-bloqueo en masa (kill switch)",
                                                  operador=operador)
                finally:
                    _revertir_todo_lock.release()
                s.estado.olvidar([x.get("id_decision") for x in res.get("detalle") or [] if x.get("exito")])
                # narración en la Consola (caja negra): el kill switch también deja su línea
                s.estado.anotar_linea(f"↶ des-bloqueo en masa: {res.get('revertidas', 0)} revertida(s), "
                                      f"{res.get('fallidas', 0)} fallida(s)"
                                      + (f" · por {operador}" if operador else ""))
                return self._responder(res)
            if ruta == "/api/revertir":   # des-bloqueo de UNA contención por su índice de traza
                if (cuerpo.get("confirmar") if isinstance(cuerpo, dict) else None) is not True:
                    return self._responder({"error": "falta confirmar: true"}, 400)
                try:
                    indice = int(cuerpo.get("indice"))
                except (TypeError, ValueError):
                    return self._responder({"error": "indice invalido"}, 400)
                # Se serializa con el des-bloqueo en masa: una reversión individual y una en masa
                # concurrentes podrían calcular las activas y ejecutar los `iptables -D` a la vez.
                if not _revertir_todo_lock.acquire(blocking=False):
                    return self._responder({"error": "ya hay un des-bloqueo en curso"}, 409)
                try:
                    from mdr.accion import revertir, conector
                    ejecutor = getattr(s, "ejecutor", None) or conector.ejecutor_por_defecto()
                    res = revertir.revertir_una(s.ruta_traza, indice, s.catalogo, ejecutor,
                                                motivo="des-bloqueo individual", operador=operador)
                finally:
                    _revertir_todo_lock.release()
                if "error" in res:   # el índice no era una contención activa (inexistente o ya revertida)
                    return self._responder(res, 409)
                d = res.get("detalle") or {}
                if res.get("revertida"):
                    s.estado.olvidar([d.get("id_decision")])
                s.estado.anotar_linea(
                    f"↶ des-bloqueo de {d.get('accion_id')} en {d.get('nodo')} ({d.get('objetivo')})"
                    + ("" if res.get("revertida") else " — FALLÓ")
                    + (f" · por {operador}" if operador else ""))
                return self._responder(res)
            if ruta == "/api/watchlist":   # alta/baja en la watchlist/IoC local (anotación, no toca el motor)
                from mdr.servicio import watchlist
                puente = getattr(s, "puente_db", None)
                if not s.watchlist_ruta and puente is None:
                    return self._responder({"error": "watchlist no disponible en este modo"}, 409)
                quitar = cuerpo.get("quitar") if isinstance(cuerpo, dict) else None
                try:
                    ts_ahora = datetime.now(timezone.utc).isoformat(timespec="seconds")
                    if quitar:
                        if s.watchlist_ruta:
                            lista = watchlist.quitar(s.watchlist_ruta, str(quitar))
                        if puente is not None:
                            lista = puente.watchlist_quitar(str(quitar))
                    else:
                        ind = str(cuerpo.get("indicador") or "")
                        nota = str(cuerpo.get("nota") or "")
                        if s.watchlist_ruta:
                            lista = watchlist.agregar(s.watchlist_ruta, ind, nota=nota, operador=operador, ts=ts_ahora)
                        if puente is not None:
                            lista = puente.watchlist_agregar(ind, nota=nota, operador=operador, ts=ts_ahora)
                        s.estado.olvidar_origen(ind)
                except ValueError as e:
                    return self._responder({"error": str(e)}, 400)   # indicador no válido
                return self._responder(lista)
            if ruta == "/api/compromisos":   # ciclo de vida de equipos posiblemente comprometidos (RBAC operador/admin)
                from mdr.servicio import compromisos
                puente = getattr(s, "puente_db", None)
                comp_ruta = getattr(s, "compromisos_ruta", None)
                if not comp_ruta and puente is None:
                    return self._responder({"error": "seguimiento de compromisos no disponible en este modo"}, 409)
                if not compromisos.habilitado():
                    return self._responder({"error": "seguimiento de equipos comprometidos apagado "
                                                     "(TRIAJE_CORRELACION_LATERAL=0)"}, 409)
                try:
                    reg, _ev = compromisos.transicionar(
                        activo=cuerpo.get("activo"),
                        accion=cuerpo.get("accion") or "remediar",
                        nota=cuerpo.get("nota") or cuerpo.get("motivo") or "",
                        criterio=cuerpo.get("criterio"),
                        horas_vigilancia=cuerpo.get("horas_vigilancia"),
                        verificaciones=cuerpo.get("verificaciones"),
                        operador=operador,
                        perfil=s.perfil,
                        ruta=comp_ruta,
                        puente_db=puente,
                        escribir_traza=s.estado.auditar_en_traza,
                    )
                except ValueError as e:
                    return self._responder({"error": str(e)}, 400)
                if reg.get("estado") in ("posiblemente_comprometido", "en_investigacion"):
                    s.estado.olvidar_activo(reg.get("activo"))
                    if reg.get("ip"):
                        s.estado.olvidar_origen(reg.get("ip"))
                criterio_txt = f" ({reg.get('ultimo_criterio')})" if reg.get("ultimo_criterio") else ""
                s.estado.anotar_linea(
                    f"⚑ compromiso {reg.get('activo')} → {reg.get('estado')}{criterio_txt}"
                    + (f" · por {operador}" if operador else "")
                )
                lista = compromisos.listar(ruta=comp_ruta, puente_db=puente, incluir_cerrados=True)
                return self._responder({"ok": True, "registro": reg, "compromisos": lista})
            if ruta == "/api/caso":   # ciclo de vida del caso: añade un `actualizacion_caso` a la cadena
                try:
                    ok = s.estado.actualizar_caso(cuerpo.get("id"), estado=cuerpo.get("estado"),
                                                  asignado=cuerpo.get("asignado"), nota=cuerpo.get("nota"),
                                                  operador=operador)
                except ValueError as e:
                    return self._responder({"error": str(e)}, 400)   # estado inválido o actualización vacía
                if ok:   # el ciclo de caso también es diario del operador (anotar_linea sanea B3)
                    # id/asignado vienen del cuerpo HTTP (hasta 64 KiB): acotados como en la traza.
                    idd = str(cuerpo.get("id"))[:casos._TOPE_CAMPO] if cuerpo.get("id") else "?"
                    asig = casos._limpiar(cuerpo.get("asignado"), casos._TOPE_CAMPO)
                    partes = [f"estado → {cuerpo.get('estado')}" if cuerpo.get("estado") else None,
                              f"asignado a {asig}" if asig else None,
                              "nota añadida" if cuerpo.get("nota") else None,
                              f"por {operador}" if operador else None]
                    s.estado.anotar_linea(f"☰ {idd} caso: " + " · ".join(p for p in partes if p))
                return self._responder({"ok": True}) if ok else self._responder({"error": "no disponible en este modo"}, 409)
            pid, resp = str(cuerpo.get("id")), str(cuerpo.get("respuesta", ""))
            # cola no bloqueante -> el resolutor del daemon ejecuta y traza; si no, el lazo bloqueante.
            # `paso` es opcional: solo lo usa la cola (la ruta bloqueante no tiene menús con paso).
            if getattr(s, "async_web", False):
                ok = s.estado.resolver_decision(pid, resp, paso=cuerpo.get("paso"), operador=operador)
            else:
                ok = s.estado.resolver(pid, resp, operador=operador)
            return self._responder({"ok": True}) if ok else self._responder({"error": "pendiente no vigente"}, 409)
        except Exception as e:
            # B5: el detalle de la excepción (rutas, tipos internos) va al stderr del operador,
            # nunca al cliente HTTP.
            print(f"[aviso] tablero: error interno en {self.path}: {type(e).__name__}: {e}", file=sys.stderr)
            return self._responder({"error": "error interno"}, 500)


_INTERNO_PENDIENTE = ("decision", "alerta", "clave", "orden", "desde", "menu_previo")   # no se serializan a la web


def _mapa_compromisos_srv(s):
    """Carga el mapa activo de compromisos del servidor sin lanzar nunca."""
    ruta = getattr(s, "compromisos_ruta", None)
    puente = getattr(s, "puente_db", None)
    if not ruta and puente is None:
        return {}
    try:
        from mdr.servicio import compromisos
        return compromisos.cargar(ruta=ruta, puente_db=puente)
    except Exception:
        return {}


def _compromiso_para_pendiente(dec, alerta, perfil, compromisos_mapa):
    """Devuelve el contexto de compromiso para una tarjeta pendiente en Aprobaciones."""
    ctx_dec = dec.get("compromiso_contexto")
    if isinstance(ctx_dec, dict) and ctx_dec.get("texto"):
        return ctx_dec
    if not isinstance(compromisos_mapa, dict) or not compromisos_mapa:
        return None
    activo = alerta.get("activo")
    origen_ip = alerta.get("origen_ip")
    ac = compromisos_mapa.get(activo) if activo else None
    if not (isinstance(ac, dict) and ac.get("estado") in ("posiblemente_comprometido", "en_investigacion", "vigilancia")):
        ac = None
    oc = None
    if origen_ip:
        activos_perfil = (perfil or {}).get("activos") or {}
        for nom, reg in compromisos_mapa.items():
            if not isinstance(reg, dict) or reg.get("estado") not in ("posiblemente_comprometido", "en_investigacion", "vigilancia"):
                continue
            ip_h = reg.get("ip") or (activos_perfil.get(nom) or {}).get("ip")
            if ip_h and actores._coincide(origen_ip, ip_h):
                oc = reg
                break
    if not ac and not oc:
        return None
    from mdr.motor import analisis
    return analisis.aviso_compromiso(
        {"activo_comprometido": ac, "origen_comprometido": oc},
        dec.get("clase") or "",
        dec.get("accion_final"),
        decidida_antes=True,   # la decisión no vio el compromiso: su prioridad no lo incluye
    )


def _vista_pendiente(p, perfil=None, compromisos_mapa=None):
    """La vista serializable de una decisión en cola (sin el contexto interno de resolución). Incluye
    el enriquecimiento del origen (ubicación/alcance) para mostrarlo y filtrar por país en Aprobaciones."""
    alerta = p.get("alerta") or {}
    origen_ip = alerta.get("origen_ip")
    dec = p.get("decision") or {}
    comp = _compromiso_para_pendiente(dec, alerta, perfil, compromisos_mapa)
    # Resumen de la decisión para la bandeja (por qué lo propone el motor + id para anotar el caso);
    # la decisión completa sigue siendo interna.
    return {**{k: v for k, v in p.items() if k not in _INTERNO_PENDIENTE},
            "id_decision": dec.get("id_decision"), "clase": dec.get("clase"),
            "confianza": dec.get("confianza"), "tecnica_mitre": dec.get("tecnica_mitre") or [],
            "motivo": (dec.get("impacto_determinado") or {}).get("motivo"),
            "cadena": dec.get("cadena"),      # la cadena del origen (motor/correlacion), para el detalle
            "lateral": dec.get("lateral"),    # respuesta lateral (D8): «Por qué es lateral» y la opción 4
            "activo": alerta.get("activo"), "origen_ip": origen_ip,
            "sla_seg": _SLA_SEG,       # el mismo umbral que /api/metricas: la consola cuenta con él
            "enriquecimiento_origen": actores.enriquecer_origen(
                origen_ip, perfil, (alerta.get("contexto") or {}).get("origen_legitimo")) if origen_ip else None,
            **({"compromiso": comp} if comp else {})}


def politica_resumen(catalogo, perfil):
    """Playbook ESTÁTICO por familia (solo lectura, determinista): familia → clase típica → acción →
    impacto → automatización + vetos, derivado del catálogo + el perfil reutilizando el clasificador
    real (`analisis.clasificar`) y la misma regla de continuidad que `motor/perfil._filtrar_reglas`.
    Los matices por actor/IP (terceros de confianza, externo desconocido, excepciones por activo) se
    refinan en tiempo de ejecución y NO se reflejan aquí: es la frontera honesta de una vista estática."""
    from mdr.motor import analisis, politica, correspondencia
    _REVERSION_OK = {"definida", "auto", "transitoria"}   # igual que motor/perfil._REVERSION_OK
    reg = familias.registro()
    corr = correspondencia.registro()
    cont = (perfil or {}).get("continuidad", {}) or {}
    filas = []
    for fam, entrada in reg.items():
        clase = analisis.clasificar({"familia": fam}, {"postura": {"expuesto": True}}, reg)["clase"]
        accion = politica.ACCION_POR_CLASE.get(clase)
        acc = catalogo.get(accion, {}) if accion else {}
        impacto = acc.get("impacto")
        vetos = []
        if accion is None:                               # enrutada / FP: sin contención automática
            automatizacion = "requiere_humano"
            vetos.append("sin contención automática: se tria/enruta o es falso positivo")
        elif acc.get("nunca_automatica"):                # guard duro del catálogo (perfil.py:271)
            automatizacion = "nunca_automatica"
            vetos.append("nunca automática (guard duro del catálogo): siempre pasa por un humano")
        elif cont.get("reversibilidad_obligatoria") and acc.get("reversion") not in _REVERSION_OK:
            automatizacion = "requiere_humano"
            vetos.append("vetada: su reversión no está garantizada (reversibilidad obligatoria)")
        else:                                            # regla continuidad.impacto_<nivel> (perfil.py:180)
            automatizacion = {"automatica": "automatica",
                              "automatica_si_confianza": "automatica_si_confianza"}.get(
                                  cont.get(f"impacto_{impacto}", "humano_siempre"), "requiere_humano")
        # condiciones/vetos informativos (dependen del evento o del inventario; no cambian la etiqueta)
        if accion and acc.get("corta_gestion_si") and cont.get("no_cortar_gestion"):
            vetos.append(f"vetada si cortaría el plano de gestión (servicio {acc['corta_gestion_si']})")
        if accion in ("BLOQUEAR_IP", "MATAR_CONEXION"):
            vetos.append("requiere la IP de origen en el evento")
        elif accion == "FORZAR_CAMBIO_PASS":
            vetos.append("requiere la cuenta afectada en el evento")
        elif accion == "AISLAR_NODO":
            vetos.append("requiere la IP del host en el inventario y un cortafuegos de borde (si no, veto duro)")
        elif accion == "LIMITAR_BANDA":
            vetos.append("requiere la interfaz del host declarada (si no, veto duro)")
        elif accion == "BLOQUEAR_DESTINO":
            vetos.append("bloquea el destino malicioso (egreso) en el borde, no el origen")
        filas.append({
            "familia": fam, "clase_tipica": clase, "accion": accion, "impacto": impacto,
            "automatizacion": automatizacion, "mitre": entrada.get("mitre") or [],
            "nivel": entrada.get("nivel"), "ruta": entrada.get("ruta"), "vetos": vetos,
            "recomendacion": correspondencia.recomendar(fam, None, clase, corr),
        })
    return filas


def _efectiva_familia(base, postura):
    """Lo que el motor aplica de verdad a una familia: la postura solo ENDURECE (perfil.filtrar). Un freno
    del código sigue siendo freno; «con analista» retiene lo automático; «con certeza» sobre algo que de base
    espera a un analista no lo vuelve automático."""
    if base == "nunca_automatica":
        return base
    if postura == "humano_siempre":
        return postura
    return base


def politica_estado(catalogo, perfil):
    """Estado de las políticas de respuesta: `familias` (playbook estático + postura declarada y
    automatización efectiva) y `zonas` (postura por zona/dispositivo con radio de cascada). Solo lectura."""
    from mdr.motor import perfil as perfilm, impacto
    perfil = perfil or {}
    familias_ = []
    for f in politica_resumen(catalogo, perfil):
        postura = perfilm.postura_familia(perfil, f["familia"])
        familias_.append({**f, "postura_familia": postura,
                          "automatizacion_efectiva": _efectiva_familia(f["automatizacion"], postura)})
    activos = perfil.get("activos") or {}

    def _deps(info):
        d = (info or {}).get("depende_de") or []
        return [d] if isinstance(d, str) else list(d)
    con_dependientes = {d for info in activos.values() for d in _deps(info)}
    gestion = perfil.get("ip_gestion")
    activos_gestion = {n for n, i in activos.items() if gestion and (i or {}).get("ip") == gestion}
    zonas = []
    for zona, miembros in ((perfil.get("red") or {}).get("zonas") or {}).items():
        disp = []
        for a in (miembros or []):
            info = activos.get(a) or {}
            casc = impacto.afectados_en_cascada(a, perfil)
            disp.append({
                "activo": a, "criticidad": info.get("criticidad"),
                "override": ((perfil.get("overrides_por_activo") or {}).get(a) or {}).get("automatizacion"),
                "postura_efectiva": perfilm.postura_zona_activo(perfil, a),
                "cascada": casc, "radio": len(casc),
                "cascada_posiblemente_incompleta": not _deps(info) and a not in con_dependientes,
            })
        zonas.append({
            "zona": zona,
            "automatizacion": ((perfil.get("politicas_por_zona") or {}).get(zona) or {}).get(
                "automatizacion") or "automatica_si_confianza",
            "protegida": bool(set(miembros or []) & activos_gestion),
            "dispositivos": disp})
    return {"familias": familias_, "zonas": zonas}


_DIM_OVERLAY = {"familia": ("automatizacion_por_familia", "por_tipo_de_ataque"),
                "zona": ("politicas_por_zona", "por_zona"),
                "activo": ("overrides_por_activo", "por_equipo")}


def _overlay_de(s):
    """Los cambios de consola que de verdad cambian algo respecto a la base (ver perfil.overlay_efectivo)."""
    from mdr.motor import perfil as perfilm
    from mdr.servicio import politica_store as ps
    ruta = getattr(s, "ruta_overlay", None)
    return perfilm.overlay_efectivo(getattr(s, "_perfil_base", None) or {}, ps.cargar_overlay(ruta) if ruta else {})


def _ultimos_cambios(ruta):
    """Último cambio de consola por (dimensión, clave), del registro de auditoría de políticas."""
    out = {}
    if not ruta or not os.path.exists(ruta):
        return out
    with open(ruta, encoding="utf-8") as f:
        for linea in f:
            try:
                r = json.loads(linea)
            except json.JSONDecodeError:
                continue
            out[(r.get("dimension"), r.get("clave"))] = r
    return out


def politica_con_origenes(s):
    """politica_estado + de dónde sale cada valor (codigo | consola | fichero | perfil | por_defecto), la
    cabecera de politica.yml (sin el fichero) y los cambios de consola que aún no están en él."""
    est = politica_estado(s.catalogo, s.perfil)
    info = getattr(s, "politica_info", None)
    ra = (((info or {}).get("politica") or {}).get("respuesta_automatica") or {})
    overlay, base = _overlay_de(s), (getattr(s, "_perfil_base", None) or {})

    def origen(dim, clave, codigo=False):
        seccion, en_fichero = _DIM_OVERLAY[dim]
        if codigo:
            return "codigo"
        if clave in (overlay.get(seccion) or {}):
            return "consola"
        if clave in (ra.get(en_fichero) or {}):
            return "fichero"
        if clave in (base.get(seccion) or {}):
            return "perfil"
        return "por_defecto"
    for f in est["familias"]:
        f["origen"] = origen("familia", f["familia"], codigo=f["automatizacion"] == "nunca_automatica" or not f.get("accion"))
    for z in est["zonas"]:
        z["origen"] = origen("zona", z["zona"], codigo=z.get("protegida"))
        for d in z["dispositivos"]:
            d["origen"] = origen("activo", d["activo"])
    cambios = _ultimos_cambios(getattr(s, "ruta_auditoria", None))
    est["diferencias"] = []
    for dim, (seccion, _) in _DIM_OVERLAY.items():
        for clave, v in sorted((overlay.get(seccion) or {}).items()):
            c = cambios.get((dim, clave)) or {}
            est["diferencias"].append({
                "dimension": dim, "clave": clave, "despues": (v or {}).get("automatizacion"),
                "antes": ((base.get(seccion) or {}).get(clave) or {}).get("automatizacion") or "por_defecto",
                "operador": c.get("operador"), "en": c.get("timestamp")})
    est["politica"] = ({**{k: info.get(k) for k in ("version", "aprobada_por", "fecha", "ruta")}, "huella": info.get("hash")}
                       if info else None)
    # Confianza e intocables (pestañas de la vista), del perfil efectivo; «fichero» si los declara politica.yml.
    pol = (info or {}).get("politica") or {}
    perfil = s.perfil or {}
    raf, cont = perfil.get("rafaga") or {}, perfil.get("continuidad") or {}
    est["confianza"] = {
        "administradores": list(perfil.get("origenes_legitimos") or []),
        "socios_criticos": list(perfil.get("terceros_confiables") or []),
        "rafaga": ({"alertas": raf["umbral"], "en_segundos": raf["ventana_s"]}
                   if raf.get("umbral") and raf.get("ventana_s") else None),
        "certeza_minima": cont.get("umbral_confianza"),
        "revisar_desde_nivel": cont.get("revisar_no_soportada_nivel"),
        "origen": "fichero" if pol.get("confianza") else "perfil",
        # Bloquear un equipo propio: lo que el motor aplica de verdad (sin declarar, exige analista).
        "equipos_propios": actores.politica(perfil, "activo_interno"),
        # Con «con_analista», todo bloqueo de un atacante externo no inventariado espera a un analista.
        "externos_desconocidos": cont.get("contener_externos_desconocidos"),
        # Con «humano_siempre», lo que venga de un origen en la watchlist espera a un analista.
        "vigilados": cont.get("vigilados"),
        "equipos_propios_origen": ("fichero" if "equipos_propios" in (pol.get("respuesta_automatica") or {})
                                   else "perfil" if (cont.get("actores") or {}).get("activo_interno") else "codigo")}
    del_fichero = {(e.get("equipo"), e.get("servicio")) for e in pol.get("nunca_tocar_en_automatico") or []}
    activos = perfil.get("activos") or {}
    est["intocables"] = [{"activo": e.get("activo"), "servicio": e.get("servicio"),
                          "origen": "fichero" if (e.get("activo"), e.get("servicio")) in del_fichero else "perfil",
                          # qué es el equipo, para el Resumen («core-db · base de datos del core»)
                          "funcion": (activos.get(e.get("activo")) or {}).get("funcion")}
                         for e in perfil.get("excepciones") or [] if e.get("regla") == "nunca_automatica"]
    return est


def politica_propuesta(s):
    """La versión siguiente de politica.yml con los cambios de consola, en YAML para descargar. Sin
    politica.yml, parte de las reglas del perfil. Solo lectura: Seguridad la aprueba fuera."""
    import yaml as _yaml
    from mdr.motor import politica_empresa as pe
    info = getattr(s, "politica_info", None)
    pol = (info or {}).get("politica") or pe.extraer_politica(getattr(s, "_perfil_base", None) or {})[0]
    prop = pe.propuesta(pol, _overlay_de(s))
    return {"version": prop["politica"]["version"],
            "yaml": _yaml.safe_dump(prop, allow_unicode=True, sort_keys=False)}


def crear_servidor(estado, ruta_traza, salud=None, dependencias=None, estaticos=None,
                   puerto=8787, salud_ejecutar=subprocess.run, activos=None, topologia=None,
                   async_web=False, perfil=None, catalogo=None, latido=None, ejecutor=None,
                   token=None, operadores=None, watchlist_ruta=None, compromisos_ruta=None,
                   ruta_overlay=None, ruta_auditoria=None,
                   ruta_conectividad=None, ruta_auditoria_conectividad=None,
                   puente_db=None):
    """ThreadingHTTPServer ligado SOLO a 127.0.0.1. `salud` es {} o {ruta} o {contenedor,
    fichero_en_contenedor}. `async_web` activa la cola de aprobación no bloqueante. `token` (opcional,
    #6): si se da, toda la API exige 'Authorization: Bearer <token>'; `operadores` (token->nombre, #8)
    da no repudio. Guarda la config en atributos del servidor."""
    srv = ThreadingHTTPServer(("127.0.0.1", puerto), _Manejador)
    srv.estado = estado
    srv.ruta_traza = ruta_traza
    srv.salud = salud or {}
    srv.dependencias = dependencias or {}
    srv.estaticos = estaticos or _DIR_ESTATICOS
    srv.salud_ejecutar = salud_ejecutar
    srv.async_web = async_web
    srv._perfil_base = perfil or {"activos": activos or {}, "topologia": topologia or {}}
    srv.ruta_overlay, srv.ruta_auditoria = ruta_overlay, ruta_auditoria
    from mdr.servicio import conectividad_web   # vista «Conectividad»: ajustes del conector por equipo
    conectividad_web.instalar(srv, ruta_conectividad, ruta_auditoria_conectividad)
    from mdr.servicio import asistente_web       # vista «Asistente de red»: del escaneo a una propuesta
    asistente_web.instalar(srv, ruta_traza)
    srv._politica_lock = threading.Lock()
    if ruta_overlay:   # copia operativa de políticas (separada del perfil canónico, que no se toca)
        from mdr.motor import perfil as perfilm
        from mdr.servicio import politica_store
        srv.perfil = perfilm.fusionar_politicas(srv._perfil_base, politica_store.cargar_overlay(ruta_overlay))
    else:
        srv.perfil = srv._perfil_base
    srv.catalogo = catalogo or {}        # para reconstruir las contenciones activas (#4)
    srv.latido = latido                  # salud del propio daemon para /healthz (#5)
    srv.ejecutor = ejecutor              # el ejecutor del daemon, para el des-bloqueo en masa (#8)
    srv.token = token                    # auth opcional de la consola (#6): None = abierta
    srv.operadores = operadores or {}    # token->operador para el no repudio (#8)
    srv.intentos = Intentos()            # límite de tokens fallidos por origen (pantalla de acceso)
    srv.watchlist_ruta = watchlist_ruta  # watchlist/IoC local (anotación del analista; None = sin fichero)
    srv.compromisos_ruta = compromisos_ruta  # estado persistente de equipos posiblemente comprometidos
    srv.puente_db = puente_db            # capa opcional mdr.datos (PostgreSQL / SQLite vía MDR_DB_URL)
    return srv
