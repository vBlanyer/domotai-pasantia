"""Correlación del MDR: un login correcto tras fuerza bruta desde el mismo origen contra el mismo equipo.

El SIEM ya lo correlaciona (Wazuh: fuerza bruta 5763 → «fallos seguidos de un login» 40112 → regla local
100600, familia acceso_consumado), pero su regla de fuerza bruta lleva `ignore="60"`: tras dispararse calla
60 s para TODOS los orígenes. Un segundo atacante dentro de ese minuto no deja la compuesta, su login llega
suelto (5715, «authentication success») y acababa en no_soportada (24/11, banco: 31 s después de otro
ataque). El MDR ve cada fallo que le llega, así que lo correlaciona él, en el daemon, al llegar cada alerta
—antes de agrupar y de suprimir repeticiones—.

Solo cambia una alerta que nadie clasificó (familia «otra») y que el adaptador marcó como login correcto:
si en los últimos VENTANA_S segundos llegaron al menos UMBRAL fallos de autenticación del mismo origen
contra el mismo equipo, pasa a acceso_consumado y lleva `correlacion` (lo dice la decisión). La hora es la
de las propias alertas (como la ráfaga). Los lotes cerrados (evaluación) no pasan por aquí: las cifras
canónicas no se mueven.
"""
import collections

from prototipo.motor import rafaga

VENTANA_S = 240          # la de la compuesta del SIEM (Wazuh 40112: timeframe 240)
UMBRAL = 5               # menos fallos es un usuario que se equivoca de contraseña
FAMILIA_FALLOS = "acceso_credenciales"
MAX_ORIGENES = 10_000    # (origen, equipo) recordados a la vez; al pasar, se olvidan los más antiguos


class LoginTrasFuerzaBruta:
    def __init__(self, ventana_s=VENTANA_S, umbral=UMBRAL, excluir=(), max_origenes=MAX_ORIGENES):
        self.ventana_s, self.umbral, self.max_origenes = ventana_s, umbral, max_origenes
        self.excluir = {str(x) for x in excluir or () if x}
        self._fallos = collections.OrderedDict()      # (origen, equipo) -> deque de instantes

    def __len__(self):
        return len(self._fallos)

    def _recientes(self, clave, t):
        cola = self._fallos.get(clave)
        if cola is None:
            return 0
        while cola and (t - cola[0]).total_seconds() > self.ventana_s:
            cola.popleft()
        if not cola:
            del self._fallos[clave]
            return 0
        return sum(1 for x in cola if x <= t)

    def anotar(self, alerta):
        """Registra el fallo, o convierte el login en acceso_consumado (in situ). True si lo convirtió."""
        ip, activo = alerta.get("origen_ip"), alerta.get("activo")
        t = rafaga._instante(alerta) if ip and activo else None
        if t is None:
            return False
        clave = (ip, activo)
        if alerta.get("familia") == FAMILIA_FALLOS:
            self._fallos.setdefault(clave, collections.deque()).append(t)
            self._fallos.move_to_end(clave)
            while len(self._fallos) > self.max_origenes:
                self._fallos.popitem(last=False)
            return False
        if alerta.get("familia") != "otra" or alerta.get("login_correcto") is not True or ip in self.excluir:
            return False
        n = self._recientes(clave, t)
        if n < self.umbral:
            return False
        alerta["familia"] = "acceso_consumado"
        alerta["correlacion"] = {
            "regla": "login_tras_fuerza_bruta", "fallos": n, "ventana_s": self.ventana_s,
            "texto": (f"login correcto tras {n} fallos de autenticación desde {ip} contra {activo} en los últimos "
                      f"{self.ventana_s} s: el SIEM no lo marcó como intrusión; lo correlacionó el MDR")}
        return True


# ------------------------------------------------------------------ cadena del origen (25/11) --
# Las fases de un mismo origen (reconocimiento → fuerza bruta → acceso) se decidían cada una por su cuenta.
# El daemon recuerda, por IP de origen, las fases que ya decidió (de los registros que escribe en la traza) y
# anota la alerta que llega con `cadena` cuando continúa una. El motor solo sube la prioridad y lo dice: no
# retiene ninguna contención (diseno-correlacion-ampliada.md, parte 1).
VENTANA_CADENA_S = 24 * 3600
FASE_DE_FAMILIA = {"reconocimiento": "reconocimiento", "acceso_credenciales": "fuerza_bruta",
                   "acceso_consumado": "acceso"}
# (fase actual, fase previa necesaria) -> regla
_REGLAS = {("fuerza_bruta", "reconocimiento"): "reconocimiento→fuerza_bruta",
           ("acceso", "fuerza_bruta"): "fuerza_bruta→acceso"}
_ORDEN = ("reconocimiento", "fuerza_bruta", "acceso")


def _desenlace(reg):
    if reg.get("tipo") == "pendiente":
        return "pendiente"
    if str(reg.get("clase_reclasificada") or "").startswith("fp_"):
        return "falso_positivo"
    if reg.get("veredicto_humano") == "rechazar":
        return "rechazada"
    ej, ver = reg.get("ejecucion") or {}, reg.get("verificacion") or {}
    if (ej.get("exito") and ver.get("verificado")) or (reg.get("escalada") or {}).get("resultado") == "mitigado":
        return "contenida"
    if not reg.get("accion_final"):
        return "sin_accion"
    return "fallida"


def fase_de_registro(reg):
    """(origen_ip, fase) de un registro de decisión o pendiente de la traza, o None si no es una fase."""
    if not isinstance(reg, dict) or reg.get("tipo") not in (None, "decision", "pendiente"):
        return None
    ctx = reg.get("contexto") or {}
    alerta_pend = ((reg.get("restaurar") or {}).get("alerta")) or {}
    familia = ctx.get("familia") or alerta_pend.get("familia")
    origen = ctx.get("origen_ip") or reg.get("origen_ip")
    fase = FASE_DE_FAMILIA.get(familia)
    if not fase or not origen:
        return None
    # La hora del EVENTO: una tarjeta pendiente guarda en `timestamp` la hora de pared (registro_pendiente
    # usa _ahora_iso), asi que para un pendiente se toma la de su alerta, como la decision resuelta.
    hora = alerta_pend.get("timestamp") if reg.get("tipo") == "pendiente" else None
    return origen, {"fase": fase, "hora": hora or reg.get("timestamp"), "id_decision": reg.get("id_decision"),
                    "activo": reg.get("activo"), "desenlace": _desenlace(reg)}


class CadenaOrigen:
    def __init__(self, ventana_s=VENTANA_CADENA_S, excluir=(), max_origenes=MAX_ORIGENES):
        self.ventana_s, self.max_origenes = ventana_s, max_origenes
        self.excluir = {str(x) for x in excluir or () if x}
        self._fases = collections.OrderedDict()       # origen -> {id_decision: fase}

    def __len__(self):
        return len(self._fases)

    @classmethod
    def desde_registros(cls, registros, excluir=()):
        c = cls(excluir=excluir)
        for r in registros or ():
            f = fase_de_registro(r)
            if f:
                c.observar(*f)
        return c

    def observar(self, origen, fase):
        """Guarda la fase. Clave = (fase, hora del evento): asi el pendiente, su decision resuelta y la
        provisional de `observar_alerta` del mismo evento colapsan en una (misma hora de alerta). Poda las
        mas viejas que la ventana para no crecer sin limite con un origen persistente."""
        if not origen or str(origen) in self.excluir:
            return
        por_ev = self._fases.setdefault(origen, {})
        clave = (fase.get("fase"), fase.get("hora") or fase.get("id_decision") or f"_{len(por_ev)}")
        # una fase provisional (sin desenlace resuelto) no pisa una ya resuelta del mismo evento
        previa = por_ev.get(clave)
        if not (previa and fase.get("desenlace") == "pendiente" and previa.get("desenlace") != "pendiente"):
            por_ev[clave] = dict(fase)
        reciente = max((rafaga._instante({"timestamp": f.get("hora")}) for f in por_ev.values()
                        if rafaga._instante({"timestamp": f.get("hora")})), default=None)
        if reciente is not None:
            for k, f in list(por_ev.items()):
                h = rafaga._instante({"timestamp": f.get("hora")})
                if h is not None and (reciente - h).total_seconds() > self.ventana_s:
                    del por_ev[k]
        self._fases.move_to_end(origen)
        while len(self._fases) > self.max_origenes:
            self._fases.popitem(last=False)

    def observar_alerta(self, alerta):
        """Recuerda la alerta que llega como fase PROVISIONAL (desenlace pendiente), para que otra alerta
        del mismo lote de agrupacion vea la fase antes de que su decision se escriba. La decision la
        sustituye despues con su desenlace real (misma clave por la hora del evento)."""
        fase = FASE_DE_FAMILIA.get(alerta.get("familia"))
        if fase and alerta.get("origen_ip") and alerta.get("timestamp"):
            self.observar(alerta["origen_ip"], {"fase": fase, "hora": alerta["timestamp"],
                                                "id_decision": None, "activo": alerta.get("activo"), "desenlace": "pendiente"})

    def anotar(self, alerta):
        """Añade `cadena` a la alerta si continúa una fase anterior del mismo origen. True si la anotó."""
        ip = alerta.get("origen_ip")
        actual = FASE_DE_FAMILIA.get(alerta.get("familia"))
        t = rafaga._instante(alerta) if ip and actual else None
        if t is None or str(ip) in self.excluir or ip not in self._fases:
            return False
        ultimas = {}
        for f in self._fases[ip].values():
            h = rafaga._instante({"timestamp": f.get("hora")})
            if (h is None or f.get("desenlace") == "falso_positivo" or not h < t
                    or (t - h).total_seconds() > self.ventana_s
                    # solo las fases ANTERIORES en el orden: un segundo acceso no repite el primero
                    or _ORDEN.index(f["fase"]) >= _ORDEN.index(actual)):
                continue
            if f["fase"] not in ultimas or h >= ultimas[f["fase"]][0]:
                ultimas[f["fase"]] = (h, f)
        regla = next((r for (a, previa), r in _REGLAS.items() if a == actual and previa in ultimas), None)
        if regla is None:
            return False
        previas = sorted(ultimas.values(), key=lambda x: (x[0], _ORDEN.index(x[1]["fase"])))
        alerta["cadena"] = {"regla": regla, "fase_actual": actual, "fase_avanzada": actual == "acceso",
                            "fases": [dict(f) for _, f in previas]}
        return True


_NOMBRE_FASE = {"reconocimiento": "reconocimiento", "fuerza_bruta": "fuerza bruta", "acceso": "acceso consumado"}


def endurecer_prioridad(prioridad, alerta):
    """La prioridad con la cadena del origen: +1 (tope 4) tras reconocimiento → fuerza bruta; 4 en fase
    avanzada. Nunca menor que la de entrada: la correlación solo endurece."""
    if prioridad is None:
        return None
    regla = (alerta.get("cadena") or {}).get("regla")
    return max(prioridad, {"reconocimiento→fuerza_bruta": min(4, prioridad + 1), "fuerza_bruta→acceso": 4}.get(regla, prioridad))


def frases(alerta):
    """Las frases que la justificación añade por las correlaciones del MDR, en orden: login, cadena."""
    out = []
    correlacion = alerta.get("correlacion") or {}
    if correlacion.get("texto"):
        out.append(f"{correlacion['texto'][:1].upper()}{correlacion['texto'][1:]}.")
    cadena = alerta.get("cadena") or {}
    if cadena.get("regla") in _REGLAS.values():
        recorrido = " → ".join(_NOMBRE_FASE[f["fase"]] for f in cadena.get("fases") or [] if f.get("fase") in _NOMBRE_FASE)
        recorrido = " → ".join(x for x in (recorrido, _NOMBRE_FASE.get(cadena.get("fase_actual"), "")) if x)
        out.append(f"Fase avanzada: el atacante ya entró ({recorrido})." if cadena.get("fase_avanzada")
                   else f"Forma parte de una cadena del mismo origen: {recorrido}.")
    return out
