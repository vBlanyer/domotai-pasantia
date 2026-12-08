"""Ráfaga: cuántas alertas del mismo origen en una ventana de tiempo.

Es el rasgo que las cinco reglas del clasificador no tenían y que el clasificador entrenado
(evaluacion/entrenado.py) señaló como el único con evidencia fuerte: una ráfaga es un ataque
venga de donde venga, también desde la dirección declarada del administrador, que puede estar
suplantada o comprometida. Se calcula aquí, fuera del clasificador, y viaja en la alerta
normalizada como el campo estructurado `rafaga_60s` (RNF-08: es un conteo, no texto libre).

Dos formas de calcularlo: sobre un lote cerrado (la campaña de evaluación, con todas las alertas
del dataset a la vista) y en línea (el servicio en tiempo real, con una ventana deslizante por
origen que avanza con el reloj de las propias alertas).
"""
import collections
import datetime
import re

VENTANA_S = 60
CAMPO = "rafaga_60s"
# Ventana LARGA para la señal de vigilancia 'low-and-slow' (asesora, no decide): cuenta las alertas
# del mismo origen en ~10 min, lo que el daemon anota en rafaga_600s. Ver analisis.aviso_vigilancia.
VENTANA_LARGA_S = 600
CAMPO_LARGO = "rafaga_600s"


_OFFSET_SIN_COLON = re.compile(r"([+-]\d{2})(\d{2})$")   # +0000 -> +00:00 (para fromisoformat antiguo)

def _instante(alerta):
    """Instante de la alerta como datetime NAIVE en UTC (#7). Parsea ISO con zona (`Z`, `±HH:MM`,
    `±HHMM`) o sin ella (se asume UTC) y normaliza a UTC, para que timestamps de zonas distintas se
    comparen bien en la ventana de ráfaga. Devuelve None si no se puede parsear."""
    t = (alerta.get("timestamp") or "").strip()
    if not t:
        return None
    try:
        dt = datetime.datetime.fromisoformat(_OFFSET_SIN_COLON.sub(r"\1:\2", t.replace("Z", "+00:00")))
    except ValueError:
        try:
            dt = datetime.datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S")   # sin zona: UTC asumido
        except ValueError:
            return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(datetime.timezone.utc).replace(tzinfo=None)      # a UTC y naive (comparación uniforme)
    return dt


def _cuenta_para_rafaga(alerta):
    """Solo las alertas de familias registradas en `familias.yml` engordan una ráfaga de ataque.
    Sesiones SSH exitosas o ruido de plataforma (`otra`, `plataforma`) no deben hacer parecer
    fuerza bruta a un administrador que entra a varios servidores en un minuto. Si la alerta no
    declara `familia` (p. ej. sintéticas en tests), cuenta normalmente."""
    fam = alerta.get("familia")
    if not fam:
        return True
    from mdr.motor import familias as reg_fams
    return fam in reg_fams.registro()


def contar_en_lote(alertas, ventana_s=VENTANA_S, solo_pasado=False):
    """Anota en cada alerta cuantas del mismo origen hay a menos de `ventana_s` segundos (ella
    incluida), mirando hacia atras y hacia delante: en un lote cerrado se conoce toda la rafaga.
    Con `solo_pasado`, solo hacia atras: es lo que ve el daemon en vivo cuando llega cada alerta."""
    por_origen = collections.defaultdict(list)
    for a in alertas:
        if a.get("origen_ip") and _cuenta_para_rafaga(a):
            por_origen[a["origen_ip"]].append(a)
    for a in alertas:
        t = _instante(a)
        vecinas = por_origen.get(a.get("origen_ip"), [])
        if t is None or not vecinas:
            a[CAMPO] = 1
            continue
        # En lote la ventana es bidireccional (±ventana_s): una alerta ve tambien las que llegaron
        # despues. solo_pasado cuenta como el daemon en vivo, que solo tiene las anteriores.
        c = sum(1 for g in vecinas if _instante(g) is not None
                and (0 <= (t - _instante(g)).total_seconds() <= ventana_s if solo_pasado
                     else abs((_instante(g) - t).total_seconds()) <= ventana_s))
        a[CAMPO] = max(c, 1)
    return alertas


class Ventana:
    """Ventana deslizante por origen para el servicio en tiempo real. `registrar` anota una alerta
    y `contar` dice cuantas del origen quedan dentro de la ventana; el tiempo es el de las
    alertas, no el de pared, para que una repeticion de la traza cuente lo mismo (RNF-03)."""
    MAX_ORIGENES = 50000   # cota de orígenes rastreados: un atacante que rota srcip no agota memoria

    def __init__(self, ventana_s=VENTANA_S, max_origenes=MAX_ORIGENES):
        self.ventana_s = ventana_s
        self.max_origenes = max_origenes
        self._por_origen = collections.OrderedDict()    # LRU: el origen menos reciente se evicta

    def registrar(self, alerta):
        origen, t = alerta.get("origen_ip"), _instante(alerta)
        if not origen or t is None:
            return 1
        if not _cuenta_para_rafaga(alerta):
            return self.contar(origen, ahora=t)
        cola = self._por_origen.get(origen)
        if cola is None:
            cola = collections.deque()
            self._por_origen[origen] = cola
        else:
            self._por_origen.move_to_end(origen)        # recién usado -> al final
        cola.append(t)
        self._purgar(cola, t)
        while len(self._por_origen) > self.max_origenes:
            self._por_origen.popitem(last=False)        # evicta el menos reciente (su ventana se reinicia)
        return len(cola)

    def contar(self, origen, ahora=None):
        cola = self._por_origen.get(origen)
        if not cola:
            return 0
        self._purgar(cola, ahora or cola[-1])
        return len(cola)

    def _purgar(self, cola, ahora):
        while cola and (ahora - cola[0]).total_seconds() > self.ventana_s:
            cola.popleft()
