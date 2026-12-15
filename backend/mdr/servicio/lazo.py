"""Orquestador del lazo en vivo: decisión (5A) -> validación -> orden -> conector -> verificación -> traza."""
import json, os, sys, yaml
from mdr.entrada import ingesta
from mdr.motor import triaje, orden as ordenm, perfil as perfilm, analisis
from mdr.accion import conector, verificacion, fallos, catalogo as catm
from mdr.servicio import traza, validacion

def decidir_incidente(alerta, hallazgos, perfil, perfil_nombre, catalogo, id_decision, timestamp,
                      justificar_fn=analisis.justificar):
    """1ª fase: clasifica y decide (rápido, sin ejecutar ni pedir humano). Devuelve la decisión."""
    return triaje.procesar(alerta, hallazgos, perfil, perfil_nombre, catalogo, id_decision, timestamp,
                           justificar_fn=justificar_fn)


class _PreguntaPendiente(Exception):
    """La escalada necesita a un humano y el lazo no puede esperarle (modo web no bloqueante)."""


def _escalar(alerta, decision, perfil, catalogo, ejecutor, leer, timestamp, desde, id_decision,
             escribir=print, siempre_humano=False):
    from mdr.explicacion import agente_mitigacion as ag
    return ag.escalar_determinista(alerta, decision.get("clase"), perfil, catalogo, ejecutor,
                                   leer=leer, escribir=escribir, timestamp=timestamp, desde=desde,
                                   confianza=decision.get("confianza", 1.0), siempre_humano=siempre_humano,
                                   decision_id=id_decision)


def _lineas_de_la_pregunta(lineas):
    """Las líneas de la última pregunta (desde su «── Validación humana ──»), sin las de saltos ya
    respondidos: son las que ve el analista en la tarjeta."""
    inicios = [i for i, l in enumerate(lineas) if l.startswith("── Validación humana")]
    return lineas[inicios[-1]:] if inicios else lineas


def _acumular(parcial, excepcion=None, respuesta=None):
    """Lleva en `escalada_previa` lo que ya hizo la escalada antes de diferirse (pasos, reglas
    aplicadas, respuestas del analista): una escalada diferida varias veces se traza entera."""
    previa = parcial.get("escalada_previa") or {"pasos": [], "reversiones": [], "veredictos": []}
    return {"pasos": previa["pasos"] + list(getattr(excepcion, "pasos", [])),
            "reversiones": previa["reversiones"] + list(getattr(excepcion, "reversiones", [])),
            "veredictos": previa["veredictos"] + ([] if respuesta is None else
                                                  ["aprobar" if respuesta.lower().startswith("s") else "rechazar"])}


def _fusionar(escalada, previa):
    if not previa or escalada is None:
        return escalada
    return {**escalada, "pasos": previa["pasos"] + escalada.get("pasos", []),
            "reversiones": previa["reversiones"] + escalada.get("reversiones", []),
            "escalado": True}


def reanudar_escalada(parcial, alerta, perfil, catalogo, ejecutor, respuesta, desde, timestamp,
                      diferir_escalada=None, pausa=None):
    """Retoma una escalada diferida con la respuesta del analista ("s" aprueba). La pregunta se
    hace antes de ejecutar en cada dispositivo, así que retomar desde `desde` no repite nada que
    haya tenido efecto. Devuelve el registro final para la traza.

    La respuesta vale solo para el salto que el analista vio: si el siguiente también pide humano,
    se difiere otra vez con `diferir_escalada` (nueva tarjeta, devuelve `en_cola`); sin él, ese
    salto no se aprueba."""
    base = {k: v for k, v in parcial.items() if k not in ("en_cola", "escalada_previa")}
    respondidas, lineas = [], []
    def _una_respuesta(prompt=""):
        if not respondidas:
            respondidas.append(prompt)
            return respuesta
        if diferir_escalada is None:
            return ""
        raise _PreguntaPendiente(prompt)
    try:
        escalada = _escalar(alerta, parcial, perfil, catalogo, ejecutor, _una_respuesta, timestamp,
                            desde, parcial.get("id_decision", ""), escribir=lineas.append,
                            siempre_humano=bool(pausa and pausa()))
    except _PreguntaPendiente as e:
        diferir_escalada({**base, "escalada_previa": _acumular(parcial, e, respuesta)}, alerta,
                         getattr(e, "reanudar_desde", desde), _lineas_de_la_pregunta(lineas))
        return {**base, "escalada": None, "en_cola": True}
    previa = _acumular(parcial, respuesta=respuesta)
    return {**base, "escalada": _fusionar(escalada, previa), "veredictos_escalada": previa["veredictos"]}


def _fuera_del_perfil(orden, perfil):
    """El motivo, si la orden no tiene IP porque su equipo no está en el perfil (o está sin IP); si no, None."""
    if orden.get("nodo_ip"):
        return None
    nombre = orden.get("nodo_objetivo")
    conocidos = sorted({*((perfil or {}).get("activos") or {}), *((perfil or {}).get("topologia") or {})})
    if nombre in conocidos:
        return f"{nombre} no tiene IP en el perfil del cliente: el MDR no sabe dónde ejecutar"
    import difflib
    parecido = difflib.get_close_matches(str(nombre), conocidos, n=1, cutoff=0.75)
    return (f"{nombre} no está en el perfil del cliente: el MDR no sabe su IP"
            + (f" (¿quizá «{parecido[0]}»?)" if parecido else ""))


_EXTRAS_FILTRO = ("params_override", "ttl_min", "regla_equipo")


def decision_alternativa(decision, catalogo=None):
    """La decisión que ejecuta la alternativa de la respuesta lateral (D8, opción 4): la acción original
    en la víctima, con lo de su filtro (resultado, impacto determinado, TTL, parámetros, regla del equipo)
    y sin `lateral`, para que la orden no aísle al origen. Los extras del aislamiento no pasan: eran de otra
    acción. `accion_propuesta` sigue siendo AISLAR_NODO: es lo que propuso el motor. None si la
    decisión no propone aislar a un origen interno (sin alternativa que ejecutar)."""
    lat = (decision or {}).get("lateral") or {}
    original = lat.get("accion_original")
    if lat.get("aislable") is not True or not original:
        return None
    base = {k: v for k, v in decision.items() if k != "lateral" and k not in _EXTRAS_FILTRO}
    impacto = ((catalogo or {}).get(original) or {}).get("impacto") or decision.get("impacto")
    return {**base, "accion_final": original, "impacto": impacto, **(lat.get("extras_original") or {})}


def aplicar_veredicto(decision, alerta, perfil, catalogo, ejecutor, id_decision, timestamp,
                      veredicto=None, clase_reclasificada=None, leer=input, diferir_escalada=None, pausa=None,
                      alternativa=False):
    """2ª fase: dado el veredicto (None=automático, 'aprobar', 'rechazar', 'reclasificar'), ejecuta la
    contención + verifica + escala, o retiene. Es lo que corre DESPUÉS de que el humano responde (o
    inline en el camino automático). Devuelve el registro finalizado para la traza.

    Con `diferir_escalada(parcial, alerta, desde, lineas)` (modo web), si la escalada necesita
    preguntar no se bloquea: se entrega el contexto para reanudarla y se devuelve `en_cola`.

    Respuesta lateral (D8): aprobar una decisión con `lateral` aísla al origen; con `alternativa=True`
    ejecuta la acción original en la víctima (`decision_alternativa`), con su verificación y su escalada
    de siempre. Las dos dejan `accion_elegida` en el registro, que conserva el bloque `lateral`."""
    if veredicto in ("rechazar", "reclasificar"):
        # "reclasificar" retiene la alerta sin ejecutar la acción propuesta y registra la clase
        # corregida por el analista como feedback (RF-08/RF-12): si el triaje se equivocó de clase,
        # no se ejecuta su acción.
        return {**decision, "veredicto_humano": veredicto, "clase_reclasificada": clase_reclasificada,
                "orden": None, "ejecucion": None, "verificacion": None}
    # Solo las decisiones laterales aislables llevan `accion_elegida`: las demás (y las laterales cuyo
    # origen no se pudo aislar, donde no hubo elección) quedan en la traza como siempre.
    marca = {}
    if veredicto == "aprobar" and (decision.get("lateral") or {}).get("aislable") is True:
        alt = decision_alternativa(decision, catalogo) if alternativa else None
        if alt is not None:
            marca = {"lateral": decision["lateral"]}     # la traza sigue contando qué se propuso
            decision = alt
        marca["accion_elegida"] = decision.get("accion_final")
    o = ordenm.construir(decision, alerta, perfil)
    if o is None:
        return {**decision, **marca, "veredicto_humano": veredicto, "clase_reclasificada": clase_reclasificada,
                "orden": None, "ejecucion": None, "verificacion": None}
    # TRIAJE_PRECHECK_APROVISIONADO (fase 4): solo si la consola SABE que el equipo no tiene su clave del
    # host fijada (F2 de antemano) no se intenta. Un equipo con huella que falla se sigue intentando.
    # TRIAJE_MEMORIA_FALLOS (fase 5): tras 3 fallos F4/F5 seguidos no se intenta en el equipo (se escala
    # desde el principio o queda fallida a la vista del analista) hasta que el sondeo recupere el acceso.
    sin_acceso = fallos.sin_acceso(o.get("nodo_ip"))
    fuera = _fuera_del_perfil(o, perfil)
    if fuera:
        # El SIEM nombra un equipo que el perfil no tiene (una errata, casi siempre): sin su IP no sale
        # ninguna conexión, y se dice cuál y a qué se parece (la escalada sigue como ante cualquier fallo).
        ejecucion = conector.resultado_omitido(o, fuera, timestamp, omitido="fuera_de_perfil")
    elif sin_acceso:
        ejecucion = conector.resultado_omitido(o, f"el MDR no tiene acceso al equipo desde {sin_acceso['desde']}",
                                               timestamp, omitido="sin_acceso", clase_memoria=sin_acceso.get("clase"))
    else:
        precheck = fallos.interruptor("TRIAJE_PRECHECK_APROVISIONADO")
        no_ejecutable = fallos.interruptor("TRIAJE_ACCION_NO_EJECUTABLE")
        ctx = fallos.contexto(o.get("nodo_ip"), o.get("accion_id")) if (precheck or no_ejecutable) else {}
        # TRIAJE_ACCION_NO_EJECUTABLE (fase 6): la última prueba vigente (< 24 h) dice que el sudoers del
        # equipo no tiene la regla de ESTA acción: no se intenta. El motor no cambia (su decisión consta igual).
        regla = fallos.regla_que_falta(ctx) if no_ejecutable else None
        if precheck and ctx.get("aprovisionado") is False:
            ejecucion = conector.resultado_omitido(o, "el equipo no tiene su clave del host fijada", timestamp)
        elif regla:
            ejecucion = conector.resultado_omitido(o, f"falta en su envoltorio: {regla}", timestamp,
                                                   omitido="no_ejecutable", regla_falta=regla)
        else:
            ejecucion = conector.ejecutar_orden(o, catalogo, ejecutor, timestamp)
    if ejecucion.get("omitido") or ejecucion.get("sin_entrar"):
        # no se intentó o no se entró en el equipo: verificar ahí sería otra conexión inútil
        verif = {"verificado": False, "evidencia": "sin verificar: " + (
            "no se intentó en el equipo" if ejecucion.get("omitido") else "no se llegó a entrar en el equipo")}
    else:
        verif = verificacion.confirmar(o, catalogo, ejecutor)
    # Por qué no quedó contenida (fase 1 del plan de fallos): SOLO se anota, no cambia nada de lo que
    # sigue. Sin fallo no se añade el campo (los registros de una contención correcta no cambian).
    causa = None if (ejecucion.get("exito") and verif.get("verificado")) else fallos.clasificar_fallo(
        ejecucion, verif, fallos.contexto(o.get("nodo_ip"), o.get("accion_id")))
    fallos.observar(o.get("nodo_ip"), causa)
    # Escalada por defecto (requisito del tutor industrial): si el paso en el activo no se pudo
    # ejecutar o no se verifica y el perfil describe una topologia, se sigue la cadena de
    # contencion hacia el perimetro, con el filtro del perfil en cada salto. Sin topologia no hay
    # a donde escalar y la traza lo deja como esta: exito=False, verificado=False.
    escalada = None
    parcial = {**decision, **marca, "veredicto_humano": veredicto, "clase_reclasificada": clase_reclasificada,
               "orden": o, "ejecucion": ejecucion, "verificacion": verif, **({"causa_fallo": causa} if causa else {})}
    # La escalada sube por la cadena de contención bloqueando el ORIGEN (su IP): solo tiene sentido para
    # acciones sobre el origen. Una acción sobre CUENTA (FORZAR_CAMBIO_PASS) o sobre NODO (AISLAR_NODO:
    # cuarentena del host, sin IP atacante) que falla NO se escala a bloquear una IP —sería una respuesta
    # cruzada—; la traza la deja como está (exito=False).
    escala_por_origen = o.get("accion_id") in ordenm._ACCIONES_SOBRE_ORIGEN
    # Kill switch (#8): con la pausa activa, cada salto de la escalada también espera aprobación
    # (si no, el bloqueo perimetral de un externo —automático por defecto— se aplicaría solo).
    forzar_humano = bool(pausa and pausa())
    if not (ejecucion.get("exito") and verif.get("verificado")) and perfil.get("topologia") and escala_por_origen:
        desde = o.get("nodo_objetivo")
        if diferir_escalada is None:
            escalada = _escalar(alerta, decision, perfil, catalogo, ejecutor, leer, timestamp, desde,
                                id_decision, siempre_humano=forzar_humano)
        else:
            lineas = []
            def _no_bloquear(prompt=""):
                raise _PreguntaPendiente(prompt)
            try:
                escalada = _escalar(alerta, decision, perfil, catalogo, ejecutor, _no_bloquear, timestamp,
                                    desde, id_decision, escribir=lineas.append, siempre_humano=forzar_humano)
            except _PreguntaPendiente as e:
                diferir_escalada({**parcial, "escalada_previa": _acumular(parcial, e)}, alerta,
                                 getattr(e, "reanudar_desde", desde), lineas)
                return {**parcial, "escalada": None, "en_cola": True}
    return {**parcial, "escalada": escalada}


def procesar_lazo(alerta, hallazgos, perfil, perfil_nombre, catalogo, ejecutor, id_decision, timestamp,
                  leer=input, justificar_fn=analisis.justificar, mitigar_fn=None, escribir=print, encolar=None,
                  diferir_escalada=None, pausa=None):
    decision = decidir_incidente(alerta, hallazgos, perfil, perfil_nombre, catalogo, id_decision, timestamp,
                                 justificar_fn=justificar_fn)
    # Kill switch (#8): con la pausa activa, lo que se AUTO-EJECUTARÍA (hay accion_final) pasa a esperar
    # humano. No toca lo que ya requiere humano ni lo que no tiene acción (FP/vetado): no hay nada que auto-parar.
    if pausa is not None and pausa() and decision.get("accion_final") and not decision.get("requiere_humano"):
        decision = {**decision, "requiere_humano": True, "pausa_automatizacion": True}
    if hasattr(leer, "fijar_contexto"):
        leer.fijar_contexto(decision, alerta, perfil)
    # Modo agente: si hay contención que aplicar, delega la mitigación al agente ReAct, que decide la
    # estrategia, ESCALA de dispositivo y aprueba POR PASO (RF-08). El daemon no hace su prompt único.
    if mitigar_fn is not None and decision.get("accion_final"):
        # Lo que el analista necesita para aprobar: la decisión y su justificación. En la web, la
        # tarjeta se arma con lo escrito aquí y con lo que escribe el agente (mismo canal).
        veredicto = None
        marca = {}
        if decision.get("requiere_humano"):
            # Lo que el perfil retiene para el humano se decide ANTES de que el agente actúe (B4):
            # rechazar o reclasificar no lo invoca, y la aprobación queda como veredicto en la traza.
            v = validacion.pedir(decision, alerta, leer=leer, escribir=escribir)
            veredicto = v["veredicto"]
            if veredicto != "aprobar":
                return aplicar_veredicto(decision, alerta, perfil, catalogo, ejecutor, id_decision, timestamp,
                                         veredicto=veredicto, clase_reclasificada=v.get("clase_nueva"))
            if (decision.get("lateral") or {}).get("aislable") is True:   # D8 (el daemon lo apaga con agente)
                alt = decision_alternativa(decision, catalogo) if v.get("alternativa") else None
                if alt is not None:
                    marca = {"lateral": decision["lateral"]}   # para la traza, no para el agente
                    decision = alt
                marca["accion_elegida"] = decision.get("accion_final")
        else:
            escribir(validacion.mostrar(decision, alerta))
        # El ejecutor del lazo es el que anota lo que toca el MDR (stream.ActividadMDR): con él, el eco
        # del login de gestión tras la contención del agente se reconoce como actividad propia.
        dec_para_agente = {**decision, "veredicto_humano": veredicto} if veredicto else decision
        plan = mitigar_fn(dec_para_agente, alerta, leer, escribir=escribir, ejecutor=ejecutor)
        return {**decision, **marca, "veredicto_humano": veredicto, "clase_reclasificada": None,
                "mitigacion_agente": plan, "orden": None, "ejecucion": None, "verificacion": None}
    # Modo web no bloqueante: si requiere humano y hay `encolar`, se encola y se difiere; el veredicto
    # se aplica (ejecuta + traza) cuando el analista responde, sin bloquear el lazo.
    if encolar is not None and decision.get("requiere_humano"):
        encolar(decision, alerta)
        return {**decision, "veredicto_humano": None, "clase_reclasificada": None, "en_cola": True,
                "orden": None, "ejecucion": None, "verificacion": None}
    veredicto, clase_reclasificada, alternativa = None, None, False
    if decision.get("requiere_humano"):
        v = validacion.pedir(decision, alerta, leer=leer, escribir=escribir)
        veredicto, clase_reclasificada = v["veredicto"], v.get("clase_nueva")
        alternativa = bool(v.get("alternativa"))
    return aplicar_veredicto(decision, alerta, perfil, catalogo, ejecutor, id_decision, timestamp,
                             veredicto=veredicto, clase_reclasificada=clase_reclasificada, leer=leer,
                             diferir_escalada=diferir_escalada, pausa=pausa, alternativa=alternativa)

class _EjecutorAuto:
    """Ejecutor falso para --auto (sin laboratorio), con estado como el EjecutorFalso de los tests:
    la primera verificación (pre-check) da "no está"; tras aplicar la acción, la re-verificación
    da "sí está". Así --auto puede mostrar un lazo con ejecucion.exito y verificacion.verificado
    en True sin necesitar el laboratorio Containerlab."""
    def __init__(self):
        self._vistos = {}      # nodo_ip -> comandos de verificación (con grep) ya vistos
        self._aplicado = set()  # (nodo_ip, comando_de_verificacion) que ya deben dar "sí está"

    def __call__(self, nodo_ip, comando):
        if "grep" in comando:   # comando de verificación
            self._vistos.setdefault(nodo_ip, set()).add(comando)
            return (0, "(simulado)") if (nodo_ip, comando) in self._aplicado else (1, "")
        # comando de aplicación: marca aplicadas las verificaciones ya vistas para este nodo
        for c in self._vistos.get(nodo_ip, set()):
            self._aplicado.add((nodo_ip, c))
        return (0, "(simulado)")

def main(argv):
    args = [a for a in argv[1:] if a != "--auto"]
    auto = "--auto" in argv
    alertas_path, perfil_path, hallazgos_path, salida = args[0:4]
    perfil = perfilm.cargar(perfil_path)
    perfil_nombre = os.path.basename(perfil_path).replace(".yml", "")
    with open(hallazgos_path, encoding="utf-8") as f:
        hallazgos = json.load(f)
    catalogo = catm.cargar_catalogo(os.path.join(os.path.dirname(os.path.dirname(__file__)), "catalogo.yml"))
    ejecutor = _EjecutorAuto() if auto else conector.ejecutor_por_defecto()
    n = 0
    # 0600 (#5-low-b): la traza batch tiene la misma necesidad de integridad que la del daemon.
    # La ENTRADA se abre primero (una ruta mal escrita no debe truncar una traza existente) y
    # fchmod cubre el fichero previo: O_TRUNC reusa el inodo sin cambiarle los permisos.
    with open(alertas_path, encoding="utf-8") as fin, \
         os.fdopen(os.open(salida, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600),
                   "w", encoding="utf-8") as fout:
        os.fchmod(fout.fileno(), 0o600)
        cadena = traza.Cadena(fout, nombre=os.path.basename(salida))   # fichero nuevo: empieza en GENESIS
        for i, linea in enumerate(fin):
            linea = linea.strip()
            if not linea:
                continue
            alerta = ingesta.parsear_linea(linea)
            if alerta is None:
                continue
            r = procesar_lazo(alerta, hallazgos, perfil, perfil_nombre, catalogo, ejecutor,
                              f"d{i}", alerta.get("timestamp", ""))
            cadena.escribir(r)
            n += 1
    print(f"{n} pasos del lazo -> {salida}")

if __name__ == "__main__":
    main(sys.argv)
