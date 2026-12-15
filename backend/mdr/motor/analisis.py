"""Interfaz de análisis (clasificar/justificar) con implementación baseline determinista."""
import re
from datetime import datetime
from mdr.motor.postura import postura_de, resumen_otros_expuestos
from mdr.motor import actores, familias, servicios


def _sanear(v, tope=64):
    """Neutraliza un campo de la alerta controlable por el atacante antes de meterlo en texto
    (justificación/prompt del LLM): colapsa espacios y saltos de línea —para que no rompa la
    estructura del prompt ni inyecte una línea falsa— y acota la longitud. NO se usa en la lógica."""
    return re.sub(r"\s+", " ", str(v if v is not None else "")).strip()[:tope]

# Clases en las que la decision del motor es "esto no es una amenaza". La consumen el
# justificador (para preguntar por que NO lo es) y el RAG (para recuperar el motivo del
# descarte en vez de fichas sobre tecnicas de ataque).
# Las clases que el motor produce hoy (fuente de verdad, p. ej. para el menú de reclasificación).
# Las 2 clases finas del caso de uso (vp_acceso_consumado, vp_exposicion_gestion) no entran: el
# baseline no las emite por falta de etiquetas finas (límite de datos, ver README).
# vp_abuso_cuenta y vp_reconocimiento van al final: el submenú de reclasificación numera por este
# orden, y añadirlas al final no desplaza la numeración de las clases previas (menos fricción para el
# analista). vp_reconocimiento es el MISMO desenlace que vp_intento_acceso para la familia
# 'reconocimiento' (misma amenaza, prioridad y acción): se separa solo para que el justificador lo
# narre como precursor y no como explotación (recomendación #2 del informe), sin mover las cifras.
CLASES = ("vp_intento_acceso", "fp_actividad_legitima", "fp_exposicion_inexistente", "no_soportada",
          "vp_abuso_cuenta", "vp_reconocimiento", "vp_integridad", "vp_denegacion_servicio",
          "vp_acceso_consumado", "vp_exfiltracion", "vp_malware")

CLASES_SIN_AMENAZA = ("fp_actividad_legitima", "fp_exposicion_inexistente", "no_soportada")

_PRIORIDAD_BASE = {
    "vp_acceso_consumado": 4, "vp_abuso_cuenta": 4, "vp_integridad": 4, "vp_denegacion_servicio": 4,
    "vp_exfiltracion": 4, "vp_malware": 4,
    # R2 (11/11/2026): un sondeo aislado es un precursor, no un acceso; prioridad propia, por debajo.
    "vp_intento_acceso": 3, "vp_reconocimiento": 2,
    "vp_exposicion_gestion": 2,
    "fp_actividad_legitima": 1, "fp_exposicion_inexistente": 1, "no_soportada": 1,
    "amenaza_enrutada": 3,
}

_ESTADOS_COMPROMISO_ACTIVO = ("posiblemente_comprometido", "en_investigacion")
_ESTADOS_COMPROMISO_SEGUIMIENTO = ("posiblemente_comprometido", "en_investigacion", "vigilancia")


def _compromisos_en_perfil(alerta, perfil):
    """Consulta el mapa opcional `perfil['activos_comprometidos']` (inyectado por el daemon en vivo).
    Sin mapa o vacío -> `(None, None)` (la evaluación canónica no se ve afectada en absoluto)."""
    mapa = (perfil or {}).get("activos_comprometidos")
    if not isinstance(mapa, dict) or not mapa:
        return None, None
    activo = alerta.get("activo")
    origen_ip = alerta.get("origen_ip")
    activo_comp = None
    if activo and isinstance(mapa.get(activo), dict):
        e = mapa[activo]
        if e.get("estado") in _ESTADOS_COMPROMISO_SEGUIMIENTO:
            activo_comp = {"activo": activo, **e}
    origen_comp = None
    if origen_ip:
        activos_perfil = (perfil or {}).get("activos") or {}
        for nombre, e in mapa.items():
            if not isinstance(e, dict) or e.get("estado") not in _ESTADOS_COMPROMISO_SEGUIMIENTO:
                continue
            ip_host = e.get("ip") or (activos_perfil.get(nombre) or {}).get("ip")
            if ip_host and actores._coincide(origen_ip, ip_host):
                origen_comp = {"activo": nombre, **e}
                break
    return activo_comp, origen_comp


def enriquecer(alerta, hallazgos, perfil):
    activo = alerta.get("activo")
    postura = postura_de(hallazgos, activo, alerta.get("servicio"), alerta.get("puerto_destino"))
    # Criticidad del SERVICIO atacado (no solo la del equipo): un golpe a un servicio crítico pesa
    # más. Fallback a la del activo cuando el servicio no declara criticidad propia (RF-17).
    criticidad = servicios.criticidad_servicio(perfil, activo, alerta.get("servicio"), hallazgos)
    # Orígenes de administración declarados por el cliente (RNF-14): un ataque aparente
    # desde uno de ellos es el FP dominante (RF-03, clase fp_actividad_legitima).
    origen_legitimo = any(actores._coincide(alerta.get("origen_ip"), o)
                          for o in perfil.get("origenes_legitimos") or [])
    # Medida lógica 1 (post-explotación): si el equipo ORIGEN figura como posiblemente comprometido
    # o en investigación, se suspende temporalmente su confianza en `origenes_legitimos` hasta su
    # remediación auditada.
    activo_comp, origen_comp = _compromisos_en_perfil(alerta, perfil)
    origen_legitimo_suspendido = False
    if origen_comp and origen_comp.get("estado") in _ESTADOS_COMPROMISO_ACTIVO and origen_legitimo:
        origen_legitimo = False
        origen_legitimo_suspendido = True
    # Rafaga: cuantas alertas del mismo origen en la ventana (la calcula quien alimenta al motor:
    # backend/mdr/motor/rafaga.py). El umbral es del perfil (RNF-14); sin umbral, la regla no actua.
    # Ventana LARGA (p. ej. 10 min): la puebla el daemon en vivo (rafaga.Ventana(600)); la evaluación
    # no la calcula, así que allí queda None y la señal de vigilancia no actúa (cifras intactas).
    rc = perfil.get("rafaga") or {}
    out = {"postura": postura, "criticidad": criticidad, "origen_legitimo": origen_legitimo,
           "rafaga": alerta.get("rafaga_60s"),
           "umbral_rafaga": rc.get("umbral"),
           "rafaga_larga": alerta.get("rafaga_600s"),
           "umbral_largo": rc.get("umbral_largo")}
    if activo_comp is not None:
        out["activo_comprometido"] = activo_comp
    if origen_comp is not None:
        out["origen_comprometido"] = origen_comp
    if origen_legitimo_suspendido:
        out["origen_legitimo_suspendido"] = True
    return out


def _hora_corta(ts):
    """`2026-12-14T15:57:36Z` -> `09:57` en la hora local del servidor, la misma que las líneas de la consola
    (los registros mezclan UTC y la zona de Wazuh). Sin zona se toma tal cual; si no es una fecha, el texto."""
    s = str(ts).strip()
    s = s[:-1] + "+00:00" if s.endswith("Z") else re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return str(ts)
    return (dt.astimezone() if dt.tzinfo else dt).strftime("%H:%M")


def aviso_compromiso(contexto, clase, accion_final=None, prioridad=None, prioridad_sin_compromiso=None,
                     decidida_antes=False):
    """Contexto operativo cuando el equipo destino o el equipo origen ya está comprometido o en vigilancia.
    Se adjunta a la decisión y a la tarjeta de Aprobaciones para guiar al analista (p. ej. valorar AISLAR_NODO);
    guía, no retiene: la acción y la retención las decide el filtro del perfil como siempre.

    De la prioridad solo afirma lo que pasó: `prioridad_elevada` es que el origen comprometido la subió
    (`prioridad` > `prioridad_sin_compromiso`, los dos de `clasificar`). Si ya estaba en el máximo lo dice
    así, y con `decidida_antes` (tarjeta decidida antes de marcar el equipo, el aviso se calcula al mostrarla)
    dice que no se recalculó. Sin esos datos no habla de la prioridad."""
    activo_comp = (contexto or {}).get("activo_comprometido")
    origen_comp = (contexto or {}).get("origen_comprometido")
    if not activo_comp and not origen_comp:
        return None
    suspendida = bool((contexto or {}).get("origen_legitimo_suspendido"))
    origen_amenaza = bool(
        origen_comp and origen_comp.get("estado") in _ESTADOS_COMPROMISO_ACTIVO
        and clase not in CLASES_SIN_AMENAZA
    )
    calculada = (not decidida_antes and isinstance(prioridad, int)
                 and isinstance(prioridad_sin_compromiso, int))
    prioridad_elevada = origen_amenaza and calculada and prioridad > prioridad_sin_compromiso
    sugerir_aislar = bool(
        activo_comp and activo_comp.get("estado") in _ESTADOS_COMPROMISO_ACTIVO
        and accion_final != "AISLAR_NODO"
    )
    partes = []
    if activo_comp:
        est = activo_comp.get("estado")
        desde = activo_comp.get("desde")
        if est in _ESTADOS_COMPROMISO_ACTIVO:
            partes.append(
                f"El activo {activo_comp.get('activo')} ya figura como {est.replace('_', ' ')}"
                + (f" desde {_hora_corta(desde)}" if desde else "")
                + (" — valorar AISLAR_NODO" if sugerir_aislar else "")
            )
        else:
            partes.append(
                f"El activo {activo_comp.get('activo')} está en ventana de vigilancia"
                + (f" hasta {activo_comp.get('vigilancia_hasta')}" if activo_comp.get("vigilancia_hasta") else "")
            )
    if origen_comp:
        est = origen_comp.get("estado")
        msg = f"El host origen {origen_comp.get('activo')} figura en estado {est.replace('_', ' ')}"
        if suspendida:
            msg += " (confianza de origen legítimo suspendida temporalmente)"
        if origen_amenaza and decidida_antes:
            msg += " · marcado después de esta decisión: su prioridad no se recalculó"
        elif prioridad_elevada:
            msg += f" · prioridad subida de {prioridad_sin_compromiso} a {prioridad}"
        elif origen_amenaza and calculada:
            msg += f" · prioridad ya en el máximo ({prioridad})"
        partes.append(msg)
    return {
        "activo": activo_comp.get("activo") if activo_comp else None,
        "estado_activo": activo_comp.get("estado") if activo_comp else None,
        "desde_activo": activo_comp.get("desde") if activo_comp else None,
        "origen": origen_comp.get("activo") if origen_comp else None,
        "estado_origen": origen_comp.get("estado") if origen_comp else None,
        "confianza_suspendida": suspendida,
        "prioridad_elevada": prioridad_elevada,
        "sugerir_aislar": sugerir_aislar,
        "texto": "; ".join(partes),
    }


def aviso_vigilancia(contexto, clase):
    """Señal ASESORA (no cambia el veredicto): marca para revisión humana el punto ciego del
    'low-and-slow' — una acumulación de alertas desde un origen DE CONFIANZA en una ventana larga
    que la ráfaga de 60 s no llega a ver. No se puede clasificar con fiabilidad (un admin ocupado da
    los mismos recuentos, medido), así que en vez de decidir mal se muestra al analista. Devuelve el
    texto del aviso o None. NO toca clase/prioridad/acción, así que no afecta a las métricas."""
    if clase != "fp_actividad_legitima":            # el desenlace 'origen de confianza, sin acción'
        return None
    umbral_largo = contexto.get("umbral_largo")
    larga = contexto.get("rafaga_larga") or 0
    if not umbral_largo or larga < umbral_largo:     # fail-safe: sin umbral o sin volumen, no actúa
        return None
    umbral, rafaga = contexto.get("umbral_rafaga"), contexto.get("rafaga") or 0
    if umbral and rafaga >= umbral:                  # la ráfaga de 60 s ya disparó -> no hay punto ciego
        return None
    return (f"vigilar: {larga} alertas del mismo origen de confianza en la ventana larga; "
            "volumen inusual que la ráfaga de 60 s no detecta (posible acceso lento, revisar)")

def _priorizar(clase, criticidad):
    base = _PRIORIDAD_BASE.get(clase, 1)
    if criticidad in ("alta", "critica"):
        base = min(4, base + 1)
    return base

def clasificar(alerta, contexto, registro=None):
    reg = registro if registro is not None else familias.registro()
    entrada = reg.get(alerta.get("familia"))
    postura = contexto.get("postura")
    umbral = contexto.get("umbral_rafaga")
    en_rafaga = bool(umbral) and (contexto.get("rafaga") or 0) >= umbral
    ruta = None
    if entrada is None:                                 # fuera del registro -> honesto
        clase, confianza = "no_soportada", 1.0
    elif entrada.get("nivel") == "triar_y_enrutar":     # se tria y encamina, no se contiene
        clase, confianza, ruta = "amenaza_enrutada", 1.0, entrada.get("ruta")
    elif entrada.get("clase") and entrada.get("amenaza_en") == "destino":
        # La amenaza es el DESTINO, no el origen (exfiltracion/C2): el origen es el host interno que
        # baliza. Un origen "legitimo" (host de confianza) NO la convierte en FP -> un host de confianza
        # COMPROMETIDO que baliza a un C2 es justo este caso. Va ANTES del cortocircuito origen_legitimo,
        # que es correcto solo para amenazas de ORIGEN (FIM/abuso de cuenta: el admin declarado = FP).
        clase, confianza = entrada["clase"], 1.0
    elif contexto.get("origen_legitimo") and en_rafaga:
        clase, confianza = "vp_intento_acceso", 0.6
    elif contexto.get("origen_legitimo"):
        clase, confianza = "fp_actividad_legitima", 1.0
    elif entrada.get("clase"):
        # La familia declara su propia clase de respuesta (registro extensible): el evento mismo es la
        # amenaza (sudo, cuenta nueva), no depende de que haya un 'servicio expuesto'. Las 4 familias
        # históricas no declaran 'clase', así que esta rama no las toca (métricas canónicas intactas).
        clase, confianza = entrada["clase"], 1.0
    elif postura is None:
        clase, confianza = "vp_intento_acceso", 0.5
    elif postura.get("expuesto"):
        clase, confianza = "vp_intento_acceso", 1.0
    else:
        clase, confianza = "fp_exposicion_inexistente", 1.0
    # El reconocimiento VP comparte desenlace con vp_intento_acceso, pero se le da clase propia para
    # que el justificador lo explique como precursor (sondeo/mapeo) y no como una explotación en curso
    # (recomendación #2). Se renombra SOLO el desenlace VP: los FP del recon no se tocan, y como
    # vp_reconocimiento sigue siendo vp_ con la misma prioridad base, las cifras canónicas no cambian.
    if clase == "vp_intento_acceso" and alerta.get("familia") == "reconocimiento":
        clase = "vp_reconocimiento"
    prioridad = _priorizar(clase, contexto.get("criticidad"))
    # Medida lógica 1: si el host ORIGEN figura como posiblemente comprometido / en investigación,
    # cualquier alerta de amenaza emitida por él hacia otro equipo sube +1 de prioridad (hasta P4).
    origen_comp = contexto.get("origen_comprometido")
    # La de antes se guarda para que el aviso diga si subió de verdad (en el máximo no sube).
    sin_compromiso = None
    if (isinstance(origen_comp, dict) and origen_comp.get("estado") in _ESTADOS_COMPROMISO_ACTIVO
            and clase not in CLASES_SIN_AMENAZA):
        sin_compromiso = prioridad
        prioridad = min(4, prioridad + 1)
    salida = {"clase": clase, "prioridad": prioridad, "confianza": confianza}
    if sin_compromiso is not None:
        salida["prioridad_sin_compromiso"] = sin_compromiso
    if ruta is not None:
        salida["ruta"] = ruta
    return salida

def justificar(alerta, contexto, clase):
    postura = contexto.get("postura")
    # activo/servicio derivan de campos controlables por el atacante (hostname/program_name): se
    # sanean antes de meterlos en texto (saltos de línea y longitud) para que no rompan la estructura
    # del prompt del LLM ni inyecten instrucciones. La decisión NO depende de este texto (RF-05).
    act, svc = _sanear(alerta.get("activo")), _sanear(alerta.get("servicio"))
    if postura is None:
        veredicto = "no hay escaneo de postura del activo (contexto incompleto)"
    elif postura.get("expuesto"):
        veredicto = f"el escaneo de postura confirma que {svc} está expuesto en {act}"
        otros = resumen_otros_expuestos(postura, alerta.get("servicio"))
        if otros:
            veredicto += f" (el activo también expone: {otros})"
    else:
        veredicto = f"el escaneo de postura no confirma exposición de {svc} en {act}"
    mitre = ", ".join(alerta.get("mitre", []) or ["s/téc."])
    umbral = contexto.get("umbral_rafaga")
    if umbral and (contexto.get("rafaga") or 0) >= umbral:
        veredicto += f"; ráfaga de {contexto['rafaga']} alertas del mismo origen en un minuto"
    if contexto.get("origen_legitimo_suspendido"):
        veredicto += "; confianza de origen legítimo suspendida porque el host origen figura comprometido"
    elif isinstance(contexto.get("origen_comprometido"), dict):
        oc = contexto["origen_comprometido"]
        veredicto += f"; el host origen ({_sanear(oc.get('activo'))}) figura en estado {oc.get('estado')}"
    if isinstance(contexto.get("activo_comprometido"), dict):
        ac = contexto["activo_comprometido"]
        veredicto += f"; el activo ya figura en estado {ac.get('estado')} (valorar AISLAR_NODO)"
    lat = contexto.get("lateral")
    if isinstance(lat, dict):
        veredicto += f"; el origen es el equipo interno {_sanear(lat.get('origen'))}"
        if lat.get("aislable"):
            veredicto += ", por lo que se propone aislarlo de la red (la decisión espera aprobación humana)"
    return (f"Alerta {alerta.get('regla_id')} (técnica {mitre}) desde {alerta.get('origen_ip')} "
            f"contra {act} ({svc}). {veredicto}. "
            f"Clasificada como {clase}. [justificación de plantilla]")
