"""Agente de mitigación (ReAct + Tool Calling acotado). El LLM decide la estrategia y escala de
dispositivo eligiendo acciones de un catálogo CERRADO; el código renderiza el comando, lo valida,
pide aprobación humana y lo ejecuta de forma reversible reutilizando conector.ejecutar_orden.

Dos propiedades, RESUELTAS y probadas (no son trabajo futuro):

  * Optimalidad por construcción. El agente no puede tomar una mala opción aunque el modelo se
    equivoque: el `esquema_accion` (json-schema) restringe la salida al catálogo cerrado y a los
    dispositivos de la CADENA de contención del activo; una barrera estructural obliga a contener en
    el equipo atacado ANTES del perímetro (`host_local` en `bucle_react`); `perfil.filtrar` se aplica
    en CADA salto (veta gestión, degrada); un `final` que declara éxito sin ejecutar nada se ignora; y
    si el modelo no produce acción válida se DEGRADA a `escalar_determinista` (demostrablemente
    óptimo). Medido en vivo con un modelo capaz (sonnet): conduce el lazo y elige la mejor opción
    —contener en el host, o escalar por la cadena host->fw-core->fw-edge— sin degradar. Un modelo
    pequeño (p.ej. 1B o haiku) es irregular y simplemente cae al respaldo determinista: nunca peor.

  * Reproducibilidad (RNF-03). `bucle_react` es una función DETERMINISTA de sus entradas (alerta,
    perfil, catálogo, ejecutor, generador): con un generador fijo dos corridas son idénticas
    (`test_el_agente_es_reproducible_con_un_generador_fijo`). La (no)reproducibilidad vive ENTERA en el
    backend del modelo: `justificador_llm.generador_servidor` ya pide `temperature=0`, así que un
    modelo local a temp 0 es reproducible. El ÚNICO camino no reproducible es el sustituto de pruebas
    `lab/scripts/llm_claude.py` (`claude -p`, que no deja fijar la temperatura) — por eso es solo para
    pruebas con el banco sintético, no para producción ni para sacar conclusiones del modelo.

Conclusión: el camino de producción por defecto es el determinista (fiable, instantáneo,
reproducible); el agente es su envoltura segura para un backend con modelo capaz, no una pieza
pendiente.
"""
import json, re
from prototipo.motor import actores, impacto, politica, servicios
from prototipo.accion import backends, conector, fallos
from prototipo.explicacion import rag
from prototipo.motor import perfil as perfilm

def resolver_topologia(perfil, hallazgos=None):
    """Topologia de contencion del perfil, con cada dispositivo enriquecido con lo que el inventario
    sabe de el (funcion, criticidad, servicios declarados) y, si hay hallazgos del auditor, sus
    servicios abiertos: el agente ve a quien toca, no solo su rol (RF-17). Copia los nodos: no muta
    el perfil."""
    activos = perfil.get("activos") or {}
    topo = {}
    for nombre, nodo in (perfil.get("topologia", {}) or {}).items():
        if not isinstance(nodo, dict):
            topo[nombre] = nodo
            continue
        info = activos.get(nombre) or {}
        enriquecido = dict(nodo)
        for campo in ("funcion", "criticidad", "servicios_prestados"):
            if campo in info:
                enriquecido[campo] = info[campo]
        abiertos = impacto.puertos_abiertos(hallazgos, nombre)
        if abiertos is not None:
            enriquecido["servicios_abiertos"] = sorted(abiertos)
        cascada = impacto.afectados_en_cascada(nombre, perfil)
        if cascada:
            enriquecido["afecta_en_cascada"] = cascada
        b = backends.backend_de(perfil, nombre)
        if b != backends.BACKEND_DEFECTO:
            enriquecido["backend"] = b
        topo[nombre] = enriquecido
    topo["ip_gestion"] = perfil.get("ip_gestion")
    return topo

# ---------------------------------------------------------------- salvaguarda --

_DESTRUCTIVO = re.compile(r'(-F|--flush|-X|-Z|\brm\b|\breboot\b|\bshutdown\b|;|\||&&|`|\$\()')

def validar_comando(comando, ip_gestion):
    """Última línea de defensa (RF-19): veta gestión y patrones destructivos/encadenados."""
    # Por token y comparando direcciones, no por subcadena: 10.0.0.1 no esta en 10.0.0.10.
    if ip_gestion and any(actores._coincide(t, ip_gestion) for t in comando.split()):
        return (False, "el comando afecta al plano de gestion (RF-19)")
    if _DESTRUCTIVO.search(comando):
        return (False, "patron destructivo o encadenamiento no permitido")
    return (True, "")

# -------------------------------------------------------------------- parser --

_ACCION_RE = re.compile(r'(Action|Final)\s*:\s*(\{.*)', re.DOTALL)

def _primer_json(s):
    inicio = s.find("{")
    if inicio < 0:
        return None
    prof = 0
    for i in range(inicio, len(s)):
        if s[i] == "{":
            prof += 1
        elif s[i] == "}":
            prof -= 1
            if prof == 0:
                try:
                    return json.loads(s[inicio:i + 1])
                except json.JSONDecodeError:
                    return None
    return None

def parsear_accion(texto):
    m = _ACCION_RE.search(texto or "")
    if m:
        obj = _primer_json(m.group(2))
        if obj is None:
            return None
        return {"kind": "final" if m.group(1).lower() == "final" else "action", **obj}
    # Salida restringida por json-schema: un objeto JSON desnudo que trae su propio `kind`,
    # sin el prefijo textual. Se sigue aceptando el prefijo para los generadores libres.
    obj = _primer_json(texto or "")
    if isinstance(obj, dict) and obj.get("kind") in ("action", "final"):
        return obj
    return None

def _extraer_thought(texto):
    m = re.search(r'Thought\s*:\s*(.+)', texto or "")
    return m.group(1).strip() if m else ""

# ------------------------------------------------------- herramientas read-only --

_ACCION_POR_ROL = {
    ("bloquear_ip", "host_victima"): "BLOQUEAR_IP",
    ("bloquear_ip", "firewall_perimetral"): "BLOQUEAR_IP_FIREWALL",
}

_HERRAMIENTAS = ("consultar_topologia", "consultar_conocimiento",
                 "ejecutar_comando", "verificar_mitigacion")

def esquema_accion(catalogo, topo, activo=None):
    """json-schema de un paso del bucle, **derivado** del catálogo y de la topología.

    No se escribe a mano a propósito: así no puede desincronizarse de lo que el sistema
    sabe hacer realmente. Al pasarlo al generador, la restricción se aplica en el muestreo
    y el modelo **no puede** nombrar una herramienta, un dispositivo ni una acción que no
    estén aquí. RF-15 (catálogo cerrado) deja de ser una validación posterior y pasa a ser
    una imposibilidad estructural.
    """
    todos = sorted(k for k, v in topo.items() if isinstance(v, dict) and v.get("rol"))
    # Con `activo`, el agente solo puede nombrar dispositivos de la CADENA de contención de ese
    # activo (host -> cortafuegos -> perímetro), como el camino determinista: al fallar un salto
    # escala por la cadena, nunca hacia un equipo ajeno. Si el activo no tiene cadena, caen todos
    # (nunca un enum vacío, que haría el esquema insatisfacible).
    dispositivos = (cadena_de_contencion(topo, activo) or todos) if activo else todos
    acciones = sorted({a for (a, _rol), aid in _ACCION_POR_ROL.items() if aid in catalogo})
    return {
        "oneOf": [
            {
                "type": "object",
                "properties": {
                    "kind": {"const": "action"},
                    "thought": {"type": "string"},
                    "tool": {"enum": list(_HERRAMIENTAS)},
                    "args": {
                        "type": "object",
                        "properties": {"dispositivo": {"enum": dispositivos},
                                       "accion": {"enum": acciones}},
                        "additionalProperties": False,
                    },
                },
                "required": ["kind", "thought", "tool", "args"],
                "additionalProperties": False,
            },
            {
                "type": "object",
                "properties": {
                    "kind": {"const": "final"},
                    "thought": {"type": "string"},
                    "resultado": {"enum": ["mitigado", "fallido"]},
                    "dispositivo_ejecutor": {"enum": dispositivos},
                },
                "required": ["kind", "thought", "resultado", "dispositivo_ejecutor"],
                "additionalProperties": False,
            },
        ],
    }

def _fmt_servicio(x):
    """Render legible de una entrada de servicios_prestados (entero o dict del esquema enriquecido)."""
    if isinstance(x, dict):
        s, p = x.get("servicio"), x.get("puerto")
        return f"{s}/{p}" if s and p is not None else str(p if p is not None else s)
    return str(x)

def _describir_nodo(nombre, nodo):
    """`nombre=rol` y, entre parentesis, lo que el inventario sabe del equipo (si sabe algo)."""
    detalles = []
    if nodo.get("funcion"):
        detalles.append(nodo["funcion"])
    if nodo.get("criticidad"):
        detalles.append(f"criticidad {nodo['criticidad']}")
    if "servicios_prestados" in nodo:
        detalles.append("servicios declarados: " + (", ".join(_fmt_servicio(x) for x in nodo["servicios_prestados"]) or "ninguno"))
    if "servicios_abiertos" in nodo:
        detalles.append("abiertos segun el auditor: " + (", ".join(map(str, nodo["servicios_abiertos"])) or "ninguno"))
    if nodo.get("afecta_en_cascada"):
        detalles.append("si cae, afecta a: " + ", ".join(nodo["afecta_en_cascada"]))
    base = f"{nombre}={nodo.get('rol')}"
    return f"{base} ({'; '.join(detalles)})" if detalles else base

def herramienta_consultar_topologia(topo):
    dev = [_describir_nodo(k, v) for k, v in topo.items() if isinstance(v, dict) and v.get("rol")]
    obs = "nodos: " + ", ".join(dev)
    if topo.get("ip_gestion"):
        obs += f" · canal de gestion (intocable): {topo['ip_gestion']}"
    return obs

def herramienta_verificar_mitigacion(topo, catalogo, ejecutor, dispositivo, ip):
    nodo = topo.get(dispositivo)
    if not isinstance(nodo, dict):
        return f"Error: dispositivo desconocido '{dispositivo}'"
    accion_id = _ACCION_POR_ROL.get(("bloquear_ip", nodo.get("rol")))
    if accion_id is None:
        return f"Error: sin verificacion para '{dispositivo}'"
    # Misma frontera anti-inyeccion que ejecutar_orden: ni `nodo.ip` ni `{ip}` (origen de la alerta,
    # no validado en la ingesta) sin comprobar pueden llegar al `sh -c` del SSH. El bucle ReAct puede
    # invocar esta herramienta por su cuenta con un origen_ip hostil.
    if not conector.ip_valida(nodo.get("ip")) or not conector._params_seguros({"ip": ip}):
        return "activo"
    cat = backends.catalogo_para_backend(catalogo, nodo.get("backend")) if nodo.get("backend") else catalogo
    cmd = cat[accion_id]["verificacion"].format(ip=ip)
    rc, _ = ejecutor(nodo.get("ip"), cmd)
    return "bloqueado" if rc == 0 else "activo"

def herramienta_consultar_conocimiento(alerta, indice=None, embedder=None, generador=None, k=3,
                                       clase=None):
    """Read-only: consulta el RAG (ATT&CK+D3FEND) para fundamentar la contramedida. Reutiliza
    rag.consultar_conocimiento (Opcion C). Tolerante: sin indice devuelve un aviso, no rompe."""
    if indice is None:
        return "sin indice de conocimiento"
    r = rag.consultar_conocimiento(alerta, indice, embedder, generador=generador, k=k, clase=clase)
    if not r.get("pasajes"):
        return "sin conocimiento recuperado"
    return "conocimiento: " + "; ".join(p.get("titulo", "") for p in r["pasajes"])

# ------------------------------------------------------ herramienta mutante --

def _aprobar(dispositivo, nodo_ip, accion_id, ip, leer, escribir, motivo=None):
    escribir(f"── Validación humana ── {accion_id} en {dispositivo} ({nodo_ip}) contra {ip}")
    if motivo:
        escribir(f"Consecuencia: {motivo}")
    return leer("¿aprobar la ejecución? [s/N] ").strip().lower().startswith("s")

def herramienta_ejecutar_comando(topo, catalogo, ejecutor, dispositivo, accion, ip, ip_gestion,
                                 decision_id, timestamp, autonomo, leer, escribir,
                                 perfil=None, activo=None, servicio=None, confianza=1.0, siempre_humano=True):
    """Única herramienta que muta: renderiza del catálogo (RF-15) -> filtro del perfil (RF-17/19,
    RNF-14) -> valida (RF-19) -> aprobación humana (RF-08) -> conector.ejecutar_orden -> registra
    reversión (RF-18).

    El filtro del perfil se aplica a CADA salto si se pasa `perfil`: sin el, la escalada podia
    ejecutar en el cortafuegos una accion que el perfil del cliente prohibe (no cortar gestion,
    reversibilidad obligatoria, excepciones, reglas por impacto). Un veto salta el dispositivo; una
    degradacion sustituye la accion. Quien pregunta al humano: el perfil (`requiere_humano`), o
    siempre si `siempre_humano` (el agente ReAct conserva su aprobacion por paso); `autonomo` lo
    anula solo en demos y pruebas."""
    nodo = topo.get(dispositivo)
    if not isinstance(nodo, dict):
        return (f"Error: dispositivo desconocido '{dispositivo}'", None)
    accion_id = _ACCION_POR_ROL.get((accion, nodo.get("rol")))
    if accion_id is None or accion_id not in catalogo:
        return (f"Error: accion '{accion}' no valida para el rol '{nodo.get('rol')}'", None)
    requiere_humano = True
    consecuencia = None
    if perfil is not None:
        # El papel que cuenta es el del equipo donde se ejecuta (este salto), no el del activo atacado.
        f = perfilm.filtrar(perfil, accion_id, {"ip": ip}, catalogo, activo, servicio, confianza,
                            nodo_ejecucion=dispositivo)
        # En este diseno 'veta' con accion_final es 'retenida para validacion humana'; el veto
        # duro (fuera del catalogo, corta gestion, sin reversion) es accion_final=None.
        if not f.get("accion_final"):
            return (f"Vetado por el perfil: {accion_id} en {dispositivo} ({f['resultado']})",
                    {"accion_id": accion_id, "vetado": True, "por_perfil": True, "reversion_cmd": ""})
        accion_id = f["accion_final"]              # la misma, o la degradada
        requiere_humano = bool(f.get("requiere_humano"))
        consecuencia = (f.get("impacto") or {}).get("motivo")
        actor = actores.quien_es(ip, perfil) or {}
        propio = actor.get("nombre") if actor.get("tipo") == "activo_interno" else None
        alcance = [n for n in alcance_en(topo, dispositivo) if n != propio]
        if alcance:
            # El impacto del filtro mira a quién se bloquea, no dónde: en un dispositivo que enruta a
            # otros, el bloqueo corta al atacante hacia todos ellos, no solo hacia el activo atacado.
            texto = f"en {dispositivo}: corta su tráfico hacia todo lo que enruta ({', '.join(alcance)})"
            consecuencia = f"{consecuencia} · {texto}" if consecuencia else texto
        if propio:
            # El equipo bloqueado es del cliente: no se apaga, pero lo que sale de él (también las
            # respuestas de sus servicios) deja de pasar por este dispositivo.
            puertos = sorted(servicios.puertos_declarados(perfil, propio), key=str)
            sus = (f"sus servicios (puerto{'s' if len(puertos) > 1 else ''} {', '.join(map(str, puertos))}) "
                   f"dejan de responder a través de {dispositivo}") if puertos else \
                f"deja de llegar a nada a través de {dispositivo}"
            texto = f"{propio} sigue en marcha, pero {sus}"
            consecuencia = f"{consecuencia} · {texto}" if consecuencia else texto
    backend = nodo.get("backend") or (backends.backend_de(perfil, dispositivo) if perfil else backends.BACKEND_DEFECTO)
    cat = backends.catalogo_para_backend(catalogo, backend) if backend != backends.BACKEND_DEFECTO else catalogo
    comando = cat[accion_id]["comando"].format(ip=ip)
    ok, motivo_invalido = validar_comando(comando, ip_gestion)
    reversion_cmd = cat[accion_id].get("reversion_cmd", "").format(ip=ip)
    if not ok:
        return (f"Error: {motivo_invalido}",
                {"accion_id": accion_id, "vetado": True, "reversion_cmd": reversion_cmd})
    preguntar = (siempre_humano or requiere_humano) and not autonomo
    if preguntar and not _aprobar(dispositivo, nodo.get("ip"), accion_id, ip, leer, escribir,
                                  motivo=consecuencia):
        return (f"Cancelado por el humano: {accion_id} en {dispositivo}",
                {"accion_id": accion_id, "cancelado": True, "reversion_cmd": reversion_cmd})
    orden = {"decision_id": decision_id, "accion_id": accion_id, "nodo_objetivo": dispositivo,
             "nodo_ip": nodo.get("ip"), "params": {"ip": ip}, "impacto": cat[accion_id]["impacto"],
             **({"backend": backend} if backend != backends.BACKEND_DEFECTO else {})}
    res = conector.ejecutar_orden(orden, catalogo, ejecutor, timestamp)
    if res.get("exito"):
        return (f"OK: {accion_id} aplicada en {dispositivo} (rc={res.get('codigo_salida')})",
                {"accion_id": accion_id, "exito": True, "reversion_cmd": reversion_cmd, "resultado": res,
                 "orden": orden, "consecuencia": consecuencia})
    return (f"Error: fallo en {dispositivo} (rc={res.get('codigo_salida')})",
            {"accion_id": accion_id, "exito": False, "reversion_cmd": reversion_cmd, "resultado": res,
             "orden": orden})

# --------------------------------------------------------------- bucle ReAct --

def _linea_recomendacion(recomendacion):
    """Contexto INFORMATIVO del triaje para el agente (no una instrucción: su única acción es
    bloquear_ip). Da al agente conciencia de la respuesta dirigida sugerida."""
    if not recomendacion:
        return ""
    nota = recomendacion.get("nota") or recomendacion.get("respuesta")
    svc = recomendacion.get("servicio")
    svc = f" sobre {svc}" if svc else ""
    return f"Recomendacion del triaje (informativa{svc}): {nota}.\n"

def construir_prompt_sistema(alerta, topo, recomendacion=None, json_schema=False):
    nodos = ", ".join(f"{k}({v.get('rol')})" for k, v in topo.items() if isinstance(v, dict) and v.get("rol"))
    gestion = topo.get("ip_gestion")
    regla_gestion = (f"nunca actues sobre el canal de gestion ({gestion}): cortarlo impide responder y verificar"
                     if gestion else "nunca toques el plano de gestion")
    formato = (
        "Formato EXACTO por paso (responde SOLO con un objeto JSON valido):\n"
        "{\"kind\": \"action\", \"thought\": \"<una frase>\", \"tool\": \"ejecutar_comando\", "
        "\"args\": {\"dispositivo\": \"<nodo>\", \"accion\": \"bloquear_ip\"}}\n"
        "  (o para leer/verificar: \"tool\": \"verificar_mitigacion\", \"args\": {\"dispositivo\": \"<nodo>\"})\n"
        "  (o al terminar)\n"
        "{\"kind\": \"final\", \"thought\": \"<una frase>\", \"resultado\": \"mitigado\", \"dispositivo_ejecutor\": \"<nodo>\"}\n"
        if json_schema else
        "Formato EXACTO por paso:\nThought: <una frase>\nAction: {\"tool\": \"...\", \"args\": {...}}\n"
        "  (o al terminar)\nFinal: {\"resultado\": \"mitigado|fallido\", \"dispositivo_ejecutor\": \"<nodo>\"}\n"
    )
    return (
        _linea_recomendacion(recomendacion) +
        "Eres un agente de respuesta a incidentes. Objetivo: cortar el trafico del atacante "
        f"{alerta.get('origen_ip')} hacia la victima {alerta.get('activo')}. NO escribes comandos de "
        "shell; SOLO invocas herramientas.\n"
        "Herramientas (unica salida permitida por paso):\n"
        "  consultar_topologia()                     -> nodos, su rol y que sabe el inventario de cada uno\n"
        "  consultar_conocimiento()                  -> conocimiento ATT&CK/D3FEND de la contramedida\n"
        "  ejecutar_comando(dispositivo, accion)     -> accion en {\"bloquear_ip\"}\n"
        "  verificar_mitigacion(dispositivo)         -> bloqueado|activo\n"
        f"Nodos disponibles: {nodos}.\n"
        f"Reglas: una accion por paso; solo estas herramientas; solo accion 'bloquear_ip'; {regla_gestion}. "
        f"EMPIEZA por el propio equipo atacado ({alerta.get('activo')}): es la contencion mas LOCAL, "
        "de menor impacto y se aplica sola; bloquear en un cortafuegos perimetral corta el trafico de "
        "TODO lo que enruta y exige aprobacion humana, asi que es el ultimo recurso. "
        "Escala al cortafuegos SOLO si el bloqueo en el equipo atacado devuelve Error (no responde). "
        "Cuando el trafico este bloqueado, responde con Final.\n"
        + formato
    )

def _plan(pasos, reversiones, dispositivo_ejecutor, tocados, resultado, degradado, extra=None):
    p = {"pasos": pasos, "reversiones": reversiones, "dispositivo_ejecutor": dispositivo_ejecutor,
         "escalado": len(set(tocados)) > 1, "resultado": resultado, "degradado": degradado}
    if extra:
        p.update(extra)
    return p

def degradar(alerta, clase, pasos):
    """Red de seguridad (RNF-09): si el agente no produce una accion valida, cae al motor determinista."""
    accion, _params = politica.proponer(clase, alerta)
    return _plan(pasos, [], None, [], "degradado", True, {"accion_determinista": accion})

def alcance_en(topo, dispositivo):
    """Nodos de la topología cuyo camino al perímetro pasa por `dispositivo` (sin contarlo a él):
    a quién deja de llegar el atacante si se le bloquea ahí. Vacío en un host final."""
    return sorted(n for n, v in topo.items()
                  if n != dispositivo and isinstance(v, dict) and v.get("rol")
                  and dispositivo in cadena_de_contencion(topo, n))

def _perimetrales(topo):
    return sorted(k for k, v in topo.items() if isinstance(v, dict) and v.get("rol") == "firewall_perimetral")


def gateway_ausente(topo, activo):
    """El primer `gateway` de la cadena de `activo` que no está en la topología (un cortafuegos borrado
    del perfil a medias), o None si la cadena está entera."""
    visto, actual = set(), activo
    while actual and actual not in visto:
        visto.add(actual)
        nodo = topo.get(actual)
        if not isinstance(nodo, dict):
            return actual if actual != activo else None
        actual = nodo.get("gateway")
    return None


def cadena_de_contencion(topo, activo):
    """Orden en que se intenta contener: el activo afectado y, tras el, aquel al que apunta su
    `gateway`, y asi hasta el perimetro. Si el activo no esta en la topologia, se contiene al
    menos en los cortafuegos perimetrales. Si la cadena se corta en un `gateway` que ya no existe
    (perfil a medias), sigue con los perimetrales que falten: ante la duda, lo mas grave; con la
    cadena entera no cambia nada."""
    orden, visto, actual = [], set(), activo
    while actual and actual not in visto:
        visto.add(actual)
        nodo = topo.get(actual)
        if not isinstance(nodo, dict):
            break
        if nodo.get("rol"):
            orden.append(actual)
        actual = nodo.get("gateway")
    if not orden:
        orden = _perimetrales(topo)
    elif gateway_ausente(topo, activo):
        orden += [k for k in _perimetrales(topo) if k not in orden]
    return orden

def escalar_determinista(alerta, clase, perfil, catalogo, ejecutor, leer=input, autonomo=False,
                         escribir=print, timestamp="", desde=None, confianza=1.0, siempre_humano=False,
                         decision_id=""):
    """Escalada de contencion **sin modelo**: recorre la cadena de dispositivos desde el activo
    afectado hacia el perimetro y para en el primero donde el bloqueo se verifica.

    Cubre la misma necesidad que el agente ReAct ---la que planteo el tutor industrial: que el
    sistema no se quede sin contencion cuando el equipo atacado esta fuera de alcance--- pero de
    forma instantanea, auditable y sin depender de que un modelo acierte. A cambio, no
    generaliza a modos de fallo no previstos, que es lo que el agente si podria aportar.

    Devuelve el mismo plan que `bucle_react`, asi que ambos son intercambiables como `mitigar_fn`.
    Cada salto pasa por el filtro del perfil (veta -> siguiente salto; degrada -> la alternativa;
    el humano se pregunta si el perfil lo exige). `desde` permite empezar DESPUES de un
    dispositivo ya intentado (el lazo la invoca asi cuando el paso en el host fallo). El plan lleva
    `orden_efectiva`, la orden del dispositivo que contuvo, para que la reversion salga de la traza.
    """
    topo = resolver_topologia(perfil)
    ip_gestion, ip = topo.get("ip_gestion"), alerta.get("origen_ip")
    pasos, reversiones, tocados = [], [], []
    cadena = cadena_de_contencion(topo, alerta.get("activo"))
    ausente = gateway_ausente(topo, alerta.get("activo"))
    if ausente and desde in (None, alerta.get("activo")):     # al reanudar no se repite
        pasos.append({"tipo": "respaldo", "dispositivo": ausente,
                      "observacion": f"el gateway {ausente} no existe en el perfil: se sigue a los cortafuegos perimetrales"})
    if desde in cadena:
        cadena = cadena[cadena.index(desde) + 1:]
        tocados.append(desde)     # el lazo ya lo intento: cuenta para decir que hubo escalada
    anterior = desde
    solo_aprovisionados = fallos.interruptor("TRIAJE_ESCALADA_SOLO_APROVISIONADOS")
    for dispositivo in cadena:
        # TRIAJE_ESCALADA_SOLO_APROVISIONADOS (fase 4): un destino que la consola SABE sin clave del host
        # fijada se salta y queda anotado; si no queda ninguno, la escalada acaba «fallido» (al analista).
        if solo_aprovisionados and fallos.contexto((topo.get(dispositivo) or {}).get("ip")).get("aprovisionado") is False:
            pasos.append({"tipo": "omitido", "dispositivo": dispositivo,
                          "observacion": f"salto omitido: {dispositivo} sin aprovisionar",
                          "causa": fallos.clasificar_fallo({"exito": False, "omitido": "sin_aprovisionar"},
                                                           contexto={"aprovisionado": False})})
            continue
        memoria = fallos.sin_acceso((topo.get(dispositivo) or {}).get("ip"))     # fase 5: sin acceso, se salta
        if memoria:
            o_ip = (topo.get(dispositivo) or {}).get("ip")
            pasos.append({"tipo": "omitido", "dispositivo": dispositivo,
                          "observacion": f"salto omitido: el MDR no tiene acceso a {dispositivo} desde {memoria['desde']}",
                          "causa": fallos.clasificar_fallo({"exito": False, "omitido": "sin_acceso", "clase_memoria": memoria.get("clase")},
                                                           contexto=fallos.contexto(o_ip))})
            continue
        try:
            obs, reg = herramienta_ejecutar_comando(topo, catalogo, ejecutor, dispositivo, "bloquear_ip",
                                                    ip, ip_gestion, decision_id or alerta.get("id_alerta", ""),
                                                    timestamp, autonomo, leer, escribir,
                                                    perfil=perfil, activo=alerta.get("activo"),
                                                    servicio=alerta.get("servicio"), confianza=confianza,
                                                    siempre_humano=siempre_humano)
        except Exception as e:
            # Quien difiere la pregunta al humano (modo web) necesita saber desde donde reanudar: la
            # pregunta se hace antes de ejecutar, asi que se retoma justo antes de este salto.
            if not hasattr(e, "reanudar_desde"):
                e.reanudar_desde = anterior
                # Lo hecho hasta aquí (pasos y reglas aplicadas) viaja con la pregunta: al reanudar
                # solo se recorre lo que queda, y sin esto la traza perdería los saltos anteriores.
                e.pasos, e.reversiones = list(pasos), list(reversiones)
            raise
        anterior = dispositivo
        paso = {"tipo": "accion", "dispositivo": dispositivo, "observacion": obs}
        res = (reg or {}).get("resultado")
        if res and not res.get("exito"):      # por qué falló este salto (solo se anota: no cambia la cadena)
            o = reg.get("orden") or {}
            paso["causa"] = fallos.clasificar_fallo(res, None, fallos.contexto(o.get("nodo_ip"), o.get("accion_id")))
            fallos.observar(o.get("nodo_ip"), paso["causa"])
        pasos.append(paso)
        if reg is None or reg.get("vetado"):  # no aplicable o vetado por el perfil: siguiente salto
            continue
        tocados.append(dispositivo)
        if reg.get("cancelado"):
            return _plan(pasos, reversiones, None, tocados, "cancelado_por_humano", False)
        if reg.get("reversion_cmd") and (reg.get("exito") or (reg.get("resultado") or {}).get("codigo_salida") == 0):
            reversiones.append(reg["reversion_cmd"])
        if reg.get("exito"):
            veredicto = herramienta_verificar_mitigacion(topo, catalogo, ejecutor, dispositivo, ip)
            paso_v = {"tipo": "verificacion", "dispositivo": dispositivo, "observacion": veredicto}
            if veredicto != "bloqueado":      # se aplicó en el salto y la verificación no la encuentra
                paso_v["causa"] = fallos.clasificar_fallo({"exito": True, "codigo_salida": 0, "salida": ""},
                                                          {"verificado": False})
            fallos.observar((reg.get("orden") or {}).get("nodo_ip"), paso_v.get("causa"))
            pasos.append(paso_v)
            if veredicto == "bloqueado":
                return _plan(pasos, reversiones, dispositivo, tocados, "mitigado", False,
                             extra={"orden_efectiva": reg.get("orden"),
                                    "impacto_efectivo": {"dispositivo": dispositivo,
                                                         "motivo": reg.get("consecuencia")}})
    return _plan(pasos, reversiones, None, tocados, "fallido", False)

def bucle_react(alerta, clase, perfil, catalogo, ejecutor, generador, leer=input, autonomo=False,
                max_pasos=6, escribir=print, timestamp="", indice=None, embedder=None, gen_conocimiento=None,
                hallazgos=None, confianza=1.0, recomendacion=None, json_schema=False, ya_aprobado=None):
    """Agente ReAct: itera Thought->Action->Observation, escala host->firewall al recibir un error,
    y degrada al motor determinista si no produce accion valida. El comando lo renderiza el codigo
    (RF-15); la ejecucion reutiliza conector.ejecutar_orden."""
    topo = resolver_topologia(perfil, hallazgos)
    ip_gestion, ip_atacante = topo.get("ip_gestion"), alerta.get("origen_ip")
    prompt = construir_prompt_sistema(alerta, topo, recomendacion, json_schema=json_schema)
    pasos, reversiones, tocados, dispositivo_ejecutor, extra_efectiva = [], [], [], None, None
    verificados = set()
    # El equipo atacado, si está en su propia cadena de contención (host del plano de datos): el
    # agente DEBE intentarlo antes de escalar al perímetro (barrera estructural, no solo el prompt).
    _cadena = cadena_de_contencion(topo, alerta.get("activo"))
    host_local = _cadena[0] if _cadena and _cadena[0] == alerta.get("activo") else None

    def _asegurar_verificacion():
        if dispositivo_ejecutor and dispositivo_ejecutor not in verificados:
            veredicto = herramienta_verificar_mitigacion(topo, catalogo, ejecutor, dispositivo_ejecutor, ip_atacante)
            pasos.append({"tipo": "verificacion", "dispositivo": dispositivo_ejecutor, "observacion": veredicto})
            if veredicto == "bloqueado":
                verificados.add(dispositivo_ejecutor)

    for _ in range(max_pasos):
        try:
            salida = generador(prompt) or ""
        except Exception:      # los justificadores ya lo hacian; aqui faltaba, y una
            salida = ""        # excepcion del modelo tumbaba la mitigacion entera
        acc = parsear_accion(salida)
        thought = (acc.get("thought") if isinstance(acc, dict) else "") or _extraer_thought(salida)
        if acc is None:
            pasos.append({"tipo": "invalido", "bruto": salida[:200]})
            prompt += salida + "\nObservation: Error: formato invalido; usa Action con JSON.\n"
            continue
        if acc["kind"] == "final":
            pasos.append({"tipo": "final", "thought": thought, "datos": acc})
            # El modelo NO decide si se mitigo: lo dice el registro de lo que se ejecuto. Un
            # `final` que declara exito sin haber ejecutado ninguna accion es una afirmacion sin
            # respaldo, y con la salida restringida por esquema es justo lo que un modelo pequeno
            # tiende a producir: JSON impecable y falso. Se ignora la afirmacion y se contiene.
            if dispositivo_ejecutor:
                _asegurar_verificacion()
                return _plan(pasos, reversiones, dispositivo_ejecutor, tocados, "mitigado", False, extra=extra_efectiva)
            break
        tool, args = acc.get("tool"), acc.get("args", {}) or {}
        if tool == "consultar_topologia":
            obs = herramienta_consultar_topologia(topo)
        elif tool == "consultar_conocimiento":
            obs = herramienta_consultar_conocimiento(alerta, indice, embedder,
                                                    generador=gen_conocimiento, clase=clase)
        elif tool == "verificar_mitigacion":
            obs = herramienta_verificar_mitigacion(topo, catalogo, ejecutor, args.get("dispositivo"), ip_atacante)
            if obs == "bloqueado" and args.get("dispositivo"):
                verificados.add(args.get("dispositivo"))
        elif tool == "ejecutar_comando":
            disp = args.get("dispositivo")
            if disp and disp in tocados:
                obs = (f"Ya se intento ejecutar en {disp}. "
                       + (f"La contencion ya esta activa en {dispositivo_ejecutor}: verifica o responde con Final."
                          if dispositivo_ejecutor else "Prueba el siguiente dispositivo de la cadena de contencion."))
                pasos.append({"tipo": "lectura", "thought": thought, "tool": tool, "args": args, "observacion": obs})
                prompt += salida + f"\nObservation: {obs}\n"
                continue
            pendiente_previo = (next((n for n in _cadena[:_cadena.index(disp)] if n not in tocados), None)
                                if disp in _cadena else None)
            if (host_local and disp != host_local and host_local not in tocados
                    and (topo.get(disp) or {}).get("rol") == "firewall_perimetral"):
                # Barrera: contener primero en el equipo atacado (local, de menor impacto); el
                # cortafuegos perimetral corta a muchos y exige humano, así que es el último recurso.
                obs = (f"Error: contén primero en el equipo atacado ({host_local}); el cortafuegos "
                       "perimetral corta a muchos y es el último recurso.")
                pasos.append({"tipo": "accion", "thought": thought, "tool": tool, "args": args, "observacion": obs})
                prompt += salida + f"\nObservation: {obs}\n"
                continue
            if pendiente_previo is not None:
                # Barrera de orden de cadena: no saltar un gateway intermedio (p. ej. fw-core -> fw-edge).
                obs = (f"Error: respeta el orden de la cadena de contención ({' -> '.join(_cadena)}); "
                       f"intenta primero en {pendiente_previo} antes de escalar a {disp}.")
                pasos.append({"tipo": "accion", "thought": thought, "tool": tool, "args": args, "observacion": obs})
                prompt += salida + f"\nObservation: {obs}\n"
                continue
            autonomo_salto = autonomo or (ya_aprobado is not None and disp == ya_aprobado)
            obs, reg = herramienta_ejecutar_comando(topo, catalogo, ejecutor, disp, args.get("accion"),
                        ip_atacante, ip_gestion, alerta.get("id_alerta", ""), timestamp, autonomo_salto, leer, escribir,
                        perfil=perfil, activo=alerta.get("activo"), servicio=alerta.get("servicio"),
                        confianza=confianza, siempre_humano=False)   # respeta el filtro: auto lo que
                        # el perfil permite, pregunta solo lo que retiene (como el modo determinista)
            if reg is not None:
                tocados.append(disp)
                if reg.get("cancelado"):
                    pasos.append({"tipo": "accion", "thought": thought, "tool": tool, "args": args, "observacion": obs})
                    return _plan(pasos, reversiones, dispositivo_ejecutor, tocados, "cancelado_por_humano", False)
                if reg.get("reversion_cmd") and (reg.get("exito") or (reg.get("resultado") or {}).get("codigo_salida") == 0):
                    reversiones.append(reg["reversion_cmd"])
                if reg.get("exito"):
                    dispositivo_ejecutor = disp
                    extra_efectiva = {
                        "orden_efectiva": reg.get("orden"),
                        "impacto_efectivo": {"dispositivo": disp, "motivo": reg.get("consecuencia")},
                    }
        else:
            obs = f"Error: herramienta desconocida '{tool}'"
        pasos.append({"tipo": "accion" if tool == "ejecutar_comando" else "lectura",
                      "thought": thought, "tool": tool, "args": args, "observacion": obs})
        prompt += salida + f"\nObservation: {obs}\n"
    if dispositivo_ejecutor:
        _asegurar_verificacion()
        return _plan(pasos, reversiones, dispositivo_ejecutor, tocados, "mitigado", False, extra=extra_efectiva)
    # El modelo no produjo una accion valida. Antes esto dejaba la amenaza SIN contener y solo
    # anotaba la accion que la politica habria propuesto; ahora se contiene igual recorriendo la
    # cadena de forma determinista. El plan sigue marcado como degradado, para que la traza
    # distinga lo que decidio el modelo de lo que decidio la regla.
    # Como el agente, el respaldo respeta el filtro con la confianza real de la decisión: pregunta lo
    # que el perfil retiene y aplica solo lo que permite (antes ejecutaba sin preguntar a confianza
    # 1.0 fija, incluso lo retenido; luego preguntaba TODO, incluso lo automático — B4).
    plan = escalar_determinista(alerta, clase, perfil, catalogo, ejecutor, leer=leer,
                                autonomo=autonomo, escribir=escribir, timestamp=timestamp,
                                confianza=confianza, siempre_humano=False)
    accion, _params = politica.proponer(clase, alerta)
    plan.update({"pasos": pasos + plan["pasos"], "degradado": True, "accion_determinista": accion})
    return plan
