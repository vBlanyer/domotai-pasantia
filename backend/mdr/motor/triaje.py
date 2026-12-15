"""El pipeline de decisión: análisis -> política -> perfil -> registro. Puro: sin ficheros ni red
(el CLI por lotes que lo recorre vive en `servicio/triaje_lote`; el daemon, en `servicio/stream`)."""
import re

from mdr.motor import analisis, politica, perfil as perfilm, correspondencia
from mdr.motor import correlacion as correlacionm
from mdr.motor import lateral as lateralm
from mdr.servicio import traza

def procesar(alerta, hallazgos, perfil_dict, perfil_nombre, catalogo, id_decision, timestamp,
             justificar_fn=analisis.justificar, registro_correspondencia=None):
    ctx = analisis.enriquecer(alerta, hallazgos, perfil_dict)
    clas = analisis.clasificar(alerta, ctx)
    accion, params = politica.proponer(clas["clase"], alerta)
    filtro = perfilm.filtrar(perfil_dict, accion, params, catalogo, alerta.get("activo"),
                             alerta.get("servicio"), clas["confianza"], hallazgos=hallazgos,
                             familia=alerta.get("familia"),
                             puerto_destino=alerta.get("puerto_destino"),
                             protocolo=alerta.get("protocolo"))
    # Escalada de un no_soportada GRAVE (opt-in del perfil, RF-13): un desconocido de SEVERIDAD alta no
    # debe quedar solo en el log. Si el perfil fija `continuidad.revisar_no_soportada_nivel` y el nivel
    # Wazuh lo alcanza, se marca para REVISIÓN humana (resultado 'revisar'), SIN acción (no hay nada que
    # contener, no se adivina una). Ausente la clave -> apagado (comportamiento de siempre), así el
    # canónico —medido sin ella— no se mueve. El ruido de plataforma (nivel bajo) sigue sin molestar.
    if clas["clase"] == "no_soportada":
        umbral_rev = (perfil_dict.get("continuidad") or {}).get("revisar_no_soportada_nivel")
        nivel = alerta.get("nivel_wazuh")
        _es_entero = lambda x: isinstance(x, int) and not isinstance(x, bool)
        # Fail-safe: un umbral mal escrito en el YAML (texto/lista) NO debe reventar el triaje con un
        # TypeError en `nivel >= umbral`; se trata como apagado. `perfil.validar` además lo avisa al arrancar.
        if _es_entero(umbral_rev) and _es_entero(nivel) and nivel >= umbral_rev:
            filtro = {**filtro, "resultado": "revisar", "requiere_humano": True}
    # Respuesta lateral (D8, motor/lateral): un activo interno que ataca a otro se contiene aislando al
    # ORIGEN, no bloqueando su IP en la víctima. Va aquí, antes de justificar, para que el texto lo vea.
    accion, params, filtro, lateral = lateralm.aplicar(alerta, clas["clase"], clas["confianza"], accion, params,
                                                       filtro, perfil_dict, catalogo, hallazgos)
    impacto = catalogo[accion]["impacto"] if accion else "ninguno"
    if lateral:
        ctx = {**ctx, "lateral": lateral}
    # justificar_fn puede devolver str (plantilla, legado) o dict con metadata (LLM: version, pasajes).
    res = justificar_fn(alerta, ctx, clas["clase"])
    if isinstance(res, dict):
        just, version_just, pasajes = res.get("texto", ""), res.get("version_justificador", "desconocido"), res.get("pasajes_usados", [])
        consulta_rag, recuperacion_agentica = res.get("consulta_usada", ""), res.get("recuperacion_agentica", False)
        descartada = res.get("llm_descartada")
    else:
        just, version_just, pasajes = res, "plantilla-0", []
        consulta_rag, recuperacion_agentica = "", False
        descartada = None
    anadidas = correlacionm.frases(alerta) + lateralm.frases(lateral)
    if anadidas:
        # Lo decidió o lo matizó una correlación del MDR, no el SIEM (motor/correlacion): el analista lo lee.
        # La respuesta lateral (D8) añade la suya igual: así está aunque el LLM no la mencione.
        # Las frases van antes de la marca de origen del texto («[justificación de plantilla]»), si la hay.
        cuerpo, marca = re.match(r"(.*?)\s*(\[[^\]]*\])?\s*$", just or "", re.S).groups()
        just = " ".join(x for x in (f"{cuerpo.rstrip().rstrip('.')}." if cuerpo.strip() else "", *anadidas, marca) if x)
    ruta = perfilm.ruta_de(perfil_dict, clas.get("ruta"))
    # Recomendacion de respuesta dirigida (asesora, NO cambia accion/filtro): la calcula el registro
    # de correspondencia a partir de la familia y el servicio atacado. El default cachea (registro()).
    reg_corr = registro_correspondencia if registro_correspondencia is not None else correspondencia.registro()
    recomendacion = correspondencia.recomendar(alerta.get("familia"), alerta.get("servicio"),
                                               clas["clase"], reg_corr)
    aviso_comp = analisis.aviso_compromiso(ctx, clas["clase"], filtro.get("accion_final"),
                                           prioridad=clas["prioridad"],
                                           prioridad_sin_compromiso=clas.get("prioridad_sin_compromiso"))
    # Medida lógica 2 (post-explotación): si el activo está marcado como comprometido, el aviso
    # (compromiso_contexto) sugiere al analista valorar AISLAR_NODO. Solo guía: no retiene ni relaja
    # la contención (no-objetivo del diseño del 25/11; D1 del plan de compromisos).
    analisis_out = {**clas, "justificacion": just, "version_justificador": version_just, "pasajes_usados": pasajes,
                    "consulta_rag": consulta_rag, "recuperacion_agentica": recuperacion_agentica, "ruta": ruta,
                    "justificacion_descartada": descartada, "recomendacion": recomendacion,
                    # Señal ASESORA del punto ciego 'low-and-slow' desde un origen de confianza (no
                    # cambia clase/accion/filtro): se calcula con el contexto ya enriquecido.
                    "aviso": analisis.aviso_vigilancia(ctx, clas["clase"]),
                    **({"compromiso_contexto": aviso_comp} if aviso_comp else {})}
    # Cadena del origen (motor/correlacion): solo sube la prioridad; acción y filtro quedan como estaban.
    if alerta.get("cadena"):
        alerta = {**alerta, "cadena": {**alerta["cadena"], "prioridad_antes": analisis_out.get("prioridad")}}
        analisis_out["prioridad"] = correlacionm.endurecer_prioridad(analisis_out.get("prioridad"), alerta)
    version_perfil = perfil_dict.get("version", "v0")
    return traza.construir(id_decision, timestamp, alerta, analisis_out, accion, impacto, perfil_nombre, filtro,
                            version_perfil=version_perfil, contexto=ctx, lateral=lateral)

