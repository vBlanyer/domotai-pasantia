"""Ciclo de vida de equipos posiblemente comprometidos (post-explotación).

Responsabilidades:
- Marcar automáticamente un activo como `posiblemente_comprometido` ante señales de post-explotación
  (`vp_acceso_consumado`, `vp_abuso_cuenta`, `vp_integridad`, `vp_exfiltracion`, `vp_malware`) o
  movimiento lateral desde un host interno inventariado (`K1`).
- Ciclo de vida explícito:
    normal -> posiblemente_comprometido -> [en_investigacion] -> vigilancia (24-72 h) -> normal
  El MDR NUNCA da por limpio automáticamente un equipo en `posiblemente_comprometido` ni en
  `en_investigacion` (el silencio no equivale a limpieza). Solo una ventana de `vigilancia` tras
  remediación (`erradicado`) transita a `normal` cuando vence sin nuevas señales.
- Reapertura automática: si un equipo en `vigilancia` dispara de nuevo post-explotación o ataque
  lateral interno, vuelve automáticamente a `posiblemente_comprometido`.
- Cierre / transición manual (validado y trazado en SHA-256 por el tablero con RBAC operador/admin):
  - `falso_positivo` -> `normal`
  - `erradicado` -> `vigilancia` (24-72 h, por defecto 48 h)
  - `reconstruido` -> `normal` (re-imaging + rotación de credenciales)
  - `investigar` -> `en_investigacion`
  - `marcar` -> `posiblemente_comprometido` (marcado manual por un operador)
- Persistencia dual fail-safe: fichero JSON atómico (`compromisos.json`) y/o `estado_sistema` en BD
  (`puente_db`), más registros `tipo: "compromiso_activo"` encadenados en la traza SHA-256.
"""
from datetime import datetime, timedelta, timezone
import itertools
import json
import os
import sys
import threading

from mdr.motor import actores

_LOCK = threading.Lock()
_SEQ_TRAZA = itertools.count(1)

CLAVE_ESTADO_DB = "compromisos_activos"
ESTADOS_ACTIVOS = frozenset({"posiblemente_comprometido", "en_investigacion", "vigilancia"})
ESTADOS_COMPROMISO_FUERTE = frozenset({"posiblemente_comprometido", "en_investigacion"})
CRITERIOS_CIERRE = frozenset({"falso_positivo", "erradicado", "reconstruido"})
VERIFICACIONES_VALIDAS = frozenset({"OBS_PROCESOS", "OBS_CONEXIONES", "OBS_PUERTOS"})

CLASES_POSTEXPLOTACION = frozenset({
    "vp_acceso_consumado",
    "vp_abuso_cuenta",
    "vp_integridad",
    "vp_exfiltracion",
    "vp_malware",
})

HORAS_VIGILANCIA_MIN = 24
HORAS_VIGILANCIA_MAX = 72
HORAS_VIGILANCIA_DEFECTO = 48
_TOPE_NOTA = 500
_TOPE_HISTORIAL = 40
_TOPE_DISPARADORES = 20


def habilitado(entorno=os.environ):
    """Seguimiento de equipos comprometidos encendido (por defecto). `TRIAJE_CORRELACION_LATERAL=0` lo
    apaga: ni marca, ni inyecta medidas en el perfil, ni deja transicionar (D6)."""
    return entorno.get("TRIAJE_CORRELACION_LATERAL", "1") != "0"


def ahora_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parsear_ts(ts):
    if not ts or not isinstance(ts, str):
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _sumar_horas(ts_iso, horas):
    base = _parsear_ts(ts_iso) or datetime.now(timezone.utc)
    return (base + timedelta(hours=horas)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _limpiar(texto, tope=_TOPE_NOTA):
    if texto is None:
        return ""
    return " ".join(str(texto).split()).strip()[:tope]


def _apartar_corrupto(ruta, motivo):
    """Un fichero ilegible no se pisa en silencio: se renombra a `.corrupto-<AAAAMMDDTHHMMSSZ>` (queda
    para revisarlo a mano) y se avisa por stderr; el MDR sigue con un mapa vacío (RNF-C04)."""
    destino = f"{ruta}.corrupto-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    try:
        os.replace(ruta, destino)
        print(f"[aviso] compromisos: {ruta} ilegible ({motivo}); apartado en {destino}", file=sys.stderr)
    except OSError as e:
        print(f"[aviso] compromisos: {ruta} ilegible ({motivo}) y no se pudo apartar ({e})", file=sys.stderr)


def _cargar_fichero(ruta):
    if not ruta:
        return {}
    try:
        with open(ruta, encoding="utf-8") as f:
            d = json.load(f)
    except FileNotFoundError:
        return {}
    except (ValueError, OSError) as e:
        _apartar_corrupto(ruta, type(e).__name__)
        return {}
    if not isinstance(d, dict):
        _apartar_corrupto(ruta, "no es un objeto JSON")
        return {}
    return d


def _guardar_fichero(ruta, mapa):
    if not ruta:
        return
    os.makedirs(os.path.dirname(ruta) or ".", exist_ok=True)
    tmp = ruta + ".tmp"
    # 0600: el estado de compromiso dice qué equipos se creen vulnerados (RNF-C03)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)   # por si el .tmp ya existía con otros permisos
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(mapa, f, ensure_ascii=False, indent=2)
    os.replace(tmp, ruta)


def _leer_mapa(ruta=None, puente_db=None):
    """BD y fichero se escriben los dos; si la BD estuvo caída, su copia es vieja. Por equipo gana el
    registro más reciente (`actualizado_en`): nada marcado durante la caída se olvida al volver."""
    db = None
    if puente_db is not None:
        try:
            est = puente_db.obtener_estado_sistema(CLAVE_ESTADO_DB)
            if isinstance(est, dict):
                db = dict(est)
        except Exception:
            pass
    fichero = _cargar_fichero(ruta) if ruta else {}
    if db is None:
        return fichero
    if not fichero:
        return db
    def _momento(reg):
        t = _parsear_ts((reg or {}).get("actualizado_en")) if isinstance(reg, dict) else None
        return t or datetime.min.replace(tzinfo=timezone.utc)
    mapa = dict(db)
    for activo, reg in fichero.items():
        if activo not in mapa or _momento(reg) > _momento(mapa[activo]):
            mapa[activo] = reg
    return mapa


def _escribir_mapa(mapa, ruta=None, puente_db=None, operador=None, ts=None):
    if ruta:
        _guardar_fichero(ruta, mapa)
    if puente_db is not None:
        try:
            puente_db.guardar_estado_sistema(CLAVE_ESTADO_DB, mapa, operador=operador, ts=ts)
        except Exception:
            pass


_AUDITOR = None


def fijar_auditor(fn):
    """Quién escribe en la traza los cambios que no pide nadie (el vencimiento de una vigilancia, que
    puede ocurrir al leer el estado desde la API). El daemon pasa su `escribir_traza`; None lo quita."""
    global _AUDITOR
    _AUDITOR = fn


def _emitir(eventos):
    if _AUDITOR is None:
        return
    for ev in eventos:
        try:
            _AUDITOR(ev)
        except Exception as e:    # una traza cerrada o caída no rompe la lectura del estado
            print(f"[aviso] compromisos: no se pudo trazar {ev.get('evento')} de {ev.get('activo')} "
                  f"({type(e).__name__}: {e})", file=sys.stderr)


def _aplicar_vencimientos(mapa, ahora=None):
    """Solo las ventanas de `vigilancia` vencidas pasan a `normal`; `posiblemente_comprometido` y
    `en_investigacion` JAMÁS caducan solos. Devuelve los registros de traza de cada vencimiento (se emiten
    con `_emitir` FUERA del lock)."""
    ahora_dt = _parsear_ts(ahora) or datetime.now(timezone.utc)
    ahora_str = ahora_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    eventos = []
    for activo, reg in list(mapa.items()):
        if not isinstance(reg, dict):
            continue
        if reg.get("estado") != "vigilancia":
            continue
        hasta_dt = _parsear_ts(reg.get("vigilancia_hasta"))
        if hasta_dt is not None and hasta_dt <= ahora_dt:
            hist = list(reg.get("historial") or [])
            hist.append({
                "ts": ahora_str,
                "evento": "vigilancia_completada",
                "estado_anterior": "vigilancia",
                "estado_nuevo": "normal",
                "operador": "sistema",
                "nota": "Ventana de vigilancia completada sin nuevas señales de post-explotación.",
            })
            mapa[activo] = {
                **reg,
                "estado": "normal",
                "cerrado_en": ahora_str,
                "vigilancia_hasta": None,
                "actualizado_en": ahora_str,
                "historial": hist[-_TOPE_HISTORIAL:],
            }
            eventos.append(_evento_traza(activo=activo, evento="vigilancia_completada",
                                         estado_anterior="vigilancia", estado_nuevo="normal", ts=ahora_str,
                                         operador="sistema", nota=hist[-1]["nota"]))
    return eventos


def cargar(ruta=None, puente_db=None, ahora=None):
    """Devuelve el mapa {activo: registro} actual (aplicando vencimientos de vigilancia)."""
    with _LOCK:
        mapa = _leer_mapa(ruta=ruta, puente_db=puente_db)
        vencidos = _aplicar_vencimientos(mapa, ahora=ahora)
        if vencidos:
            _escribir_mapa(mapa, ruta=ruta, puente_db=puente_db, ts=ahora or ahora_iso())
    _emitir(vencidos)
    return mapa


def mapa_activos_comprometidos(ruta=None, puente_db=None, perfil=None, ahora=None):
    """Mapa compacto para inyectar en `perfil['activos_comprometidos']` (solo estados activos:
    `posiblemente_comprometido`, `en_investigacion` y `vigilancia`), enriquecido con la IP del activo."""
    mapa = cargar(ruta=ruta, puente_db=puente_db, ahora=ahora)
    activos_perfil = (perfil or {}).get("activos") or {}
    topo_perfil = (perfil or {}).get("topologia") or {}
    salida = {}
    for nombre, reg in mapa.items():
        if not isinstance(reg, dict) or reg.get("estado") not in ESTADOS_ACTIVOS:
            continue
        ip = reg.get("ip")
        if not ip:
            info = activos_perfil.get(nombre) or topo_perfil.get(nombre) or {}
            ip = info.get("ip") if isinstance(info, dict) else None
        salida[nombre] = {
            "activo": nombre,
            "ip": ip,
            "estado": reg.get("estado"),
            "desde": reg.get("desde"),
            "ultimo_evento": reg.get("ultimo_evento"),
            "motivo_inicial": reg.get("motivo_inicial"),
            "vigilancia_hasta": reg.get("vigilancia_hasta"),
            "reaperturas": reg.get("reaperturas", 0),
        }
    return salida


def _momento_de_cierre(reg):
    """Cuándo salió el equipo por última vez de un compromiso abierto (cierre o remediación); None si nunca."""
    for h in reversed(reg.get("historial") or []):
        if (h.get("estado_anterior") in ESTADOS_COMPROMISO_FUERTE
                and h.get("estado_nuevo") in ("normal", "vigilancia")):
            return h.get("ts")
    return reg.get("cerrado_en") if reg.get("estado") == "normal" else reg.get("actualizado_en")


def cortes_de_remediacion(ruta=None, puente_db=None, perfil=None, ahora=None):
    """{activo: {"ip", "corte"}} de los equipos cerrados o en vigilancia: `corte` es la hora (datetime UTC)
    en que dejaron de estar comprometidos. Una tarjeta encolada antes ya no habla del equipo de ahora."""
    salida = {}
    for nombre, reg in cargar(ruta=ruta, puente_db=puente_db, ahora=ahora).items():
        if not isinstance(reg, dict) or reg.get("estado") not in ("normal", "vigilancia"):
            continue
        corte = _parsear_ts(_momento_de_cierre(reg))
        if corte is not None:
            salida[nombre] = {"ip": reg.get("ip") or _ip_de_activo(nombre, perfil), "corte": corte}
    return salida


def listar(ruta=None, puente_db=None, incluir_cerrados=True, ahora=None):
    """Lista ordenada: `posiblemente_comprometido`, luego `en_investigacion`, luego `vigilancia`,
    luego `normal` (recientes), por fecha descendente dentro de cada grupo."""
    mapa = cargar(ruta=ruta, puente_db=puente_db, ahora=ahora)
    orden = {"posiblemente_comprometido": 0, "en_investigacion": 1, "vigilancia": 2, "normal": 3}
    items = [v for v in mapa.values() if isinstance(v, dict)
             and (incluir_cerrados or v.get("estado") in ESTADOS_ACTIVOS)]
    items.sort(key=lambda r: (orden.get(r.get("estado"), 9), -(len(str(r.get("actualizado_en") or "")) > 0),
                              str(r.get("actualizado_en") or "")))
    # Orden estable: primero prioridad de estado ascendente, luego actualizado_en descendente.
    items.sort(key=lambda r: str(r.get("actualizado_en") or ""), reverse=True)
    items.sort(key=lambda r: orden.get(r.get("estado"), 9))
    return items


def _ip_de_activo(activo, perfil):
    if not activo or not isinstance(perfil, dict):
        return None
    a = (perfil.get("activos") or {}).get(activo)
    if isinstance(a, dict) and a.get("ip"):
        return a.get("ip")
    t = (perfil.get("topologia") or {}).get(activo)
    if isinstance(t, dict) and t.get("ip"):
        return t.get("ip")
    return None


def _activo_por_ip(ip, perfil):
    """Si `ip` corresponde a un activo interno inventariado del perfil, devuelve su nombre."""
    if not ip or not isinstance(perfil, dict):
        return None
    quien = actores.quien_es(ip, perfil)
    # Solo un activo interno: un dispositivo de red (firewall, router) reenvía tráfico ajeno y figura
    # como origen sin haber originado nada (D3 del plan de compromisos).
    if quien and quien.get("tipo") == "activo_interno" and quien.get("nombre"):
        return quien["nombre"]
    return None


def _es_activo_interno(nombre, perfil):
    """`nombre` es un activo interno del perfil (no un dispositivo de red ni la gestión): su IP del
    inventario se resuelve, con `actores.quien_es`, a ese mismo activo interno."""
    ip = _ip_de_activo(nombre, perfil)
    if not ip:
        return False
    quien = actores.quien_es(ip, perfil)
    return bool(quien) and quien.get("tipo") == "activo_interno" and quien.get("nombre") == nombre


def detectar_disparadores(decision, alerta=None, perfil=None):
    """Detecta qué activos deben marcarse (o reabrirse) a partir de una decisión del motor.

    Devuelve lista de tuplas `(activo, ip, motivo, detalle)` sin mutar estado:
    1. Post-explotación en el activo destino (`CLASES_POSTEXPLOTACION`).
    2. Movimiento lateral interno (`K1`): `vp_*` cuyo `origen_ip` corresponde a otro activo interno
       del perfil (nunca un FP descartado ni una decisión rechazada).
    """
    if not isinstance(decision, dict):
        return []
    if decision.get("veredicto_humano") == "rechazar":
        return []
    clase = decision.get("clase_reclasificada") or decision.get("clase") or ""
    if not clase.startswith("vp_"):
        return []

    ctx = decision.get("contexto") or {}
    activo = decision.get("activo") or (alerta or {}).get("activo")
    origen_ip = (alerta or {}).get("origen_ip") or ctx.get("origen_ip") or decision.get("origen_ip")
    id_dec = decision.get("id_decision")
    ts = decision.get("timestamp") or decision.get("decidido_en") or ahora_iso()

    disparadores = []
    origen_activo = _activo_por_ip(origen_ip, perfil)
    if clase in CLASES_POSTEXPLOTACION and activo and not _es_activo_interno(activo, perfil):
        # el activo de la alerta no es un equipo interno del perfil (un sensor o cortafuegos de borde, o un
        # nombre sin resolver): no se marca. Una exfiltración vista en el borde delata a su origen interno.
        if clase == "vp_exfiltracion" and origen_activo:
            activo, origen_activo = origen_activo, None
        else:
            activo = None
    if clase in CLASES_POSTEXPLOTACION and activo:
        disparadores.append({
            "activo": activo,
            "ip": _ip_de_activo(activo, perfil),
            "motivo": clase,
            "tipo_disparador": "post_explotacion",
            "id_decision": id_dec,
            "clase": clase,
            "origen_ip": origen_ip,
            "ts": ts,
            "descripcion": f"Señal de post-explotación ({clase}) detectada en {activo}",
        })

    # K1: ataque lateral originado por un host interno inventariado contra otro equipo
    if origen_activo and origen_activo != activo:
        disparadores.append({
            "activo": origen_activo,
            "ip": _ip_de_activo(origen_activo, perfil) or origen_ip,
            "motivo": "movimiento_lateral_interno",
            "tipo_disparador": "lateral_k1",
            "id_decision": id_dec,
            "clase": clase,
            "origen_ip": origen_ip,
            "objetivo": activo,
            "ts": ts,
            "descripcion": f"Movimiento lateral interno (K1): {origen_activo} originó {clase} contra {activo or '?'}",
        })
    return disparadores


def _evento_traza(activo, evento, estado_anterior, estado_nuevo, ts, operador=None,
                  criterio=None, nota=None, id_decision=None, clase=None,
                  vigilancia_hasta=None, verificaciones=None):
    return {
        "tipo": "compromiso_activo",
        "timestamp": ts,
        "activo": activo,
        "evento": evento,
        "estado_anterior": estado_anterior,
        "estado_nuevo": estado_nuevo,
        "operador": operador or "sistema",
        **({"criterio": criterio} if criterio else {}),
        **({"nota": nota} if nota else {}),
        # id propio (un registro del sistema no comparte id con la decisión que lo causó); la secuencia
        # lo hace único aunque el mismo equipo cambie dos veces en el mismo segundo
        "id_decision": f"compromiso~{activo}~{ts}~{next(_SEQ_TRAZA)}",
        **({"id_decision_origen": id_decision} if id_decision else {}),
        **({"clase": clase} if clase else {}),
        **({"vigilancia_hasta": vigilancia_hasta} if vigilancia_hasta else {}),
        **({"verificaciones": list(verificaciones)} if verificaciones else {}),
    }


def registrar_desde_decision(decision, alerta=None, perfil=None, ruta=None, puente_db=None,
                             escribir_traza=None, ahora=None):
    """Evalúa una decisión y actualiza el estado de compromiso de los activos afectados.

    Devuelve lista de `{activo, estado_anterior, estado_nuevo, evento, registro}` de los cambios
    efectivamente registrados (incluyendo reaperturas desde `vigilancia`).
    """
    disparadores = detectar_disparadores(decision, alerta=alerta, perfil=perfil)
    if not disparadores:
        return []
    ts_ahora = ahora or ahora_iso()
    cambios = []
    with _LOCK:
        mapa = _leer_mapa(ruta=ruta, puente_db=puente_db)
        vencidos = _aplicar_vencimientos(mapa, ahora=ts_ahora)
        modificado = False
        for d in disparadores:
            activo = d["activo"]
            prev = mapa.get(activo) if isinstance(mapa.get(activo), dict) else None
            est_prev = prev.get("estado") if prev else "normal"
            ts = d.get("ts") or ts_ahora

            # Evitar duplicar la misma id_decision dentro del ciclo abierto. Un ciclo cerrado no cuenta: los
            # ids son por día y una traza nueva vuelve a numerar desde 0001.
            disps_prev = list((prev or {}).get("disparadores") or [])
            desde_ciclo = _parsear_ts((prev or {}).get("desde"))
            def _del_ciclo(x):
                t = _parsear_ts(x.get("ts"))
                return desde_ciclo is None or t is None or t >= desde_ciclo
            if (est_prev in ESTADOS_ACTIVOS and d.get("id_decision")
                    and any(x.get("id_decision") == d["id_decision"] and x.get("tipo_disparador") == d["tipo_disparador"]
                            and _del_ciclo(x) for x in disps_prev)):
                continue

            disps_prev.append({
                "id_decision": d.get("id_decision"),
                "clase": d.get("clase"),
                "tipo_disparador": d.get("tipo_disparador"),
                "origen_ip": d.get("origen_ip"),
                "objetivo": d.get("objetivo"),
                "ts": ts,
            })
            hist = list((prev or {}).get("historial") or [])
            reaperturas = int((prev or {}).get("reaperturas") or 0)

            if est_prev == "vigilancia":
                evento = "reapertura_automatica"
                est_nuevo = "posiblemente_comprometido"
                reaperturas += 1
                desde = ts
            elif est_prev in ESTADOS_COMPROMISO_FUERTE:
                evento = "nueva_senal"
                est_nuevo = est_prev
                desde = (prev or {}).get("desde") or ts
            else:
                evento = "apertura_automatica"
                est_nuevo = "posiblemente_comprometido"
                desde = ts

            hist.append({
                "ts": ts,
                "evento": evento,
                "estado_anterior": est_prev,
                "estado_nuevo": est_nuevo,
                "operador": "sistema",
                "id_decision": d.get("id_decision"),
                "clase": d.get("clase"),
                "nota": d.get("descripcion"),
            })

            reg = {
                "activo": activo,
                "ip": d.get("ip") or (prev or {}).get("ip"),
                "estado": est_nuevo,
                "desde": desde,
                "ultimo_evento": ts,
                "actualizado_en": ts_ahora,
                "motivo_inicial": (prev or {}).get("motivo_inicial") if est_prev in ESTADOS_COMPROMISO_FUERTE else d["motivo"],
                "descripcion_inicial": (prev or {}).get("descripcion_inicial") if est_prev in ESTADOS_COMPROMISO_FUERTE else d["descripcion"],
                "vigilancia_hasta": None,
                "ultimo_criterio": (prev or {}).get("ultimo_criterio") if est_nuevo == est_prev else None,
                "cerrado_en": None,
                "reaperturas": reaperturas,
                "disparadores": disps_prev[-_TOPE_DISPARADORES:],
                "historial": hist[-_TOPE_HISTORIAL:],
            }
            mapa[activo] = reg
            modificado = True
            ev_traza = _evento_traza(
                activo=activo,
                evento=evento,
                estado_anterior=est_prev,
                estado_nuevo=est_nuevo,
                ts=ts_ahora,
                operador="sistema",
                nota=d.get("descripcion"),
                id_decision=d.get("id_decision"),
                clase=d.get("clase"),
            )
            cambios.append({
                "activo": activo,
                "estado_anterior": est_prev,
                "estado_nuevo": est_nuevo,
                "evento": evento,
                "registro": reg,
                "evento_traza": ev_traza,
            })
        if modificado or vencidos:
            _escribir_mapa(mapa, ruta=ruta, puente_db=puente_db, operador="sistema", ts=ts_ahora)
    _emitir(vencidos)
    if escribir_traza is not None:
        for c in cambios:
            escribir_traza(c["evento_traza"])
    return cambios


def anular_por_reclasificacion(id_decision, operador=None, ruta=None, puente_db=None,
                               escribir_traza=None, ahora=None):
    """El analista reclasificó como falso positivo la decisión `id_decision`: retira su señal.

    Por cada equipo con un disparador de esa decisión: lo quita; si no le queda ninguna señal (ni un
    marcado manual) y sigue en `posiblemente_comprometido`, vuelve a `normal`
    (`anulado_por_reclasificacion`); si no, conserva el estado y anota `senal_retirada` (otras señales,
    o un analista que ya lo investiga, siguen mandando). Devuelve los cambios como
    `registrar_desde_decision`."""
    if not id_decision:
        return []
    ts_ahora = ahora or ahora_iso()
    operador_limpio = _limpiar(operador, 96) or "operador"
    cambios = []
    with _LOCK:
        mapa = _leer_mapa(ruta=ruta, puente_db=puente_db)
        vencidos = _aplicar_vencimientos(mapa, ahora=ts_ahora)
        for activo, prev in list(mapa.items()):
            if not isinstance(prev, dict):
                continue
            est_prev = prev.get("estado") or "normal"
            if est_prev not in ESTADOS_ACTIVOS:
                continue                       # ya cerrado: nada que retirar
            disps = list(prev.get("disparadores") or [])
            restantes = [d for d in disps if d.get("id_decision") != id_decision]
            if len(restantes) == len(disps):
                continue
            hist = list(prev.get("historial") or [])
            # solo cuenta lo del ciclo actual (desde la última apertura); las horas se comparan como
            # instantes, no como texto (Wazuh escribe en su zona, el MDR en UTC)
            desde = _parsear_ts(prev.get("desde"))
            def _del_ciclo(ts):
                t = _parsear_ts(ts)
                return desde is None or t is None or t >= desde
            senales_ciclo = [d for d in restantes if _del_ciclo(d.get("ts"))]
            manual = any(h.get("evento") == "marcado_manual" and _del_ciclo(h.get("ts")) for h in hist)
            if not senales_ciclo and not manual and est_prev == "posiblemente_comprometido":
                evento, est_nuevo, cerrado_en = "anulado_por_reclasificacion", "normal", ts_ahora
            else:
                evento, est_nuevo, cerrado_en = "senal_retirada", est_prev, prev.get("cerrado_en")
            nota = f"Decisión {id_decision} reclasificada como falso positivo"
            hist.append({"ts": ts_ahora, "evento": evento, "estado_anterior": est_prev, "estado_nuevo": est_nuevo,
                         "operador": operador_limpio, "id_decision": id_decision, "nota": nota})
            reg = {**prev, "estado": est_nuevo, "actualizado_en": ts_ahora, "cerrado_en": cerrado_en,
                   "ultimo_operador": operador_limpio, "disparadores": restantes,
                   "historial": hist[-_TOPE_HISTORIAL:]}
            mapa[activo] = reg
            ev_traza = _evento_traza(activo=activo, evento=evento, estado_anterior=est_prev, estado_nuevo=est_nuevo,
                                     ts=ts_ahora, operador=operador_limpio, nota=nota, id_decision=id_decision)
            cambios.append({"activo": activo, "estado_anterior": est_prev, "estado_nuevo": est_nuevo,
                            "evento": evento, "registro": reg, "evento_traza": ev_traza})
        if cambios or vencidos:
            _escribir_mapa(mapa, ruta=ruta, puente_db=puente_db, operador=operador_limpio, ts=ts_ahora)
    _emitir(vencidos)
    if escribir_traza is not None:
        for c in cambios:
            escribir_traza(c["evento_traza"])
    return cambios


def transicionar(activo, accion, nota="", criterio=None, horas_vigilancia=None,
                 verificaciones=None, operador=None, perfil=None, ruta=None,
                 puente_db=None, escribir_traza=None, ahora=None):
    """Aplica una transición manual auditada sobre un activo.

    Acciones soportadas:
    - `remediar`: requiere `criterio` en (`falso_positivo`, `erradicado`, `reconstruido`) y `nota` obligatoria.
      * `erradicado` -> estado `vigilancia` durante `horas_vigilancia` (24-72 h, defecto 48 h).
      * `falso_positivo` / `reconstruido` -> estado `normal`.
    - `investigar`: pasa a `en_investigacion` (requiere que esté en `posiblemente_comprometido` o `vigilancia`).
    - `marcar`: marca manualmente el activo como `posiblemente_comprometido` (requiere `nota` obligatoria).

    Lanza `ValueError` si los parámetros no son válidos.
    """
    activo = _limpiar(activo, 128)
    if not activo:
        raise ValueError("activo obligatorio")
    accion = _limpiar(accion, 32).lower()
    nota = _limpiar(nota, _TOPE_NOTA)
    operador_limpio = _limpiar(operador, 96) or "operador"
    ts_ahora = ahora or ahora_iso()

    if accion not in ("remediar", "investigar", "marcar"):
        raise ValueError("accion debe ser 'remediar', 'investigar' o 'marcar'")

    verifs = []
    if verificaciones:
        if not isinstance(verificaciones, (list, tuple)):
            raise ValueError("verificaciones debe ser una lista")
        for v in verificaciones:
            v_str = str(v).strip().upper()
            if v_str not in VERIFICACIONES_VALIDAS:
                raise ValueError(f"verificación no reconocida: {v_str}")
            if v_str not in verifs:
                verifs.append(v_str)

    if accion == "remediar":
        criterio = _limpiar(criterio, 32).lower()
        if criterio not in CRITERIOS_CIERRE:
            raise ValueError("criterio debe ser 'falso_positivo', 'erradicado' o 'reconstruido'")
        if not nota:
            raise ValueError("nota/motivo obligatorio para registrar la remediación")
        horas = HORAS_VIGILANCIA_DEFECTO if horas_vigilancia is None else horas_vigilancia
        try:
            horas = int(horas)
        except (TypeError, ValueError):
            raise ValueError("horas_vigilancia debe ser un entero entre 24 y 72")
        if criterio == "erradicado" and not (HORAS_VIGILANCIA_MIN <= horas <= HORAS_VIGILANCIA_MAX):
            raise ValueError(f"horas_vigilancia debe estar entre {HORAS_VIGILANCIA_MIN} y {HORAS_VIGILANCIA_MAX}")
        if criterio == "erradicado" and not verifs:
            # D5: «erradicado» sin comprobar nada es una afirmación, no una remediación
            raise ValueError("erradicado exige al menos una verificación de solo lectura "
                             "(OBS_PROCESOS, OBS_CONEXIONES u OBS_PUERTOS)")
    elif accion == "marcar":
        if not nota:
            raise ValueError("nota/motivo obligatorio para marcar manualmente un equipo como comprometido")
        horas = None
        criterio = None
    else:
        horas = None
        criterio = None

    with _LOCK:
        mapa = _leer_mapa(ruta=ruta, puente_db=puente_db)
        vencidos = _aplicar_vencimientos(mapa, ahora=ts_ahora)
        prev = mapa.get(activo) if isinstance(mapa.get(activo), dict) else None
        est_prev = prev.get("estado") if prev else "normal"

        if accion == "remediar" and est_prev not in ESTADOS_ACTIVOS:
            raise ValueError(f"{activo} no está marcado como comprometido ni en vigilancia")
        if accion == "investigar" and est_prev not in ("posiblemente_comprometido", "vigilancia", "en_investigacion"):
            raise ValueError(f"{activo} no está marcado como comprometido")

        hist = list((prev or {}).get("historial") or [])
        vig_hasta = None
        cerrado_en = None
        if accion == "remediar":
            if criterio == "erradicado":
                est_nuevo = "vigilancia"
                vig_hasta = _sumar_horas(ts_ahora, horas)
                evento = "remediacion_erradicado"
            elif criterio == "reconstruido":
                est_nuevo = "normal"
                cerrado_en = ts_ahora
                evento = "cierre_reconstruido"
            else:
                est_nuevo = "normal"
                cerrado_en = ts_ahora
                evento = "cierre_falso_positivo"
        elif accion == "investigar":
            est_nuevo = "en_investigacion"
            evento = "en_investigacion"
        else:
            est_nuevo = "posiblemente_comprometido"
            evento = "marcado_manual"

        hist.append({
            "ts": ts_ahora,
            "evento": evento,
            "estado_anterior": est_prev,
            "estado_nuevo": est_nuevo,
            "operador": operador_limpio,
            **({"criterio": criterio} if criterio else {}),
            **({"nota": nota} if nota else {}),
            **({"vigilancia_hasta": vig_hasta} if vig_hasta else {}),
            **({"verificaciones": verifs} if verifs else {}),
        })

        reg = {
            "activo": activo,
            "ip": (prev or {}).get("ip") or _ip_de_activo(activo, perfil),
            "estado": est_nuevo,
            "desde": (prev or {}).get("desde") if est_prev in ESTADOS_ACTIVOS else ts_ahora,
            "ultimo_evento": (prev or {}).get("ultimo_evento") or ts_ahora,
            "actualizado_en": ts_ahora,
            "motivo_inicial": (prev or {}).get("motivo_inicial") or ("marcado_manual" if accion == "marcar" else None),
            "descripcion_inicial": (prev or {}).get("descripcion_inicial") or (nota if accion == "marcar" else None),
            "vigilancia_hasta": vig_hasta,
            "ultimo_criterio": criterio or (prev or {}).get("ultimo_criterio"),
            "ultima_nota": nota or (prev or {}).get("ultima_nota"),
            "ultimo_operador": operador_limpio,
            "verificaciones": verifs or (prev or {}).get("verificaciones") or [],
            "cerrado_en": cerrado_en,
            "reaperturas": int((prev or {}).get("reaperturas") or 0),
            "disparadores": list((prev or {}).get("disparadores") or []),
            "historial": hist[-_TOPE_HISTORIAL:],
        }
        mapa[activo] = reg
        _escribir_mapa(mapa, ruta=ruta, puente_db=puente_db, operador=operador_limpio, ts=ts_ahora)
    _emitir(vencidos)

    ev_traza = _evento_traza(
        activo=activo,
        evento=evento,
        estado_anterior=est_prev,
        estado_nuevo=est_nuevo,
        ts=ts_ahora,
        operador=operador_limpio,
        criterio=criterio,
        nota=nota or None,
        vigilancia_hasta=vig_hasta,
        verificaciones=verifs or None,
    )
    if escribir_traza is not None:
        escribir_traza(ev_traza)
    return reg, ev_traza
