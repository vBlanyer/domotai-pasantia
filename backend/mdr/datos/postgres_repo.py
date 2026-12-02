"""Implementación PostgreSQL 16+ de `RepositorioDatos` (motor principal de producción).

Soporta `psycopg` (v3, recomendado) y cae a `psycopg2` si es el que está instalado.
Garantías de producción:
- `pg_advisory_xact_lock(774201)` serializa los appends a `traza_eventos` para preservar la cadena SHA-256.
- `SELECT ... FOR UPDATE` en `aprobaciones_pendientes` impide dobles aprobaciones concurrentes.
- Tipos nativos `INET`, `CIDR`, `JSONB`, `TEXT[]` y particionado mensual automático.
- Reconexión transparente ante cortes transitorios de conexión.
"""
from contextlib import contextmanager
import json
import os
import threading

from .base import (
    DIR_MIGRACIONES,
    GENESIS,
    ROLES_VALIDOS,
    RepositorioDatos,
    ahora_iso,
    calcular_hash,
    calcular_hmac,
    estado_token,
    extraer_campos_decision,
    generar_token,
    hash_token,
    normalizar_indicador,
)

_LOCK_CADENA_TRAZA = 774201


def _importar_driver():
    try:
        import psycopg
        from psycopg.rows import dict_row
        return "psycopg3", psycopg, dict_row
    except ImportError:
        pass
    try:
        import psycopg2
        import psycopg2.extras
        return "psycopg2", psycopg2, psycopg2.extras.RealDictCursor
    except ImportError:
        raise RuntimeError(
            "Falta el driver de PostgreSQL para Python. Instálalo con: "
            'pip install "psycopg[binary]"  (o: sudo apt install python3-psycopg)'
        )


def _iso(v):
    if v is None:
        return None
    return v.isoformat().replace("+00:00", "Z") if hasattr(v, "isoformat") else str(v)


def _json_val(v):
    if isinstance(v, (dict, list)):
        return v
    return json.loads(v) if isinstance(v, str) else v


class RepositorioPostgreSQL(RepositorioDatos):
    motor = "postgresql"

    def __init__(self, dsn, clave_hmac=None, aplicar_migraciones=True):
        self.dsn = dsn
        self.clave_hmac = clave_hmac
        self._driver_nombre, self._driver, self._row_factory = _importar_driver()
        self._lock = threading.RLock()
        self._conn = self._conectar()
        if aplicar_migraciones:
            self._aplicar_migraciones()

    def _conectar(self):
        if self._driver_nombre == "psycopg3":
            return self._driver.connect(self.dsn, autocommit=False, row_factory=self._row_factory)
        return self._driver.connect(self.dsn)

    def _asegurar_conexion(self):
        if self._conn is None or getattr(self._conn, "closed", False):
            self._conn = self._conectar()

    @contextmanager
    def _tx(self):
        with self._lock:
            self._asegurar_conexion()
            try:
                cur = (
                    self._conn.cursor()
                    if self._driver_nombre == "psycopg3"
                    else self._conn.cursor(cursor_factory=self._row_factory)
                )
                yield cur
                self._conn.commit()
            except BaseException:
                try:
                    if self._conn and not getattr(self._conn, "closed", False):
                        self._conn.rollback()
                except Exception:
                    self._conn = None
                raise

    def _aplicar_migraciones(self):
        # Si el esquema ya está en v1+ (p. ej. aplicado por mdr_admin al inicializar el contenedor),
        # no se ejecutan DDL: permite que el rol sin privilegios `mdr_app` opere sin permiso CREATE.
        try:
            with self._tx() as cur:
                cur.execute("SELECT COALESCE(MAX(version), 0) AS v FROM esquema_migraciones")
                fila = cur.fetchone()
                if fila and int(fila["v"]) >= 1:
                    return
        except Exception:
            pass
        sql_path = os.path.join(DIR_MIGRACIONES, "001_inicial_pg.sql")
        with open(sql_path, encoding="utf-8") as f:
            sql = f.read()
        with self._tx() as cur:
            cur.execute(sql)

    def cerrar(self):
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None

    def salud(self):
        try:
            with self._tx() as cur:
                cur.execute("SELECT COALESCE(MAX(version), 0) AS v FROM esquema_migraciones")
                fila = cur.fetchone()
                return {"ok": True, "motor": self.motor, "migracion": int(fila["v"])}
        except Exception as e:
            return {"ok": False, "motor": self.motor, "migracion": 0, "detalle": str(e)}

    def _asegurar_particion(self, cur, tabla, ts_iso):
        fecha = str(ts_iso)[:10]
        cur.execute("SELECT mdr_asegurar_particion_mensual(%s, %s::DATE)", (tabla, fecha))

    def _insertar_evento_en_tx(self, cur, tipo, payload, creado_en=None):
        ts = creado_en or ahora_iso()
        cur.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_CADENA_TRAZA,))
        self._asegurar_particion(cur, "traza_eventos", ts)
        cur.execute("SELECT hash FROM traza_eventos ORDER BY indice DESC LIMIT 1")
        ult = cur.fetchone()
        hash_ant = ult["hash"] if ult else GENESIS
        h = calcular_hash(hash_ant, tipo, payload)
        firma = calcular_hmac(h, self.clave_hmac)
        cur.execute(
            """INSERT INTO traza_eventos (creado_en, tipo, payload, hash_anterior, hash, firma_hmac)
               VALUES (%s::TIMESTAMPTZ, %s, %s::JSONB, %s, %s, %s)
               RETURNING indice""",
            (ts, tipo, json.dumps(payload, ensure_ascii=False), hash_ant, h, firma),
        )
        indice = cur.fetchone()["indice"]
        return {
            "indice": int(indice),
            "creado_en": ts,
            "tipo": tipo,
            "hash_anterior": hash_ant,
            "hash": h,
            "firma_hmac": firma,
        }

    # --- Dominio 1 ---

    def registrar_evento(self, tipo, payload, creado_en=None):
        with self._tx() as cur:
            return self._insertar_evento_en_tx(cur, tipo, payload, creado_en=creado_en)

    def verificar_cadena(self):
        with self._tx() as cur:
            cur.execute(
                "SELECT indice, tipo, payload, hash_anterior, hash, firma_hmac "
                "FROM traza_eventos ORDER BY indice ASC"
            )
            filas = cur.fetchall()
        esperado_ant = GENESIS
        for f in filas:
            if f["hash_anterior"] != esperado_ant:
                return {"valida": False, "total": len(filas), "roto_en": int(f["indice"]), "motivo": "hash_anterior no coincide"}
            payload = _json_val(f["payload"])
            esperado_h = calcular_hash(f["hash_anterior"], f["tipo"], payload)
            if f["hash"] != esperado_h:
                return {"valida": False, "total": len(filas), "roto_en": int(f["indice"]), "motivo": "hash del registro alterado"}
            if self.clave_hmac:
                if f["firma_hmac"] != calcular_hmac(f["hash"], self.clave_hmac):
                    return {"valida": False, "total": len(filas), "roto_en": int(f["indice"]), "motivo": "firma HMAC inválida"}
            esperado_ant = f["hash"]
        return {"valida": True, "total": len(filas)}

    def listar_eventos(self, limite=100, tipo=None):
        with self._tx() as cur:
            if tipo:
                cur.execute(
                    "SELECT * FROM traza_eventos WHERE tipo = %s ORDER BY indice DESC LIMIT %s",
                    (tipo, int(limite)),
                )
            else:
                cur.execute("SELECT * FROM traza_eventos ORDER BY indice DESC LIMIT %s", (int(limite),))
            filas = cur.fetchall()
        return [
            {
                "indice": int(f["indice"]),
                "creado_en": _iso(f["creado_en"]),
                "tipo": f["tipo"],
                "payload": _json_val(f["payload"]),
                "hash_anterior": f["hash_anterior"],
                "hash": f["hash"],
                "firma_hmac": f["firma_hmac"],
            }
            for f in filas
        ]

    def registrar_decision(self, decision, creado_en=None):
        c = extraer_campos_decision(decision, creado_en=creado_en)
        with self._tx() as cur:
            ev = self._insertar_evento_en_tx(cur, "decision", c["detalle"], creado_en=c["timestamp"])
            self._asegurar_particion(cur, "decisiones", c["timestamp"])
            cur.execute(
                """INSERT INTO decisiones (
                    indice, timestamp, id_decision, id_alerta, activo, zona, servicio,
                    origen_ip, origen_prefijo, origen_pais, origen_asn, origen_clasificacion,
                    familia, clase, prioridad, confianza, mitre_tecnicas,
                    accion_propuesta, accion_final, resultado_filtro, requiere_humano,
                    veredicto, veredicto_por, decidido_en, espera_humana_s,
                    ejecucion_exito, verificado, fallo_clase, justificacion,
                    version_justificador, correlacion, detalle
                ) VALUES (
                    %s, %s::TIMESTAMPTZ, %s, %s, %s, %s, %s,
                    %s::INET, %s::CIDR, %s, %s, %s,
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s::TIMESTAMPTZ, %s,
                    %s, %s, %s, %s,
                    %s, %s::JSONB, %s::JSONB
                )""",
                (
                    ev["indice"], c["timestamp"], c["id_decision"], c["id_alerta"],
                    c["activo"], c["zona"], c["servicio"],
                    c["origen_ip"], c["origen_prefijo"], c["origen_pais"],
                    c["origen_asn"], c["origen_clasificacion"],
                    c["familia"], c["clase"], c["prioridad"], c["confianza"],
                    c["mitre_tecnicas"],
                    c["accion_propuesta"], c["accion_final"], c["resultado_filtro"],
                    c["requiere_humano"],
                    c["veredicto"], c["veredicto_por"], c["decidido_en"], c["espera_humana_s"],
                    c["ejecucion_exito"], c["verificado"], c["fallo_clase"], c["justificacion"],
                    c["version_justificador"],
                    json.dumps(c["correlacion"], ensure_ascii=False) if c["correlacion"] is not None else None,
                    json.dumps(c["detalle"], ensure_ascii=False),
                ),
            )
            return {**ev, "id_decision": c["id_decision"]}

    def _fila_decision(self, f):
        return {
            "indice": int(f["indice"]),
            "timestamp": _iso(f["timestamp"]),
            "id_decision": f["id_decision"],
            "id_alerta": f["id_alerta"],
            "activo": f["activo"],
            "zona": f["zona"],
            "servicio": f["servicio"],
            "origen_ip": str(f["origen_ip"]) if f["origen_ip"] is not None else None,
            "origen_prefijo": str(f["origen_prefijo"]) if f["origen_prefijo"] is not None else None,
            "origen_pais": f["origen_pais"],
            "origen_asn": f["origen_asn"],
            "origen_clasificacion": f["origen_clasificacion"],
            "familia": f["familia"],
            "clase": f["clase"],
            "prioridad": int(f["prioridad"]),
            "confianza": f["confianza"],
            "mitre_tecnicas": list(f["mitre_tecnicas"] or []),
            "accion_propuesta": f["accion_propuesta"],
            "accion_final": f["accion_final"],
            "resultado_filtro": f["resultado_filtro"],
            "requiere_humano": bool(f["requiere_humano"]),
            "veredicto": f["veredicto"],
            "veredicto_por": f["veredicto_por"],
            "decidido_en": _iso(f["decidido_en"]),
            "espera_humana_s": f["espera_humana_s"],
            "ejecucion_exito": f["ejecucion_exito"],
            "verificado": f["verificado"],
            "fallo_clase": f["fallo_clase"],
            "justificacion": f["justificacion"],
            "version_justificador": f["version_justificador"],
            "correlacion": _json_val(f["correlacion"]) if f["correlacion"] is not None else None,
            "detalle": _json_val(f["detalle"]),
        }

    def obtener_decision(self, indice):
        with self._tx() as cur:
            cur.execute("SELECT * FROM decisiones WHERE indice = %s", (int(indice),))
            f = cur.fetchone()
            return self._fila_decision(f) if f else None

    def listar_decisiones(self, limite=50, activo=None, origen_ip=None, familia=None,
                          clase=None, desde=None, hasta=None, mitre=None):
        conds, vals = [], []
        if activo:
            conds.append("activo = %s"); vals.append(activo)
        if origen_ip:
            conds.append("origen_ip = %s::INET"); vals.append(origen_ip)
        if familia:
            conds.append("familia = %s"); vals.append(familia)
        if clase:
            conds.append("clase = %s"); vals.append(clase)
        if desde:
            conds.append("timestamp >= %s::TIMESTAMPTZ"); vals.append(desde)
        if hasta:
            conds.append("timestamp <= %s::TIMESTAMPTZ"); vals.append(hasta)
        if mitre:
            conds.append("%s = ANY(mitre_tecnicas)"); vals.append(mitre)
        where = ("WHERE " + " AND ".join(conds)) if conds else ""
        sql = f"SELECT * FROM decisiones {where} ORDER BY timestamp DESC, indice DESC LIMIT %s"
        vals.append(int(limite))
        with self._tx() as cur:
            cur.execute(sql, vals)
            return [self._fila_decision(f) for f in cur.fetchall()]

    def resumen_metricas(self, desde=None, hasta=None):
        conds, vals = [], []
        if desde:
            conds.append("timestamp >= %s::TIMESTAMPTZ"); vals.append(desde)
        if hasta:
            conds.append("timestamp <= %s::TIMESTAMPTZ"); vals.append(hasta)
        where = ("WHERE " + " AND ".join(conds)) if conds else ""
        with self._tx() as cur:
            cur.execute(
                f"SELECT clase, familia, activo, veredicto, requiere_humano, mitre_tecnicas FROM decisiones {where}",
                vals,
            )
            filas = cur.fetchall()
        por_clase, por_familia, por_activo, por_mitre, veredictos = {}, {}, {}, {}, {}
        escaladas = 0
        for f in filas:
            por_clase[f["clase"]] = por_clase.get(f["clase"], 0) + 1
            if f["familia"]:
                por_familia[f["familia"]] = por_familia.get(f["familia"], 0) + 1
            por_activo[f["activo"]] = por_activo.get(f["activo"], 0) + 1
            if f["requiere_humano"]:
                escaladas += 1
            if f["veredicto"]:
                veredictos[f["veredicto"]] = veredictos.get(f["veredicto"], 0) + 1
            for t in (f["mitre_tecnicas"] or []):
                por_mitre[t] = por_mitre.get(t, 0) + 1
        return {
            "total": len(filas),
            "escalado_humano": escaladas,
            "por_clase": por_clase,
            "por_familia": sorted([{"familia": k, "n": v} for k, v in por_familia.items()], key=lambda x: -x["n"]),
            "top_activos": sorted([{"activo": k, "n": v} for k, v in por_activo.items()], key=lambda x: -x["n"])[:10],
            "mitre": por_mitre,
            "veredictos": veredictos,
        }

    def encolar_aprobacion(self, decision_indice, id_decision, activo, severidad=3,
                           origen_ip=None, accion_propuesta=None, opciones=None,
                           sla_seg=900, encolado_en=None):
        ts = encolado_en or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                """INSERT INTO aprobaciones_pendientes (
                    decision_indice, id_decision, encolado_en, sla_seg, estado,
                    paso, severidad, activo, origen_ip, accion_propuesta, opciones
                ) VALUES (%s, %s, %s::TIMESTAMPTZ, %s, 'pendiente', 1, %s, %s, %s::INET, %s, %s::JSONB)
                ON CONFLICT (decision_indice) DO NOTHING""",
                (
                    int(decision_indice), str(id_decision), ts, int(sla_seg),
                    int(severidad), str(activo), origen_ip, accion_propuesta,
                    json.dumps(opciones or [], ensure_ascii=False),
                ),
            )

    def listar_aprobaciones(self, estado="pendiente"):
        with self._tx() as cur:
            cur.execute(
                "SELECT * FROM aprobaciones_pendientes WHERE estado = %s "
                "ORDER BY severidad DESC, encolado_en ASC",
                (estado,),
            )
            filas = cur.fetchall()
        return [
            {
                "decision_indice": int(f["decision_indice"]),
                "id_decision": f["id_decision"],
                "encolado_en": _iso(f["encolado_en"]),
                "sla_seg": int(f["sla_seg"]),
                "estado": f["estado"],
                "paso": int(f["paso"]),
                "severidad": int(f["severidad"]),
                "activo": f["activo"],
                "origen_ip": str(f["origen_ip"]) if f["origen_ip"] is not None else None,
                "accion_propuesta": f["accion_propuesta"],
                "opciones": _json_val(f["opciones"]),
                "bloqueada_por": f["bloqueada_por"],
                "resuelta_en": _iso(f["resuelta_en"]),
                "veredicto": f["veredicto"],
                "operador_nombre": f["operador_nombre"],
            }
            for f in filas
        ]

    def tomar_y_resolver_aprobacion(self, decision_indice, veredicto, operador_nombre,
                                    paso_esperado=None, decidido_en=None):
        ts = decidido_en or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                "SELECT * FROM aprobaciones_pendientes WHERE decision_indice = %s FOR UPDATE",
                (int(decision_indice),),
            )
            f = cur.fetchone()
            if not f:
                return {"resuelta": False, "motivo": "no_encontrada"}
            if f["estado"] != "pendiente":
                return {"resuelta": False, "motivo": f"ya_{f['estado']}"}
            if paso_esperado is not None and int(f["paso"]) != int(paso_esperado):
                return {"resuelta": False, "motivo": "paso_desactualizado"}
            cur.execute(
                """UPDATE aprobaciones_pendientes
                   SET estado = 'resuelta', veredicto = %s, operador_nombre = %s,
                       bloqueada_por = %s, resuelta_en = %s::TIMESTAMPTZ
                   WHERE decision_indice = %s AND estado = 'pendiente'""",
                (str(veredicto), operador_nombre, operador_nombre, ts, int(decision_indice)),
            )
            cur.execute(
                """UPDATE decisiones
                   SET veredicto = %s, veredicto_por = %s, decidido_en = %s::TIMESTAMPTZ
                   WHERE indice = %s""",
                (str(veredicto), operador_nombre, ts, int(decision_indice)),
            )
            return {
                "resuelta": True,
                "aprobacion": {
                    "decision_indice": int(decision_indice),
                    "id_decision": f["id_decision"],
                    "veredicto": str(veredicto),
                    "operador_nombre": operador_nombre,
                    "resuelta_en": ts,
                },
            }

    def registrar_contencion(self, accion_id, nodo_objetivo, params, decision_indice=None,
                             origen_tipo="decision", nodo_ip=None, backend=None,
                             escalada=False, aplicada_en=None, expira_en=None):
        ts = aplicada_en or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                """INSERT INTO contenciones (
                    decision_indice, origen_tipo, accion_id, nodo_objetivo, nodo_ip,
                    backend, params, escalada, estado, aplicada_en, expira_en
                ) VALUES (%s, %s, %s, %s, %s::INET, %s, %s::JSONB, %s, 'activa', %s::TIMESTAMPTZ, %s::TIMESTAMPTZ)
                RETURNING id""",
                (
                    decision_indice, origen_tipo, accion_id, nodo_objetivo, nodo_ip,
                    backend, json.dumps(params or {}, ensure_ascii=False),
                    bool(escalada), ts, expira_en,
                ),
            )
            return int(cur.fetchone()["id"])

    def _fila_contencion(self, f):
        return {
            "id": int(f["id"]),
            "decision_indice": int(f["decision_indice"]) if f["decision_indice"] is not None else None,
            "origen_tipo": f["origen_tipo"],
            "accion_id": f["accion_id"],
            "nodo_objetivo": f["nodo_objetivo"],
            "nodo_ip": str(f["nodo_ip"]) if f["nodo_ip"] is not None else None,
            "backend": f["backend"],
            "params": _json_val(f["params"]),
            "escalada": bool(f["escalada"]),
            "estado": f["estado"],
            "aplicada_en": _iso(f["aplicada_en"]),
            "expira_en": _iso(f["expira_en"]),
            "revertida_en": _iso(f["revertida_en"]),
            "revertida_por": f["revertida_por"],
            "motivo_reversion": f["motivo_reversion"],
            "reversion_indice": int(f["reversion_indice"]) if f["reversion_indice"] is not None else None,
        }

    def listar_contenciones_activas(self):
        with self._tx() as cur:
            cur.execute("SELECT * FROM contenciones WHERE estado = 'activa' ORDER BY aplicada_en DESC")
            return [self._fila_contencion(f) for f in cur.fetchall()]

    def marcar_contencion_revertida(self, contencion_id, operador=None, motivo=None,
                                    estado="revertida", reversion_indice=None, revertida_en=None):
        ts = revertida_en or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                """UPDATE contenciones
                   SET estado = %s, revertida_en = %s::TIMESTAMPTZ, revertida_por = %s,
                       motivo_reversion = %s, reversion_indice = %s
                   WHERE id = %s AND estado = 'activa'""",
                (estado, ts, operador, motivo, reversion_indice, int(contencion_id)),
            )
            return cur.rowcount > 0

    def expirar_contenciones_vencidas(self, ahora=None):
        ts = ahora or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                """UPDATE contenciones
                   SET estado = 'expirada', revertida_en = %s::TIMESTAMPTZ, motivo_reversion = 'ttl_expirado'
                   WHERE estado = 'activa' AND expira_en IS NOT NULL AND expira_en <= %s::TIMESTAMPTZ
                   RETURNING *""",
                (ts, ts),
            )
            return [self._fila_contencion(f) for f in cur.fetchall()]

    # --- Dominio 2 ---

    def actualizar_caso(self, clave, ambito="decision", estado=None, asignado=None,
                        nota=None, operador_id=None, operador_nombre=None, ts=None):
        ahora = ts or ahora_iso()
        with self._tx() as cur:
            ev = self._insertar_evento_en_tx(
                cur,
                "actualizacion_caso",
                {
                    "id_decision": clave,
                    "ambito": ambito,
                    "estado": estado,
                    "asignado": asignado,
                    "nota": nota,
                    "operador": operador_nombre,
                    "decidido_en": ahora,
                },
                creado_en=ahora,
            )
            cur.execute("SELECT estado, asignado FROM casos WHERE clave = %s", (clave,))
            actual = cur.fetchone()
            nuevo_estado = estado or (actual["estado"] if actual else "nuevo")
            nuevo_asig = asignado if asignado is not None else (actual["asignado"] if actual else None)
            cur.execute(
                """INSERT INTO casos (clave, ambito, estado, asignado, actualizado_en)
                   VALUES (%s, %s, %s, %s, %s::TIMESTAMPTZ)
                   ON CONFLICT(clave) DO UPDATE SET
                       estado = EXCLUDED.estado,
                       asignado = EXCLUDED.asignado,
                       actualizado_en = EXCLUDED.actualizado_en""",
                (clave, ambito, nuevo_estado, nuevo_asig, ahora),
            )
            if nota:
                cur.execute(
                    """INSERT INTO caso_notas (caso_clave, texto, operador_id, operador_nombre, creado_en, evento_indice)
                       VALUES (%s, %s, %s, %s, %s::TIMESTAMPTZ, %s)""",
                    (clave, nota, operador_id, operador_nombre, ahora, ev["indice"]),
                )
        return self.obtener_caso(clave)

    def obtener_caso(self, clave):
        with self._tx() as cur:
            cur.execute("SELECT * FROM casos WHERE clave = %s", (clave,))
            c = cur.fetchone()
            if not c:
                return {"clave": clave, "ambito": "incidente" if str(clave).startswith("inc:") else "decision",
                        "estado": "nuevo", "asignado": None, "notas": [], "actualizado_en": None}
            cur.execute(
                "SELECT texto, operador_nombre, creado_en, evento_indice FROM caso_notas "
                "WHERE caso_clave = %s ORDER BY creado_en ASC, id ASC",
                (clave,),
            )
            notas = cur.fetchall()
        return {
            "clave": c["clave"],
            "ambito": c["ambito"],
            "estado": c["estado"],
            "asignado": c["asignado"],
            "actualizado_en": _iso(c["actualizado_en"]),
            "notas": [
                {
                    "texto": n["texto"],
                    "operador": n["operador_nombre"],
                    "decidido_en": _iso(n["creado_en"]),
                    "evento_indice": int(n["evento_indice"]) if n["evento_indice"] is not None else None,
                }
                for n in notas
            ],
        }

    def watchlist_agregar(self, indicador, nota="", operador_id=None, operador_nombre=None, ts=None):
        norm = normalizar_indicador(indicador)
        ahora = ts or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                """INSERT INTO watchlist (indicador, nota, operador_id, operador_nombre, agregado_en)
                   VALUES (%s::CIDR, %s, %s, %s, %s::TIMESTAMPTZ)
                   ON CONFLICT(indicador) DO UPDATE SET
                       nota = EXCLUDED.nota,
                       operador_id = EXCLUDED.operador_id,
                       operador_nombre = EXCLUDED.operador_nombre,
                       agregado_en = EXCLUDED.agregado_en""",
                (norm, str(nota or "")[:200], operador_id, operador_nombre, ahora),
            )
        return {"indicador": norm, "nota": str(nota or "")[:200], "operador": operador_nombre, "agregado_en": ahora}

    def watchlist_quitar(self, indicador):
        norm = normalizar_indicador(indicador)
        with self._tx() as cur:
            cur.execute("DELETE FROM watchlist WHERE indicador = %s::CIDR", (norm,))
            return cur.rowcount > 0

    def watchlist_listar(self):
        with self._tx() as cur:
            cur.execute("SELECT indicador, nota, operador_nombre, agregado_en FROM watchlist ORDER BY agregado_en DESC")
            filas = cur.fetchall()
        return [
            {
                "indicador": str(f["indicador"]),
                "nota": f["nota"],
                "operador": f["operador_nombre"],
                "agregado_en": _iso(f["agregado_en"]),
            }
            for f in filas
        ]

    def watchlist_coincide(self, ip):
        with self._tx() as cur:
            cur.execute(
                "SELECT indicador, nota, operador_nombre, agregado_en FROM watchlist "
                "WHERE indicador >>= %s::INET ORDER BY agregado_en DESC",
                (str(ip).strip(),),
            )
            filas = cur.fetchall()
        return [
            {
                "indicador": str(f["indicador"]),
                "nota": f["nota"],
                "operador": f["operador_nombre"],
                "agregado_en": _iso(f["agregado_en"]),
            }
            for f in filas
        ]

    # --- Dominio 3 ---

    def guardar_equipo(self, nombre, datos, operador=None, ts=None):
        ahora = ts or ahora_iso()
        d = dict(datos or {})
        pol = d.get("politica_equipo") or {}
        with self._tx() as cur:
            cur.execute(
                """INSERT INTO equipos_inventario (
                    nombre, ip, zona, papel, backend, transporte, puerto_ssh, usuario_ssh,
                    huella_host, estado_alta, ttl_defecto_min, politica_equipo, activo,
                    actualizado_en, actualizado_por
                ) VALUES (
                    %s, %s::INET, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s::JSONB, %s, %s::TIMESTAMPTZ, %s
                )
                ON CONFLICT(nombre) DO UPDATE SET
                    ip = EXCLUDED.ip, zona = EXCLUDED.zona, papel = EXCLUDED.papel,
                    backend = EXCLUDED.backend, transporte = EXCLUDED.transporte,
                    puerto_ssh = EXCLUDED.puerto_ssh, usuario_ssh = EXCLUDED.usuario_ssh,
                    huella_host = EXCLUDED.huella_host, estado_alta = EXCLUDED.estado_alta,
                    ttl_defecto_min = EXCLUDED.ttl_defecto_min,
                    politica_equipo = EXCLUDED.politica_equipo, activo = EXCLUDED.activo,
                    actualizado_en = EXCLUDED.actualizado_en,
                    actualizado_por = EXCLUDED.actualizado_por""",
                (
                    nombre, d.get("ip"), d.get("zona"), d.get("papel"),
                    d.get("backend"), d.get("transporte"), d.get("puerto_ssh", 22),
                    d.get("usuario_ssh"), d.get("huella_host"),
                    d.get("estado_alta", "pendiente"), d.get("ttl_defecto_min"),
                    json.dumps(pol, ensure_ascii=False), bool(d.get("activo", True)),
                    ahora, operador,
                ),
            )
        return self.obtener_equipo(nombre)

    def _fila_equipo(self, f):
        return {
            "nombre": f["nombre"],
            "ip": str(f["ip"]) if f["ip"] is not None else None,
            "zona": f["zona"],
            "papel": f["papel"],
            "backend": f["backend"],
            "transporte": f["transporte"],
            "puerto_ssh": f["puerto_ssh"],
            "usuario_ssh": f["usuario_ssh"],
            "huella_host": f["huella_host"],
            "estado_alta": f["estado_alta"],
            "ttl_defecto_min": f["ttl_defecto_min"],
            "politica_equipo": _json_val(f["politica_equipo"]),
            "activo": bool(f["activo"]),
            "actualizado_en": _iso(f["actualizado_en"]),
            "actualizado_por": f["actualizado_por"],
        }

    def obtener_equipo(self, nombre):
        with self._tx() as cur:
            cur.execute("SELECT * FROM equipos_inventario WHERE nombre = %s", (nombre,))
            f = cur.fetchone()
            return self._fila_equipo(f) if f else None

    def listar_equipos(self, solo_activos=True):
        sql = "SELECT * FROM equipos_inventario" + (" WHERE activo = TRUE" if solo_activos else "") + " ORDER BY nombre ASC"
        with self._tx() as cur:
            cur.execute(sql)
            return [self._fila_equipo(f) for f in cur.fetchall()]

    def registrar_prueba_conectividad(self, equipo_nombre, ok, fallo_clase=None,
                                      latencia_ms=None, detalle=None, operador_nombre=None, ts=None):
        ahora = ts or ahora_iso()
        with self._tx() as cur:
            self._asegurar_particion(cur, "conectividad_pruebas", ahora)
            cur.execute(
                """INSERT INTO conectividad_pruebas
                   (probado_en, equipo_nombre, ok, fallo_clase, latencia_ms, detalle, operador_nombre)
                   VALUES (%s::TIMESTAMPTZ, %s, %s, %s, %s, %s::JSONB, %s)
                   RETURNING id""",
                (
                    ahora, equipo_nombre, bool(ok), fallo_clase, latencia_ms,
                    json.dumps(detalle or {}, ensure_ascii=False), operador_nombre,
                ),
            )
            return int(cur.fetchone()["id"])

    def ultimas_pruebas_conectividad(self, equipo_nombre=None, limite=20):
        with self._tx() as cur:
            if equipo_nombre:
                cur.execute(
                    "SELECT * FROM conectividad_pruebas WHERE equipo_nombre = %s "
                    "ORDER BY probado_en DESC, id DESC LIMIT %s",
                    (equipo_nombre, int(limite)),
                )
            else:
                cur.execute(
                    "SELECT * FROM conectividad_pruebas ORDER BY probado_en DESC, id DESC LIMIT %s",
                    (int(limite),),
                )
            filas = cur.fetchall()
        return [
            {
                "id": int(f["id"]),
                "probado_en": _iso(f["probado_en"]),
                "equipo_nombre": f["equipo_nombre"],
                "ok": bool(f["ok"]),
                "fallo_clase": f["fallo_clase"],
                "latencia_ms": f["latencia_ms"],
                "detalle": _json_val(f["detalle"]),
                "operador": f["operador_nombre"],
            }
            for f in filas
        ]

    def guardar_politica_operativa(self, dimension, clave, automatizacion, operador=None, ts=None):
        ahora = ts or ahora_iso()
        with self._tx() as cur:
            if automatizacion is None:
                cur.execute(
                    "DELETE FROM politica_operativa WHERE dimension = %s AND clave = %s",
                    (dimension, clave),
                )
            else:
                cur.execute(
                    """INSERT INTO politica_operativa (dimension, clave, automatizacion, actualizado_en, actualizado_por)
                       VALUES (%s, %s, %s, %s::TIMESTAMPTZ, %s)
                       ON CONFLICT(dimension, clave) DO UPDATE SET
                           automatizacion = EXCLUDED.automatizacion,
                           actualizado_en = EXCLUDED.actualizado_en,
                           actualizado_por = EXCLUDED.actualizado_por""",
                    (dimension, clave, automatizacion, ahora, operador),
                )

    def listar_politica_operativa(self):
        mapa = {"familia": "automatizacion_por_familia", "zona": "politicas_por_zona", "activo": "overrides_por_activo"}
        salida = {}
        with self._tx() as cur:
            cur.execute("SELECT dimension, clave, automatizacion FROM politica_operativa")
            for f in cur.fetchall():
                sec = salida.setdefault(mapa[f["dimension"]], {})
                sec[f["clave"]] = {"automatizacion": f["automatizacion"]}
        return salida

    def guardar_politica_version(self, version, yaml_contenido, sha256,
                                 aprobado_por=None, estado="borrador", ts=None):
        ahora = ts or ahora_iso()
        with self._tx() as cur:
            if estado == "activa":
                cur.execute("UPDATE politica_versiones SET estado = 'archivada' WHERE estado = 'activa'")
            cur.execute(
                """INSERT INTO politica_versiones (version, yaml_contenido, sha256, aprobado_por, estado, creado_en)
                   VALUES (%s, %s, %s, %s, %s, %s::TIMESTAMPTZ)
                   ON CONFLICT(version) DO UPDATE SET
                       yaml_contenido = EXCLUDED.yaml_contenido,
                       sha256 = EXCLUDED.sha256,
                       aprobado_por = EXCLUDED.aprobado_por,
                       estado = EXCLUDED.estado""",
                (int(version), yaml_contenido, sha256, aprobado_por, estado, ahora),
            )

    def politica_version_activa(self):
        with self._tx() as cur:
            cur.execute("SELECT * FROM politica_versiones WHERE estado = 'activa' ORDER BY version DESC LIMIT 1")
            f = cur.fetchone()
            return dict(f) if f else None

    # --- Dominio 4 ---

    def crear_operador(self, nombre, rol="analista", ts=None):
        nombre = str(nombre or "").strip()
        if not nombre:
            raise ValueError("nombre de operador vacío")
        if rol not in ROLES_VALIDOS:
            raise ValueError(f"rol inválido: {rol}")
        ahora = ts or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO operadores (nombre, rol, activo, creado_en) VALUES (%s, %s, TRUE, %s::TIMESTAMPTZ) RETURNING id",
                (nombre, rol, ahora),
            )
            return int(cur.fetchone()["id"])

    def crear_token_operador(self, operador_id, token_plano=None, etiqueta="principal",
                             expira_en=None, ts=None):
        ahora = ts or ahora_iso()
        plano = token_plano or generar_token()
        th = hash_token(plano)
        with self._tx() as cur:
            cur.execute(
                """INSERT INTO operador_tokens (operador_id, etiqueta, token_hash, creado_en, expira_en)
                   VALUES (%s, %s, %s, %s::TIMESTAMPTZ, %s::TIMESTAMPTZ) RETURNING id""",
                (int(operador_id), etiqueta, th, ahora, expira_en),
            )
            return {"id": int(cur.fetchone()["id"]), "token_plano": plano, "token_hash": th, "expira_en": expira_en}

    def validar_token(self, token_plano, ahora=None):
        ts = ahora or ahora_iso()
        try:
            th = hash_token(token_plano)
        except ValueError:
            return None
        with self._tx() as cur:
            cur.execute(
                """SELECT t.id AS token_id, t.expira_en, t.revocado_en,
                          o.id AS operador_id, o.nombre, o.rol, o.activo
                   FROM operador_tokens t
                   JOIN operadores o ON o.id = t.operador_id
                   WHERE t.token_hash = %s""",
                (th,),
            )
            f = cur.fetchone()
            if not f or not f["activo"] or f["revocado_en"] is not None:
                return None
            if f["expira_en"] is not None and _iso(f["expira_en"]) <= ts:
                return None
            cur.execute("UPDATE operador_tokens SET ultimo_uso = %s::TIMESTAMPTZ WHERE id = %s", (ts, f["token_id"]))
            return {
                "operador_id": int(f["operador_id"]),
                "nombre": f["nombre"],
                "rol": f["rol"],
                "token_id": int(f["token_id"]),
            }

    def revocar_token(self, token_id, ts=None):
        ahora = ts or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                "UPDATE operador_tokens SET revocado_en = %s::TIMESTAMPTZ WHERE id = %s AND revocado_en IS NULL",
                (ahora, int(token_id)),
            )
            return cur.rowcount > 0

    def listar_operadores(self, incluir_inactivos=True):
        ahora = ahora_iso()
        with self._tx() as cur:
            if incluir_inactivos:
                cur.execute("SELECT id, nombre, rol, activo, creado_en FROM operadores ORDER BY id ASC")
            else:
                cur.execute("SELECT id, nombre, rol, activo, creado_en FROM operadores WHERE activo = TRUE ORDER BY id ASC")
            ops = cur.fetchall()
            cur.execute(
                """SELECT id, operador_id, etiqueta, creado_en, expira_en, revocado_en, ultimo_uso
                   FROM operador_tokens ORDER BY id DESC"""
            )
            toks = cur.fetchall()
        por_op = {}
        for t in toks:
            rev = _iso(t["revocado_en"]) if t["revocado_en"] is not None else None
            exp = _iso(t["expira_en"]) if t["expira_en"] is not None else None
            por_op.setdefault(int(t["operador_id"]), []).append({
                "id": int(t["id"]),
                "etiqueta": t["etiqueta"],
                "creado_en": _iso(t["creado_en"]),
                "expira_en": exp,
                "revocado_en": rev,
                "ultimo_uso": _iso(t["ultimo_uso"]) if t["ultimo_uso"] is not None else None,
                "estado": estado_token(rev, exp, ahora=ahora),
            })
        return [
            {
                "id": int(o["id"]),
                "nombre": o["nombre"],
                "rol": o["rol"],
                "activo": bool(o["activo"]),
                "creado_en": _iso(o["creado_en"]),
                "tokens": por_op.get(int(o["id"]), []),
            }
            for o in ops
        ]

    def obtener_operador(self, operador_id=None, nombre=None):
        with self._tx() as cur:
            if operador_id is not None:
                cur.execute("SELECT id, nombre, rol, activo, creado_en FROM operadores WHERE id = %s", (int(operador_id),))
            elif nombre is not None:
                cur.execute("SELECT id, nombre, rol, activo, creado_en FROM operadores WHERE nombre = %s", (str(nombre),))
            else:
                return None
            o = cur.fetchone()
            if not o:
                return None
            return {
                "id": int(o["id"]),
                "nombre": o["nombre"],
                "rol": o["rol"],
                "activo": bool(o["activo"]),
                "creado_en": _iso(o["creado_en"]),
            }

    def actualizar_operador(self, operador_id, rol=None, activo=None, ts=None):
        if rol is not None and rol not in ROLES_VALIDOS:
            raise ValueError(f"rol inválido: {rol}")
        ahora = ts or ahora_iso()
        oid = int(operador_id)
        with self._tx() as cur:
            cur.execute("SELECT id, nombre, rol, activo, creado_en FROM operadores WHERE id = %s FOR UPDATE", (oid,))
            actual = cur.fetchone()
            if not actual:
                return None
            nuevo_rol = rol if rol is not None else actual["rol"]
            nuevo_activo = bool(activo) if activo is not None else bool(actual["activo"])
            # Protección anti-lockout: nunca dejar el sistema sin al menos un admin activo.
            if actual["rol"] == "admin" and bool(actual["activo"]) and (nuevo_rol != "admin" or not nuevo_activo):
                cur.execute("SELECT COUNT(*) AS n FROM operadores WHERE rol = 'admin' AND activo = TRUE AND id <> %s", (oid,))
                if int(cur.fetchone()["n"]) == 0:
                    raise ValueError("no se puede desactivar ni degradar al último administrador activo")
            cur.execute(
                "UPDATE operadores SET rol = %s, activo = %s WHERE id = %s",
                (nuevo_rol, nuevo_activo, oid),
            )
            if not nuevo_activo:
                cur.execute(
                    "UPDATE operador_tokens SET revocado_en = %s::TIMESTAMPTZ WHERE operador_id = %s AND revocado_en IS NULL",
                    (ahora, oid),
                )
            return {
                "id": oid,
                "nombre": actual["nombre"],
                "rol": nuevo_rol,
                "activo": nuevo_activo,
                "creado_en": _iso(actual["creado_en"]),
            }

    def revocar_tokens_operador(self, operador_id, ts=None):
        ahora = ts or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                "UPDATE operador_tokens SET revocado_en = %s::TIMESTAMPTZ WHERE operador_id = %s AND revocado_en IS NULL",
                (ahora, int(operador_id)),
            )
            return cur.rowcount

    def tiene_operadores_activos(self):
        with self._tx() as cur:
            cur.execute("SELECT 1 FROM operadores WHERE activo = TRUE LIMIT 1")
            return cur.fetchone() is not None

    def registrar_auditoria(self, categoria, dimension=None, clave=None, antes=None,
                            despues=None, motivo=None, operador_id=None,
                            operador_nombre=None, evento_indice=None, ts=None):
        ahora = ts or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                """INSERT INTO auditoria_cambios
                   (categoria, dimension, clave, antes, despues, motivo,
                    operador_id, operador_nombre, creado_en, evento_indice)
                   VALUES (%s, %s, %s, %s::JSONB, %s::JSONB, %s, %s, %s, %s::TIMESTAMPTZ, %s)
                   RETURNING id""",
                (
                    categoria, dimension, clave,
                    json.dumps(antes, ensure_ascii=False) if antes is not None else None,
                    json.dumps(despues, ensure_ascii=False) if despues is not None else None,
                    motivo, operador_id, operador_nombre, ahora, evento_indice,
                ),
            )
            return int(cur.fetchone()["id"])

    def listar_auditoria(self, categoria=None, limite=50):
        with self._tx() as cur:
            if categoria:
                cur.execute(
                    "SELECT * FROM auditoria_cambios WHERE categoria = %s ORDER BY id DESC LIMIT %s",
                    (categoria, int(limite)),
                )
            else:
                cur.execute("SELECT * FROM auditoria_cambios ORDER BY id DESC LIMIT %s", (int(limite),))
            filas = cur.fetchall()
        return [
            {
                "id": int(f["id"]),
                "categoria": f["categoria"],
                "dimension": f["dimension"],
                "clave": f["clave"],
                "antes": _json_val(f["antes"]) if f["antes"] is not None else None,
                "despues": _json_val(f["despues"]) if f["despues"] is not None else None,
                "motivo": f["motivo"],
                "operador_id": int(f["operador_id"]) if f["operador_id"] is not None else None,
                "operador": f["operador_nombre"],
                "creado_en": _iso(f["creado_en"]),
                "evento_indice": int(f["evento_indice"]) if f["evento_indice"] is not None else None,
            }
            for f in filas
        ]

    def guardar_estado(self, clave, valor, operador=None, ts=None):
        ahora = ts or ahora_iso()
        with self._tx() as cur:
            cur.execute(
                """INSERT INTO estado_sistema (clave, valor, actualizado_en, actualizado_por)
                   VALUES (%s, %s::JSONB, %s::TIMESTAMPTZ, %s)
                   ON CONFLICT(clave) DO UPDATE SET
                       valor = EXCLUDED.valor,
                       actualizado_en = EXCLUDED.actualizado_en,
                       actualizado_por = EXCLUDED.actualizado_por""",
                (clave, json.dumps(valor, ensure_ascii=False), ahora, operador),
            )

    def obtener_estado(self, clave, defecto=None):
        with self._tx() as cur:
            cur.execute("SELECT valor FROM estado_sistema WHERE clave = %s", (clave,))
            f = cur.fetchone()
            return _json_val(f["valor"]) if f else defecto
