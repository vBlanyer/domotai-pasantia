"""Implementación SQLite (modo WAL) de `RepositorioDatos`.

Cero dependencias externas (usa `sqlite3` de la librería estándar). Ideal para pruebas unitarias
rápidas sin contenedor y despliegues mínimos de un solo nodo, conservando exactamente el mismo
contrato y las mismas garantías append-only que `RepositorioPostgreSQL`.
"""
import json
import os
import sqlite3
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
    ip_en_red,
    normalizar_indicador,
)


class RepositorioSQLite(RepositorioDatos):
    motor = "sqlite"

    def __init__(self, ruta, clave_hmac=None, aplicar_migraciones=True):
        self.ruta = ruta
        self.clave_hmac = clave_hmac
        self._lock = threading.RLock()
        if ruta != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(ruta)), exist_ok=True)
        self._conn = sqlite3.connect(ruta, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if ruta != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._conn.execute("PRAGMA synchronous = NORMAL")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            if aplicar_migraciones:
                self._aplicar_migraciones()

    def _aplicar_migraciones(self):
        sql_path = os.path.join(DIR_MIGRACIONES, "001_inicial_sqlite.sql")
        with open(sql_path, encoding="utf-8") as f:
            self._conn.executescript(f.read())

    def cerrar(self):
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def salud(self):
        with self._lock:
            try:
                fila = self._conn.execute(
                    "SELECT COALESCE(MAX(version), 0) AS v FROM esquema_migraciones"
                ).fetchone()
                return {"ok": True, "motor": self.motor, "migracion": int(fila["v"])}
            except Exception as e:
                return {"ok": False, "motor": self.motor, "migracion": 0, "detalle": str(e)}

    # --- Helpers transaccionales ---

    def _insertar_evento_en_tx(self, tipo, payload, creado_en=None):
        ts = creado_en or ahora_iso()
        ult = self._conn.execute(
            "SELECT hash FROM traza_eventos ORDER BY indice DESC LIMIT 1"
        ).fetchone()
        hash_ant = ult["hash"] if ult else GENESIS
        h = calcular_hash(hash_ant, tipo, payload)
        firma = calcular_hmac(h, self.clave_hmac)
        cur = self._conn.execute(
            """INSERT INTO traza_eventos (creado_en, tipo, payload, hash_anterior, hash, firma_hmac)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (ts, tipo, json.dumps(payload, ensure_ascii=False), hash_ant, h, firma),
        )
        return {
            "indice": cur.lastrowid,
            "creado_en": ts,
            "tipo": tipo,
            "hash_anterior": hash_ant,
            "hash": h,
            "firma_hmac": firma,
        }

    # --- Dominio 1 ---

    def registrar_evento(self, tipo, payload, creado_en=None):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                res = self._insertar_evento_en_tx(tipo, payload, creado_en=creado_en)
                self._conn.execute("COMMIT")
                return res
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def verificar_cadena(self):
        with self._lock:
            filas = self._conn.execute(
                "SELECT indice, tipo, payload, hash_anterior, hash, firma_hmac "
                "FROM traza_eventos ORDER BY indice ASC"
            ).fetchall()
            esperado_ant = GENESIS
            for f in filas:
                if f["hash_anterior"] != esperado_ant:
                    return {
                        "valida": False,
                        "total": len(filas),
                        "roto_en": f["indice"],
                        "motivo": "hash_anterior no coincide",
                    }
                payload = json.loads(f["payload"])
                esperado_h = calcular_hash(f["hash_anterior"], f["tipo"], payload)
                if f["hash"] != esperado_h:
                    return {
                        "valida": False,
                        "total": len(filas),
                        "roto_en": f["indice"],
                        "motivo": "hash del registro alterado",
                    }
                if self.clave_hmac:
                    esperada_firma = calcular_hmac(f["hash"], self.clave_hmac)
                    if f["firma_hmac"] != esperada_firma:
                        return {
                            "valida": False,
                            "total": len(filas),
                            "roto_en": f["indice"],
                            "motivo": "firma HMAC inválida",
                        }
                esperado_ant = f["hash"]
            return {"valida": True, "total": len(filas)}

    def listar_eventos(self, limite=100, tipo=None):
        with self._lock:
            if tipo:
                filas = self._conn.execute(
                    "SELECT * FROM traza_eventos WHERE tipo = ? ORDER BY indice DESC LIMIT ?",
                    (tipo, int(limite)),
                ).fetchall()
            else:
                filas = self._conn.execute(
                    "SELECT * FROM traza_eventos ORDER BY indice DESC LIMIT ?",
                    (int(limite),),
                ).fetchall()
            return [
                {
                    "indice": f["indice"],
                    "creado_en": f["creado_en"],
                    "tipo": f["tipo"],
                    "payload": json.loads(f["payload"]),
                    "hash_anterior": f["hash_anterior"],
                    "hash": f["hash"],
                    "firma_hmac": f["firma_hmac"],
                }
                for f in filas
            ]

    def registrar_decision(self, decision, creado_en=None):
        c = extraer_campos_decision(decision, creado_en=creado_en)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                ev = self._insertar_evento_en_tx("decision", c["detalle"], creado_en=c["timestamp"])
                self._conn.execute(
                    """INSERT INTO decisiones (
                        indice, timestamp, id_decision, id_alerta, activo, zona, servicio,
                        origen_ip, origen_prefijo, origen_pais, origen_asn, origen_clasificacion,
                        familia, clase, prioridad, confianza, mitre_tecnicas,
                        accion_propuesta, accion_final, resultado_filtro, requiere_humano,
                        veredicto, veredicto_por, decidido_en, espera_humana_s,
                        ejecucion_exito, verificado, fallo_clase, justificacion,
                        version_justificador, correlacion, detalle
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?
                    )""",
                    (
                        ev["indice"], c["timestamp"], c["id_decision"], c["id_alerta"],
                        c["activo"], c["zona"], c["servicio"],
                        c["origen_ip"], c["origen_prefijo"], c["origen_pais"],
                        c["origen_asn"], c["origen_clasificacion"],
                        c["familia"], c["clase"], c["prioridad"], c["confianza"],
                        json.dumps(c["mitre_tecnicas"], ensure_ascii=False),
                        c["accion_propuesta"], c["accion_final"], c["resultado_filtro"],
                        1 if c["requiere_humano"] else 0,
                        c["veredicto"], c["veredicto_por"], c["decidido_en"], c["espera_humana_s"],
                        None if c["ejecucion_exito"] is None else (1 if c["ejecucion_exito"] else 0),
                        None if c["verificado"] is None else (1 if c["verificado"] else 0),
                        c["fallo_clase"], c["justificacion"], c["version_justificador"],
                        json.dumps(c["correlacion"], ensure_ascii=False) if c["correlacion"] is not None else None,
                        json.dumps(c["detalle"], ensure_ascii=False),
                    ),
                )
                self._conn.execute("COMMIT")
                return {**ev, "id_decision": c["id_decision"]}
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def _fila_decision(self, f):
        return {
            "indice": f["indice"],
            "timestamp": f["timestamp"],
            "id_decision": f["id_decision"],
            "id_alerta": f["id_alerta"],
            "activo": f["activo"],
            "zona": f["zona"],
            "servicio": f["servicio"],
            "origen_ip": f["origen_ip"],
            "origen_prefijo": f["origen_prefijo"],
            "origen_pais": f["origen_pais"],
            "origen_asn": f["origen_asn"],
            "origen_clasificacion": f["origen_clasificacion"],
            "familia": f["familia"],
            "clase": f["clase"],
            "prioridad": f["prioridad"],
            "confianza": f["confianza"],
            "mitre_tecnicas": json.loads(f["mitre_tecnicas"]),
            "accion_propuesta": f["accion_propuesta"],
            "accion_final": f["accion_final"],
            "resultado_filtro": f["resultado_filtro"],
            "requiere_humano": bool(f["requiere_humano"]),
            "veredicto": f["veredicto"],
            "veredicto_por": f["veredicto_por"],
            "decidido_en": f["decidido_en"],
            "espera_humana_s": f["espera_humana_s"],
            "ejecucion_exito": None if f["ejecucion_exito"] is None else bool(f["ejecucion_exito"]),
            "verificado": None if f["verificado"] is None else bool(f["verificado"]),
            "fallo_clase": f["fallo_clase"],
            "justificacion": f["justificacion"],
            "version_justificador": f["version_justificador"],
            "correlacion": json.loads(f["correlacion"]) if f["correlacion"] else None,
            "detalle": json.loads(f["detalle"]),
        }

    def obtener_decision(self, indice):
        with self._lock:
            f = self._conn.execute("SELECT * FROM decisiones WHERE indice = ?", (int(indice),)).fetchone()
            return self._fila_decision(f) if f else None

    def listar_decisiones(self, limite=50, activo=None, origen_ip=None, familia=None,
                          clase=None, desde=None, hasta=None, mitre=None):
        conds, vals = [], []
        if activo:
            conds.append("activo = ?"); vals.append(activo)
        if origen_ip:
            conds.append("origen_ip = ?"); vals.append(origen_ip)
        if familia:
            conds.append("familia = ?"); vals.append(familia)
        if clase:
            conds.append("clase = ?"); vals.append(clase)
        if desde:
            conds.append("timestamp >= ?"); vals.append(desde)
        if hasta:
            conds.append("timestamp <= ?"); vals.append(hasta)
        where = ("WHERE " + " AND ".join(conds)) if conds else ""
        sql = f"SELECT * FROM decisiones {where} ORDER BY timestamp DESC, indice DESC LIMIT ?"
        vals.append(int(limite) if not mitre else int(limite) * 5)
        with self._lock:
            filas = self._conn.execute(sql, vals).fetchall()
        res = [self._fila_decision(f) for f in filas]
        if mitre:
            res = [r for r in res if mitre in r["mitre_tecnicas"]][: int(limite)]
        return res

    def resumen_metricas(self, desde=None, hasta=None):
        conds, vals = [], []
        if desde:
            conds.append("timestamp >= ?"); vals.append(desde)
        if hasta:
            conds.append("timestamp <= ?"); vals.append(hasta)
        where = ("WHERE " + " AND ".join(conds)) if conds else ""
        with self._lock:
            filas = self._conn.execute(
                f"SELECT clase, familia, activo, veredicto, requiere_humano, mitre_tecnicas FROM decisiones {where}",
                vals,
            ).fetchall()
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
            for t in json.loads(f["mitre_tecnicas"]):
                por_mitre[t] = por_mitre.get(t, 0) + 1
        return {
            "total": len(filas),
            "escalado_humano": escaladas,
            "por_clase": por_clase,
            "por_familia": sorted(
                [{"familia": k, "n": v} for k, v in por_familia.items()],
                key=lambda x: -x["n"],
            ),
            "top_activos": sorted(
                [{"activo": k, "n": v} for k, v in por_activo.items()],
                key=lambda x: -x["n"],
            )[:10],
            "mitre": por_mitre,
            "veredictos": veredictos,
        }

    def encolar_aprobacion(self, decision_indice, id_decision, activo, severidad=3,
                           origen_ip=None, accion_propuesta=None, opciones=None,
                           sla_seg=900, encolado_en=None):
        ts = encolado_en or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """INSERT OR IGNORE INTO aprobaciones_pendientes (
                        decision_indice, id_decision, encolado_en, sla_seg, estado,
                        paso, severidad, activo, origen_ip, accion_propuesta, opciones
                    ) VALUES (?, ?, ?, ?, 'pendiente', 1, ?, ?, ?, ?, ?)""",
                    (
                        int(decision_indice), str(id_decision), ts, int(sla_seg),
                        int(severidad), str(activo), origen_ip, accion_propuesta,
                        json.dumps(opciones or [], ensure_ascii=False),
                    ),
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def listar_aprobaciones(self, estado="pendiente"):
        with self._lock:
            filas = self._conn.execute(
                "SELECT * FROM aprobaciones_pendientes WHERE estado = ? "
                "ORDER BY severidad DESC, encolado_en ASC",
                (estado,),
            ).fetchall()
            return [
                {
                    "decision_indice": f["decision_indice"],
                    "id_decision": f["id_decision"],
                    "encolado_en": f["encolado_en"],
                    "sla_seg": f["sla_seg"],
                    "estado": f["estado"],
                    "paso": f["paso"],
                    "severidad": f["severidad"],
                    "activo": f["activo"],
                    "origen_ip": f["origen_ip"],
                    "accion_propuesta": f["accion_propuesta"],
                    "opciones": json.loads(f["opciones"]),
                    "bloqueada_por": f["bloqueada_por"],
                    "resuelta_en": f["resuelta_en"],
                    "veredicto": f["veredicto"],
                    "operador_nombre": f["operador_nombre"],
                }
                for f in filas
            ]

    def tomar_y_resolver_aprobacion(self, decision_indice, veredicto, operador_nombre,
                                    paso_esperado=None, decidido_en=None):
        ts = decidido_en or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                f = self._conn.execute(
                    "SELECT * FROM aprobaciones_pendientes WHERE decision_indice = ?",
                    (int(decision_indice),),
                ).fetchone()
                if not f:
                    self._conn.execute("ROLLBACK")
                    return {"resuelta": False, "motivo": "no_encontrada"}
                if f["estado"] != "pendiente":
                    self._conn.execute("ROLLBACK")
                    return {"resuelta": False, "motivo": f"ya_{f['estado']}"}
                if paso_esperado is not None and f["paso"] != int(paso_esperado):
                    self._conn.execute("ROLLBACK")
                    return {"resuelta": False, "motivo": "paso_desactualizado"}
                self._conn.execute(
                    """UPDATE aprobaciones_pendientes
                       SET estado = 'resuelta', veredicto = ?, operador_nombre = ?,
                           bloqueada_por = ?, resuelta_en = ?
                       WHERE decision_indice = ? AND estado = 'pendiente'""",
                    (str(veredicto), operador_nombre, operador_nombre, ts, int(decision_indice)),
                )
                self._conn.execute(
                    """UPDATE decisiones
                       SET veredicto = ?, veredicto_por = ?, decidido_en = ?
                       WHERE indice = ?""",
                    (str(veredicto), operador_nombre, ts, int(decision_indice)),
                )
                self._conn.execute("COMMIT")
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
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def registrar_contencion(self, accion_id, nodo_objetivo, params, decision_indice=None,
                             origen_tipo="decision", nodo_ip=None, backend=None,
                             escalada=False, aplicada_en=None, expira_en=None):
        ts = aplicada_en or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """INSERT INTO contenciones (
                        decision_indice, origen_tipo, accion_id, nodo_objetivo, nodo_ip,
                        backend, params, escalada, estado, aplicada_en, expira_en
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'activa', ?, ?)""",
                    (
                        decision_indice, origen_tipo, accion_id, nodo_objetivo, nodo_ip,
                        backend, json.dumps(params or {}, ensure_ascii=False),
                        1 if escalada else 0, ts, expira_en,
                    ),
                )
                self._conn.execute("COMMIT")
                return cur.lastrowid
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def _fila_contencion(self, f):
        return {
            "id": f["id"],
            "decision_indice": f["decision_indice"],
            "origen_tipo": f["origen_tipo"],
            "accion_id": f["accion_id"],
            "nodo_objetivo": f["nodo_objetivo"],
            "nodo_ip": f["nodo_ip"],
            "backend": f["backend"],
            "params": json.loads(f["params"]),
            "escalada": bool(f["escalada"]),
            "estado": f["estado"],
            "aplicada_en": f["aplicada_en"],
            "expira_en": f["expira_en"],
            "revertida_en": f["revertida_en"],
            "revertida_por": f["revertida_por"],
            "motivo_reversion": f["motivo_reversion"],
            "reversion_indice": f["reversion_indice"],
        }

    def listar_contenciones_activas(self):
        with self._lock:
            filas = self._conn.execute(
                "SELECT * FROM contenciones WHERE estado = 'activa' ORDER BY aplicada_en DESC"
            ).fetchall()
            return [self._fila_contencion(f) for f in filas]

    def marcar_contencion_revertida(self, contencion_id, operador=None, motivo=None,
                                    estado="revertida", reversion_indice=None, revertida_en=None):
        ts = revertida_en or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """UPDATE contenciones
                       SET estado = ?, revertida_en = ?, revertida_por = ?,
                           motivo_reversion = ?, reversion_indice = ?
                       WHERE id = ? AND estado = 'activa'""",
                    (estado, ts, operador, motivo, reversion_indice, int(contencion_id)),
                )
                self._conn.execute("COMMIT")
                return cur.rowcount > 0
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def expirar_contenciones_vencidas(self, ahora=None):
        ts = ahora or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                vencidas = self._conn.execute(
                    "SELECT * FROM contenciones WHERE estado = 'activa' "
                    "AND expira_en IS NOT NULL AND expira_en <= ?",
                    (ts,),
                ).fetchall()
                ids = [f["id"] for f in vencidas]
                if ids:
                    ph = ",".join("?" for _ in ids)
                    self._conn.execute(
                        f"UPDATE contenciones SET estado = 'expirada', revertida_en = ?, "
                        f"motivo_reversion = 'ttl_expirado' WHERE id IN ({ph})",
                        [ts, *ids],
                    )
                self._conn.execute("COMMIT")
                return [self._fila_contencion(f) for f in vencidas]
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    # --- Dominio 2 ---

    def actualizar_caso(self, clave, ambito="decision", estado=None, asignado=None,
                        nota=None, operador_id=None, operador_nombre=None, ts=None):
        ahora = ts or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                ev = self._insertar_evento_en_tx(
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
                actual = self._conn.execute(
                    "SELECT estado, asignado FROM casos WHERE clave = ?", (clave,)
                ).fetchone()
                nuevo_estado = estado or (actual["estado"] if actual else "nuevo")
                nuevo_asig = asignado if asignado is not None else (actual["asignado"] if actual else None)
                self._conn.execute(
                    """INSERT INTO casos (clave, ambito, estado, asignado, actualizado_en)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(clave) DO UPDATE SET
                           estado = excluded.estado,
                           asignado = excluded.asignado,
                           actualizado_en = excluded.actualizado_en""",
                    (clave, ambito, nuevo_estado, nuevo_asig, ahora),
                )
                if nota:
                    self._conn.execute(
                        """INSERT INTO caso_notas (caso_clave, texto, operador_id, operador_nombre, creado_en, evento_indice)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (clave, nota, operador_id, operador_nombre, ahora, ev["indice"]),
                    )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return self.obtener_caso(clave)

    def obtener_caso(self, clave):
        with self._lock:
            c = self._conn.execute("SELECT * FROM casos WHERE clave = ?", (clave,)).fetchone()
            if not c:
                return {"clave": clave, "ambito": "incidente" if str(clave).startswith("inc:") else "decision",
                        "estado": "nuevo", "asignado": None, "notas": [], "actualizado_en": None}
            notas = self._conn.execute(
                "SELECT texto, operador_nombre, creado_en, evento_indice FROM caso_notas "
                "WHERE caso_clave = ? ORDER BY creado_en ASC, id ASC",
                (clave,),
            ).fetchall()
            return {
                "clave": c["clave"],
                "ambito": c["ambito"],
                "estado": c["estado"],
                "asignado": c["asignado"],
                "actualizado_en": c["actualizado_en"],
                "notas": [
                    {
                        "texto": n["texto"],
                        "operador": n["operador_nombre"],
                        "decidido_en": n["creado_en"],
                        "evento_indice": n["evento_indice"],
                    }
                    for n in notas
                ],
            }

    def watchlist_agregar(self, indicador, nota="", operador_id=None, operador_nombre=None, ts=None):
        norm = normalizar_indicador(indicador)
        ahora = ts or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """INSERT INTO watchlist (indicador, nota, operador_id, operador_nombre, agregado_en)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(indicador) DO UPDATE SET
                           nota = excluded.nota,
                           operador_id = excluded.operador_id,
                           operador_nombre = excluded.operador_nombre,
                           agregado_en = excluded.agregado_en""",
                    (norm, str(nota or "")[:200], operador_id, operador_nombre, ahora),
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return {"indicador": norm, "nota": str(nota or "")[:200], "operador": operador_nombre, "agregado_en": ahora}

    def watchlist_quitar(self, indicador):
        norm = normalizar_indicador(indicador)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute("DELETE FROM watchlist WHERE indicador = ?", (norm,))
                self._conn.execute("COMMIT")
                return cur.rowcount > 0
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def watchlist_listar(self):
        with self._lock:
            filas = self._conn.execute(
                "SELECT indicador, nota, operador_nombre, agregado_en FROM watchlist ORDER BY agregado_en DESC"
            ).fetchall()
            return [
                {
                    "indicador": f["indicador"],
                    "nota": f["nota"],
                    "operador": f["operador_nombre"],
                    "agregado_en": f["agregado_en"],
                }
                for f in filas
            ]

    def watchlist_coincide(self, ip):
        return [e for e in self.watchlist_listar() if ip_en_red(ip, e["indicador"])]

    # --- Dominio 3 ---

    def guardar_equipo(self, nombre, datos, operador=None, ts=None):
        ahora = ts or ahora_iso()
        d = dict(datos or {})
        pol = d.get("politica_equipo") or {}
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """INSERT INTO equipos_inventario (
                        nombre, ip, zona, papel, backend, transporte, puerto_ssh, usuario_ssh,
                        huella_host, estado_alta, ttl_defecto_min, politica_equipo, activo,
                        actualizado_en, actualizado_por
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(nombre) DO UPDATE SET
                        ip = excluded.ip, zona = excluded.zona, papel = excluded.papel,
                        backend = excluded.backend, transporte = excluded.transporte,
                        puerto_ssh = excluded.puerto_ssh, usuario_ssh = excluded.usuario_ssh,
                        huella_host = excluded.huella_host, estado_alta = excluded.estado_alta,
                        ttl_defecto_min = excluded.ttl_defecto_min,
                        politica_equipo = excluded.politica_equipo, activo = excluded.activo,
                        actualizado_en = excluded.actualizado_en,
                        actualizado_por = excluded.actualizado_por""",
                    (
                        nombre, d.get("ip"), d.get("zona"), d.get("papel"),
                        d.get("backend"), d.get("transporte"), d.get("puerto_ssh", 22),
                        d.get("usuario_ssh"), d.get("huella_host"),
                        d.get("estado_alta", "pendiente"), d.get("ttl_defecto_min"),
                        json.dumps(pol, ensure_ascii=False), 1 if d.get("activo", True) else 0,
                        ahora, operador,
                    ),
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return self.obtener_equipo(nombre)

    def _fila_equipo(self, f):
        return {
            "nombre": f["nombre"],
            "ip": f["ip"],
            "zona": f["zona"],
            "papel": f["papel"],
            "backend": f["backend"],
            "transporte": f["transporte"],
            "puerto_ssh": f["puerto_ssh"],
            "usuario_ssh": f["usuario_ssh"],
            "huella_host": f["huella_host"],
            "estado_alta": f["estado_alta"],
            "ttl_defecto_min": f["ttl_defecto_min"],
            "politica_equipo": json.loads(f["politica_equipo"]),
            "activo": bool(f["activo"]),
            "actualizado_en": f["actualizado_en"],
            "actualizado_por": f["actualizado_por"],
        }

    def obtener_equipo(self, nombre):
        with self._lock:
            f = self._conn.execute("SELECT * FROM equipos_inventario WHERE nombre = ?", (nombre,)).fetchone()
            return self._fila_equipo(f) if f else None

    def listar_equipos(self, solo_activos=True):
        with self._lock:
            sql = "SELECT * FROM equipos_inventario" + (" WHERE activo = 1" if solo_activos else "") + " ORDER BY nombre ASC"
            return [self._fila_equipo(f) for f in self._conn.execute(sql).fetchall()]

    def registrar_prueba_conectividad(self, equipo_nombre, ok, fallo_clase=None,
                                      latencia_ms=None, detalle=None, operador_nombre=None, ts=None):
        ahora = ts or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """INSERT INTO conectividad_pruebas
                       (probado_en, equipo_nombre, ok, fallo_clase, latencia_ms, detalle, operador_nombre)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        ahora, equipo_nombre, 1 if ok else 0, fallo_clase, latencia_ms,
                        json.dumps(detalle or {}, ensure_ascii=False), operador_nombre,
                    ),
                )
                self._conn.execute("COMMIT")
                return cur.lastrowid
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def ultimas_pruebas_conectividad(self, equipo_nombre=None, limite=20):
        with self._lock:
            if equipo_nombre:
                filas = self._conn.execute(
                    "SELECT * FROM conectividad_pruebas WHERE equipo_nombre = ? "
                    "ORDER BY probado_en DESC, id DESC LIMIT ?",
                    (equipo_nombre, int(limite)),
                ).fetchall()
            else:
                filas = self._conn.execute(
                    "SELECT * FROM conectividad_pruebas ORDER BY probado_en DESC, id DESC LIMIT ?",
                    (int(limite),),
                ).fetchall()
            return [
                {
                    "id": f["id"],
                    "probado_en": f["probado_en"],
                    "equipo_nombre": f["equipo_nombre"],
                    "ok": bool(f["ok"]),
                    "fallo_clase": f["fallo_clase"],
                    "latencia_ms": f["latencia_ms"],
                    "detalle": json.loads(f["detalle"]),
                    "operador": f["operador_nombre"],
                }
                for f in filas
            ]

    def guardar_politica_operativa(self, dimension, clave, automatizacion, operador=None, ts=None):
        ahora = ts or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if automatizacion is None:
                    self._conn.execute(
                        "DELETE FROM politica_operativa WHERE dimension = ? AND clave = ?",
                        (dimension, clave),
                    )
                else:
                    self._conn.execute(
                        """INSERT INTO politica_operativa (dimension, clave, automatizacion, actualizado_en, actualizado_por)
                           VALUES (?, ?, ?, ?, ?)
                           ON CONFLICT(dimension, clave) DO UPDATE SET
                               automatizacion = excluded.automatizacion,
                               actualizado_en = excluded.actualizado_en,
                               actualizado_por = excluded.actualizado_por""",
                        (dimension, clave, automatizacion, ahora, operador),
                    )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def listar_politica_operativa(self):
        mapa = {"familia": "automatizacion_por_familia", "zona": "politicas_por_zona", "activo": "overrides_por_activo"}
        salida = {}
        with self._lock:
            for f in self._conn.execute("SELECT dimension, clave, automatizacion FROM politica_operativa").fetchall():
                sec = salida.setdefault(mapa[f["dimension"]], {})
                sec[f["clave"]] = {"automatizacion": f["automatizacion"]}
        return salida

    def guardar_politica_version(self, version, yaml_contenido, sha256,
                                 aprobado_por=None, estado="borrador", ts=None):
        ahora = ts or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if estado == "activa":
                    self._conn.execute("UPDATE politica_versiones SET estado = 'archivada' WHERE estado = 'activa'")
                self._conn.execute(
                    """INSERT INTO politica_versiones (version, yaml_contenido, sha256, aprobado_por, estado, creado_en)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(version) DO UPDATE SET
                           yaml_contenido = excluded.yaml_contenido,
                           sha256 = excluded.sha256,
                           aprobado_por = excluded.aprobado_por,
                           estado = excluded.estado""",
                    (int(version), yaml_contenido, sha256, aprobado_por, estado, ahora),
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def politica_version_activa(self):
        with self._lock:
            f = self._conn.execute(
                "SELECT * FROM politica_versiones WHERE estado = 'activa' ORDER BY version DESC LIMIT 1"
            ).fetchone()
            return dict(f) if f else None

    # --- Dominio 4 ---

    def crear_operador(self, nombre, rol="analista", ts=None):
        nombre = str(nombre or "").strip()
        if not nombre:
            raise ValueError("nombre de operador vacío")
        if rol not in ROLES_VALIDOS:
            raise ValueError(f"rol inválido: {rol}")
        ahora = ts or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "INSERT INTO operadores (nombre, rol, activo, creado_en) VALUES (?, ?, 1, ?)",
                    (nombre, rol, ahora),
                )
                self._conn.execute("COMMIT")
                return cur.lastrowid
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def crear_token_operador(self, operador_id, token_plano=None, etiqueta="principal",
                             expira_en=None, ts=None):
        ahora = ts or ahora_iso()
        plano = token_plano or generar_token()
        th = hash_token(plano)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """INSERT INTO operador_tokens (operador_id, etiqueta, token_hash, creado_en, expira_en)
                       VALUES (?, ?, ?, ?, ?)""",
                    (int(operador_id), etiqueta, th, ahora, expira_en),
                )
                self._conn.execute("COMMIT")
                return {"id": cur.lastrowid, "token_plano": plano, "token_hash": th, "expira_en": expira_en}
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def validar_token(self, token_plano, ahora=None):
        ts = ahora or ahora_iso()
        try:
            th = hash_token(token_plano)
        except ValueError:
            return None
        with self._lock:
            f = self._conn.execute(
                """SELECT t.id AS token_id, t.expira_en, t.revocado_en,
                          o.id AS operador_id, o.nombre, o.rol, o.activo
                   FROM operador_tokens t
                   JOIN operadores o ON o.id = t.operador_id
                   WHERE t.token_hash = ?""",
                (th,),
            ).fetchone()
            if not f or not f["activo"] or f["revocado_en"] is not None:
                return None
            if f["expira_en"] is not None and f["expira_en"] <= ts:
                return None
            self._conn.execute("UPDATE operador_tokens SET ultimo_uso = ? WHERE id = ?", (ts, f["token_id"]))
            return {
                "operador_id": f["operador_id"],
                "nombre": f["nombre"],
                "rol": f["rol"],
                "token_id": f["token_id"],
            }

    def revocar_token(self, token_id, ts=None):
        ahora = ts or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "UPDATE operador_tokens SET revocado_en = ? WHERE id = ? AND revocado_en IS NULL",
                    (ahora, int(token_id)),
                )
                self._conn.execute("COMMIT")
                return cur.rowcount > 0
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def listar_operadores(self, incluir_inactivos=True):
        ahora = ahora_iso()
        with self._lock:
            if incluir_inactivos:
                ops = self._conn.execute(
                    "SELECT id, nombre, rol, activo, creado_en FROM operadores ORDER BY id ASC"
                ).fetchall()
            else:
                ops = self._conn.execute(
                    "SELECT id, nombre, rol, activo, creado_en FROM operadores WHERE activo = 1 ORDER BY id ASC"
                ).fetchall()
            toks = self._conn.execute(
                """SELECT id, operador_id, etiqueta, creado_en, expira_en, revocado_en, ultimo_uso
                   FROM operador_tokens ORDER BY id DESC"""
            ).fetchall()
        por_op = {}
        for t in toks:
            por_op.setdefault(int(t["operador_id"]), []).append({
                "id": int(t["id"]),
                "etiqueta": t["etiqueta"],
                "creado_en": t["creado_en"],
                "expira_en": t["expira_en"],
                "revocado_en": t["revocado_en"],
                "ultimo_uso": t["ultimo_uso"],
                "estado": estado_token(t["revocado_en"], t["expira_en"], ahora=ahora),
            })
        return [
            {
                "id": int(o["id"]),
                "nombre": o["nombre"],
                "rol": o["rol"],
                "activo": bool(o["activo"]),
                "creado_en": o["creado_en"],
                "tokens": por_op.get(int(o["id"]), []),
            }
            for o in ops
        ]

    def obtener_operador(self, operador_id=None, nombre=None):
        with self._lock:
            if operador_id is not None:
                o = self._conn.execute(
                    "SELECT id, nombre, rol, activo, creado_en FROM operadores WHERE id = ?",
                    (int(operador_id),),
                ).fetchone()
            elif nombre is not None:
                o = self._conn.execute(
                    "SELECT id, nombre, rol, activo, creado_en FROM operadores WHERE nombre = ?",
                    (str(nombre),),
                ).fetchone()
            else:
                return None
            if not o:
                return None
            return {
                "id": int(o["id"]),
                "nombre": o["nombre"],
                "rol": o["rol"],
                "activo": bool(o["activo"]),
                "creado_en": o["creado_en"],
            }

    def actualizar_operador(self, operador_id, rol=None, activo=None, ts=None):
        if rol is not None and rol not in ROLES_VALIDOS:
            raise ValueError(f"rol inválido: {rol}")
        ahora = ts or ahora_iso()
        oid = int(operador_id)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                actual = self._conn.execute(
                    "SELECT id, nombre, rol, activo, creado_en FROM operadores WHERE id = ?",
                    (oid,),
                ).fetchone()
                if not actual:
                    self._conn.execute("ROLLBACK")
                    return None
                nuevo_rol = rol if rol is not None else actual["rol"]
                nuevo_activo = bool(activo) if activo is not None else bool(actual["activo"])
                if actual["rol"] == "admin" and bool(actual["activo"]) and (nuevo_rol != "admin" or not nuevo_activo):
                    n = self._conn.execute(
                        "SELECT COUNT(*) AS n FROM operadores WHERE rol = 'admin' AND activo = 1 AND id <> ?",
                        (oid,),
                    ).fetchone()["n"]
                    if int(n) == 0:
                        raise ValueError("no se puede desactivar ni degradar al último administrador activo")
                self._conn.execute(
                    "UPDATE operadores SET rol = ?, activo = ? WHERE id = ?",
                    (nuevo_rol, 1 if nuevo_activo else 0, oid),
                )
                if not nuevo_activo:
                    self._conn.execute(
                        "UPDATE operador_tokens SET revocado_en = ? WHERE operador_id = ? AND revocado_en IS NULL",
                        (ahora, oid),
                    )
                self._conn.execute("COMMIT")
                return {
                    "id": oid,
                    "nombre": actual["nombre"],
                    "rol": nuevo_rol,
                    "activo": nuevo_activo,
                    "creado_en": actual["creado_en"],
                }
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def revocar_tokens_operador(self, operador_id, ts=None):
        ahora = ts or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "UPDATE operador_tokens SET revocado_en = ? WHERE operador_id = ? AND revocado_en IS NULL",
                    (ahora, int(operador_id)),
                )
                self._conn.execute("COMMIT")
                return cur.rowcount
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def tiene_operadores_activos(self):
        with self._lock:
            f = self._conn.execute("SELECT 1 FROM operadores WHERE activo = 1 LIMIT 1").fetchone()
            return f is not None

    def registrar_auditoria(self, categoria, dimension=None, clave=None, antes=None,
                            despues=None, motivo=None, operador_id=None,
                            operador_nombre=None, evento_indice=None, ts=None):
        ahora = ts or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """INSERT INTO auditoria_cambios
                       (categoria, dimension, clave, antes, despues, motivo,
                        operador_id, operador_nombre, creado_en, evento_indice)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        categoria, dimension, clave,
                        json.dumps(antes, ensure_ascii=False) if antes is not None else None,
                        json.dumps(despues, ensure_ascii=False) if despues is not None else None,
                        motivo, operador_id, operador_nombre, ahora, evento_indice,
                    ),
                )
                self._conn.execute("COMMIT")
                return cur.lastrowid
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def listar_auditoria(self, categoria=None, limite=50):
        with self._lock:
            if categoria:
                filas = self._conn.execute(
                    "SELECT * FROM auditoria_cambios WHERE categoria = ? ORDER BY id DESC LIMIT ?",
                    (categoria, int(limite)),
                ).fetchall()
            else:
                filas = self._conn.execute(
                    "SELECT * FROM auditoria_cambios ORDER BY id DESC LIMIT ?",
                    (int(limite),),
                ).fetchall()
            return [
                {
                    "id": f["id"],
                    "categoria": f["categoria"],
                    "dimension": f["dimension"],
                    "clave": f["clave"],
                    "antes": json.loads(f["antes"]) if f["antes"] is not None else None,
                    "despues": json.loads(f["despues"]) if f["despues"] is not None else None,
                    "motivo": f["motivo"],
                    "operador_id": f["operador_id"],
                    "operador": f["operador_nombre"],
                    "creado_en": f["creado_en"],
                    "evento_indice": f["evento_indice"],
                }
                for f in filas
            ]

    def guardar_estado(self, clave, valor, operador=None, ts=None):
        ahora = ts or ahora_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """INSERT INTO estado_sistema (clave, valor, actualizado_en, actualizado_por)
                       VALUES (?, ?, ?, ?)
                       ON CONFLICT(clave) DO UPDATE SET
                           valor = excluded.valor,
                           actualizado_en = excluded.actualizado_en,
                           actualizado_por = excluded.actualizado_por""",
                    (clave, json.dumps(valor, ensure_ascii=False), ahora, operador),
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def obtener_estado(self, clave, defecto=None):
        with self._lock:
            f = self._conn.execute("SELECT valor FROM estado_sistema WHERE clave = ?", (clave,)).fetchone()
            return json.loads(f["valor"]) if f else defecto
