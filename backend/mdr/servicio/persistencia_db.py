"""Puente de persistencia entre el daemon/tablero (`mdr.servicio`) y la base de datos (`mdr.datos`).

Diseño fail-safe (Fase 2):
- Si `MDR_DB_URL` no está definida, `abrir_desde_entorno()` devuelve `None` y el sistema sigue
  funcionando en modo fichero clásico sin alterar ningún comportamiento existente.
- Si `MDR_DB_URL` está definida, envuelve el repositorio con `SpoolResiliente` para que un microcorte
  de PostgreSQL jamás detenga el motor de triaje ni pierda decisiones.
- Sincroniza automáticamente decisiones, contenciones activas (con TTL), reversiones, casos/notas,
  watchlist, pausa, aprobaciones pendientes y auditoría de cambios.
"""
from datetime import datetime, timedelta, timezone
import os
import sys

from mdr import datos
from mdr.accion import contenciones as contm


def _calcular_expira_en(ts_iso, ttl_min):
    if ttl_min is None:
        return None
    try:
        mins = int(ttl_min)
        if mins <= 0:
            return None
        base = datetime.fromisoformat(str(ts_iso).replace("Z", "+00:00"))
        return (base + timedelta(minutes=mins)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (TypeError, ValueError):
        return None


class PuenteDatos:
    """Fachada operativa tolerante a fallos sobre `RepositorioDatos` + `SpoolResiliente`."""

    def __init__(self, repo, ruta_spool):
        self.repo = repo
        self.spool = datos.SpoolResiliente(repo, ruta_spool)

    def cerrar(self):
        try:
            self.spool.drenar()
        except Exception:
            pass
        self.repo.cerrar()

    def drenar_spool(self):
        try:
            return self.spool.drenar()
        except Exception as e:
            print(f"[aviso] datos: no se pudo drenar el spool ({type(e).__name__}: {e})", file=sys.stderr)
            return 0

    def estado_salud(self):
        sal = self.repo.salud()
        return {
            "activa": True,
            **sal,
            "spool_pendientes": self.spool.pendientes(),
        }

    def verificar_cadena(self):
        try:
            return self.repo.verificar_cadena()
        except Exception as e:
            return {"valida": False, "total": 0, "motivo": f"error de consulta: {e}"}

    def registrar_registro_traza(self, reg):
        """Espeja un registro recién encadenado por `traza.Cadena` hacia la BD (fail-safe)."""
        if not isinstance(reg, dict):
            return None
        tipo = reg.get("tipo") or "decision"
        ts = reg.get("timestamp") or reg.get("decidido_en") or reg.get("creado_en") or datos.ahora_iso()
        try:
            if tipo == "decision":
                res = self.spool.registrar_decision(reg, creado_en=ts)
                if isinstance(res, dict) and not res.get("en_spool"):
                    self._registrar_contencion_si_aplica(reg, res.get("indice"), ts)
                return res

            if tipo == "actualizacion_caso":
                idd = reg.get("id_decision")
                if idd:
                    ambito = "incidente" if str(idd).startswith("inc:") else "decision"
                    return self.repo.actualizar_caso(
                        clave=idd,
                        ambito=ambito,
                        estado=reg.get("estado"),
                        asignado=reg.get("asignado"),
                        nota=reg.get("nota"),
                        operador_nombre=reg.get("operador"),
                        ts=ts,
                    )
                return self.spool.registrar_evento(tipo, reg, creado_en=ts)

            if tipo == "reversion":
                res = self.spool.registrar_evento("reversion", reg, creado_en=ts)
                if reg.get("exito") and isinstance(res, dict) and not res.get("en_spool"):
                    self._marcar_contencion_por_reversion(reg, res.get("indice"), ts)
                return res

            res = self.spool.registrar_evento(tipo, reg, creado_en=ts)
            if tipo in ("auditoria_conectividad", "maniobra") and isinstance(res, dict) and not res.get("en_spool"):
                categoria = "maniobra" if tipo == "maniobra" else "conectividad"
                self.repo.registrar_auditoria(
                    categoria=categoria,
                    dimension=reg.get("dimension") or reg.get("operacion"),
                    clave=reg.get("clave") or reg.get("equipo"),
                    antes=reg.get("antes"),
                    despues=reg.get("despues") or reg.get("params"),
                    motivo=reg.get("motivo"),
                    operador_nombre=reg.get("operador"),
                    evento_indice=res.get("indice"),
                    ts=ts,
                )
            return res
        except Exception as e:
            print(f"[aviso] datos: error espejando registro ({tipo}): {type(e).__name__}: {e}", file=sys.stderr)
            return None

    def _registrar_contencion_si_aplica(self, reg, decision_indice, ts):
        orden, escalada = contm.orden_efectiva(reg)
        if not orden or not orden.get("accion_id") or not orden.get("nodo_objetivo"):
            return
        expira = _calcular_expira_en(ts, reg.get("ttl_min") or orden.get("ttl_min"))
        self.repo.registrar_contencion(
            accion_id=orden["accion_id"],
            nodo_objetivo=orden["nodo_objetivo"],
            params=orden.get("params") or {},
            decision_indice=decision_indice,
            origen_tipo="decision",
            nodo_ip=orden.get("nodo_ip"),
            backend=orden.get("backend"),
            escalada=escalada,
            aplicada_en=ts,
            expira_en=expira,
        )

    def _marcar_contencion_por_reversion(self, reg, reversion_indice, ts):
        motivo = reg.get("motivo") or ""
        estado = "expirada" if "ttl" in motivo.lower() else "revertida"
        activas = self.repo.listar_contenciones_activas()
        nodo = reg.get("nodo") or reg.get("nodo_objetivo")
        accion = reg.get("accion_id")
        for c in activas:
            if (nodo and c["nodo_objetivo"] == nodo and (not accion or c["accion_id"] == accion)):
                self.repo.marcar_contencion_revertida(
                    c["id"],
                    operador=reg.get("operador"),
                    motivo=motivo,
                    estado=estado,
                    reversion_indice=reversion_indice,
                    revertida_en=ts,
                )
                break

    # --- Operaciones directas usadas por el tablero HTTP ---

    def sincronizar_pausa(self, pausada, operador=None):
        ts = datos.ahora_iso()
        try:
            anterior = self.repo.obtener_estado("pausa_automatizacion", defecto={"pausada": False})
            nuevo = {"pausada": bool(pausada)}
            self.repo.guardar_estado("pausa_automatizacion", nuevo, operador=operador, ts=ts)
            if (anterior or {}).get("pausada") != bool(pausada):
                self.repo.registrar_auditoria(
                    categoria="pausa",
                    clave="automatizacion",
                    antes=anterior,
                    despues=nuevo,
                    operador_nombre=operador,
                    ts=ts,
                )
        except Exception as e:
            print(f"[aviso] datos: no se pudo sincronizar pausa: {type(e).__name__}: {e}", file=sys.stderr)

    def leer_pausa(self):
        try:
            est = self.repo.obtener_estado("pausa_automatizacion")
            return bool(est.get("pausada")) if isinstance(est, dict) else None
        except Exception:
            return None

    def obtener_caso(self, clave):
        return self.repo.obtener_caso(clave)

    def watchlist_listar(self):
        return self.repo.watchlist_listar()

    def watchlist_agregar(self, indicador, nota="", operador=None, ts=None):
        self.repo.watchlist_agregar(indicador, nota=nota, operador_nombre=operador, ts=ts)
        return self.repo.watchlist_listar()

    def watchlist_quitar(self, indicador):
        self.repo.watchlist_quitar(indicador)
        return self.repo.watchlist_listar()

    def encolar_aprobacion(self, decision_indice, id_decision, activo, severidad=3,
                           origen_ip=None, accion_propuesta=None, opciones=None, sla_seg=900):
        try:
            self.repo.encolar_aprobacion(
                decision_indice=decision_indice,
                id_decision=id_decision,
                activo=activo,
                severidad=severidad,
                origen_ip=origen_ip,
                accion_propuesta=accion_propuesta,
                opciones=opciones,
                sla_seg=sla_seg,
            )
        except Exception as e:
            print(f"[aviso] datos: no se pudo encolar aprobación {id_decision}: {type(e).__name__}: {e}", file=sys.stderr)

    def resolver_aprobacion(self, decision_indice, veredicto, operador_nombre, paso_esperado=None):
        return self.repo.tomar_y_resolver_aprobacion(
            decision_indice=decision_indice,
            veredicto=veredicto,
            operador_nombre=operador_nombre,
            paso_esperado=paso_esperado,
        )

    # --- Fase 3: operadores/tokens, política operativa, inventario y pruebas de conectividad ---

    def validar_token(self, token_plano):
        if not token_plano:
            return None
        try:
            return self.repo.validar_token(token_plano)
        except Exception as e:
            print(f"[aviso] datos: no se pudo validar token en BD: {type(e).__name__}: {e}", file=sys.stderr)
            return None

    def tiene_operadores_db(self):
        try:
            est = self.repo.obtener_estado("auth_db_habilitada")
            if isinstance(est, dict) and est.get("activa"):
                return True
            # También detecta automáticamente si hay operadores creados en la BD
            if hasattr(self.repo, "_conn") and self.repo.motor == "sqlite":
                f = self.repo._conn.execute("SELECT 1 FROM operadores WHERE activo = 1 LIMIT 1").fetchone()
                return f is not None
            if hasattr(self.repo, "_tx") and self.repo.motor == "postgresql":
                with self.repo._tx() as cur:
                    cur.execute("SELECT 1 FROM operadores WHERE activo = TRUE LIMIT 1")
                    return cur.fetchone() is not None
        except Exception:
            return False
        return False

    def sincronizar_politica_operativa(self, dimension, clave, antes, despues, operador=None):
        ts = datos.ahora_iso()
        try:
            self.repo.guardar_politica_operativa(dimension, clave, despues, operador=operador, ts=ts)
            self.repo.registrar_auditoria(
                categoria="politica",
                dimension=dimension,
                clave=clave,
                antes=antes,
                despues=despues,
                operador_nombre=operador,
                ts=ts,
            )
        except Exception as e:
            print(f"[aviso] datos: no se pudo sincronizar politica_operativa: {type(e).__name__}: {e}", file=sys.stderr)

    def sincronizar_equipo(self, nombre, eq, operador=None):
        ts = datos.ahora_iso()
        d = dict(eq or {})
        estado_raw = d.get("estado")
        estado_alta = "verificado" if estado_raw == "activo" else (
            estado_raw if estado_raw in ("pendiente", "verificado", "bloqueada") else "verificado"
        )
        campos_pol = {
            k: d[k] for k in (
                "acciones", "puertos_bloqueables", "puertos_protegidos",
                "servicios", "servicios_protegidos", "origenes_protegidos",
                "cuentas", "reglas_triaje", "prompt_hash",
            ) if k in d
        }
        try:
            self.repo.guardar_equipo(
                nombre,
                {
                    "ip": d.get("ip"),
                    "zona": d.get("zona"),
                    "papel": d.get("papel"),
                    "backend": d.get("backend"),
                    "transporte": d.get("transporte"),
                    "puerto_ssh": d.get("puerto") or d.get("puerto_ssh") or 22,
                    "usuario_ssh": d.get("usuario") or d.get("usuario_ssh"),
                    "huella_host": d.get("huella_host"),
                    "estado_alta": estado_alta,
                    "ttl_defecto_min": d.get("ttl_defecto_min"),
                    "politica_equipo": campos_pol,
                    "activo": True,
                },
                operador=operador,
                ts=ts,
            )
        except Exception as e:
            print(f"[aviso] datos: no se pudo sincronizar equipo {nombre}: {type(e).__name__}: {e}", file=sys.stderr)

    def sincronizar_prueba_conectividad(self, equipo_nombre, prueba, operador=None):
        p = dict(prueba or {})
        ok = bool(p.get("ok") or p.get("estado") == "verificada")
        fallo = None if ok else (p.get("fallo_clase") or p.get("estado"))
        try:
            self.repo.registrar_prueba_conectividad(
                equipo_nombre=equipo_nombre,
                ok=ok,
                fallo_clase=fallo,
                latencia_ms=p.get("latencia_ms"),
                detalle=p,
                operador_nombre=operador or p.get("por"),
                ts=p.get("en") or datos.ahora_iso(),
            )
        except Exception as e:
            print(f"[aviso] datos: no se pudo registrar prueba de {equipo_nombre}: {type(e).__name__}: {e}", file=sys.stderr)


def abrir_desde_entorno(ruta_traza=None, url=None, clave_hmac=None):
    """Abre `PuenteDatos` si hay `url` o `MDR_DB_URL`; devuelve `None` en modo solo-fichero."""
    destino = (url or os.environ.get("MDR_DB_URL") or "").strip()
    if not destino:
        return None
    clave = clave_hmac if clave_hmac is not None else os.environ.get("TRIAJE_TRAZA_CLAVE")
    repo = datos.abrir(destino, clave_hmac=clave, aplicar_migraciones=True)
    base_dir = os.path.dirname(os.path.abspath(ruta_traza)) if ruta_traza else os.getcwd()
    ruta_spool = os.path.join(base_dir, "spool_datos.jsonl")
    return PuenteDatos(repo, ruta_spool)
