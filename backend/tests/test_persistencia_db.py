"""Pruebas de integración de Fase 2: `traza.Cadena`, `stream` y `tablero` conectados a `mdr.datos`."""
import http.client
import json
import os
import tempfile
import threading
import unittest

from mdr.servicio import persistencia_db, tablero, traza


def _http(puerto, metodo, ruta, cuerpo=None, token=None):
    c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=5)
    headers = {"Host": f"127.0.0.1:{puerto}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = None
    if cuerpo is not None:
        body = json.dumps(cuerpo).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(body))
    c.request(metodo, ruta, body=body, headers=headers)
    r = c.getresponse()
    data = json.loads(r.read().decode("utf-8"))
    c.close()
    return r.status, data


class TestPersistenciaDBFase2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta_traza = os.path.join(self.tmp.name, "trazas.jsonl")
        self.db_url = f"sqlite:///{os.path.join(self.tmp.name, 'mdr.db')}"
        self.puente = persistencia_db.abrir_desde_entorno(
            ruta_traza=self.ruta_traza, url=self.db_url, clave_hmac="clave-fase2"
        )

    def tearDown(self):
        self.puente.cerrar()
        self.tmp.cleanup()

    def test_sin_mdr_db_url_devuelve_none(self):
        viejo = os.environ.pop("MDR_DB_URL", None)
        try:
            self.assertIsNone(persistencia_db.abrir_desde_entorno(ruta_traza=self.ruta_traza))
        finally:
            if viejo is not None:
                os.environ["MDR_DB_URL"] = viejo

    def test_cadena_espeja_decision_contencion_reversion_caso_y_auditoria(self):
        with traza.abrir_append(self.ruta_traza) as f:
            cad = traza.Cadena(f, traza.GENESIS, ruta=self.ruta_traza, puente_db=self.puente)
            cad.escribir({
                "tipo": "decision",
                "id_decision": "BCO-20261202-0001",
                "timestamp": "2026-12-02T12:00:00Z",
                "activo": "web-banking",
                "clase": "vp_intento_acceso",
                "prioridad": 4,
                "confianza": 0.95,
                "accion_propuesta": "BLOQUEAR_IP",
                "accion_final": "BLOQUEAR_IP",
                "requiere_humano": False,
                "ttl_min": 30,
                "contexto": {"origen_ip": "203.0.113.9", "familia": "acceso_credenciales", "mitre": ["T1110.001"]},
                "orden": {
                    "accion_id": "BLOQUEAR_IP",
                    "nodo_objetivo": "web-banking",
                    "nodo_ip": "10.10.0.10",
                    "params": {"ip": "203.0.113.9"},
                    "backend": "iptables",
                },
                "ejecucion": {"exito": True},
                "verificacion": {"verificado": True},
            })
            cad.escribir({
                "tipo": "actualizacion_caso",
                "id_decision": "BCO-20261202-0001",
                "estado": "en_revision",
                "asignado": "ana",
                "nota": "Revisando logs SSH",
                "operador": "ana",
                "decidido_en": "2026-12-02T12:02:00Z",
            })
            cad.escribir({
                "tipo": "auditoria_conectividad",
                "dimension": "papel",
                "clave": "web-banking",
                "antes": "servidor",
                "despues": "servidor_web",
                "operador": "ana",
                "timestamp": "2026-12-02T12:03:00Z",
            })
            cad.escribir({
                "tipo": "reversion",
                "exito": True,
                "indice_revertido": 0,
                "accion_id": "BLOQUEAR_IP",
                "nodo": "web-banking",
                "motivo": "des-bloqueo manual",
                "operador": "ana",
                "timestamp": "2026-12-02T12:05:00Z",
            })

        # Tanto la traza JSONL como la cadena en BD son 100% válidas
        self.assertTrue(traza.verificar(traza.leer_registros(self.ruta_traza))["valida"])
        ver_bd = self.puente.verificar_cadena()
        self.assertTrue(ver_bd["valida"], ver_bd)
        self.assertEqual(ver_bd["total"], 4)

        # Decisión proyectada en BD
        decs = self.puente.repo.listar_decisiones(activo="web-banking")
        self.assertEqual(len(decs), 1)
        self.assertEqual(decs[0]["id_decision"], "BCO-20261202-0001")

        # Contención fue creada y luego revertida automáticamente por el evento `reversion`
        self.assertEqual(self.puente.repo.listar_contenciones_activas(), [])

        # Caso plegado en BD
        caso = self.puente.obtener_caso("BCO-20261202-0001")
        self.assertEqual(caso["estado"], "en_revision")
        self.assertEqual(caso["asignado"], "ana")
        self.assertEqual(len(caso["notas"]), 1)

        # Auditoría de conectividad registrada
        aud = self.puente.repo.listar_auditoria(categoria="conectividad")
        self.assertEqual(len(aud), 1)
        self.assertEqual(aud[0]["clave"], "web-banking")

    def test_tablero_http_usa_bd_en_healthz_estado_watchlist_pausa_caso_y_verificar(self):
        with traza.abrir_append(self.ruta_traza) as f:
            cad = traza.Cadena(f, traza.GENESIS, ruta=self.ruta_traza, puente_db=self.puente)
            cad.escribir({
                "tipo": "actualizacion_caso",
                "id_decision": "BCO-99",
                "estado": "resuelto",
                "asignado": "luis",
                "nota": "Cerrado en BD",
                "operador": "luis",
                "decidido_en": "2026-12-02T12:10:00Z",
            })

        srv = tablero.crear_servidor(
            tablero.EstadoTablero(),
            self.ruta_traza,
            puerto=0,
            watchlist_ruta=None,  # funciona solo con BD
            puente_db=self.puente,
        )
        puerto = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            st, hz = _http(puerto, "GET", "/healthz")
            self.assertEqual(st, 200)
            self.assertTrue(hz["bd"]["activa"])
            self.assertTrue(hz["bd"]["ok"])
            self.assertEqual(hz["bd"]["migracion"], 1)

            # Fail-closed: con BD activa y sin operadores/token, toda la API devuelve 401
            st_unauth, _ = _http(puerto, "GET", "/api/bd/estado")
            self.assertEqual(st_unauth, 401)

            # Creamos un operador admin en BD para autenticar el resto de la prueba
            creado = self.puente.crear_operador_con_token("admin-test", rol="admin")
            tok = creado["token"]["token_plano"]
            self.assertTrue(tok.startswith("mdr_"))

            st, bd_est = _http(puerto, "GET", "/api/bd/estado", token=tok)
            self.assertEqual(st, 200)
            self.assertTrue(bd_est["activa"])
            self.assertEqual(bd_est["motor"], "sqlite")

            st, wl = _http(puerto, "POST", "/api/watchlist", {"indicador": "203.0.113.0/24", "nota": "Botnet"}, token=tok)
            self.assertEqual(st, 200)
            self.assertEqual(wl[0]["indicador"], "203.0.113.0/24")

            st, wl_get = _http(puerto, "GET", "/api/watchlist", token=tok)
            self.assertEqual(st, 200)
            self.assertEqual(len(wl_get), 1)

            st, p = _http(puerto, "POST", "/api/pausa", {"pausar": True}, token=tok)
            self.assertEqual(st, 200)
            self.assertTrue(p["pausada"])
            self.assertTrue(self.puente.leer_pausa())
            aud_pausa = self.puente.repo.listar_auditoria(categoria="pausa")
            self.assertEqual(len(aud_pausa), 1)
            self.assertEqual(aud_pausa[0]["operador"], "admin-test")

            st, caso = _http(puerto, "GET", "/api/caso/BCO-99", token=tok)
            self.assertEqual(st, 200)
            self.assertEqual(caso["estado"], "resuelto")
            self.assertEqual(caso["notas"][0]["texto"], "Cerrado en BD")

            st, ver = _http(puerto, "GET", "/api/verificar", token=tok)
            self.assertEqual(st, 200)
            self.assertTrue(ver["ok"])
            self.assertTrue(ver["bd_cadena"]["valida"])
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)

    def test_auth_unificada_rbac_y_gestion_operadores_web(self):
        admin_res = self.puente.crear_operador_con_token("root-soc", rol="admin")
        tok_admin = admin_res["token"]["token_plano"]
        admin_id = admin_res["operador"]["id"]

        srv = tablero.crear_servidor(
            tablero.EstadoTablero(),
            self.ruta_traza,
            puerto=0,
            watchlist_ruta=None,
            puente_db=self.puente,
        )
        puerto = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            # 1. /api/sesion con admin devuelve rol y gestion_operadores=True
            st, ses = _http(puerto, "GET", "/api/sesion", token=tok_admin)
            self.assertEqual(st, 200)
            self.assertEqual(ses["operador"], "root-soc")
            self.assertEqual(ses["rol"], "admin")
            self.assertTrue(ses["gestion_operadores"])

            # 2. Admin crea operador SOC y analista solo lectura vía API
            st, op_creado = _http(
                puerto, "POST", "/api/operadores",
                {"nombre": "sofia.soc", "rol": "operador", "etiqueta": "portatil", "dias": 90},
                token=tok_admin,
            )
            self.assertEqual(st, 201)
            tok_op = op_creado["token"]["token_plano"]
            op_id = op_creado["operador"]["id"]

            st, ana_creado = _http(
                puerto, "POST", "/api/operadores",
                {"nombre": "carlos.aud", "rol": "analista", "etiqueta": "auditoria"},
                token=tok_admin,
            )
            self.assertEqual(st, 201)
            tok_ana = ana_creado["token"]["token_plano"]
            tok_ana_id = ana_creado["token"]["id"]

            # 3. RBAC analista: puede leer, NO puede mutar ni listar operadores
            self.assertEqual(_http(puerto, "GET", "/api/watchlist", token=tok_ana)[0], 200)
            self.assertEqual(_http(puerto, "GET", "/api/operadores", token=tok_ana)[0], 403)
            st, err = _http(puerto, "POST", "/api/pausa", {"pausar": True}, token=tok_ana)
            self.assertEqual(st, 403)
            self.assertEqual(err["rol_requerido"], "operador")
            self.assertEqual(err["tu_rol"], "analista")
            self.assertEqual(_http(puerto, "POST", "/api/watchlist", {"indicador": "198.51.100.1"}, token=tok_ana)[0], 403)

            # 4. RBAC operador: puede operar SOC (pausa/watchlist), NO puede gestionar operadores ni editar política
            self.assertEqual(_http(puerto, "POST", "/api/pausa", {"pausar": True}, token=tok_op)[0], 200)
            self.assertEqual(_http(puerto, "POST", "/api/watchlist", {"indicador": "198.51.100.2"}, token=tok_op)[0], 200)
            self.assertEqual(_http(puerto, "GET", "/api/operadores", token=tok_op)[0], 403)
            self.assertEqual(_http(puerto, "POST", "/api/politica", {"dimension": "familia", "clave": "bruteforce", "automatizacion": "humano_siempre"}, token=tok_op)[0], 403)

            # 5. Admin lista operadores (nunca devuelve token_hash ni token_plano)
            st, lista = _http(puerto, "GET", "/api/operadores", token=tok_admin)
            self.assertEqual(st, 200)
            self.assertEqual(len(lista["operadores"]), 3)
            for o in lista["operadores"]:
                for t in o["tokens"]:
                    self.assertNotIn("token_hash", t)
                    self.assertNotIn("token_plano", t)

            # 6. Anti-lockout: no se puede degradar ni desactivar al último admin activo
            st, err = _http(puerto, "POST", "/api/operadores/actualizar", {"operador_id": admin_id, "rol": "operador"}, token=tok_admin)
            self.assertEqual(st, 400)
            self.assertIn("último administrador", err["error"])
            st, _ = _http(puerto, "POST", "/api/operadores/actualizar", {"operador_id": admin_id, "activo": False}, token=tok_admin)
            self.assertEqual(st, 400)

            # 7. Rotación y revocación inmediata en caliente
            st, rot = _http(puerto, "POST", "/api/operadores/token", {"operador_id": op_id, "etiqueta": "rotado", "dias": 30}, token=tok_admin)
            self.assertEqual(st, 201)
            tok_op_nuevo = rot["token"]["token_plano"]
            self.assertEqual(_http(puerto, "GET", "/api/sesion", token=tok_op_nuevo)[0], 200)

            self.assertEqual(_http(puerto, "POST", "/api/operadores/revocar", {"token_id": tok_ana_id}, token=tok_admin)[0], 200)
            self.assertEqual(_http(puerto, "GET", "/api/sesion", token=tok_ana)[0], 401)

            # 8. Desactivar operador revoca todos sus tokens inmediatamente
            st, act = _http(puerto, "POST", "/api/operadores/actualizar", {"operador_id": op_id, "activo": False}, token=tok_admin)
            self.assertEqual(st, 200)
            self.assertFalse(act["operador"]["activo"])
            self.assertEqual(_http(puerto, "GET", "/api/sesion", token=tok_op)[0], 401)
            self.assertEqual(_http(puerto, "GET", "/api/sesion", token=tok_op_nuevo)[0], 401)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
