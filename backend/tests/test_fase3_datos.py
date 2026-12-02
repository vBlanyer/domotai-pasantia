"""Pruebas de Fase 3: autenticación por `operador_tokens`, espejado de políticas/conectividad
y herramientas CLI (`mdr migrar-traza`, `mdr bd-estado`, `mdr operador-db`)."""
import http.client
import json
import os
import subprocess
import tempfile
import threading
import unittest

import yaml

from mdr.accion import catalogo as catm
from mdr.herramientas import migrar_db
from mdr.motor import perfil as perfilm
from mdr.servicio import conectividad_web, persistencia_db, tablero, traza

RAIZ_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RAIZ_MDR = os.path.join(RAIZ_REPO, "backend", "mdr")
CAT = catm.cargar_catalogo(os.path.join(RAIZ_MDR, "catalogo.yml"))
PERFIL = perfilm.cargar(os.path.join(RAIZ_MDR, "perfiles", "bancario.yml"))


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


class TestFase3Datos(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta_traza = os.path.join(self.tmp.name, "trazas.jsonl")
        open(self.ruta_traza, "w", encoding="utf-8").close()
        self.db_url = f"sqlite:///{os.path.join(self.tmp.name, 'mdr.db')}"
        self.puente = persistencia_db.abrir_desde_entorno(
            ruta_traza=self.ruta_traza, url=self.db_url, clave_hmac="clave-fase3"
        )

    def tearDown(self):
        self.puente.cerrar()
        self.tmp.cleanup()

    def test_auth_operador_tokens_y_politica_operativa_en_bd(self):
        op_id = self.puente.repo.crear_operador("ana", rol="operador")
        tok = self.puente.repo.crear_token_operador(op_id, etiqueta="laptop")

        srv = tablero.crear_servidor(
            tablero.EstadoTablero(),
            self.ruta_traza,
            puerto=0,
            perfil=PERFIL,
            catalogo=CAT,
            ruta_overlay=os.path.join(self.tmp.name, "politica-operativa.yml"),
            ruta_auditoria=os.path.join(self.tmp.name, "politica-auditoria.jsonl"),
            puente_db=self.puente,
        )
        puerto = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            # Sin token -> 401 (porque existen operadores activos en BD)
            st, _ = _http(puerto, "GET", "/api/sesion")
            self.assertEqual(st, 401)

            # Con token válido de BD -> 200 y atribuye a 'ana'
            st, ses = _http(puerto, "GET", "/api/sesion", token=tok["token_plano"])
            self.assertEqual(st, 200)
            self.assertTrue(ses["requiere_token"])
            self.assertEqual(ses["operador"], "ana")

            # POST /api/politica funciona con token BD y espeja a politica_operativa + auditoria_cambios
            st, resp = _http(
                puerto, "POST", "/api/politica",
                {"dimension": "familia", "clave": "reconocimiento", "automatizacion": "humano_siempre",
                 "operador": "suplantador"},  # el cuerpo se ignora: gana el token de BD ('ana')
                token=tok["token_plano"],
            )
            self.assertEqual(st, 200, resp)
            ov = self.puente.repo.listar_politica_operativa()
            self.assertEqual(ov["automatizacion_por_familia"]["reconocimiento"]["automatizacion"], "humano_siempre")
            aud = self.puente.repo.listar_auditoria(categoria="politica")
            self.assertEqual(len(aud), 1)
            self.assertEqual(aud[0]["operador"], "ana")

            # POST /api/politica/aplicar-lote también espeja
            st, resp = _http(
                puerto, "POST", "/api/politica/aplicar-lote",
                {"cambios": [{"dimension": "activo", "clave": "web-banking", "automatizacion": "humano_siempre"}]},
                token=tok["token_plano"],
            )
            self.assertEqual(st, 200, resp)
            ov2 = self.puente.repo.listar_politica_operativa()
            self.assertEqual(ov2["overrides_por_activo"]["web-banking"]["automatizacion"], "humano_siempre")

            # Tras revocar el token -> 401 inmediato
            self.assertTrue(self.puente.repo.revocar_token(tok["id"]))
            st, _ = _http(puerto, "GET", "/api/sesion", token=tok["token_plano"])
            self.assertEqual(st, 401)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)

    def test_conectividad_espeja_inventario_y_pruebas_en_bd(self):
        srv = tablero.crear_servidor(
            tablero.EstadoTablero(),
            self.ruta_traza,
            puerto=0,
            perfil=PERFIL,
            catalogo=CAT,
            ruta_conectividad=os.path.join(self.tmp.name, "conectividad-operativa.yml"),
            ruta_auditoria_conectividad=os.path.join(self.tmp.name, "conectividad-auditoria.jsonl"),
            puente_db=self.puente,
        )
        try:
            codigo, resp = conectividad_web._post_inventario(
                srv,
                {
                    "nombre": "core-db",
                    "papel": "servidor",
                    "backend": "linux_iptables",
                    "transporte": "ssh",
                    "servicios": ["postgresql"],
                    "puertos_protegidos": [22, 5432],
                },
                "ana",
            )
            self.assertEqual(codigo, 200, resp)
            eq = self.puente.repo.obtener_equipo("core-db")
            self.assertIsNotNone(eq)
            self.assertEqual(eq["papel"], "servidor")
            self.assertEqual(eq["backend"], "linux_iptables")
            self.assertEqual(eq["politica_equipo"]["servicios"], ["postgresql"])

            self.puente.sincronizar_prueba_conectividad(
                "core-db", {"estado": "verificada", "en": "2026-12-02T13:00:00Z", "latencia_ms": 18}, operador="ana"
            )
            pruebas = self.puente.repo.ultimas_pruebas_conectividad("core-db")
            self.assertEqual(len(pruebas), 1)
            self.assertTrue(pruebas[0]["ok"])
        finally:
            srv.server_close()

    def test_migrar_traza_con_estado_y_cli_bin_mdr(self):
        # Construir una carpeta estilo producción con traza + watchlist + pausa + política + inventario
        with traza.abrir_append(self.ruta_traza) as f:
            cad = traza.Cadena(f, traza.GENESIS, ruta=self.ruta_traza)
            cad.escribir({
                "tipo": "decision",
                "id_decision": "BCO-MIG-1",
                "timestamp": "2026-12-01T10:00:00Z",
                "activo": "core-db",
                "clase": "vp_intento_acceso",
                "prioridad": 4,
                "confianza": 0.91,
                "contexto": {"origen_ip": "198.51.100.20", "familia": "acceso_credenciales", "mitre": ["T1110"]},
            })
            cad.escribir({
                "tipo": "actualizacion_caso",
                "id_decision": "BCO-MIG-1",
                "estado": "en_revision",
                "asignado": "ana",
                "nota": "Importado desde JSONL",
                "operador": "ana",
                "decidido_en": "2026-12-01T10:05:00Z",
            })
        with open(os.path.join(self.tmp.name, "watchlist.json"), "w", encoding="utf-8") as f:
            json.dump([{"indicador": "198.51.100.0/24", "nota": "Escáner", "operador": "ana"}], f)
        with open(os.path.join(self.tmp.name, "pausa.json"), "w", encoding="utf-8") as f:
            json.dump({"pausada": True, "operador": "ana"}, f)
        with open(os.path.join(self.tmp.name, "politica-operativa.yml"), "w", encoding="utf-8") as f:
            yaml.safe_dump({"automatizacion_por_familia": {"reconocimiento": {"automatizacion": "humano_siempre"}}}, f)
        with open(os.path.join(self.tmp.name, "inventario-operativo.yml"), "w", encoding="utf-8") as f:
            yaml.safe_dump({"equipos": {"web-banking": {"ip": "10.10.0.10", "papel": "servidor_web", "backend": "iptables"}}}, f)

        db_dest = f"sqlite:///{os.path.join(self.tmp.name, 'migrada.db')}"
        res = migrar_db.migrar_traza(self.ruta_traza, db_url=db_dest, con_estado=True)
        self.assertTrue(res["cadena_valida"])
        self.assertEqual(res["registros_traza"], 2)
        self.assertEqual(res["watchlist"], 1)
        self.assertEqual(res["politica_operativa"], 1)
        self.assertEqual(res["equipos_inventario"], 1)
        self.assertTrue(res["pausa"])

        # Probar los comandos reales a través de bin/mdr
        mdr_bin = os.path.join(RAIZ_REPO, "bin", "mdr")
        env = {**os.environ, "MDR_DB_URL": db_dest}
        r1 = subprocess.run(["sh", mdr_bin, "bd-estado"], env=env, capture_output=True, text=True, check=True)
        est = json.loads(r1.stdout)
        self.assertTrue(est["ok"])
        self.assertTrue(est["cadena"]["valida"])

        r2 = subprocess.run(["sh", mdr_bin, "operador-db", "alta", "carla", "--rol", "admin"],
                            env=env, capture_output=True, text=True, check=True)
        self.assertIn("Operador 'carla' creado", r2.stdout)

        r3 = subprocess.run(["sh", mdr_bin, "operador-db", "token", "carla", "--etiqueta", "cli"],
                            env=env, capture_output=True, text=True, check=True)
        self.assertIn("Nuevo token para 'carla'", r3.stdout)

        r4 = subprocess.run(["sh", mdr_bin, "operador-db", "revocar", "1"],
                            env=env, capture_output=True, text=True, check=True)
        self.assertIn("Token id=1 revocado", r4.stdout)


if __name__ == "__main__":
    unittest.main()
