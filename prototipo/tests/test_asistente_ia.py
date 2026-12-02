import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from prototipo.accion import catalogo as catm
from prototipo.explicacion import asistente_ia
from prototipo.servicio import tablero


def _traza_muestra(ruta):
    registros = [
        {
            "indice": 1, "id_decision": "d1", "timestamp": "2026-12-02T10:00:00Z",
            "activo": "web-banking", "origen_ip": "198.51.100.20", "clase": "vp_intento_acceso",
            "accion_final": "BLOQUEAR_IP", "contencion": "contenida",
            "ejecucion": {"exito": True, "nodo": "web-banking", "accion_id": "BLOQUEAR_IP"},
            "orden": {"accion_id": "BLOQUEAR_IP", "nodo_objetivo": "web-banking", "params": {"ip": "198.51.100.20"}},
            "contexto": {"familia": "acceso_credenciales"},
        },
        {
            "indice": 2, "id_decision": "d2", "timestamp": "2026-12-02T10:05:00Z",
            "activo": "core-db", "origen_ip": "203.0.113.44", "clase": "vp_acceso_consumado",
            "accion_final": "MATAR_CONEXION", "contencion": "fallida",
            "causa": {"clase": "F4", "descripcion": "sin respuesta SSH"},
            "contexto": {"familia": "acceso_consumado"},
        },
    ]
    with open(ruta, "w", encoding="utf-8") as f:
        for r in registros:
            f.write(json.dumps(r) + "\n")


class TestAsistenteIA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cat = catm.cargar_catalogo("prototipo/catalogo.yml")

    def test_recopilar_contexto_identifica_equipos_atacados_compromiso_y_fallos(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "trazas.jsonl")
            _traza_muestra(ruta)
            srv = tablero.crear_servidor(
                tablero.EstadoTablero(), ruta, puerto=0, catalogo=self.cat,
                perfil={"activos": {"web-banking": {"ip": "10.10.0.10"}, "core-db": {"ip": "10.50.0.10"}}},
            )
            try:
                snap, res = asistente_ia.recopilar_contexto(srv)
                self.assertEqual(res["decisiones"], 2)
                self.assertEqual(res["equipos_compromiso"], 1)
                self.assertEqual(res["contenciones_fallidas"], 1)
                self.assertEqual(snap["posibles_equipos_vulnerados_o_comprometidos"]["equipos_con_clases_criticas"], ["core-db"])
                self.assertEqual(len(snap["posibles_equipos_vulnerados_o_comprometidos"]["contenciones_fallidas_recientes"]), 1)
            finally:
                srv.server_close()

    def test_bloqueado_sin_llm_no_usa_plantilla(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "trazas.jsonl")
            _traza_muestra(ruta)
            srv = tablero.crear_servidor(tablero.EstadoTablero(), ruta, puerto=0, catalogo=self.cat)
            srv.llm_habilitado = False
            try:
                est = asistente_ia.estado_llm(srv)
                self.assertFalse(est["disponible"])
                self.assertIn("plantilla", est["motivo"].lower())
                cod, resp = asistente_ia.preguntar(srv, "¿Qué equipos fueron atacados?")
                self.assertEqual(cod, 503)
                self.assertIn("error", resp)
                self.assertNotIn("respuesta", resp)
            finally:
                srv.server_close()

    def test_endpoints_http_estado_y_preguntar_con_llm_conectado_y_desconectado(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "trazas.jsonl")
            _traza_muestra(ruta)
            srv = tablero.crear_servidor(
                tablero.EstadoTablero(), ruta, puerto=0, catalogo=self.cat,
                operadores={"tok": "ana"},
            )
            srv.llm_habilitado = True
            recibidos = []

            def fake_llm(prompt):
                recibidos.append(prompt)
                return "**Resumen**: `core-db` tuvo un acceso consumado con contención fallida."

            srv.generador_asistente_ia = fake_llm
            hilo = threading.Thread(target=srv.serve_forever, daemon=True)
            hilo.start()
            puerto = srv.server_address[1]
            try:
                req_get = urllib.request.Request(
                    f"http://127.0.0.1:{puerto}/api/asistente-ia/estado",
                    headers={"Authorization": "Bearer tok"},
                )
                with urllib.request.urlopen(req_get, timeout=5) as r:
                    est = json.loads(r.read().decode("utf-8"))
                self.assertTrue(est["disponible"])
                self.assertEqual(est["resumen_datos"]["decisiones"], 2)

                req_post = urllib.request.Request(
                    f"http://127.0.0.1:{puerto}/api/asistente-ia/preguntar",
                    data=json.dumps({"pregunta": "¿Hay algún equipo vulnerado?"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": "Bearer tok",
                             "Origin": f"http://127.0.0.1:{puerto}"},
                )
                with urllib.request.urlopen(req_post, timeout=5) as r:
                    out = json.loads(r.read().decode("utf-8"))
                self.assertIn("core-db", out["respuesta"])
                self.assertEqual(len(recibidos), 1)
                self.assertIn("vp_acceso_consumado", recibidos[0])

                # Si el LLM se apaga, devuelve 503 (sin plantilla)
                srv.llm_habilitado = False
                req_post2 = urllib.request.Request(
                    f"http://127.0.0.1:{puerto}/api/asistente-ia/preguntar",
                    data=json.dumps({"pregunta": "Hola"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": "Bearer tok",
                             "Origin": f"http://127.0.0.1:{puerto}"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_post2, timeout=5)
                self.assertEqual(ctx.exception.code, 503)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
