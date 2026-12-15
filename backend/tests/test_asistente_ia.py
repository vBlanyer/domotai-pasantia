import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from mdr.accion import catalogo as catm
from mdr.servicio import asistente_ia
from mdr.servicio import tablero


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
        cls.cat = catm.cargar_catalogo("backend/mdr/catalogo.yml")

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

    def test_tendencia_temporal_por_hora_por_dia_y_excluye_legitimos_de_atacantes(self):
        from datetime import datetime, timezone
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "trazas.jsonl")
            regs = [
                # Día 1: 3 amenazas reales
                {"indice": 1, "id_decision": "d1", "timestamp": "2026-12-01T15:00:00Z", "activo": "web-banking", "origen_ip": "198.51.100.1", "clase": "vp_intento_acceso"},
                {"indice": 2, "id_decision": "d2", "timestamp": "2026-12-01T16:00:00Z", "activo": "web-banking", "origen_ip": "198.51.100.2", "clase": "vp_malware"},
                {"indice": 3, "id_decision": "d3", "timestamp": "2026-12-01T17:00:00Z", "activo": "atm", "origen_ip": "198.51.100.3", "clase": "vp_reconocimiento"},
                # Día 2 hora anterior (18:10): 1 amenaza
                {"indice": 4, "id_decision": "d4", "timestamp": "2026-12-02T18:10:00Z", "activo": "web-banking", "origen_ip": "198.51.100.4", "clase": "vp_intento_acceso"},
                # Día 2 última hora (19:20, 19:35): 2 amenazas + 1 falso positivo desde IP legítima
                {"indice": 5, "id_decision": "d5", "timestamp": "2026-12-02T19:20:00+0000", "activo": "web-banking", "origen_ip": "198.51.100.5", "clase": "vp_intento_acceso"},
                {"indice": 6, "id_decision": "d6", "timestamp": "2026-12-02T19:35:00Z", "activo": "core-db", "origen_ip": "198.51.100.5", "clase": "vp_exfiltracion"},
                {"indice": 7, "id_decision": "d7", "timestamp": "2026-12-02T19:40:00Z", "activo": "web-banking", "origen_ip": "10.100.0.10", "clase": "falso_positivo"},
            ]
            with open(ruta, "w", encoding="utf-8") as f:
                for r in regs:
                    f.write(json.dumps(r) + "\n")
            srv = tablero.crear_servidor(
                tablero.EstadoTablero(), ruta, puerto=0, catalogo=self.cat,
                perfil={"activos": {}, "origenes_legitimos": ["10.100.0.10"]},
            )
            try:
                ahora = datetime(2026, 12, 2, 20, 0, 0, tzinfo=timezone.utc)
                snap, _ = asistente_ia.recopilar_contexto(srv, ahora_dt=ahora)
                tt = snap["tendencia_temporal"]
                self.assertEqual(tt["ultima_hora"]["amenazas"], 2)
                self.assertEqual(tt["ultima_hora"]["falsos_positivos"], 1)
                self.assertEqual(tt["hora_anterior"]["amenazas"], 1)
                self.assertEqual(tt["comparativa_ultima_hora"]["tendencia"], "incremento")
                self.assertEqual(tt["comparativa_ultima_hora"]["diferencia_amenazas"], 1)
                self.assertEqual(tt["comparativa_ultima_hora"]["porcentaje_amenazas"], 100.0)
                self.assertEqual(len(tt["por_dia"]), 2)
                self.assertEqual(tt["dia_con_mas_ataques"]["dia"], "2026-12-02")
                self.assertEqual(tt["hora_pico_24h"]["hora_utc"], "2026-12-02 19:00")
                ips_atacantes = [x["ip"] for x in snap["top_atacantes"]]
                self.assertNotIn("10.100.0.10", ips_atacantes)
                self.assertEqual(ips_atacantes[0], "198.51.100.5")
            finally:
                srv.server_close()


class TestAsistenteConocimiento(unittest.TestCase):
    def _srv_con_generador(self, td, prompts):
        ruta = os.path.join(td, "trazas.jsonl")
        _traza_muestra(ruta)
        cat = catm.cargar_catalogo("backend/mdr/catalogo.yml")
        srv = tablero.crear_servidor(tablero.EstadoTablero(), ruta, puerto=0, catalogo=cat)
        srv.generador_asistente_ia = lambda enunciado: prompts.append(enunciado) or "ok"
        return srv

    def test_el_prompt_lleva_el_conocimiento_separado_de_la_telemetria(self):
        p = asistente_ia._construir_prompt("¿qué compruebo tras un FIM?", {}, conocimiento=[{"titulo": "Guía", "texto": "OBS_PROCESOS"}])
        self.assertIn("Conocimiento de referencia", p)
        self.assertIn("OBS_PROCESOS", p)
        self.assertLess(p.index("Conocimiento de referencia"), p.index("<pregunta>"))
        self.assertLess(p.index("Conocimiento de referencia"), p.index("Telemetría en vivo"))

    def test_sin_conocimiento_el_prompt_no_lleva_el_bloque(self):
        p = asistente_ia._construir_prompt("hola", {}, conocimiento=[])
        self.assertNotIn("Conocimiento de referencia", p)
        self.assertEqual(p, asistente_ia._construir_prompt("hola", {}))

    def test_sin_indice_responde_como_hoy(self):
        prompts = []
        with tempfile.TemporaryDirectory() as td:
            srv = self._srv_con_generador(td, prompts)
            try:
                cod, resp = asistente_ia.preguntar(srv, "¿qué pasó?", recuperar=lambda q: [])
            finally:
                srv.server_close()
        self.assertEqual(cod, 200)
        self.assertNotIn("Conocimiento de referencia", prompts[0])

    def test_preguntar_inyecta_las_fichas_recuperadas(self):
        prompts = []
        with tempfile.TemporaryDirectory() as td:
            srv = self._srv_con_generador(td, prompts)
            try:
                cod, _ = asistente_ia.preguntar(
                    srv, "¿qué compruebo?", recuperar=lambda q: [{"titulo": "T", "texto": "OBS_CONEXIONES"}])
            finally:
                srv.server_close()
        self.assertEqual(cod, 200)
        self.assertIn("OBS_CONEXIONES", prompts[0])

    def test_un_fallo_al_recuperar_no_rompe_la_respuesta(self):
        prompts = []
        def roto(q):
            raise RuntimeError("embedder caído")
        with tempfile.TemporaryDirectory() as td:
            srv = self._srv_con_generador(td, prompts)
            try:
                cod, _ = asistente_ia.preguntar(srv, "¿qué pasó?", recuperar=roto)
            finally:
                srv.server_close()
        self.assertEqual(cod, 200)
        self.assertNotIn("Conocimiento de referencia", prompts[0])

    def test_conocimiento_para_solo_guia_mapeo_y_d3fend(self):
        indice = [
            {"id": "regla-1", "tipo": "regla", "titulo": "r", "texto": "r", "vector": [1.0, 0.0]},
            {"id": "mitre-1", "tipo": "mitre", "titulo": "m", "texto": "m", "vector": [1.0, 0.0]},
            {"id": "guia-1", "tipo": "guia", "titulo": "g", "texto": "g", "vector": [0.9, 0.1]},
        ]
        fichas = asistente_ia.conocimiento_para("q", indice, lambda textos: [[1.0, 0.0]])
        self.assertEqual([f["id"] for f in fichas], ["guia-1"])

    def test_conocimiento_para_degrada_a_vacio(self):
        self.assertEqual(asistente_ia.conocimiento_para("q", None, lambda t: [[1.0]]), [])
        self.assertEqual(asistente_ia.conocimiento_para("q", [{"id": "g", "tipo": "guia", "vector": [1.0]}], None), [])
        def roto(t):
            raise RuntimeError("x")
        self.assertEqual(asistente_ia.conocimiento_para("q", [{"id": "g", "tipo": "guia", "vector": [1.0]}], roto), [])


if __name__ == "__main__":
    unittest.main()
