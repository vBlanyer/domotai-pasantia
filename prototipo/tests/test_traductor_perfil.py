import json
import os
import tempfile
import unittest

from prototipo.accion import catalogo as catm
from prototipo.explicacion import traductor_perfil as tpf
from prototipo.servicio import asistente_web, tablero


def _perfil_banco():
    return {
        "ip_gestion": "10.100.0.10",
        "redes_internas": ["10.10.0.0/24", "10.40.0.0/24", "10.50.0.0/24", "10.60.0.0/24", "10.100.0.0/24"],
        "activos": {
            "mdr": {"ip": "10.100.0.10", "criticidad": "critica"},
            "web-banking": {"ip": "10.10.0.10", "criticidad": "media", "interfaz": "eth1", "servicios_prestados": [22, 80, 443]},
            "middleware": {"ip": "10.40.0.10", "criticidad": "media", "interfaz": "eth1", "servicios_prestados": [22, 8443]},
            "core-db": {"ip": "10.50.0.10", "criticidad": "media", "interfaz": "eth1", "servicios_prestados": [22, 1521]},
            "hsm": {"ip": "10.60.0.10", "criticidad": "media", "interfaz": "eth1", "servicios_prestados": [22, 9000]},
        },
        "red": {
            "enlaces": [["web-banking", "fw-core"], ["middleware", "fw-core"], ["core-db", "fw-core"], ["hsm", "fw-core"]],
            "zonas": {"DMZ": ["web-banking"], "Core": ["middleware", "core-db", "hsm"], "Gestión": ["mdr"]},
        },
        "topologia": {"fw-core": {"ip": "10.100.0.1", "salida": None}},
    }


class TestTraductorPerfil(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cat = catm.cargar_catalogo("prototipo/catalogo.yml")

    def test_borrador_desde_perfil_excluye_gestion_y_conserva_activos(self):
        b = tpf.borrador_desde_perfil(_perfil_banco())
        self.assertNotIn("10.100.0.10", b["equipos"])
        self.assertIn("10.10.0.10", b["equipos"])
        self.assertEqual(b["equipos"]["10.10.0.10"]["nombre"], "web-banking")
        self.assertEqual(b["equipos"]["10.100.0.1"]["papel"], "cortafuegos")

    def test_determinista_asigna_criticidad_zona_dependencias_y_no_tocar(self):
        res = tpf.interpretar_y_compilar(
            "Pon core-db y hsm con criticidad crítica en zona Core; web-banking depende de middleware; marca hsm como no tocar.",
            borrador=None, perfil_activo=_perfil_banco(), catalogo=self.cat, usar_llm=False,
        )
        self.assertTrue(res["desde_perfil_activo"])
        self.assertEqual(res["cambios"]["10.50.0.10"]["criticidad"], "critica")
        self.assertEqual(res["cambios"]["10.60.0.10"]["criticidad"], "critica")
        self.assertTrue(res["cambios"]["10.60.0.10"]["no_tocar"])
        self.assertEqual(res["cambios"]["10.10.0.10"]["depende_de"], ["10.40.0.10"])
        self.assertIn("criticidad: critica", res["perfil_yaml"])

    def test_frenos_duros_bloquean_ciclos_zona_gestion_y_equipo_inexistente(self):
        fake_llm = lambda _p, **_kw: json.dumps({
            "cambios": [
                {"equipo": "web-banking", "zona": "Gestión", "criticidad": "alta", "papel": None,
                 "no_tocar": None, "incluido": None, "depende_de": ["middleware"], "depende_de_agregar": None, "funcion": None},
                {"equipo": "middleware", "zona": None, "criticidad": None, "papel": None,
                 "no_tocar": None, "incluido": None, "depende_de": ["web-banking"], "depende_de_agregar": None, "funcion": None},
                {"equipo": "fantasma", "zona": "DMZ", "criticidad": "alta", "papel": None,
                 "no_tocar": None, "incluido": None, "depende_de": None, "depende_de_agregar": None, "funcion": None},
            ],
            "resumen": "Prueba frenos",
        })
        res = tpf.interpretar_y_compilar(
            "Prueba frenos", borrador=None, perfil_activo=_perfil_banco(), catalogo=self.cat,
            usar_llm=True, generador=fake_llm,
        )
        self.assertEqual(res["origen"], "llm")
        # web-banking subió a alta y depende de middleware, pero Gestión fue rechazada
        self.assertEqual(res["cambios"]["10.10.0.10"]["criticidad"], "alta")
        self.assertNotIn("zona", res["cambios"]["10.10.0.10"])
        # ciclo middleware -> web-banking rechazado
        self.assertNotIn("10.40.0.10", res["cambios"])
        self.assertTrue(any("ciclo" in a.lower() for a in res["advertencias"]))
        self.assertTrue(any("gestión" in a.lower() for a in res["advertencias"]))
        self.assertTrue(any("fantasma" in a.lower() for a in res["advertencias"]))

    def test_asistente_web_interpretar_y_borrador_desde_perfil(self):
        with tempfile.TemporaryDirectory() as td:
            ruta_traza = os.path.join(td, "trazas.jsonl")
            open(ruta_traza, "w").close()
            srv = tablero.crear_servidor(
                tablero.EstadoTablero(), ruta_traza, puerto=0,
                perfil=_perfil_banco(), catalogo=self.cat, operadores={"t": "ana"},
            )
            try:
                c1, r1 = asistente_web.post(
                    srv, "/api/asistente/interpretar-prompt",
                    {"prompt": "Pon core-db con criticidad crítica", "usar_llm": False}, "ana",
                )
                self.assertEqual(c1, 200, r1)
                self.assertEqual(r1["cambios"]["10.50.0.10"]["criticidad"], "critica")

                c2, r2 = asistente_web.post(
                    srv, "/api/asistente/borrador-desde-perfil",
                    {"cambios": r1["cambios"]}, "ana",
                )
                self.assertEqual(c2, 200, r2)
                self.assertEqual(r2["borrador"]["equipos"]["10.50.0.10"]["criticidad"], "critica")

                c3, r3 = asistente_web.propuesta(srv, tablero.estado_red)
                self.assertEqual(c3, 200, r3)
                self.assertIn("criticidad: critica", r3["perfil_yaml"])
            finally:
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
