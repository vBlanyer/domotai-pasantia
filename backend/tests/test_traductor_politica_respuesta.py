import copy
import json
import os
import tempfile
import threading
import unittest
import urllib.request

from mdr.accion import catalogo as catm
from mdr.servicio import traductor_politica_respuesta as tpr
from mdr.servicio import politica_store as ps, tablero


def _perfil_banco():
    return {
        "ip_gestion": "10.100.0.10",
        "redes_internas": ["10.10.0.0/24", "10.50.0.0/24", "10.100.0.0/24"],
        "activos": {
            "mdr": {"ip": "10.100.0.10", "criticidad": "critica"},
            "web-banking": {"ip": "10.10.0.10", "criticidad": "alta", "depende_de": ["core-db"]},
            "core-db": {"ip": "10.50.0.10", "criticidad": "critica"},
        },
        "red": {"zonas": {"DMZ": ["web-banking"], "Core": ["core-db"], "Gestión": ["mdr"]}},
        "continuidad": {"reversibilidad_obligatoria": True, "no_cortar_gestion": True, "umbral_confianza": 0.9},
        "automatizacion_por_familia": {"reconocimiento": {"automatizacion": "humano_siempre"}},
    }


class TestTraductorPoliticaRespuesta(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cat = catm.cargar_catalogo("backend/mdr/catalogo.yml")

    def test_determinista_endurece_zona_activo_y_detecta_gobernanza(self):
        base = _perfil_banco()
        res_fams = tablero.politica_resumen(self.cat, base)
        res = tpr.interpretar_y_compilar(
            "En la zona Core todo requiere analista; pon web-banking con analista. Sube la certeza mínima a 0.95.",
            base, base, self.cat, resumen_familias=res_fams, usar_llm=False,
        )
        pares = {(c["dimension"], c["clave"]): c["automatizacion"] for c in res["cambios_en_vivo"]}
        self.assertEqual(pares[("zona", "Core")], "humano_siempre")
        self.assertEqual(pares[("activo", "web-banking")], "humano_siempre")
        self.assertEqual(res["ajustes_politica_base"].get("certeza_minima"), 0.95)
        self.assertIn("certeza_minima: 0.95", res["propuesta_politica_yaml"])

    def test_frenos_duros_bloquean_nunca_automatica_gestion_y_aflojar(self):
        base = _perfil_banco()
        res_fams = tablero.politica_resumen(self.cat, base)
        fake_llm = lambda _p, **_kw: json.dumps({
            "cambios": [
                {"dimension": "familia", "clave": "malware", "automatizacion": "automatica_si_confianza", "motivo": "auto"},
                {"dimension": "zona", "clave": "Gestión", "automatizacion": "humano_siempre", "motivo": "gestión"},
                {"dimension": "familia", "clave": "reconocimiento", "automatizacion": "automatica_si_confianza", "motivo": "aflojar"},
                {"dimension": "familia", "clave": "acceso_credenciales", "automatizacion": "humano_siempre", "motivo": "ok"},
            ],
            "politica_base": {
                "certeza_minima": None, "por_defecto": None, "si_afecta_a_un_servicio": None,
                "equipos_propios": None, "administradores_agregar": [], "socios_criticos_agregar": [],
            },
            "resumen": "Prueba frenos duros",
        })
        res = tpr.interpretar_y_compilar(
            "Prueba frenos duros", base, base, self.cat, resumen_familias=res_fams,
            usar_llm=True, generador=fake_llm,
        )
        self.assertEqual(res["origen"], "llm")
        self.assertEqual([(c["dimension"], c["clave"]) for c in res["cambios_en_vivo"]],
                         [("familia", "acceso_credenciales")])
        # malware, Gestión y reconocimiento descartados en vivo; reconocimiento derivado a propuesta politica.yml
        self.assertEqual(len(res["descartados"]), 3)
        self.assertEqual(res["ajustes_politica_base"].get("por_tipo_de_ataque", {}).get("reconocimiento"), "si_hay_certeza")

    def test_fallback_determinista_si_llm_falla(self):
        base = _perfil_banco()
        res = tpr.interpretar_y_compilar(
            "Pon la zona Core con analista", base, base, self.cat,
            resumen_familias=tablero.politica_resumen(self.cat, base),
            usar_llm=True, generador=lambda _p, **_kw: "no es json",
        )
        self.assertEqual(res["origen"], "determinista_fallback")
        self.assertTrue(any("determinista" in a for a in res["advertencias"]))
        self.assertEqual(res["cambios_en_vivo"][0]["clave"], "Core")

    def test_endpoints_interpretar_y_aplicar_lote(self):
        base = _perfil_banco()
        with tempfile.TemporaryDirectory() as td:
            ruta_ov = os.path.join(td, "politica-operativa.yml")
            ruta_aud = os.path.join(td, "politica-auditoria.jsonl")
            ruta_traza = os.path.join(td, "trazas.jsonl")
            open(ruta_traza, "w").close()
            srv = tablero.crear_servidor(
                tablero.EstadoTablero(), ruta_traza, puerto=0, perfil=base, catalogo=self.cat,
                operadores={"tok-ana": "ana"}, ruta_overlay=ruta_ov, ruta_auditoria=ruta_aud,
            )
            hilo = threading.Thread(target=srv.serve_forever, daemon=True)
            hilo.start()
            puerto = srv.server_address[1]
            try:
                def post(path, body):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{puerto}{path}",
                        data=json.dumps(body).encode("utf-8"),
                        headers={"Content-Type": "application/json", "Authorization": "Bearer tok-ana",
                                 "Origin": f"http://127.0.0.1:{puerto}"},
                    )
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return r.status, json.loads(r.read().decode("utf-8"))

                st1, r1 = post("/api/politica/interpretar-prompt",
                               {"prompt": "En la zona Core todo con analista y web-banking con analista", "usar_llm": False})
                self.assertEqual(st1, 200)
                self.assertEqual(len(r1["cambios_en_vivo"]), 2)

                st2, r2 = post("/api/politica/aplicar-lote", {"cambios": r1["cambios_en_vivo"]})
                self.assertEqual(st2, 200)
                self.assertEqual(r2["aplicados"], 2)
                ov = ps.cargar_overlay(ruta_ov)
                self.assertEqual(ov["politicas_por_zona"]["Core"]["automatizacion"], "humano_siempre")
                self.assertEqual(ov["overrides_por_activo"]["web-banking"]["automatizacion"], "humano_siempre")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_normaliza_politica_base_y_omite_noop(self):
        base = _perfil_banco()
        efectivo = copy.deepcopy(base)
        efectivo.setdefault("politicas_por_zona", {})["Core"] = {"automatizacion": "humano_siempre"}
        propuesta = {
            "cambios": [
                {"dimension": "zona", "clave": "Core", "automatizacion": "humano_siempre", "motivo": "sin cambio"},
                {"dimension": "activo", "clave": "web-banking", "automatizacion": "humano_siempre", "motivo": "nuevo"},
            ],
            "politica_base": {
                "certeza_minima": 0.85,
                "por_defecto": "automatica_si_confianza",
                "si_afecta_a_un_servicio": "humano_siempre",
                "equipos_propios": None,
                "administradores_agregar": [],
                "socios_criticos_agregar": [],
            },
            "resumen": "Abrir por defecto con certeza 0.85",
        }
        res = tpr.validar_y_compilar(
            propuesta, base, efectivo, self.cat,
            resumen_familias=tablero.politica_resumen(self.cat, efectivo),
        )
        self.assertEqual(res["ajustes_politica_base"]["por_defecto"], "si_hay_certeza")
        self.assertEqual(res["ajustes_politica_base"]["si_afecta_a_un_servicio"], "con_analista")
        self.assertEqual([c["clave"] for c in res["cambios_en_vivo"]], ["web-banking"])

    def test_por_defecto_con_analista_enruta_familias_auto_a_politica_v2(self):
        base = _perfil_banco()
        base["continuidad"] = {"impacto_localizado": "humano_siempre", "umbral_confianza": 0.9}
        propuesta = {
            "cambios": [
                {"dimension": "familia", "clave": "acceso_credenciales", "automatizacion": "automatica_si_confianza", "motivo": "auto"},
                {"dimension": "zona", "clave": "Core", "automatizacion": "humano_siempre", "motivo": "endurecer"},
            ],
            "politica_base": {
                "certeza_minima": 0.85,
                "por_defecto": None,
                "si_afecta_a_un_servicio": None,
                "equipos_propios": None,
                "administradores_agregar": [],
                "socios_criticos_agregar": [],
            },
            "resumen": "Abrir fuerza bruta y endurecer Core",
        }
        res = tpr.validar_y_compilar(
            propuesta, base, base, self.cat,
            resumen_familias=tablero.politica_resumen(self.cat, base),
        )
        # Solo Core va en vivo; fuerza bruta pasa a politica-v2.yml abriendo por_defecto
        # y dejando con analista el resto de familias configurables no solicitadas.
        self.assertEqual([c["clave"] for c in res["cambios_en_vivo"]], ["Core"])
        self.assertEqual(res["ajustes_politica_base"]["por_defecto"], "si_hay_certeza")
        self.assertEqual(res["ajustes_politica_base"]["por_tipo_de_ataque"]["acceso_credenciales"], "si_hay_certeza")
        self.assertEqual(res["ajustes_politica_base"]["por_tipo_de_ataque"]["reconocimiento"], "con_analista")
        self.assertIn("por_defecto: si_hay_certeza", res["propuesta_politica_yaml"])


if __name__ == "__main__":
    unittest.main()
