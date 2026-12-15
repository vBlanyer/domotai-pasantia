"""Respuesta lateral (D8): un activo interno que ataca a otro se contiene aislando al origen.
Diseño: docs/05-fase5-implementacion-del-prototipo/diseno-respuesta-lateral.md (§5.1-§5.3)."""
import os
import unittest

from mdr.accion import catalogo as catm
from mdr.motor import lateral, triaje

CATALOGO = catm.cargar_catalogo(os.path.join(os.path.dirname(__file__), "..", "mdr", "catalogo.yml"))

PERFIL = {
    "version": "v1",
    "ip_gestion": "10.100.0.10",
    "redes_internas": ["10.10.0.0/24", "10.200.0.0/24", "10.100.0.0/24"],
    "activos": {
        "taquilla": {"ip": "10.200.0.10", "criticidad": "baja", "servicios_prestados": []},
        "web-banking": {"ip": "10.10.0.10", "criticidad": "alta", "servicios_prestados": [443, 22]},
        "fw-core": {"ip": "10.10.0.1", "criticidad": "critica", "servicios_prestados": []},
    },
    "topologia": {
        "taquilla": {"ip": "10.200.0.10", "rol": "host_victima", "gateway": "fw-core"},
        "web-banking": {"ip": "10.10.0.10", "rol": "host_victima", "gateway": "fw-core"},
        "fw-core": {"ip": "10.10.0.1", "rol": "firewall_perimetral"},
    },
    "continuidad": {"reversibilidad_obligatoria": True, "no_cortar_gestion": True,
                    "actores": {"activo_interno": "humano_siempre"}},
}


def alerta(**kw):
    base = {"id_alerta": "A-1", "regla_id": "5760", "familia": "acceso_credenciales", "nivel_wazuh": 10,
            "origen_ip": "10.200.0.10", "activo": "web-banking", "servicio": "ssh", "mitre": ["T1110"]}
    return {**base, **kw}


def procesar(a, perfil=PERFIL):
    return triaje.procesar(a, {}, perfil, "t", CATALOGO, "ID-1", "2026-12-15T10:00:00Z")


class TestDetectar(unittest.TestCase):
    def test_interno_contra_interno_es_lateral(self):
        self.assertEqual(
            lateral.detectar({"origen_ip": "10.200.0.10", "activo": "web-banking"}, "vp_intento_acceso", PERFIL),
            {"origen": "taquilla", "origen_ip": "10.200.0.10", "atacado": "web-banking"})

    def test_no_es_lateral_desde_fuera_gestion_o_no_inventariado(self):
        for ip in ("198.51.100.10", "10.100.0.10", "10.200.0.99"):
            self.assertIsNone(
                lateral.detectar({"origen_ip": ip, "activo": "web-banking"}, "vp_intento_acceso", PERFIL), ip)

    def test_no_es_lateral_si_la_victima_no_es_interna(self):
        self.assertIsNone(lateral.detectar({"origen_ip": "10.200.0.10", "activo": "fw-core"},
                                           "vp_intento_acceso", PERFIL))

    def test_no_es_lateral_en_clase_sin_amenaza(self):
        for clase in ("fp_actividad_legitima", "no_soportada"):
            self.assertIsNone(lateral.detectar({"origen_ip": "10.200.0.10", "activo": "web-banking"}, clase, PERFIL))

    def test_interruptor_apagado(self):
        self.assertIsNone(lateral.detectar({"origen_ip": "10.200.0.10", "activo": "web-banking"},
                                           "vp_intento_acceso", {**PERFIL, "respuesta_lateral": False}))


class TestAplicar(unittest.TestCase):
    def test_sustituye_bloqueo_retenido_por_aislar_el_origen(self):
        d = procesar(alerta())
        self.assertEqual(d["accion_final"], "AISLAR_NODO")
        self.assertIs(d["requiere_humano"], True)
        self.assertEqual(d["activo"], "web-banking")
        lat = d["lateral"]
        self.assertEqual(lat["origen"], "taquilla")
        self.assertEqual(lat["accion_original"], "BLOQUEAR_IP")
        self.assertEqual(lat["params_original"], {"ip": "10.200.0.10"})
        self.assertEqual(lat["nodo_original"], "web-banking")
        self.assertEqual(lat["ejecutor"], "fw-core")
        self.assertIs(lat["aislable"], True)
        self.assertNotIn("lateral", d["contexto"])

    def test_accion_automatica_no_se_toca(self):
        p = {**PERFIL, "continuidad": {**PERFIL["continuidad"], "actores": {"activo_interno": "automatica_si_confianza"},
                                       "impacto_localizado": "automatica", "impacto_alcanza_servicio": "automatica"}}
        d = procesar(alerta(), p)
        self.assertEqual(d["accion_final"], "BLOQUEAR_IP")
        self.assertIs(d["requiere_humano"], False)
        self.assertNotIn("lateral", d)

    def test_veto_duro_no_se_levanta(self):
        veto = {"resultado": "veta", "accion_final": None, "requiere_humano": True}
        a, p, f, lat = lateral.aplicar(alerta(), "vp_intento_acceso", 0.9, "BLOQUEAR_IP", {"ip": "10.200.0.10"},
                                       veto, PERFIL, CATALOGO, None)
        self.assertEqual((a, p, f, lat), ("BLOQUEAR_IP", {"ip": "10.200.0.10"}, veto, None))

    def test_no_aislable_queda_como_hoy(self):
        d = procesar(alerta(), {k: v for k, v in PERFIL.items() if k != "ip_gestion"})
        self.assertEqual(d["accion_final"], "BLOQUEAR_IP")
        self.assertIs(d["lateral"]["aislable"], False)
        self.assertTrue(d["lateral"]["motivo_no_aislable"])

    def test_interruptor_apagado_deja_la_decision_de_hoy(self):
        d = procesar(alerta(), {**PERFIL, "respuesta_lateral": False})
        self.assertEqual(d["accion_final"], "BLOQUEAR_IP")
        self.assertNotIn("lateral", d)

    def test_otras_familias_no_cambian(self):
        d = procesar(alerta(familia="denegacion_servicio", regla_id="100500", servicio=None,
                            mitre=["T1498"], nivel_wazuh=12))
        self.assertNotEqual(d["accion_final"], "AISLAR_NODO")
        self.assertNotIn("lateral", d)

    def test_guarda_los_extras_del_filtro_original(self):
        # La alternativa («solo bloquear su IP») tiene que ejecutarse como la original: con su TTL,
        # sus parámetros y su regla de equipo, que la sustitución por AISLAR_NODO saca de la decisión.
        filtro = {"resultado": "veta", "accion_final": "BLOQUEAR_IP", "requiere_humano": True, "ttl_min": 30,
                  "regla_equipo": "r1", "params_override": {"puerto": 22}}
        _a, _p, _f, lat = lateral.aplicar(alerta(), "vp_intento_acceso", 0.9, "BLOQUEAR_IP",
                                          {"ip": "10.200.0.10"}, filtro, PERFIL, CATALOGO, None)
        self.assertEqual(lat["extras_original"], {"ttl_min": 30, "regla_equipo": "r1", "params_override": {"puerto": 22},
                                                  "resultado_filtro": "veta", "impacto_determinado": None})
        d = procesar(alerta())
        ext = d["lateral"]["extras_original"]
        self.assertEqual(set(ext), {"resultado_filtro", "impacto_determinado"})
        # el impacto de BLOQUEAR la IP en la víctima, no el de aislar al origen (RF-17)
        self.assertNotEqual(ext["impacto_determinado"], d["impacto_determinado"])

    def test_determinista(self):
        a, b = procesar(alerta()), procesar(alerta())
        self.assertEqual(a["lateral"], b["lateral"])
        self.assertEqual(a["accion_final"], b["accion_final"])



class TestJustificacion(unittest.TestCase):
    """§5.7 y revisión final M5: el contexto lateral entra en la justificación como frase fija del motor, igual
    que las frases de correlación; así está aunque el LLM no lo mencione."""
    AISLA = "El origen es el equipo interno taquilla: se propone aislarlo de la red (la decisión espera aprobación humana)."

    def test_plantilla_lleva_la_frase_una_vez_antes_de_la_marca(self):
        txt = procesar(alerta())["justificacion"]
        self.assertEqual(txt.count("equipo interno"), 1)
        self.assertTrue(txt.endswith(self.AISLA + " [justificación de plantilla]"), txt)

    def test_el_llm_que_la_omite_la_recibe_igual(self):
        llm = lambda a, c, k: {"texto": "Fuerza bruta SSH contra web-banking.", "version_justificador": "llm-10:x"}
        d = triaje.procesar(alerta(), {}, PERFIL, "t", CATALOGO, "ID-1", "2026-12-15T10:00:00Z", justificar_fn=llm)
        self.assertEqual(d["justificacion"], "Fuerza bruta SSH contra web-banking. " + self.AISLA)
        self.assertEqual(d["version_justificador"], "llm-10:x")

    def test_no_aislable_nombra_el_origen_y_dice_que_no_se_puede_aislar(self):
        d = procesar(alerta(), {k: v for k, v in PERFIL.items() if k != "ip_gestion"})
        self.assertIn("El origen es el equipo interno taquilla, pero no se puede aislar: se propone BLOQUEAR_IP.",
                      d["justificacion"])
        self.assertNotIn("aislarlo", d["justificacion"])

    def test_sin_lateral_no_hay_frase(self):
        d = procesar(alerta(), {**PERFIL, "respuesta_lateral": False})
        self.assertNotIn("equipo interno", d["justificacion"])

    def test_el_nombre_se_sanea(self):
        sucio = "x\ny" + "z" * 200
        [f] = lateral.frases({"origen": sucio, "aislable": True})
        self.assertNotIn("\n", f)
        self.assertIn("x y" + "z" * 61 + ":", f)            # _sanear: espacios colapsados y 64 caracteres
        self.assertEqual(lateral.frases(None), [])

if __name__ == "__main__":
    unittest.main()
