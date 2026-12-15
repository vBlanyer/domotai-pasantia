import os, unittest
from collections import Counter
from evaluacion import simular_ataques_rag as sim

RUTA = os.path.join(os.path.dirname(__file__), "..", "simulaciones", "ataques.jsonl")


class TestSet(unittest.TestCase):
    def test_carga_43_alertas_de_10_familias_y_3_descartes(self):
        alertas = sim.cargar_simulaciones(RUTA)
        self.assertEqual(len(alertas), 43)
        amenazas = [a for a in alertas if not a.get("clase", "").startswith(("fp_", "no_soportada"))]
        c = Counter(a["familia"] for a in amenazas)
        self.assertEqual(len(c), 10)
        self.assertTrue(all(v >= 3 for v in c.values()))   # acceso_credenciales y explotacion_conocida: 3
        self.assertEqual(c["reconocimiento"], 5); self.assertEqual(c["servicio_expuesto"], 5)

    def test_las_de_host_llegan_sin_ip(self):
        for a in sim.cargar_simulaciones(RUTA):
            if a["familia"] in ("integridad_fichero", "malware", "abuso_de_cuenta"):
                self.assertIsNone(a["origen_ip"])

    def test_los_casos_reales_llevan_la_etiqueta_de_wazuh_no_la_ideal(self):
        reales = {a["regla_id"]: a for a in sim.cargar_simulaciones(RUTA) if "-real-" in a["id_alerta"]}
        self.assertEqual(reales["5706"]["mitre"], ["T1021.004"])
        self.assertEqual(reales["5701"]["mitre"], ["T1190"])
        self.assertEqual(reales["5602"]["mitre"], [])                 # telnet: sin etiqueta
        self.assertEqual(reales["5631"]["mitre"], ["T1110"])          # y la correlacion, como fuerza bruta
        for rid, a in reales.items():
            self.assertIn(f"mapeo-{a['familia']}", a["esperado"])

    def test_cada_alerta_espera_su_ficha_y_tiene_campos_criticos(self):
        from mdr.explicacion.rag import FICHA_DESCARTE
        for a in sim.cargar_simulaciones(RUTA):
            clase = a.get("clase", "vp_intento_acceso")
            if clase in FICHA_DESCARTE:
                self.assertEqual(a["esperado"], [FICHA_DESCARTE[clase]])
            else:
                self.assertIn(f"mapeo-{a['familia']}", a["esperado"])
            for campo in ("regla_id", "servicio", "activo"):
                self.assertTrue(a.get(campo))
            self.assertIsInstance(a.get("mitre"), list)

    def test_las_familias_con_clase_propia_la_llevan_en_cada_alerta(self):
        # Una clase ausente se leeria como vp_intento_acceso sin avisar.
        from mdr.motor import familias
        reg = familias.registro()
        nuevas = {"abuso_de_cuenta", "integridad_fichero", "denegacion_servicio",
                  "acceso_consumado", "exfiltracion", "malware"}
        vistas = set()
        for a in sim.cargar_simulaciones(RUTA):
            if a.get("clase", "").startswith(("fp_", "no_soportada")):
                continue
            esperada = (reg.get(a["familia"]) or {}).get("clase")
            if esperada:
                self.assertEqual(a.get("clase"), esperada, a["id_alerta"])
                vistas.add(a["familia"])
        self.assertTrue(nuevas <= vistas)


class TestRecuperacion(unittest.TestCase):
    def test_metricas_agregadas(self):
        alertas = [{"id_alerta": "a", "esperado": ["X"]}, {"id_alerta": "b", "esperado": ["Y"]}]
        salidas = {"a": ["Z", "X", "W", "V", "U"], "b": ["Y", "Q", "R", "S", "T"]}
        rec = lambda al: salidas[al["id_alerta"]]
        ag = sim.evaluar_recuperacion(alertas, rec, ks=(1, 3, 5))["agregado"]
        # a: relevante en rango 2; b: rango 1
        self.assertAlmostEqual(ag["por_k"][1]["hit_rate"], 0.5)   # solo b acierta @1
        self.assertAlmostEqual(ag["por_k"][3]["hit_rate"], 1.0)   # ambos @3
        self.assertAlmostEqual(ag["por_k"][1]["precision"], 0.5)  # a=0, b=1
        self.assertAlmostEqual(ag["por_k"][3]["precision"], 1 / 3)  # cada uno 1/3
        self.assertAlmostEqual(ag["mrr"], 0.75)                   # (1/2 + 1/1)/2

    def test_sin_relevante_da_ceros(self):
        res = sim.evaluar_recuperacion([{"id_alerta": "a", "esperado": ["X"]}],
                                       lambda al: ["Z", "W"], ks=(1, 3))
        self.assertEqual(res["agregado"]["mrr"], 0.0)
        self.assertEqual(res["agregado"]["por_k"][3]["hit_rate"], 0.0)


class TestSintesis(unittest.TestCase):
    def test_tasa_anclaje_y_termino(self):
        alertas = [{"id_alerta": "a", "termino_esperado": "5760"},
                   {"id_alerta": "b", "termino_esperado": "5758"}]
        textos = {"a": "regla 5760 fuerza bruta anclada", "b": ""}
        anclado_fn = lambda texto, al: bool(texto)          # fake: anclado si hay texto
        res = sim.evaluar_sintesis(alertas, lambda al: textos[al["id_alerta"]], anclado_fn)
        self.assertAlmostEqual(res["tasa_anclaje"], 0.5)     # a anclada, b vacia
        self.assertAlmostEqual(res["tasa_termino"], 0.5)     # a cita 5760, b no

    def test_separa_las_del_modelo_de_la_plantilla(self):
        # la plantilla está anclada por construcción: el anclaje no puede medir al modelo con ella dentro
        alertas = [{"id_alerta": x, "termino_esperado": "T1"} for x in "abcd"]
        res_por = {"a": {"texto": "T1 del modelo", "justificador": "llm"},
                   "b": {"texto": "otro texto", "justificador": "llm"},
                   "c": {"texto": "T1 de la plantilla", "justificador": "plantilla"},
                   "d": {"texto": "T1 de la plantilla", "justificador": "plantilla"}}
        res = sim.evaluar_sintesis(alertas, lambda al: res_por[al["id_alerta"]], lambda t, al: True)
        self.assertEqual((res["plantilla"], res["del_modelo"]), (2, 2))
        self.assertAlmostEqual(res["tasa_termino_modelo"], 0.5)          # a sí, b no; c y d no cuentan
        self.assertAlmostEqual(res["tasa_termino"], 0.75)                 # la mezcla, como antes
        md = sim.formatear_informe(TestInforme._agg(None, 0.5, 0.4, 0.4), TestInforme._agg(None, 0.6, 0.5, 0.5), res)
        self.assertIn("Escritas por el modelo (y ancladas): 2 de 4", md)
        self.assertIn("Término en las del modelo: 0.50", md)


class TestPlazo(unittest.TestCase):
    def test_generador_con_plazo_pasa_el_plazo_y_mide(self):
        vistos, tiempos = [], []
        def gen(prompt, timeout=120, esquema=None):
            vistos.append((prompt, timeout, esquema))
            return "ok"
        g = sim.generador_con_plazo(gen, 600, tiempos, reloj=iter([0.0, 150.0, 200.0, 210.0]).__next__)
        self.assertEqual(g("p1"), "ok")
        self.assertEqual(g("p2", esquema={"x": 1}), "ok")
        self.assertEqual(vistos, [("p1", 600, None), ("p2", 600, {"x": 1})])
        self.assertEqual(tiempos, [150.0, 10.0])

    def test_resumen_de_tiempos(self):
        self.assertEqual(sim.resumen_tiempos([150.0, 10.0, 130.0], plazo_produccion=120),
                         "- Llamadas al modelo: 3 · media 96.7 s · máx 150.0 s · por encima de 120 s: 2")


class TestInforme(unittest.TestCase):
    def _agg(self, mrr, h, p):
        return {"agregado": {"mrr": mrr, "por_k": {k: {"hit_rate": h, "precision": p} for k in (1, 3, 5)}}}

    def test_formatear_incluye_metricas_y_columnas(self):
        md = sim.formatear_informe(self._agg(0.5, 0.4, 0.4), self._agg(0.6, 0.5, 0.5),
                                   {"tasa_anclaje": 0.83, "tasa_termino": 0.5, "n": 12})
        for frag in ("Hit Rate@1", "Precision@3", "MRR", "Fija", "Agéntica", "anclaje"):
            self.assertIn(frag, md)

    def test_informe_cuenta_las_justificaciones_en_plantilla(self):
        # un modelo lento que pasa del plazo cae a la plantilla: el informe tiene que decir cuántas
        md = sim.formatear_informe(self._agg(0.5, 0.4, 0.4), self._agg(0.6, 0.5, 0.5),
                                   {"tasa_anclaje": 1.0, "tasa_termino": 0.5, "n": 16, "plantilla": 3,
                                    "del_modelo": 13, "tasa_termino_modelo": 0.5})
        self.assertIn("cayeron a la plantilla: 3 de 16", md)
        md = sim.formatear_informe(self._agg(0.5, 0.4, 0.4), self._agg(0.6, 0.5, 0.5),
                                   {"tasa_anclaje": 1.0, "tasa_termino": 0.5, "n": 16})
        self.assertNotIn("plantilla:", md)


if __name__ == "__main__":
    unittest.main()
