"""Login correcto tras fuerza bruta (24/11): la regla de fuerza bruta de Wazuh (5763) calla 60 s para TODOS
los orígenes tras dispararse, así que un segundo atacante dentro de ese minuto no deja la compuesta 40112 →
100600 y su login llega suelto (5715) → no_soportada. El MDR lo correlaciona él: mismo origen, mismo equipo."""
import unittest

from prototipo.motor import correlacion as co


def _fallo(t, ip="198.51.100.10", activo="web-banking"):
    return {"familia": "acceso_credenciales", "origen_ip": ip, "activo": activo, "timestamp": f"2026-11-24T19:21:{t:02d}+0000"}


def _login(t, ip="198.51.100.10", activo="web-banking", minuto=21):
    return {"familia": "otra", "login_correcto": True, "origen_ip": ip, "activo": activo,
            "timestamp": f"2026-11-24T19:{minuto:02d}:{t:02d}+0000"}


class TestLoginTrasFuerzaBruta(unittest.TestCase):
    def _con_fallos(self, n, **kw):
        c = co.LoginTrasFuerzaBruta(**kw)
        for i in range(n):
            self.assertFalse(c.anotar(_fallo(i)))
        return c

    def test_cinco_fallos_y_un_login_es_acceso_consumado(self):
        c = self._con_fallos(5)
        a = _login(55)
        self.assertTrue(c.anotar(a))
        self.assertEqual(a["familia"], "acceso_consumado")
        self.assertEqual(a["correlacion"]["regla"], "login_tras_fuerza_bruta")
        self.assertEqual(a["correlacion"]["fallos"], 5)
        self.assertEqual(a["correlacion"]["ventana_s"], co.VENTANA_S)
        self.assertIn("lo correlacionó el MDR", a["correlacion"]["texto"])
        self.assertIn("5 fallos", a["correlacion"]["texto"])

    def test_cuatro_fallos_son_un_usuario_que_se_equivoca(self):
        a = _login(55)
        self.assertFalse(self._con_fallos(4).anotar(a))
        self.assertEqual(a["familia"], "otra")
        self.assertNotIn("correlacion", a)

    def test_fallos_fuera_de_la_ventana_no_cuentan(self):
        a = _login(59, minuto=25)                                 # más de 240 s después
        self.assertFalse(self._con_fallos(8).anotar(a))
        self.assertEqual(a["familia"], "otra")

    def test_otro_origen_u_otro_equipo_no_cuentan(self):
        c = self._con_fallos(8)
        for a in (_login(55, ip="198.51.100.11"), _login(55, activo="api-movil")):
            self.assertFalse(c.anotar(a))
            self.assertEqual(a["familia"], "otra")

    def test_el_origen_excluido_no_se_correlaciona(self):
        # el nodo de gestión del MDR: sus logins son actividad propia, nunca una intrusión inventada
        c = co.LoginTrasFuerzaBruta(excluir={"198.51.100.10"})
        for i in range(8):
            c.anotar(_fallo(i))
        a = _login(55)
        self.assertFalse(c.anotar(a))
        self.assertEqual(a["familia"], "otra")

    def test_solo_toca_logins_correctos_que_nadie_clasifico(self):
        c = self._con_fallos(8)
        ya = {**_login(55), "familia": "acceso_consumado"}        # el SIEM ya lo marcó (100600): no se toca
        self.assertFalse(c.anotar(ya))
        self.assertNotIn("correlacion", ya)
        otra = {**_login(55)}
        otra.pop("login_correcto")                                # una «otra» que no es un login
        self.assertFalse(c.anotar(otra))
        self.assertEqual(otra["familia"], "otra")

    def test_sin_hora_o_sin_origen_no_falla_ni_cambia_nada(self):
        c = self._con_fallos(8)
        for a in ({**_login(55), "timestamp": None}, {**_login(55), "origen_ip": None}, {}):
            self.assertFalse(c.anotar(a))
            self.assertNotEqual(a.get("familia"), "acceso_consumado")
        self.assertFalse(c.anotar({**_fallo(9), "timestamp": "no es una hora"}))

    def test_la_memoria_no_crece_sin_limite(self):
        c = co.LoginTrasFuerzaBruta(max_origenes=50)
        for i in range(500):
            c.anotar(_fallo(i % 60, ip=f"203.0.113.{i % 250}", activo=f"eq{i}"))
        self.assertLessEqual(len(c), 50)


import io, json, os
from unittest import mock

from prototipo.accion import catalogo as catm
from prototipo.servicio import lazo, stream

FX = os.path.join(os.path.dirname(__file__), "fixtures")
CAT = catm.cargar_catalogo(os.path.join(os.path.dirname(__file__), "..", "catalogo.yml"))


def _fx(n):
    import yaml
    with open(os.path.join(FX, n), encoding="utf-8") as f:
        return yaml.safe_load(f) if n.endswith(".yml") else json.loads(f.read().strip())


def _cruda(seg, rule_id, grupos, ip="198.51.100.10"):
    return json.dumps({"id": f"w{seg}", "timestamp": f"2026-11-24T19:21:{seg:02d}+0000",
                       "rule": {"id": rule_id, "level": 5, "groups": ["syslog", "sshd", *grupos], "mitre": {"id": ["T1078"]}},
                       "predecoder": {"hostname": "objetivo-vuln", "program_name": "sshd"}, "data": {"srcip": ip},
                       "full_log": f"sshd {rule_id} {ip}"})


class TestLaDecisionLoDice(unittest.TestCase):
    def test_la_decision_lleva_la_correlacion_y_la_justificacion_la_cuenta(self):
        a = {**_fx("alerta_vp.json"), "familia": "otra", "login_correcto": True}
        c = co.LoginTrasFuerzaBruta()
        for i in range(5):
            c.anotar({**a, "familia": "acceso_credenciales", "timestamp": f"2026-11-24T19:21:{i:02d}Z"})
        a["timestamp"] = "2026-11-24T19:21:30Z"
        self.assertTrue(c.anotar(a))
        d = lazo.decidir_incidente(a, _fx("hallazgos.json"), _fx("perfil.yml"), "prueba", CAT, "d1", "t")
        self.assertEqual(d["clase"], "vp_acceso_consumado")
        self.assertEqual(d["correlacion"]["fallos"], 5)
        self.assertIn("Login correcto tras 5 fallos", d["justificacion"])
        self.assertTrue(d["justificacion"].endswith("lo correlacionó el MDR. [justificación de plantilla]"), d["justificacion"])

    def test_sin_marca_de_origen_la_frase_va_al_final(self):
        a = {**_fx("alerta_vp.json"), "familia": "acceso_consumado",
             "correlacion": {"texto": "login correcto tras 6 fallos …; lo correlacionó el MDR"}}
        d = lazo.decidir_incidente(a, _fx("hallazgos.json"), _fx("perfil.yml"), "prueba", CAT, "d1", "t",
                                   justificar_fn=lambda *_: "Texto del modelo")
        self.assertEqual(d["justificacion"], "Texto del modelo. Login correcto tras 6 fallos …; lo correlacionó el MDR.")

    def test_sin_correlacion_la_decision_no_cambia(self):
        d = lazo.decidir_incidente(_fx("alerta_vp.json"), _fx("hallazgos.json"), _fx("perfil.yml"), "prueba", CAT, "d1", "t")
        self.assertNotIn("correlacion", d)
        self.assertNotIn("lo correlacionó el MDR", d["justificacion"])


class TestEnElDaemon(unittest.TestCase):
    LINEAS = [_cruda(i, "5760", ["authentication_failed"]) for i in range(6)] + [_cruda(30, "5715", ["authentication_success"])]

    def _correr(self):
        buf = io.StringIO()
        stream.ejecutar(self.LINEAS, hallazgos=_fx("hallazgos.json"), perfil=_fx("perfil.yml"), perfil_nombre="prueba",
                        catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
                        salida_traza=buf, escribir=lambda *a, **k: None, leer=lambda *_: "2")
        regs = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
        return [r for r in regs if r.get("tipo") == "decision"]

    def test_el_login_tras_los_fallos_se_decide_como_acceso_consumado(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("TRIAJE_CORRELACION_LOGIN", None)
            decisiones = self._correr()
        login = [d for d in decisiones if d.get("correlacion")]
        self.assertEqual(len(login), 1, [(d.get("clase"), d.get("id_alerta")) for d in decisiones])
        self.assertEqual(login[0]["clase"], "vp_acceso_consumado")
        self.assertEqual(login[0]["accion_propuesta"], "MATAR_CONEXION")
        self.assertFalse([d for d in decisiones if d.get("clase") == "no_soportada"])

    def test_se_puede_apagar(self):
        with mock.patch.dict(os.environ, {"TRIAJE_CORRELACION_LOGIN": "0"}):
            decisiones = self._correr()
        self.assertFalse([d for d in decisiones if d.get("correlacion")])
        self.assertTrue([d for d in decisiones if d.get("clase") == "no_soportada"])


def _fase(fase, minuto, id_decision=None, desenlace="contenida", activo="web-banking", seg=0, dia=24):
    return {"fase": fase, "hora": f"2026-11-{dia:02d}T19:{minuto:02d}:{seg:02d}+0000",
            "id_decision": id_decision or f"BCO-{fase}-{minuto}", "activo": activo, "desenlace": desenlace}


def _llega(familia, minuto, ip="198.51.100.10", dia=24):
    return {"familia": familia, "origen_ip": ip, "activo": "web-banking",
            "timestamp": f"2026-11-{dia:02d}T19:{minuto:02d}:00+0000"}


class TestCadenaOrigen(unittest.TestCase):
    IP = "198.51.100.10"

    def test_reconocimiento_y_despues_fuerza_bruta(self):
        c = co.CadenaOrigen()
        c.observar(self.IP, _fase("reconocimiento", 18))
        a = _llega("acceso_credenciales", 20)
        self.assertTrue(c.anotar(a))
        self.assertEqual(a["cadena"]["regla"], "reconocimiento→fuerza_bruta")
        self.assertEqual(a["cadena"]["fase_actual"], "fuerza_bruta")
        self.assertFalse(a["cadena"]["fase_avanzada"])
        self.assertEqual([f["fase"] for f in a["cadena"]["fases"]], ["reconocimiento"])

    def test_fuerza_bruta_y_despues_acceso_es_fase_avanzada(self):
        c = co.CadenaOrigen()
        c.observar(self.IP, _fase("reconocimiento", 18))
        c.observar(self.IP, _fase("fuerza_bruta", 20))
        c.observar(self.IP, _fase("fuerza_bruta", 20, seg=30, id_decision="BCO-otra"))   # la última de cada tipo
        a = _llega("acceso_consumado", 21)
        self.assertTrue(c.anotar(a))
        self.assertEqual(a["cadena"]["regla"], "fuerza_bruta→acceso")
        self.assertTrue(a["cadena"]["fase_avanzada"])
        self.assertEqual([f["fase"] for f in a["cadena"]["fases"]], ["reconocimiento", "fuerza_bruta"])
        self.assertEqual(a["cadena"]["fases"][1]["id_decision"], "BCO-otra")

    def test_una_fase_suelta_no_es_cadena(self):
        c = co.CadenaOrigen()
        c.observar(self.IP, _fase("fuerza_bruta", 20))
        sola = _llega("acceso_credenciales", 21)
        self.assertFalse(c.anotar(sola))
        self.assertNotIn("cadena", sola)
        c2 = co.CadenaOrigen()
        c2.observar(self.IP, _fase("reconocimiento", 18))
        acceso = _llega("acceso_consumado", 21)                    # acceso sin fuerza bruta previa
        self.assertFalse(c2.anotar(acceso))
        self.assertNotIn("cadena", acceso)

    def test_una_fase_igual_o_posterior_a_la_actual_no_se_repite(self):
        # Reproducción con alertas reales (25/11): el segundo acceso del mismo origen decía
        # «… → acceso consumado → acceso consumado». Solo cuentan las fases anteriores en el orden.
        c = co.CadenaOrigen()
        c.observar(self.IP, _fase("reconocimiento", 18))
        c.observar(self.IP, _fase("fuerza_bruta", 20))
        c.observar(self.IP, _fase("acceso", 21))
        a = _llega("acceso_consumado", 22)
        self.assertTrue(c.anotar(a))
        self.assertEqual([f["fase"] for f in a["cadena"]["fases"]], ["reconocimiento", "fuerza_bruta"])
        self.assertEqual(co.frases(a), ["Fase avanzada: el atacante ya entró (reconocimiento → fuerza bruta → acceso consumado)."])
        b = _llega("acceso_credenciales", 23)                     # otra fuerza bruta: sin la de antes ni el acceso
        self.assertTrue(c.anotar(b))
        self.assertEqual([f["fase"] for f in b["cadena"]["fases"]], ["reconocimiento"])

    def test_fuera_de_la_ventana_no_cuenta(self):
        c = co.CadenaOrigen()
        c.observar(self.IP, _fase("reconocimiento", 20, seg=0, dia=23))
        a = {**_llega("acceso_credenciales", 20), "timestamp": "2026-11-24T19:20:01+0000"}   # 24 h + 1 s
        self.assertFalse(c.anotar(a))
        b = {**_llega("acceso_credenciales", 20), "timestamp": "2026-11-24T19:19:59+0000"}   # dentro
        self.assertTrue(c.anotar(b))

    def test_solo_cuentan_las_fases_anteriores(self):
        c = co.CadenaOrigen()
        c.observar(self.IP, _fase("reconocimiento", 25))
        self.assertFalse(c.anotar(_llega("acceso_credenciales", 20)))

    def test_la_ip_de_gestion_nunca_se_encadena(self):
        c = co.CadenaOrigen(excluir={"10.100.0.10"})
        c.observar("10.100.0.10", _fase("reconocimiento", 18))
        self.assertFalse(c.anotar(_llega("acceso_credenciales", 20, ip="10.100.0.10")))

    def test_pendiente_y_luego_resuelta_es_una_sola_fase(self):
        c = co.CadenaOrigen()
        c.observar(self.IP, _fase("reconocimiento", 18, id_decision="BCO-1", desenlace="pendiente"))
        c.observar(self.IP, _fase("reconocimiento", 18, id_decision="BCO-1", desenlace="contenida"))
        a = _llega("acceso_credenciales", 20)
        c.anotar(a)
        self.assertEqual(len(a["cadena"]["fases"]), 1)
        self.assertEqual(a["cadena"]["fases"][0]["desenlace"], "contenida")

    def test_reclasificada_como_falso_positivo_no_cuenta(self):
        c = co.CadenaOrigen()
        c.observar(self.IP, _fase("reconocimiento", 18, desenlace="falso_positivo"))
        self.assertFalse(c.anotar(_llega("acceso_credenciales", 20)))

    def test_sin_hora_sin_origen_o_sin_fase(self):
        c = co.CadenaOrigen()
        c.observar(self.IP, _fase("reconocimiento", 18))
        for a in ({**_llega("acceso_credenciales", 20), "timestamp": None},
                  {**_llega("acceso_credenciales", 20), "origen_ip": None},
                  _llega("malware", 20), {}):
            self.assertFalse(c.anotar(a))
            self.assertNotIn("cadena", a)

    def test_fase_de_registro(self):
        dec = {"tipo": "decision", "id_decision": "BCO-20261124-0029", "timestamp": "2026-11-24T19:20:45.000+0000",
               "activo": "web-banking", "clase": "vp_intento_acceso", "accion_final": "BLOQUEAR_IP",
               "contexto": {"familia": "acceso_credenciales", "origen_ip": self.IP},
               "ejecucion": {"exito": True}, "verificacion": {"verificado": True}}
        ip, f = co.fase_de_registro(dec)
        self.assertEqual(ip, self.IP)
        self.assertEqual(f, {"fase": "fuerza_bruta", "hora": "2026-11-24T19:20:45.000+0000",
                             "id_decision": "BCO-20261124-0029", "activo": "web-banking", "desenlace": "contenida"})
        pend = {"tipo": "pendiente", "id_decision": "BCO-2", "timestamp": "t", "activo": "web-banking",
                "origen_ip": self.IP, "restaurar": {"alerta": {"familia": "reconocimiento"}}}
        self.assertEqual(co.fase_de_registro(pend)[1]["desenlace"], "pendiente")
        self.assertEqual(co.fase_de_registro(pend)[1]["fase"], "reconocimiento")
        casos = [({"veredicto_humano": "rechazar"}, "rechazada"),
                 ({"veredicto_humano": "reclasificar", "clase_reclasificada": "fp_actividad_legitima"}, "falso_positivo"),
                 ({"ejecucion": {"exito": False}, "escalada": {"resultado": "mitigado"}}, "contenida"),
                 ({"accion_final": None, "ejecucion": None, "verificacion": None}, "sin_accion"),
                 ({"ejecucion": {"exito": False}, "verificacion": {"verificado": False}}, "fallida")]
        for extra, esperado in casos:
            self.assertEqual(co.fase_de_registro({**dec, **extra})[1]["desenlace"], esperado, extra)
        self.assertIsNone(co.fase_de_registro({**dec, "contexto": {"familia": "acceso_credenciales"}}))   # sin origen
        self.assertIsNone(co.fase_de_registro({**dec, "contexto": {"familia": "malware", "origen_ip": self.IP}}))
        self.assertIsNone(co.fase_de_registro({"tipo": "actividad_propia", "origen_ip": self.IP}))

    def test_la_fase_pendiente_usa_la_hora_del_evento_no_la_de_pared(self):
        # La tarjeta pendiente guarda la hora de PARED en timestamp (registro_pendiente usa _ahora_iso);
        # la fase debe tomar la hora del EVENTO (restaurar.alerta.timestamp), o la cadena «fuerza bruta →
        # acceso» se pierde en modo web cuando la fuerza bruta aún espera a un analista.
        pend = {"tipo": "pendiente", "id_decision": "BCO-9", "timestamp": "2026-11-24T19:25:00+0000",
                "activo": "web-banking", "origen_ip": self.IP,
                "restaurar": {"alerta": {"familia": "acceso_credenciales", "timestamp": "2026-11-24T19:20:00+0000"}}}
        self.assertEqual(co.fase_de_registro(pend)[1]["hora"], "2026-11-24T19:20:00+0000")

    def test_desde_registros_reconstruye(self):
        reg = {"tipo": "decision", "id_decision": "BCO-1", "timestamp": "2026-11-24T19:18:00+0000",
               "activo": "api-movil", "accion_final": "BLOQUEAR_IP",
               "contexto": {"familia": "reconocimiento", "origen_ip": self.IP},
               "ejecucion": {"exito": True}, "verificacion": {"verificado": True}}
        c = co.CadenaOrigen.desde_registros([reg, {"tipo": "politica_cargada"}], excluir={"10.100.0.10"})
        self.assertEqual(len(c), 1)
        self.assertTrue(c.anotar(_llega("acceso_credenciales", 20)))

    def test_la_memoria_no_crece_sin_limite(self):
        c = co.CadenaOrigen(max_origenes=50)
        for i in range(500):
            c.observar(f"203.0.{i // 250}.{i % 250}", _fase("reconocimiento", 18, id_decision=f"x{i}"))
        self.assertLessEqual(len(c), 50)


class TestEndurecerPorCadena(unittest.TestCase):
    R1 = {"regla": "reconocimiento→fuerza_bruta", "fase_actual": "fuerza_bruta", "fase_avanzada": False,
          "fases": [_fase("reconocimiento", 18)]}
    R2 = {"regla": "fuerza_bruta→acceso", "fase_actual": "acceso", "fase_avanzada": True,
          "fases": [_fase("reconocimiento", 18), _fase("fuerza_bruta", 20)]}

    def test_sube_uno_con_reconocimiento_y_fuerza_bruta(self):
        self.assertEqual(co.endurecer_prioridad(2, {"cadena": self.R1}), 3)

    def test_fase_avanzada_es_prioridad_4(self):
        self.assertEqual(co.endurecer_prioridad(2, {"cadena": self.R2}), 4)

    def test_nunca_baja(self):
        self.assertEqual(co.endurecer_prioridad(4, {"cadena": self.R1}), 4)
        self.assertEqual(co.endurecer_prioridad(3, {}), 3)
        self.assertEqual(co.endurecer_prioridad(3, {"cadena": {"regla": "otra"}}), 3)

    def test_frases(self):
        self.assertEqual(co.frases({"cadena": self.R1}),
                         ["Forma parte de una cadena del mismo origen: reconocimiento → fuerza bruta."])
        self.assertEqual(co.frases({"cadena": self.R2}),
                         ["Fase avanzada: el atacante ya entró (reconocimiento → fuerza bruta → acceso consumado)."])
        sin_recon = {**self.R2, "fases": [_fase("fuerza_bruta", 20)]}
        self.assertEqual(co.frases({"cadena": sin_recon}),
                         ["Fase avanzada: el atacante ya entró (fuerza bruta → acceso consumado)."])
        self.assertEqual(co.frases({}), [])

    def _decidir(self, **extra):
        a = {**_fx("alerta_vp.json"), "familia": "acceso_consumado", **extra}
        return lazo.decidir_incidente(a, _fx("hallazgos.json"), _fx("perfil.yml"), "prueba", CAT, "d1", "t")

    def test_no_retiene_ni_cambia_la_accion(self):
        sin = self._decidir()
        con = self._decidir(cadena=self.R2)
        for k in ("accion_final", "requiere_humano", "resultado_filtro", "accion_propuesta"):
            self.assertEqual(con[k], sin[k], k)
        self.assertGreaterEqual(con["prioridad"], sin["prioridad"])
        self.assertEqual(con["prioridad"], 4)

    def test_la_justificacion_lo_dice_antes_de_la_marca(self):
        j = self._decidir(cadena=self.R2)["justificacion"]
        self.assertIn("Fase avanzada: el atacante ya entró", j)
        self.assertTrue(j.endswith("[justificación de plantilla]"), j)

    def test_login_y_cadena_juntos(self):
        j = self._decidir(cadena=self.R2, correlacion={"texto": "login correcto tras 6 fallos …; lo correlacionó el MDR"})["justificacion"]
        self.assertLess(j.index("Login correcto tras 6 fallos"), j.index("Fase avanzada"))

    def test_la_decision_lleva_cadena_y_prioridad_antes(self):
        sin, con = self._decidir(), self._decidir(cadena=self.R2)
        self.assertEqual(con["cadena"]["regla"], "fuerza_bruta→acceso")
        self.assertEqual(con["cadena"]["prioridad_antes"], sin["prioridad"])

    def test_sin_cadena_nada_cambia(self):
        self.assertNotIn("cadena", self._decidir())


def _cruda_t(ts, rule_id, grupos, ip="198.51.100.10"):
    return json.dumps({"id": f"w{rule_id}{ts}", "timestamp": ts,
                       "rule": {"id": rule_id, "level": 6, "groups": ["syslog", "sshd", *grupos], "mitre": {"id": ["T1078"]}},
                       "predecoder": {"hostname": "objetivo-vuln", "program_name": "sshd"}, "data": {"srcip": ip},
                       "full_log": f"sshd {rule_id} {ip}"})


class TestCadenaEnElDaemon(unittest.TestCase):
    RECON = [_cruda_t("2026-11-24T19:18:00+0000", "5706", ["recon"])]
    FALLOS = [_cruda_t(f"2026-11-24T19:20:{s:02d}+0000", "5760", ["authentication_failed"]) for s in range(10, 16)]
    LOGIN = [_cruda_t("2026-11-24T19:20:40+0000", "5715", ["authentication_success"])]

    def _correr(self, lineas, **kw):
        buf = io.StringIO()
        stream.ejecutar(lineas, hallazgos=_fx("hallazgos.json"), perfil=_fx("perfil.yml"), perfil_nombre="prueba",
                        catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
                        salida_traza=buf, escribir=lambda *a, **k: None, leer=lambda *_: "2", **kw)
        regs = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
        return regs, [r for r in regs if r.get("tipo") == "decision"]

    def _sin_variable(self):
        return mock.patch.dict(os.environ, {k: v for k, v in os.environ.items() if k != "TRIAJE_CORRELACION_CADENA"}, clear=True)

    def test_la_secuencia_completa_deja_la_cadena_en_las_decisiones(self):
        with self._sin_variable():
            _, decs = self._correr(self.RECON + self.FALLOS + self.LOGIN)
        por_familia = {d["contexto"]["familia"]: d for d in decs}
        self.assertEqual(por_familia["acceso_credenciales"]["cadena"]["regla"], "reconocimiento→fuerza_bruta")
        acceso = por_familia["acceso_consumado"]
        self.assertEqual(acceso["cadena"]["regla"], "fuerza_bruta→acceso")
        self.assertTrue(acceso["cadena"]["fase_avanzada"])
        self.assertEqual(acceso["prioridad"], 4)
        self.assertNotIn("cadena", por_familia["reconocimiento"])

    def test_mismo_desenlace_con_y_sin_cadena(self):
        with self._sin_variable():
            _, con = self._correr(self.RECON + self.FALLOS + self.LOGIN)
        with mock.patch.dict(os.environ, {"TRIAJE_CORRELACION_CADENA": "0"}):
            _, sin = self._correr(self.RECON + self.FALLOS + self.LOGIN)
        clave = lambda d: (d["contexto"]["familia"], d.get("accion_final"), d.get("requiere_humano"), d.get("resultado_filtro"))
        self.assertEqual([clave(d) for d in con], [clave(d) for d in sin])

    def test_se_puede_apagar(self):
        with mock.patch.dict(os.environ, {"TRIAJE_CORRELACION_CADENA": "0"}):
            _, decs = self._correr(self.RECON + self.FALLOS + self.LOGIN)
        self.assertFalse([d for d in decs if d.get("cadena")])

    INTRUSION = [_cruda_t("2026-11-24T19:21:00+0000", "100600", ["intrusion"])]

    def test_tras_reiniciar_se_reconstruye_desde_la_traza(self):
        with self._sin_variable():
            regs, _ = self._correr(self.RECON + self.FALLOS)
            previa = co.CadenaOrigen.desde_registros(regs)
            _, decs = self._correr(self.INTRUSION, cadena_origen=previa)
        self.assertEqual(decs[-1]["cadena"]["regla"], "fuerza_bruta→acceso")

    def test_con_ventana_de_agrupacion_la_cadena_no_se_pierde(self):
        # El camino real del daemon agrupa 5 s; si la fase anterior solo se recuerda al ESCRIBIR su
        # decision, una alerta del mismo lote no la ve. Con un reloj fijo, todo se decide en un lote.
        buf = io.StringIO()
        with self._sin_variable():
            stream.ejecutar(self.RECON + self.FALLOS + self.LOGIN, hallazgos=_fx("hallazgos.json"),
                            perfil=_fx("perfil.yml"), perfil_nombre="prueba", catalogo=CAT,
                            ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=5,
                            reloj=lambda: 1000.0, salida_traza=buf, escribir=lambda *a, **k: None, leer=lambda *_: "2")
        decs = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip() and json.loads(l).get("tipo") == "decision"]
        acceso = [d for d in decs if d["contexto"]["familia"] == "acceso_consumado"]
        self.assertTrue(acceso, "ninguna decision de acceso consumado")
        self.assertEqual(acceso[0].get("cadena", {}).get("regla"), "fuerza_bruta→acceso")

    def test_decisiones_de_hace_mas_de_24h_no_cuentan(self):
        with self._sin_variable():
            regs, _ = self._correr(self.RECON + self.FALLOS)
            previa = co.CadenaOrigen.desde_registros(regs)
            tarde = [_cruda_t("2026-11-25T19:21:00+0000", "100600", ["intrusion"])]
            _, decs = self._correr(tarde, cadena_origen=previa)
        self.assertNotIn("cadena", decs[-1])
