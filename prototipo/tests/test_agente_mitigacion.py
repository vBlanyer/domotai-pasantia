import json, os, unittest, yaml
from prototipo.accion import catalogo
from prototipo.explicacion import agente_mitigacion as ag
from prototipo.servicio import lazo

FX = os.path.join(os.path.dirname(__file__), "fixtures")
CAT = catalogo.cargar_catalogo(os.path.join(os.path.dirname(__file__), "..", "catalogo.yml"))


def y_perfil():
    return {"topologia": {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gateway"},
                          "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1"}},
            "ip_gestion": "192.168.1.100"}


class TestTopologia(unittest.TestCase):
    def test_resolver_topologia_expone_roles_e_ip_gestion(self):
        topo = ag.resolver_topologia(y_perfil())
        self.assertEqual(topo["objetivo-vuln"]["rol"], "host_victima")
        self.assertEqual(topo["gateway"]["ip"], "192.168.1.1")
        self.assertEqual(topo["ip_gestion"], "192.168.1.100")

    def test_catalogo_tiene_accion_de_firewall(self):
        self.assertIn("BLOQUEAR_IP_FIREWALL", CAT)
        self.assertIn("FORWARD", CAT["BLOQUEAR_IP_FIREWALL"]["comando"])
        self.assertEqual(CAT["BLOQUEAR_IP_FIREWALL"]["impacto"], "alcanza_servicio")


class TestValidador(unittest.TestCase):
    def test_veta_plano_de_gestion(self):
        ok, motivo = ag.validar_comando("iptables -A INPUT -s 192.168.1.100 -j DROP", "192.168.1.100")
        self.assertFalse(ok); self.assertIn("gestion", motivo)

    def test_veta_destructivo_y_encadenado(self):
        self.assertFalse(ag.validar_comando("iptables -F", None)[0])
        self.assertFalse(ag.validar_comando("reboot", None)[0])
        self.assertFalse(ag.validar_comando("ls; rm -rf /", None)[0])

    def test_permite_comando_renderizado_del_catalogo(self):
        ok, _ = ag.validar_comando("iptables -A FORWARD -s 192.168.1.10 -j DROP", "192.168.1.100")
        self.assertTrue(ok)


class TestParser(unittest.TestCase):
    def test_extrae_action_json(self):
        t = 'Thought: intento el host\nAction: {"tool": "ejecutar_comando", "args": {"dispositivo": "objetivo-vuln", "accion": "bloquear_ip"}}'
        a = ag.parsear_accion(t)
        self.assertEqual(a["kind"], "action")
        self.assertEqual(a["tool"], "ejecutar_comando")
        self.assertEqual(a["args"]["dispositivo"], "objetivo-vuln")

    def test_extrae_final(self):
        a = ag.parsear_accion('Final: {"resultado": "mitigado", "dispositivo_ejecutor": "gateway"}')
        self.assertEqual(a["kind"], "final")
        self.assertEqual(a["resultado"], "mitigado")

    def test_ruido_sin_json_devuelve_none(self):
        self.assertIsNone(ag.parsear_accion("no hay ninguna accion aqui"))


class TestHerramientasReadOnly(unittest.TestCase):
    def test_consultar_topologia_lista_roles(self):
        topo = ag.resolver_topologia(y_perfil())
        obs = ag.herramienta_consultar_topologia(topo)
        self.assertIn("objetivo-vuln=host_victima", obs)
        self.assertIn("gateway=firewall_perimetral", obs)

    def test_verificar_bloqueado_segun_ejecutor(self):
        topo = ag.resolver_topologia(y_perfil())
        self.assertEqual(ag.herramienta_verificar_mitigacion(topo, CAT, lambda ip, c: (0, "DROP"),
                                                             "gateway", "192.168.1.10"), "bloqueado")
        self.assertEqual(ag.herramienta_verificar_mitigacion(topo, CAT, lambda ip, c: (1, ""),
                                                             "gateway", "192.168.1.10"), "activo")

    def test_consultar_conocimiento_resume_pasajes(self):
        from prototipo.explicacion import rag
        emb = lambda textos: [[1.0 if "bloquear" in t.lower() else 0.0] for t in textos]
        indice = rag.indexar([{"id": "mapeo-acceso_credenciales", "tipo": "mapeo",
                               "titulo": "Mapeo acceso", "texto": "bloquear ip contramedida D3-ITF"}], emb)
        obs = ag.herramienta_consultar_conocimiento({"regla_id": "5760", "mitre": ["T1110.001"], "servicio": "ssh"},
                                                    indice, emb, generador=None, k=1)
        self.assertIn("Mapeo acceso", obs)

    def test_consultar_conocimiento_sin_indice_no_rompe(self):
        obs = ag.herramienta_consultar_conocimiento({"regla_id": "5760"}, None, None)
        self.assertIn("sin", obs.lower())


class TestEjecutarComando(unittest.TestCase):
    def _args(self, ejecutor, **kw):
        base = dict(topo=ag.resolver_topologia(y_perfil()), catalogo=CAT, ejecutor=ejecutor,
                    dispositivo="gateway", accion="bloquear_ip", ip="192.168.1.10",
                    ip_gestion="192.168.1.100", decision_id="d1", timestamp="t",
                    autonomo=True, leer=lambda *_: "s", escribir=lambda *_: None)
        base.update(kw); return base

    def test_ejecuta_en_firewall_y_registra_reversion(self):
        # _EjecutorAuto modela el estado: verif-antes "no está" (rc1), tras aplicar la re-verif da rc0.
        obs, reg = ag.herramienta_ejecutar_comando(**self._args(lazo._EjecutorAuto()))
        self.assertTrue(obs.startswith("OK"))
        self.assertTrue(reg["exito"])
        self.assertEqual(reg["accion_id"], "BLOQUEAR_IP_FIREWALL")
        self.assertIn("FORWARD", reg["reversion_cmd"])

    def test_host_caido_devuelve_error(self):
        ej = lambda ip, cmd: (255, "connect: Connection refused")
        obs, reg = ag.herramienta_ejecutar_comando(**self._args(ej, dispositivo="objetivo-vuln"))
        self.assertTrue(obs.startswith("Error"))
        self.assertFalse(reg["exito"])

    def test_no_autonomo_pide_aprobacion_y_rechazo_cancela(self):
        obs, reg = ag.herramienta_ejecutar_comando(**self._args(lambda ip, c: (0, ""), autonomo=False,
                                                                leer=lambda *_: "n"))
        self.assertIn("Cancelado", obs)
        self.assertTrue(reg["cancelado"])

    def test_dispositivo_desconocido(self):
        obs, reg = ag.herramienta_ejecutar_comando(**self._args(lambda ip, c: (0, ""), dispositivo="marte"))
        self.assertTrue(obs.startswith("Error")); self.assertIsNone(reg)

    def test_la_aprobacion_muestra_la_consecuencia_si_hay_perfil(self):   # F2
        capturado = []
        args = self._args(lambda ip, c: (0, ""), autonomo=False, leer=lambda *_: "s",
                          escribir=capturado.append, perfil=y_perfil_inventariado(),
                          activo="objetivo-vuln", servicio="ssh", confianza=1.0)
        ag.herramienta_ejecutar_comando(**args)
        self.assertTrue(any(s.startswith("Consecuencia:") for s in capturado))

    def test_la_aprobacion_no_inventa_consecuencia_sin_perfil(self):
        capturado = []
        args = self._args(lambda ip, c: (0, ""), autonomo=False, leer=lambda *_: "s",
                          escribir=capturado.append)   # sin perfil=
        ag.herramienta_ejecutar_comando(**args)
        self.assertFalse(any("Consecuencia" in s for s in capturado))


class GeneradorGuion:
    """LLM falso: emite pasos ReAct prefijados, ignora el prompt."""
    def __init__(self, pasos): self.pasos, self.i = list(pasos), 0
    def __call__(self, prompt):
        if self.i >= len(self.pasos): return "ruido sin accion"
        p = self.pasos[self.i]; self.i += 1; return p

class EjecutorEscalado:
    """host víctima (.30) caído; firewall (.1) responde y modela el estado: verif-antes 'no está',
    tras aplicar la re-verif da 'está'."""
    def __init__(self): self.aplicado = set()
    def __call__(self, nodo_ip, cmd):
        if nodo_ip == "192.168.1.30":
            return (255, "connect to host 192.168.1.30 port 22: Connection refused")
        if "grep" in cmd:                                  # verificación
            return (0, "DROP") if nodo_ip in self.aplicado else (1, "")
        self.aplicado.add(nodo_ip)                          # aplicar
        return (0, "")


class TestBucleReact(unittest.TestCase):
    def _alerta(self):
        return {"id_alerta": "a1", "origen_ip": "192.168.1.10", "activo": "objetivo-vuln",
                "servicio": "ssh", "regla_id": "5760", "mitre": ["T1110.001"]}

    def test_el_agente_es_reproducible_con_un_generador_fijo(self):
        # RNF-03: bucle_react es una función DETERMINISTA de sus entradas (alerta, perfil, catálogo,
        # ejecutor, generador). Toda la (no)reproducibilidad vive en el MODELO: con un generador fijo
        # —equivalente a un modelo local a temperatura 0, que `generador_servidor` ya solicita— dos
        # corridas dan EXACTAMENTE el mismo plan. Lo único no reproducible es el sustituto `claude -p`
        # (solo pruebas), no el diseño del agente.
        guion = [
            'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}',
            'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"gateway","accion":"bloquear_ip"}}',
            'Final: {"resultado":"mitigado","dispositivo_ejecutor":"gateway"}',
        ]
        corre = lambda: ag.bucle_react(self._alerta(), "vp_intento_acceso", y_perfil_empresarial(), CAT,
                                       EjecutorEscalado(), GeneradorGuion(guion), autonomo=True,
                                       escribir=lambda *_: None)
        p1, p2 = corre(), corre()
        self.assertEqual(p1, p2)                              # plan idéntico -> agente determinista
        self.assertEqual(p1["dispositivo_ejecutor"], "gateway")
        self.assertFalse(p1["degradado"])                    # lo condujo el generador, no el respaldo

    def test_escalado_host_caido_a_firewall(self):
        guion = [
            'Thought: intento el bloqueo local en el host victima.\nAction: {"tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}',
            'Thought: el host no responde; escalo al firewall perimetral.\nAction: {"tool":"ejecutar_comando","args":{"dispositivo":"gateway","accion":"bloquear_ip"}}',
            'Thought: verifico el corte en el firewall.\nAction: {"tool":"verificar_mitigacion","args":{"dispositivo":"gateway"}}',
            'Final: {"resultado":"mitigado","dispositivo_ejecutor":"gateway"}',
        ]
        plan = ag.bucle_react(self._alerta(), "vp_intento_acceso", y_perfil(), CAT,
                              EjecutorEscalado(), GeneradorGuion(guion),
                              leer=lambda *_: "s", autonomo=True, escribir=lambda *_: None)
        self.assertTrue(plan["escalado"])
        self.assertEqual(plan["dispositivo_ejecutor"], "gateway")
        self.assertEqual(plan["resultado"], "mitigado")
        self.assertFalse(plan["degradado"])
        self.assertTrue(any("FORWARD" in r for r in plan["reversiones"]))   # RF-18

    def test_rechazo_humano_cancela(self):
        # y_perfil() no declara continuidad -> todo es humano_siempre: el perfil RETIENE, el agente
        # pregunta y el rechazo cancela (ya sin depender de siempre_humano).
        guion = ['Action: {"tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}']
        plan = ag.bucle_react(self._alerta(), "vp_intento_acceso", y_perfil(), CAT,
                              lambda ip, c: (0, ""), GeneradorGuion(guion),
                              leer=lambda *_: "n", autonomo=False, escribir=lambda *_: None)
        self.assertEqual(plan["resultado"], "cancelado_por_humano")

    def test_accion_automatica_no_pregunta_en_modo_agente(self):
        # El agente respeta el filtro: una acción que el perfil marca automática (localizado + conf
        # alta en el perfil empresarial) se ejecuta SIN preguntar, aunque no sea autónomo. Antes
        # preguntaba siempre (siempre_humano) y por eso TODO ataque externo pedía aprobación.
        def _no_preguntes(*_):
            raise AssertionError("una acción automática no debe preguntar al humano")
        guion = ['Action: {"tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}',
                 'Final: {"resultado":"mitigado","dispositivo_ejecutor":"objetivo-vuln"}']
        plan = ag.bucle_react(self._alerta(), "vp_intento_acceso", y_perfil_empresarial(), CAT,
                              lambda ip, c: (0, ""), GeneradorGuion(guion),
                              leer=_no_preguntes, autonomo=False, escribir=lambda *_: None, confianza=1.0)
        self.assertEqual(plan["resultado"], "mitigado")
        self.assertEqual(plan["dispositivo_ejecutor"], "objetivo-vuln")

    def test_no_escala_al_cortafuegos_sin_intentar_antes_el_host(self):
        # Barrera estructural: aunque el LLM elija el cortafuegos perimetral de entrada, el agente
        # lo rechaza hasta haber intentado contener en el equipo atacado (local, automático). Así
        # un ataque externo a un host no acaba pidiendo aprobación por un salto al perímetro.
        guion = ['Action: {"tool":"ejecutar_comando","args":{"dispositivo":"gateway","accion":"bloquear_ip"}}',
                 'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}',
                 'Final: {"resultado":"mitigado","dispositivo_ejecutor":"objetivo-vuln"}']
        plan = ag.bucle_react(self._alerta(), "vp_intento_acceso", y_perfil_empresarial(), CAT,
                              lambda ip, c: (0, ""), GeneradorGuion(guion),
                              leer=lambda *_: "s", autonomo=False, escribir=lambda *_: None, confianza=1.0)
        primero = plan["pasos"][0]
        self.assertIn("equipo atacado", primero["observacion"])       # rechazó el salto al perímetro
        self.assertEqual(plan["dispositivo_ejecutor"], "objetivo-vuln")  # contuvo en el host, no en gateway

    def test_si_el_modelo_no_da_accion_valida_se_contiene_igual(self):
        # Antes esto dejaba la amenaza SIN contener y solo anotaba lo que la politica habria
        # propuesto. Ahora cae a la escalada determinista: el plan sigue marcado como degradado
        # ---para que la traza distinga al modelo de la regla--- pero la amenaza queda contenida.
        plan = ag.bucle_react(self._alerta(), "vp_intento_acceso", y_perfil(), CAT,
                              EjecutorEscalado(), GeneradorGuion(["basura", "mas basura"]),
                              leer=lambda *_: "s", autonomo=True, escribir=lambda *_: None, max_pasos=2)
        self.assertTrue(plan["degradado"])                             # lo decidio la regla, no el modelo
        self.assertEqual(plan["resultado"], "mitigado")                # pero se contuvo
        self.assertEqual(plan["dispositivo_ejecutor"], "gateway")      # escalando al perimetro
        self.assertEqual(plan["accion_determinista"], "BLOQUEAR_IP")   # politica.proponer

    def test_gestion_vetada_por_el_perfil(self):   # F2: cada paso del agente pasa por perfil.filtrar
        alerta = dict(self._alerta()); alerta["origen_ip"] = "192.168.1.100"   # = ip_gestion
        guion = ['Action: {"tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}',
                 'Final: {"resultado":"fallido"}']
        plan = ag.bucle_react(alerta, "vp_intento_acceso", y_perfil(), CAT,
                              lambda ip, c: (0, ""), GeneradorGuion(guion),
                              leer=lambda *_: "s", autonomo=True, escribir=lambda *_: None)
        self.assertIsNone(plan["dispositivo_ejecutor"])                 # nada se ejecutó
        # El paso lo produce el propio bucle ReAct (tool == ejecutar_comando), no la escalada
        # determinista de respaldo (que ya pasaba por el perfil desde antes y contaminaría la
        # aserción): el perfil lo veta (a quien_es le sale "gestion") antes de llegar a
        # validar_comando, con su propio mensaje.
        paso = next(p for p in plan["pasos"] if p.get("tool") == "ejecutar_comando")
        self.assertTrue(paso["observacion"].startswith("Vetado por el perfil"))

    def test_agente_consulta_conocimiento_rag(self):
        from prototipo.explicacion import rag
        emb = lambda textos: [[1.0 if "bloquear" in t.lower() else 0.0] for t in textos]
        indice = rag.indexar([{"id": "mapeo-acceso_credenciales", "tipo": "mapeo",
                               "titulo": "Mapeo acceso", "texto": "bloquear ip D3-ITF"}], emb)
        guion = ['Action: {"tool":"consultar_conocimiento","args":{}}',
                 'Final: {"resultado":"fallido"}']
        capturado = []
        plan = ag.bucle_react(self._alerta(), "vp_intento_acceso", y_perfil(), CAT,
                              lambda ip, c: (0, ""), GeneradorGuion(guion), leer=lambda *_: "s",
                              autonomo=True, escribir=lambda *a, **k: capturado.append(" ".join(map(str, a))),
                              indice=indice, embedder=emb)
        self.assertTrue(any("Mapeo acceso" in p.get("observacion", "") for p in plan["pasos"]))


if __name__ == "__main__":
    unittest.main()


class TestEsquemaAccion(unittest.TestCase):
    def setUp(self):
        self.topo = ag.resolver_topologia(y_perfil())
        self.esq = ag.esquema_accion(CAT, self.topo)
        self.accion = self.esq["oneOf"][0]
        self.final = self.esq["oneOf"][1]

    def test_los_dispositivos_salen_de_la_topologia(self):
        disp = self.accion["properties"]["args"]["properties"]["dispositivo"]["enum"]
        self.assertEqual(disp, ["gateway", "objetivo-vuln"])
        self.assertNotIn("ip_gestion", disp)     # no es un nodo: no tiene rol

    def test_las_acciones_salen_del_catalogo(self):
        self.assertEqual(self.accion["properties"]["args"]["properties"]["accion"]["enum"],
                         ["bloquear_ip"])

    def test_un_dispositivo_nuevo_aparece_solo(self):
        # El esquema se DERIVA: al crecer la topologia no hay que tocarlo a mano.
        topo = dict(self.topo, switch={"rol": "firewall_perimetral", "ip": "192.168.1.2"})
        disp = ag.esquema_accion(CAT, topo)["oneOf"][0]["properties"]["args"]["properties"]["dispositivo"]["enum"]
        self.assertIn("switch", disp)

    def test_dispositivos_limitados_a_la_cadena_del_activo(self):
        # Con `activo`, el agente solo puede elegir dispositivos de la cadena de contención de ESE
        # activo: al fallar un salto no flaquea hacia un equipo ajeno (bug del ataque a auditor).
        topo = {"A": {"rol": "host_victima", "ip": "10.0.0.1", "gateway": "fw"},
                "B": {"rol": "host_victima", "ip": "10.0.0.2", "gateway": "fw"},
                "fw": {"rol": "firewall_perimetral", "ip": "10.0.0.254"}}
        disp = ag.esquema_accion(CAT, topo, activo="A")["oneOf"][0]["properties"]["args"]["properties"]["dispositivo"]["enum"]
        self.assertEqual(disp, ag.cadena_de_contencion(topo, "A"))   # [A, fw]
        self.assertNotIn("B", disp)                                  # no se bloquea en un equipo ajeno
        todos = ag.esquema_accion(CAT, topo)["oneOf"][0]["properties"]["args"]["properties"]["dispositivo"]["enum"]
        self.assertIn("B", todos)                                    # sin activo: todos (back-compat)

    def test_activo_sin_cadena_cae_a_los_cortafuegos(self):
        # Un activo que no está en la topología (p. ej. auditor) escala por el perímetro, no deja el
        # enum vacío (esquema insatisfacible).
        topo = {"fw-core": {"rol": "firewall_perimetral", "ip": "10.0.0.1", "gateway": "fw-edge"},
                "fw-edge": {"rol": "firewall_perimetral", "ip": "10.0.0.254"}}
        disp = ag.esquema_accion(CAT, topo, activo="auditor")["oneOf"][0]["properties"]["args"]["properties"]["dispositivo"]["enum"]
        self.assertEqual(set(disp), {"fw-core", "fw-edge"})

    def test_solo_admite_las_herramientas_conocidas(self):
        self.assertEqual(set(self.accion["properties"]["tool"]["enum"]), set(ag._HERRAMIENTAS))

    def test_exige_tool_y_args_en_action_y_resultado_en_final(self):
        # Regresión: con required=["kind"], llama.cpp emitía {"kind": "action"} vacío y degradaba.
        self.assertTrue({"kind", "thought", "tool", "args"}.issubset(set(self.accion["required"])))
        self.assertTrue({"kind", "thought", "resultado", "dispositivo_ejecutor"}.issubset(set(self.final["required"])))

    def test_bucle_react_guarda_orden_efectiva_para_contenciones_y_reversion(self):
        # Regresión: sin orden_efectiva en el plan no degradado, /api/contenciones no mostraba ni
        # dejaba revertir un bloqueo aplicado por el agente ReAct.
        salidas = iter([
            '{"kind":"action","thought":"bloquear","tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}',
            '{"kind":"final","thought":"listo","resultado":"mitigado","dispositivo_ejecutor":"objetivo-vuln"}',
        ])
        plan = ag.bucle_react({"origen_ip": "198.51.100.77", "activo": "objetivo-vuln", "id_alerta": "a1"},
                              "vp_intento_acceso", y_perfil(), CAT, lambda ip, cmd: (0, "ok"),
                              lambda p: next(salidas), autonomo=True, escribir=lambda *a: None)
        self.assertFalse(plan["degradado"])
        self.assertEqual(plan["resultado"], "mitigado")
        self.assertEqual((plan.get("orden_efectiva") or {}).get("accion_id"), "BLOQUEAR_IP")
        self.assertEqual((plan.get("orden_efectiva") or {}).get("nodo_objetivo"), "objetivo-vuln")


class TestParserJSONDesnudo(unittest.TestCase):
    def test_acepta_json_sin_prefijo(self):
        # Es lo que produce la salida restringida por json-schema.
        a = ag.parsear_accion('{"kind": "action", "tool": "consultar_topologia", "args": {}}')
        self.assertEqual(a["kind"], "action")
        self.assertEqual(a["tool"], "consultar_topologia")

    def test_acepta_final_sin_prefijo(self):
        a = ag.parsear_accion('{"kind": "final", "resultado": "mitigado"}')
        self.assertEqual(a["kind"], "final")
        self.assertEqual(a["resultado"], "mitigado")

    def test_sigue_aceptando_el_prefijo_textual(self):
        a = ag.parsear_accion('Thought: pruebo\nAction: {"tool": "consultar_topologia", "args": {}}')
        self.assertEqual(a["kind"], "action")

    def test_json_sin_kind_no_se_confunde_con_accion(self):
        self.assertIsNone(ag.parsear_accion('{"algo": 1}'))


class TestGeneradorQueFalla(unittest.TestCase):
    def test_una_excepcion_del_modelo_no_tumba_la_mitigacion(self):
        def revienta(_prompt):
            raise RuntimeError("el servidor del modelo se cayo")
        plan = ag.bucle_react({"origen_ip": "192.168.1.10", "activo": "objetivo-vuln"},
                              "vp_intento_acceso", y_perfil(), CAT, EjecutorEscalado(),
                              revienta, autonomo=True, timestamp="t")
        self.assertTrue(plan["degradado"])       # degrada, no propaga la excepcion


class TestCadenaDeContencion(unittest.TestCase):
    def test_va_del_activo_al_perimetro(self):
        topo = ag.resolver_topologia(y_perfil())
        self.assertEqual(ag.cadena_de_contencion(topo, "objetivo-vuln"), ["objetivo-vuln", "gateway"])

    def test_si_el_activo_no_esta_contiene_en_el_perimetro(self):
        topo = ag.resolver_topologia(y_perfil())
        self.assertEqual(ag.cadena_de_contencion(topo, "camara-desconocida"), ["gateway"])

    def test_no_entra_en_bucle_si_la_topologia_se_referencia_a_si_misma(self):
        topo = {"a": {"rol": "host_victima", "ip": "1.1.1.1", "gateway": "b"},
                "b": {"rol": "firewall_perimetral", "ip": "1.1.1.2", "gateway": "a"}}
        self.assertEqual(ag.cadena_de_contencion(topo, "a"), ["a", "b"])


class TestEscaladaDeterminista(unittest.TestCase):
    def test_escala_al_firewall_cuando_la_victima_no_responde(self):
        # Mismo escenario que el agente ReAct, sin modelo: es lo que pidio el tutor industrial.
        plan = ag.escalar_determinista({"origen_ip": "192.168.1.10", "activo": "objetivo-vuln"},
                                       "vp_intento_acceso", y_perfil(), CAT, EjecutorEscalado(),
                                       autonomo=True, timestamp="t")
        self.assertEqual(plan["resultado"], "mitigado")
        self.assertEqual(plan["dispositivo_ejecutor"], "gateway")
        self.assertTrue(plan["escalado"])
        self.assertFalse(plan["degradado"])

    def test_el_papel_que_cuenta_es_el_del_cortafuegos_que_ejecuta(self):
        # Caso real del 18/11: web-banking tenía papel «servidor» en Conectividad (sin
        # BLOQUEAR_IP_FIREWALL, que no se ejecuta en él) y TODA escalada automática salía vetada
        # «por el papel de web-banking», aunque el bloqueo se ejecuta en el cortafuegos.
        p = y_perfil()
        p["papeles_equipo"] = {"objetivo-vuln": {"papel": "servidor", "acciones": ["BLOQUEAR_IP", "MATAR_CONEXION"]}}
        plan = ag.escalar_determinista({"origen_ip": "192.168.1.10", "activo": "objetivo-vuln"},
                                       "vp_intento_acceso", p, CAT, EjecutorEscalado(), autonomo=True, timestamp="t")
        self.assertEqual((plan["resultado"], plan["dispositivo_ejecutor"]), ("mitigado", "gateway"))
        # y si es el cortafuegos el que no lo admite, ese salto sí se veta, con su nombre
        p["papeles_equipo"]["gateway"] = {"papel": "cortafuegos", "acciones": ["OBS_CONEXIONES"]}
        plan = ag.escalar_determinista({"origen_ip": "192.168.1.10", "activo": "objetivo-vuln"},
                                       "vp_intento_acceso", p, CAT, EjecutorEscalado(), autonomo=True, timestamp="t")
        self.assertEqual(plan["resultado"], "fallido")
        self.assertTrue(any("gateway" in (x.get("observacion") or "") for x in plan["pasos"]))

    def test_registra_la_reversion_de_lo_aplicado(self):
        plan = ag.escalar_determinista({"origen_ip": "192.168.1.10", "activo": "objetivo-vuln"},
                                       "vp_intento_acceso", y_perfil(), CAT, EjecutorEscalado(),
                                       autonomo=True, timestamp="t")
        self.assertTrue(plan["reversiones"])                       # RF-18
        self.assertTrue(any("-D" in r for r in plan["reversiones"]))

    def test_para_en_el_primero_que_verifica(self):
        # Si la victima responde, no se toca el perimetro: minimo impacto.
        class TodoOk:
            def __init__(self): self.aplicado = set()
            def __call__(self, ip, cmd):
                if "grep" in cmd:
                    return (0, "DROP") if ip in self.aplicado else (1, "")
                self.aplicado.add(ip); return (0, "")
        plan = ag.escalar_determinista({"origen_ip": "192.168.1.10", "activo": "objetivo-vuln"},
                                       "vp_intento_acceso", y_perfil(), CAT, TodoOk(),
                                       autonomo=True, timestamp="t")
        self.assertEqual(plan["dispositivo_ejecutor"], "objetivo-vuln")
        self.assertFalse(plan["escalado"])

    def test_devuelve_el_mismo_contrato_que_el_agente(self):
        plan = ag.escalar_determinista({"origen_ip": "192.168.1.10", "activo": "objetivo-vuln"},
                                       "vp_intento_acceso", y_perfil(), CAT, EjecutorEscalado(),
                                       autonomo=True, timestamp="t")
        for clave in ("pasos", "reversiones", "dispositivo_ejecutor", "escalado", "resultado", "degradado"):
            self.assertIn(clave, plan)     # intercambiable como mitigar_fn


class TestFinalSinRespaldo(unittest.TestCase):
    def test_no_se_cree_un_exito_que_no_ejecuto_nada(self):
        # Con la salida restringida por json-schema, un modelo pequeno produce JSON impecable
        # y falso: declara 'mitigado' en el primer paso sin haber invocado ninguna herramienta.
        # El resultado lo decide el registro de lo ejecutado, no la afirmacion del modelo.
        guion = GeneradorGuion(['{"kind":"final","resultado":"mitigado","dispositivo_ejecutor":"gateway"}'])
        plan = ag.bucle_react({"origen_ip": "192.168.1.10", "activo": "objetivo-vuln"},
                              "vp_intento_acceso", y_perfil(), CAT, EjecutorEscalado(), guion,
                              autonomo=True, timestamp="t", escribir=lambda *a: None, max_pasos=2)
        # Cae a la escalada determinista, que si ejecuta y verifica.
        self.assertTrue(plan["degradado"])
        self.assertEqual(plan["dispositivo_ejecutor"], "gateway")   # real, no declarado

    def test_un_final_respaldado_por_ejecucion_si_vale(self):
        # El host (.30) está caído en EjecutorEscalado: se intenta primero (barrera) y, al fallar,
        # se escala al firewall, donde el Final sí queda respaldado por una ejecución real.
        guion = GeneradorGuion([
            '{"kind":"action","tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}',
            '{"kind":"action","tool":"ejecutar_comando","args":{"dispositivo":"gateway","accion":"bloquear_ip"}}',
            '{"kind":"final","resultado":"mitigado","dispositivo_ejecutor":"gateway"}'])
        plan = ag.bucle_react({"origen_ip": "192.168.1.10", "activo": "objetivo-vuln"},
                              "vp_intento_acceso", y_perfil(), CAT, EjecutorEscalado(), guion,
                              autonomo=True, timestamp="t", escribir=lambda *a: None, max_pasos=3)
        self.assertEqual(plan["resultado"], "mitigado")
        self.assertFalse(plan["degradado"])
        self.assertEqual(plan["dispositivo_ejecutor"], "gateway")


def y_perfil_empresarial():
    """Como empresarial.yml: localizado automatico con confianza alta; alcanza_servicio, humano."""
    return {**y_perfil(),
            "continuidad": {"impacto_ninguno": "automatica", "impacto_localizado": "automatica_si_confianza",
                            "impacto_alcanza_servicio": "humano_siempre", "reversibilidad_obligatoria": True,
                            "no_cortar_gestion": True}}


class TestEscaladaConPerfil(unittest.TestCase):
    # El atacante (192.168.1.10) es un equipo INTERNO comprometido: el perfil lo auto-contiene en su
    # host (actores.activo_interno automático) pero exige humano para cortarlo en el cortafuegos
    # perimetral. Tras el cambio «externo -> perímetro automático», este es el caso que aún pregunta:
    # un atacante externo no inventariado ya no se retiene en el perímetro.
    ALERTA = {"id_alerta": "a1", "origen_ip": "192.168.1.10", "activo": "objetivo-vuln", "servicio": "ssh"}

    def _perfil(self):
        p = y_perfil_empresarial()
        return {**p, "redes_internas": ["192.168.1.0/24"],
                "continuidad": {**p["continuidad"], "actores": {"activo_interno": "automatica_si_confianza"}}}

    def test_el_salto_al_cortafuegos_pregunta_al_humano_porque_el_perfil_lo_exige(self):
        # BLOQUEAR_IP_FIREWALL alcanza servicio: humano_siempre. Sin siempre_humano, manda el perfil.
        preguntas = []
        plan = ag.escalar_determinista(self.ALERTA, "vp_intento_acceso", self._perfil(), CAT,
                                       EjecutorEscalado(), leer=lambda p: (preguntas.append(p), "s")[1],
                                       escribir=lambda *a: None, siempre_humano=False, confianza=1.0)
        self.assertEqual(plan["resultado"], "mitigado")
        self.assertEqual(len(preguntas), 1)                 # el host (interno, auto) NO pregunta; el cortafuegos sí

    def test_el_humano_puede_negar_el_salto_al_cortafuegos(self):
        plan = ag.escalar_determinista(self.ALERTA, "vp_intento_acceso", self._perfil(), CAT,
                                       EjecutorEscalado(), leer=lambda p: "n", escribir=lambda *a: None,
                                       siempre_humano=False, confianza=1.0)
        self.assertEqual(plan["resultado"], "cancelado_por_humano")

    def test_un_veto_duro_del_perfil_salta_el_dispositivo(self):
        # Sin reversion definida en el cortafuegos y reversibilidad obligatoria: veto duro -> se salta.
        cat = {k: dict(v) for k, v in CAT.items()}
        cat["BLOQUEAR_IP_FIREWALL"] = {**cat["BLOQUEAR_IP_FIREWALL"], "reversion": "no_aplica"}
        plan = ag.escalar_determinista(self.ALERTA, "vp_intento_acceso", y_perfil_empresarial(), cat,
                                       EjecutorEscalado(), autonomo=True, siempre_humano=False)
        self.assertEqual(plan["resultado"], "fallido")
        self.assertNotIn("gateway", [d for d in plan["pasos"] if d.get("tipo") == "verificacion"])
        self.assertTrue(any("Vetado por el perfil" in p["observacion"] for p in plan["pasos"]))

    def test_desde_empieza_despues_del_dispositivo_ya_intentado(self):
        ej = EjecutorEscalado()
        plan = ag.escalar_determinista(self.ALERTA, "vp_intento_acceso", y_perfil(), CAT, ej,
                                       autonomo=True, desde="objetivo-vuln")
        dispositivos = [p["dispositivo"] for p in plan["pasos"] if p["tipo"] == "accion"]
        self.assertEqual(dispositivos, ["gateway"])
        self.assertEqual(plan["orden_efectiva"]["nodo_objetivo"], "gateway")
        self.assertEqual(plan["orden_efectiva"]["accion_id"], "BLOQUEAR_IP_FIREWALL")

    def test_el_agente_conserva_la_aprobacion_por_paso(self):
        # siempre_humano por defecto en la herramienta: el agente pregunta aunque el perfil automatice.
        preguntas = []
        topo = ag.resolver_topologia(y_perfil_empresarial())
        ag.herramienta_ejecutar_comando(topo, CAT, EjecutorEscalado(), "gateway", "bloquear_ip",
                                        "192.168.1.10", topo["ip_gestion"], "d", "t", False,
                                        lambda p: (preguntas.append(p), "s")[1], lambda *a: None,
                                        perfil=y_perfil_empresarial(), activo="objetivo-vuln", servicio="ssh",
                                        confianza=1.0)   # siempre_humano=True por defecto
        self.assertEqual(len(preguntas), 1)


def y_perfil_inventariado():
    return {**y_perfil(),
            "activos": {"objetivo-vuln": {"ip": "192.168.1.30", "funcion": "servidor con servicios expuestos",
                                          "criticidad": "media", "servicios_prestados": [22, 80]}}}


class TestVistaDelAgente(unittest.TestCase):
    """Spec de conciencia de impacto §4.5: el agente ve a quien toca, no solo su rol."""

    def test_la_topologia_se_enriquece_con_el_inventario(self):
        topo = ag.resolver_topologia(y_perfil_inventariado())
        self.assertEqual(topo["objetivo-vuln"]["funcion"], "servidor con servicios expuestos")
        self.assertEqual(topo["objetivo-vuln"]["servicios_prestados"], [22, 80])
        self.assertEqual(topo["objetivo-vuln"]["rol"], "host_victima")      # lo de siempre sigue

    def test_con_hallazgos_ve_los_servicios_abiertos(self):
        h = {"nodos": {"objetivo-vuln": [{"puerto": 21, "servicio": "ftp", "estado": "open"},
                                         {"puerto": 22, "servicio": "ssh", "estado": "open"}]}}
        topo = ag.resolver_topologia(y_perfil_inventariado(), h)
        self.assertEqual(topo["objetivo-vuln"]["servicios_abiertos"], [21, 22])

    def test_no_muta_el_perfil(self):
        p = y_perfil_inventariado()
        ag.resolver_topologia(p)
        self.assertNotIn("funcion", p["topologia"]["objetivo-vuln"])

    def test_consultar_topologia_describe_a_quien_toca(self):
        obs = ag.herramienta_consultar_topologia(ag.resolver_topologia(y_perfil_inventariado()))
        self.assertIn("objetivo-vuln=host_victima (servidor con servicios expuestos; criticidad media; "
                      "servicios declarados: 22, 80)", obs)
        self.assertIn("canal de gestion (intocable): 192.168.1.100", obs)

    def test_el_prompt_nombra_la_ip_de_gestion(self):
        prompt = ag.construir_prompt_sistema({"origen_ip": "203.0.113.9", "activo": "objetivo-vuln"},
                                             ag.resolver_topologia(y_perfil()))
        self.assertIn("nunca actues sobre el canal de gestion (192.168.1.100)", prompt)

    def test_el_prompt_pide_empezar_por_el_equipo_atacado(self):
        # El agente debe contener primero en el host (local, automático), no saltar al cortafuegos
        # perimetral (consecuente, pide humano): es la causa de que todo ataque externo pidiera aprobación.
        prompt = ag.construir_prompt_sistema({"origen_ip": "203.0.113.9", "activo": "objetivo-vuln"},
                                             ag.resolver_topologia(y_perfil()))
        self.assertIn("EMPIEZA por el propio equipo atacado (objetivo-vuln)", prompt)
        self.assertIn("ultimo recurso", prompt)

    def test_sin_ip_de_gestion_conserva_la_consigna_generica(self):
        topo = {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30"}, "ip_gestion": None}
        self.assertIn("nunca toques el plano de gestion", ag.construir_prompt_sistema({}, topo))

    def test_el_agente_ve_los_servicios_abiertos_al_consultar_la_topologia(self):
        h = {"nodos": {"objetivo-vuln": [{"puerto": 22, "servicio": "ssh", "estado": "open"}]}}
        guion = GeneradorGuion(['Action: {"tool":"consultar_topologia","args":{}}'])
        plan = ag.bucle_react({"origen_ip": "203.0.113.9", "activo": "objetivo-vuln"}, "vp_intento_acceso",
                              y_perfil_inventariado(), CAT, EjecutorEscalado(), guion, autonomo=True,
                              timestamp="t", escribir=lambda *a: None, max_pasos=1, hallazgos=h)
        lectura = next(p for p in plan["pasos"] if p.get("tool") == "consultar_topologia")
        self.assertIn("abiertos segun el auditor: 22", lectura["observacion"])

    def test_consultar_topologia_muestra_la_cascada(self):
        p = {"topologia": {"db": {"rol": "host_victima", "ip": "10.0.0.5"}},
             "activos": {"db": {"ip": "10.0.0.5"}, "app": {"depende_de": ["db"]}}}
        obs = ag.herramienta_consultar_topologia(ag.resolver_topologia(p))
        self.assertIn("si cae, afecta a: app", obs)



def y_perfil_dos_hosts():
    """Dos hosts detrás del mismo cortafuegos: bloquear en él corta al atacante hacia los dos. El
    atacante (192.168.1.10) es interno: host auto, perímetro humano -> el salto perimetral pregunta
    (un externo ya no se retiene ahí)."""
    p = y_perfil_empresarial()
    return {**p, "redes_internas": ["192.168.1.0/24"],
            "continuidad": {**p["continuidad"], "actores": {"activo_interno": "automatica_si_confianza"}},
            "topologia": {**p["topologia"],
                          "otro-host": {"rol": "host_victima", "ip": "192.168.1.31", "gateway": "gateway"}}}


class TestImpactoDelDispositivoQueContiene(unittest.TestCase):
    ALERTA = {"id_alerta": "a1", "origen_ip": "192.168.1.10", "activo": "objetivo-vuln", "servicio": "ssh"}

    def test_alcance_en_lista_lo_que_enruta_el_dispositivo(self):
        topo = ag.resolver_topologia(y_perfil_dos_hosts())
        self.assertEqual(ag.alcance_en(topo, "gateway"), ["objetivo-vuln", "otro-host"])
        self.assertEqual(ag.alcance_en(topo, "objetivo-vuln"), [])

    def test_la_escalada_registra_el_impacto_en_el_dispositivo_que_contuvo(self):
        # Bloquear en el cortafuegos no corta solo el acceso al activo: corta todo lo que enruta.
        plan = ag.escalar_determinista(self.ALERTA, "vp_intento_acceso", y_perfil_dos_hosts(), CAT,
                                       EjecutorEscalado(), autonomo=True, siempre_humano=False,
                                       desde="objetivo-vuln")
        imp = plan["impacto_efectivo"]
        self.assertEqual(imp["dispositivo"], "gateway")
        self.assertIn("todo lo que enruta", imp["motivo"])
        self.assertIn("objetivo-vuln, otro-host", imp["motivo"])

    def test_la_pregunta_del_salto_avisa_del_alcance(self):
        lineas = []
        ag.escalar_determinista(self.ALERTA, "vp_intento_acceso", y_perfil_dos_hosts(), CAT,
                                EjecutorEscalado(), leer=lambda p: "s", escribir=lineas.append,
                                siempre_humano=False, desde="objetivo-vuln")
        consecuencia = [l for l in lineas if l.startswith("Consecuencia:")]
        self.assertTrue(consecuencia and "todo lo que enruta" in consecuencia[0])


    def _perfil_con_taquilla(self):
        # El atacante es un equipo del perfil (taquilla, con SSH) detrás del mismo cortafuegos.
        p = y_perfil_dos_hosts()
        return {**p, "activos": {**(p.get("activos") or {}),
                                 "taquilla": {"ip": "192.168.1.10", "criticidad": "media", "servicios_prestados": [22]}},
                "topologia": {**p["topologia"],
                              "taquilla": {"rol": "host_victima", "ip": "192.168.1.10", "gateway": "gateway"}}}

    def test_un_atacante_interno_sigue_en_marcha_pero_sus_servicios_dejan_de_responder(self):
        # Bloquear su IP en el cortafuegos no apaga el equipo: corta lo que sale de él, también las
        # respuestas de sus servicios. «0 servicios detenidos» hacía creer que nada suyo cambiaba.
        plan = ag.escalar_determinista(self.ALERTA, "vp_intento_acceso", self._perfil_con_taquilla(), CAT,
                                       EjecutorEscalado(), autonomo=True, siempre_humano=False,
                                       desde="objetivo-vuln")
        motivo = plan["impacto_efectivo"]["motivo"]
        self.assertNotIn("0 servicios detenidos", motivo)
        self.assertIn("taquilla sigue en marcha, pero sus servicios (puerto 22) dejan de responder a través de gateway",
                      motivo)
        self.assertIn("(objetivo-vuln, otro-host)", motivo)      # no se cuenta a sí mismo en lo que enruta

    def test_un_origen_externo_no_lleva_la_frase_de_sus_servicios(self):
        a = {**self.ALERTA, "origen_ip": "203.0.113.9"}
        plan = ag.escalar_determinista(a, "vp_intento_acceso", self._perfil_con_taquilla(), CAT,
                                       EjecutorEscalado(), autonomo=True, siempre_humano=False,
                                       desde="objetivo-vuln")
        self.assertNotIn("sigue en marcha", plan["impacto_efectivo"]["motivo"])


class TestComparacionExactaDeIps(unittest.TestCase):
    def test_verificar_en_el_cortafuegos_no_confunde_prefijos(self):
        from prototipo.tests.iptables_falso import NodoIptables
        topo = ag.resolver_topologia(y_perfil())
        nodo = NodoIptables(drop_forward=["192.168.1.110"])
        self.assertEqual(ag.herramienta_verificar_mitigacion(topo, CAT, nodo, "gateway", "192.168.1.11"), "activo")
        self.assertEqual(ag.herramienta_verificar_mitigacion(topo, CAT, nodo, "gateway", "192.168.1.110"),
                         "bloqueado")

    def test_el_veto_de_gestion_compara_la_ip_entera(self):
        ok, _ = ag.validar_comando("iptables -A FORWARD -s 172.20.20.41 -j DROP", "172.20.20.4")
        self.assertTrue(ok)
        self.assertFalse(ag.validar_comando("iptables -A FORWARD -s 172.20.20.4 -j DROP", "172.20.20.4")[0])


class TestRespaldoDelAgente(unittest.TestCase):
    def test_sin_una_accion_valida_del_modelo_el_respaldo_pregunta_al_humano(self):
        # B4: el respaldo determinista ejecutaba con confianza 1.0 y sin preguntar, también lo que el
        # perfil retenía. En modo agente se aprueba por paso: también en el respaldo.
        preguntas = []
        class HostVivo:                                      # el host responde: el perfil no preguntaría
            def __init__(self): self.aplicado = set()
            def __call__(self, ip, cmd):
                if "grep" in cmd: return (0, "DROP") if ip in self.aplicado else (1, "")
                self.aplicado.add(ip); return (0, "")
        ej = HostVivo()
        plan = ag.bucle_react({"origen_ip": "192.168.1.10", "activo": "objetivo-vuln", "id_alerta": "a1"},
                              "vp_intento_acceso", y_perfil_empresarial(), CAT, ej, GeneradorGuion([]),
                              leer=lambda p: (preguntas.append(p), "n")[1], escribir=lambda *a: None,
                              max_pasos=1, confianza=0.6)
        self.assertTrue(plan["degradado"])
        self.assertTrue(preguntas)
        self.assertEqual(ej.aplicado, set())


class TestPromptRecomendacion(unittest.TestCase):
    def test_prompt_incluye_recomendacion_informativa(self):
        topo = {"web": {"rol": "host_victima"}, "ip_gestion": "10.0.0.1"}
        rec = {"respuesta": "endurecer_servicio", "servicio": "rdp", "nota": "RDP expuesto"}
        p = ag.construir_prompt_sistema({"origen_ip": "203.0.113.9", "activo": "web"}, topo, rec)
        self.assertIn("Recomendacion del triaje", p)
        self.assertIn("rdp", p)

    def test_prompt_sin_recomendacion_no_pone_la_linea(self):
        topo = {"web": {"rol": "host_victima"}, "ip_gestion": "10.0.0.1"}
        p = ag.construir_prompt_sistema({"origen_ip": "x", "activo": "web"}, topo)
        self.assertNotIn("Recomendacion del triaje", p)

    def test_describir_nodo_renderiza_servicios_dict_legibles(self):
        txt = ag._describir_nodo("web", {"rol": "host_victima",
                                         "servicios_prestados": [443, {"puerto": 80, "servicio": "http"}]})
        self.assertNotIn("{", txt)          # no repr de dict
        self.assertIn("http/80", txt)
        self.assertIn("443", txt)


class TestVerificarMitigacionSegura(unittest.TestCase):
    def test_no_ejecuta_con_ip_u_nodo_hostiles(self):
        # Misma frontera anti-inyeccion que ejecutar_orden: la verificacion del agente ReAct no debe
        # llevar un origen_ip ni un nodo.ip sin validar al `sh -c` del SSH.
        llamadas = []
        ej = lambda nip, cmd: (llamadas.append(cmd), (0, ""))[1]
        topo = {"web": {"rol": "host_victima", "ip": "10.0.0.5"}}
        self.assertEqual(ag.herramienta_verificar_mitigacion(topo, CAT, ej, "web", "1.1.1.1; id"), "activo")
        topo2 = {"web": {"rol": "host_victima", "ip": "10.0.0.5; id"}}
        self.assertEqual(ag.herramienta_verificar_mitigacion(topo2, CAT, ej, "web", "1.1.1.1"), "activo")
        self.assertEqual(llamadas, [])           # no se ejecuto nada
        # con ip y nodo validos, si verifica (ejecuta)
        self.assertEqual(ag.herramienta_verificar_mitigacion(topo, CAT, ej, "web", "1.1.1.1"), "bloqueado")
        self.assertEqual(len(llamadas), 1)


class TestRegresionesAgenteQA(unittest.TestCase):
    def test_reversiones_no_incluye_saltos_fallidos_ni_cancelados(self):
        guion = [
            'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}',
            'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"gateway","accion":"bloquear_ip"}}',
            'Final: {"resultado":"mitigado","dispositivo_ejecutor":"gateway"}',
        ]
        alerta = {"id_alerta": "a1", "origen_ip": "192.168.1.10", "activo": "objetivo-vuln", "servicio": "ssh"}
        plan = ag.bucle_react(alerta, "vp_intento_acceso", y_perfil(), CAT,
                              EjecutorEscalado(), GeneradorGuion(guion),
                              autonomo=True, escribir=lambda *_: None)
        self.assertEqual(plan["resultado"], "mitigado")
        # objetivo-vuln falló (rc=255): NO debe aparecer INPUT en reversiones, solo FORWARD de gateway.
        self.assertEqual(len(plan["reversiones"]), 1)
        self.assertIn("FORWARD", plan["reversiones"][0])
        # Si el modelo cierra Final sin llamar a verificar_mitigacion, el agente verifica igual.
        self.assertTrue(any(p.get("tipo") == "verificacion" and p.get("dispositivo") == "gateway"
                            for p in plan["pasos"]))

    def test_bucle_react_respeta_orden_cadena_entre_cortafuegos(self):
        perfil_ha = {
            "activos": {"web": {"ip": "10.10.0.10", "criticidad": "alta", "servicios_prestados": [443]}},
            "ip_gestion": "10.100.0.10",
            "topologia": {
                "web":     {"rol": "host_victima", "ip": "10.10.0.10", "gateway": "fw-core"},
                "fw-core": {"rol": "firewall_perimetral", "ip": "10.0.0.1", "gateway": "fw-edge"},
                "fw-edge": {"rol": "firewall_perimetral", "ip": "10.0.0.254"},
            },
        }
        class _EjHA:
            def __init__(self): self.aplicado = set()
            def __call__(self, ip, cmd):
                if ip == "10.10.0.10":
                    return (255, "Connection refused")
                if "grep" in cmd:
                    return (0, "DROP") if ip in self.aplicado else (1, "")
                self.aplicado.add(ip)
                return (0, "ok")
        guion = [
            'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"web","accion":"bloquear_ip"}}',
            'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"fw-edge","accion":"bloquear_ip"}}',
            'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"fw-core","accion":"bloquear_ip"}}',
            'Final: {"resultado":"mitigado","dispositivo_ejecutor":"fw-core"}',
        ]
        alerta = {"id_alerta": "ha1", "origen_ip": "203.0.113.9", "activo": "web", "servicio": "ssh"}
        plan = ag.bucle_react(alerta, "vp_intento_acceso", perfil_ha, CAT,
                              _EjHA(), GeneradorGuion(guion), autonomo=True, escribir=lambda *_: None)
        self.assertEqual(plan["dispositivo_ejecutor"], "fw-core")
        self.assertTrue(any("respeta el orden de la cadena" in (p.get("observacion") or "") for p in plan["pasos"]))

    def test_ya_aprobado_omite_segunda_pregunta_en_host_pero_pregunta_al_escalar(self):
        preguntas = []
        guion = [
            'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}',
            'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"gateway","accion":"bloquear_ip"}}',
            'Final: {"resultado":"mitigado","dispositivo_ejecutor":"gateway"}',
        ]
        alerta = {"id_alerta": "a2", "origen_ip": "192.168.1.10", "activo": "objetivo-vuln", "servicio": "ssh"}
        plan = ag.bucle_react(alerta, "vp_intento_acceso", y_perfil(), CAT,
                              EjecutorEscalado(), GeneradorGuion(guion),
                              leer=lambda p: (preguntas.append(p), "s")[1],
                              autonomo=False, escribir=lambda *_: None, ya_aprobado="objetivo-vuln")
        self.assertEqual(plan["dispositivo_ejecutor"], "gateway")
        # Solo preguntó al escalar a gateway (1 vez), NO repitió la pregunta en objetivo-vuln.
        self.assertEqual(len(preguntas), 1)
