import contextlib, io, json, os, tempfile, time, unittest, yaml
from mdr.accion import catalogo
from mdr.servicio import stream, lazo, tablero

FX = os.path.join(os.path.dirname(__file__), "fixtures")
CAT = catalogo.cargar_catalogo(os.path.join(os.path.dirname(__file__), "..", "mdr", "catalogo.yml"))

def _txt(n):
    with open(os.path.join(FX, n), encoding="utf-8") as f: return f.read().strip()
def j(n): return json.loads(_txt(n))
def y(n):
    with open(os.path.join(FX, n), encoding="utf-8") as f: return yaml.safe_load(f)

def _linea_wazuh(srcip="192.168.1.10", rule_id="5760"):
    # una alerta CRUDA de Wazuh (la que el adaptador normaliza): activo <- predecoder.hostname,
    # servicio ssh <- groups sshd, familia acceso_credenciales <- groups authentication_failed.
    return json.dumps({
        "id": "a1", "rule": {"id": rule_id, "level": 10, "description": "sshd brute force",
                             "groups": ["sshd", "authentication_failed"],
                             "mitre": {"id": ["T1110.001"]}},
        "predecoder": {"hostname": "objetivo-vuln", "program_name": "sshd"},
        "data": {"srcip": srcip}, "timestamp": "2026-08-31T00:00:00Z",
        "full_log": "Failed password for root from %s" % srcip})




def _sin_pendientes(buf):
    """Los registros de la traza sin los `pendiente` que la cola encadena al encolar (#1 de la revisión
    del 15/11): las pruebas del modo web comprueban la decisión, no el rastro de la tarjeta."""
    return [l for l in buf.getvalue().splitlines() if l.strip() and json.loads(l).get("tipo") != "pendiente"]

class TestBucleInmediato(unittest.TestCase):
    def test_avisa_si_la_ingesta_queda_en_silencio(self):
        t = [0.0]
        salidas = []
        def fuente():
            yield _linea_wazuh()        # una alerta: ultimo_evento = 0
            t[0] = 200.0                # pasa el tiempo
            yield None                  # reposo: 200 s de silencio -> avisa
            yield None                  # otro reposo: no repite el aviso
        stream.ejecutar(fuente(), hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"),
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(),
                        justificar_fn=None, ventana_agrupacion=0, salida_traza=io.StringIO(),
                        reloj=lambda: t[0], silencio_s=120,
                        escribir=lambda *a, **k: salidas.append(" ".join(str(x) for x in a)),
                        leer=lambda *_: "2")
        avisos = [s for s in salidas if "sin alertas" in s]
        self.assertEqual(len(avisos), 1)            # avisa una vez, no en cada reposo

    def test_una_alerta_produce_un_incidente_y_traza(self):
        buf = io.StringIO()
        salidas = []
        resumen = stream.ejecutar(
            [_linea_wazuh(), "", "no-es-json", None],
            hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"), perfil_nombre="prueba",
            catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None,
            ventana_agrupacion=0, salida_traza=buf,
            escribir=lambda *a, **k: salidas.append(" ".join(str(x) for x in a)), leer=lambda *_: "2")
        self.assertEqual(resumen["alertas"], 1)      # la vacía y la corrupta se saltan (RNF-07)
        self.assertEqual(resumen["incidentes"], 1)
        lineas = [l for l in buf.getvalue().splitlines() if l.strip()]
        self.assertEqual(len(lineas), 1)
        traza = json.loads(lineas[0])
        self.assertEqual(traza["clase"], "vp_intento_acceso")
        # RF-09: lo que escribe el daemon esta encadenado y verifica
        from mdr.servicio import traza as traza_mod
        self.assertEqual(traza["hash_previo"], traza_mod.GENESIS)
        self.assertTrue(traza_mod.verificar([traza])["valida"])
        self.assertIn("192.168.1.10", traza["justificacion"])


class TestColaNoBloqueante(unittest.TestCase):
    def _linea_humana(self):
        d = json.loads(_linea_wazuh())
        d["predecoder"]["hostname"] = "fantasma"     # activo desconocido -> requiere humano
        return json.dumps(d)

    def _ejecutar(self, estado, buf):
        stream.ejecutar([self._linea_humana(), None], hallazgos=j("hallazgos.json"),
                        perfil=y("perfil.yml"), perfil_nombre="prueba", catalogo=CAT,
                        ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
                        salida_traza=buf, escribir=lambda *a, **k: None, estado_web=estado)

    def _ejecutar_auto(self, estado, buf):
        # Línea sin host 'fantasma' -> decisión automática (no requiere humano).
        stream.ejecutar([_linea_wazuh(), None], hallazgos=j("hallazgos.json"),
                        perfil=y("perfil.yml"), perfil_nombre="prueba", catalogo=CAT,
                        ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
                        salida_traza=buf, escribir=lambda *a, **k: None, estado_web=estado)

    def test_pausa_encola_lo_que_se_auto_ejecutaria(self):
        # #8 kill switch: sin pausa la decisión automática se ejecuta (0 pendientes); con la pausa
        # activa se encola para humano (1 pendiente).
        sin = tablero.EstadoTablero()
        self._ejecutar_auto(sin, io.StringIO())
        self.assertEqual(len(sin.decisiones_pendientes()), 0)
        con = tablero.EstadoTablero(); con.pausar(True)
        self._ejecutar_auto(con, io.StringIO())
        self.assertEqual(len(con.decisiones_pendientes()), 1)

    def test_encola_sin_bloquear_y_al_aprobar_ejecuta_y_traza(self):
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        self._ejecutar(estado, buf)                  # NO bloquea (sin leer)
        cola = estado.decisiones_pendientes()
        self.assertEqual(len(cola), 1)
        self.assertEqual(_sin_pendientes(buf), [])  # aún no hay traza
        pid = cola[0]["id"]
        self.assertTrue(estado.resolver_decision(pid, "1"))   # aprobar
        self.assertEqual(estado.decisiones_pendientes(), [])  # sale de la cola
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["veredicto_humano"], "aprobar")
        self.assertIsNotNone(r["orden"])

    def test_reclasificar_es_en_dos_pasos(self):
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        self._ejecutar(estado, buf)
        pid = estado.decisiones_pendientes()[0]["id"]
        self.assertTrue(estado.resolver_decision(pid, "3"))   # reclasificar -> submenú de clases
        p = estado.decisiones_pendientes()[0]
        self.assertTrue(p["esperando_clase"])
        self.assertTrue(p["clases"])
        self.assertTrue(estado.resolver_decision(pid, "1"))   # elige una clase -> finaliza
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["veredicto_humano"], "reclasificar")
        self.assertIsNone(r["orden"])                          # reclasificar no ejecuta

    def test_la_entrada_lleva_la_accion_final_para_el_visor(self):
        # Una decisión vetada (p. ej. el canal de gestión, RF-19) se encola SIN acción final: el visor
        # necesita saberlo para no prometer una contención que no se va a ejecutar.
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        self._ejecutar(estado, buf)
        p = estado.decisiones_pendientes()[0]
        self.assertIn("accion_final", tablero._vista_pendiente(p))
        self.assertTrue(estado.resolver_decision(p["id"], "2", paso=0))
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(p["accion_final"], r["accion_final"])

    def test_la_tarjeta_lleva_el_analisis_ampliado_con_lo_previo_del_origen(self):
        # El mismo origen ataca antes a otro equipo (decisión automática); cuando llega la que pide
        # humano, la tarjeta cuenta lo previo y que el origen ya tocó dos equipos.
        previa = json.loads(_linea_wazuh("203.0.113.7")); previa["id"] = "x1"
        humana = json.loads(self._linea_humana()); humana["id"] = "x2"
        humana["data"]["srcip"] = "203.0.113.7"; humana["timestamp"] = "2026-08-31T00:00:30Z"
        estado = tablero.EstadoTablero()
        stream.ejecutar([json.dumps(previa), json.dumps(humana), None], hallazgos=j("hallazgos.json"),
                        perfil=y("perfil.yml"), perfil_nombre="prueba", catalogo=CAT,
                        ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
                        salida_traza=io.StringIO(), escribir=lambda *a, **k: None, estado_web=estado)
        p = estado.decisiones_pendientes()[0]
        aa = tablero._vista_pendiente(p)["analisis_ampliado"]
        self.assertEqual(aa["generado_por"], "reglas")
        historial = next(s for s in aa["secciones"] if s["titulo"] == "Este origen en la última hora")
        self.assertIn("1 alerta más", historial["lineas"][0])
        self.assertIn("objetivo-vuln", historial["lineas"][0])
        self.assertTrue(any("2 equipos" in c for c in aa["comprobar"]))
        # y solo informa: la decisión de la tarjeta no lleva nada suyo
        self.assertNotIn("analisis_ampliado", p["decision"])

    def test_si_el_analisis_ampliado_falla_la_tarjeta_sale_igual(self):
        from unittest import mock
        estado = tablero.EstadoTablero()
        with mock.patch("mdr.explicacion.analisis_ampliado.construir", side_effect=RuntimeError("x")):
            self._ejecutar(estado, io.StringIO())
        p = estado.decisiones_pendientes()[0]
        self.assertIsNone(p.get("analisis_ampliado"))

    def test_desde_el_submenu_de_clases_se_puede_volver_atras(self):
        # «0» en el submenú de clases deshace el «Reclasificar»: vuelve el menú de veredicto, sin
        # trazar nada; la decisión sigue en cola y se puede aprobar después.
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        self._ejecutar(estado, buf)
        p0 = estado.decisiones_pendientes()[0]
        pid = p0["id"]
        self.assertTrue(estado.resolver_decision(pid, "3", paso=0))       # -> submenú de clases
        self.assertTrue(estado.resolver_decision(pid, "0", paso=1))       # <- volver
        p = estado.decisiones_pendientes()[0]
        self.assertFalse(p.get("esperando_clase"))
        self.assertEqual((p["lineas"], p["prompt"], p["paso"]), (p0["lineas"], p0["prompt"], 2))
        self.assertNotIn("menu_previo", tablero._vista_pendiente(p))
        self.assertEqual(_sin_pendientes(buf), [])                          # no se trazó nada
        self.assertTrue(estado.resolver_decision(pid, "1", paso=2))       # y se aprueba con normalidad
        self.assertEqual(json.loads(_sin_pendientes(buf)[0])["veredicto_humano"], "aprobar")

    def test_reclasificar_avanza_el_paso(self):
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        self._ejecutar(estado, buf)
        pid = estado.decisiones_pendientes()[0]["id"]
        self.assertTrue(estado.resolver_decision(pid, "3", paso=0))
        self.assertEqual(estado.decisiones_pendientes()[0]["paso"], 1)

    def test_respuesta_al_menu_superado_se_rechaza(self):
        # Carrera: el analista pulsa «Reclasificar» y, antes de que el visor refresque, «Aprobar».
        # Ese "1" iba dirigido al menú de veredicto (paso 0); el backend ya está en el submenú de
        # clases (paso 1) y NO debe leerlo como índice de clase.
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        self._ejecutar(estado, buf)
        pid = estado.decisiones_pendientes()[0]["id"]
        self.assertTrue(estado.resolver_decision(pid, "3", paso=0))    # -> submenú de clases
        self.assertFalse(estado.resolver_decision(pid, "1", paso=0))   # menú viejo: rechazado
        self.assertEqual(len(estado.decisiones_pendientes()), 1)       # sigue en cola
        self.assertEqual(_sin_pendientes(buf), [])                   # nada trazado ni ejecutado
        self.assertTrue(estado.resolver_decision(pid, "1", paso=1))    # clase elegida en el paso vigente
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["veredicto_humano"], "reclasificar")

    def test_aprobar_con_el_paso_vigente_ejecuta(self):
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        self._ejecutar(estado, buf)
        pid = estado.decisiones_pendientes()[0]["id"]
        self.assertTrue(estado.resolver_decision(pid, "1", paso=0))
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["veredicto_humano"], "aprobar")

    def test_rechazar_con_el_paso_vigente_retiene(self):
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        self._ejecutar(estado, buf)
        pid = estado.decisiones_pendientes()[0]["id"]
        self.assertTrue(estado.resolver_decision(pid, "2", paso=0))
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["veredicto_humano"], "rechazar")
        self.assertIsNone(r["orden"])                          # rechazar no ejecuta

    def test_paso_no_numerico_se_rechaza(self):
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        self._ejecutar(estado, buf)
        pid = estado.decisiones_pendientes()[0]["id"]
        self.assertFalse(estado.resolver_decision(pid, "1", paso="x"))
        self.assertEqual(len(estado.decisiones_pendientes()), 1)


class TestActividadPropiaDelMDR(unittest.TestCase):
    """Para contener, el conector entra por SSH desde el nodo de gestión al activo, y Wazuh registra
    ese login (regla 5715) como una alerta más: cada contención generaba una decisión fantasma."""

    def _perfil(self):
        p = dict(y("perfil.yml"))
        p["activos"] = {**p["activos"], "objetivo-vuln": {**p["activos"]["objetivo-vuln"], "ip": "192.168.1.30"}}
        p["ip_gestion"] = "192.168.1.100"
        return p

    def _login_mdr(self, host="objetivo-vuln"):
        return json.dumps({
            "id": "e1", "rule": {"id": "5715", "level": 3, "description": "sshd: authentication success.",
                                 "groups": ["syslog", "sshd", "authentication_success"]},
            "predecoder": {"hostname": host, "program_name": "sshd"}, "data": {"srcip": "192.168.1.100"},
            "timestamp": "2026-08-31T00:00:05Z", "full_log": "Accepted password for msfadmin from 192.168.1.100"})

    def _correr(self, lineas):
        buf = io.StringIO()
        resumen = stream.ejecutar(lineas, hallazgos=j("hallazgos.json"), perfil=self._perfil(),
                                  perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(),
                                  justificar_fn=None, ventana_agrupacion=0, salida_traza=buf,
                                  escribir=lambda *a, **k: None, leer=lambda *_: "1")
        return resumen, [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]

    def test_el_login_del_mdr_tras_contener_es_actividad_propia(self):
        resumen, regs = self._correr([_linea_wazuh(), self._login_mdr(), None])
        self.assertIsNotNone(regs[0]["orden"])                            # hubo contención
        self.assertEqual([r.get("tipo") for r in regs], ["decision", "actividad_propia"])
        self.assertEqual(regs[1]["activo"], "objetivo-vuln")
        self.assertEqual(resumen["incidentes"], 1)                        # no cuenta como decisión
        self.assertEqual(resumen["propias"], 1)

    def test_sin_una_orden_previa_del_mdr_el_login_se_tria(self):
        _, regs = self._correr([self._login_mdr(), None])
        self.assertEqual(regs[0].get("tipo"), "decision")
        self.assertEqual(regs[0]["clase"], "no_soportada")

    def test_un_ataque_desde_el_nodo_de_gestion_no_se_oculta(self):
        # Fallos de login desde ip_gestion tras una contención: si mdr-siem estuviera comprometido,
        # sería una amenaza real, no un eco.
        _, regs = self._correr([_linea_wazuh(), _linea_wazuh(srcip="192.168.1.100"), None])
        self.assertNotIn("actividad_propia", [r.get("tipo") for r in regs])
        self.assertEqual(len(regs), 2)


class TestEscaladaEnModoWeb(unittest.TestCase):
    """Caso E1 del banco: la víctima no responde al MDR y la escalada al cortafuegos pide humano.
    En modo web no bloqueante eso congelaba el daemon entero (pregunta invisible y sin plazo)."""

    class HostCaido:
        def __init__(self): self.aplicado = set()
        def __call__(self, nodo_ip, cmd):
            if nodo_ip == "192.168.1.30":
                return (255, "Connection refused")
            if "grep" in cmd:
                return (0, "DROP") if nodo_ip in self.aplicado else (1, "")
            self.aplicado.add(nodo_ip); return (0, "")

    def _perfil(self):
        # Atacante INTERNO (192.168.1.10): se auto-contiene en su host, pero cortarlo en el cortafuegos
        # perimetral (lo aísla de toda la red) sigue exigiendo humano -> es el caso donde la escalada
        # pide aprobación tras el cambio «externo -> perímetro automático» (un externo ya no se retiene).
        p = dict(y("perfil.yml"))
        p["topologia"] = {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gateway"},
                          "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1"}}
        p["ip_gestion"] = "192.168.1.100"
        p["redes_internas"] = ["192.168.1.0/24"]
        p["continuidad"] = {**p["continuidad"], "actores": {"activo_interno": "automatica_si_confianza"}}
        return p

    def _ejecutar(self, estado, buf, ej):
        def no_leas(*_):
            raise AssertionError("en modo web el lazo no debe bloquearse leyendo")
        stream.ejecutar([_linea_wazuh(), None], hallazgos=j("hallazgos.json"), perfil=self._perfil(),
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=ej, justificar_fn=None,
                        ventana_agrupacion=0, salida_traza=buf, escribir=lambda *a, **k: None,
                        leer=no_leas, estado_web=estado)

    def test_la_escalada_que_pide_humano_se_encola_sin_bloquear(self):
        estado, buf, ej = tablero.EstadoTablero(), io.StringIO(), self.HostCaido()
        self._ejecutar(estado, buf, ej)                          # vuelve: no se congela
        cola = estado.decisiones_pendientes()
        self.assertEqual(len(cola), 1)
        self.assertEqual(cola[0]["tipo"], "escalada")
        # El visor descarta las líneas «──…»: la acción y el dispositivo van en una línea «Acción:».
        self.assertTrue(any(l.startswith("Acción: BLOQUEAR_IP_FIREWALL en gateway") for l in cola[0]["lineas"]))
        self.assertFalse(any(l.startswith("──") for l in cola[0]["lineas"]))
        self.assertEqual(_sin_pendientes(buf), [])              # se traza al resolver
        self.assertEqual(ej.aplicado, set())

    def test_aprobar_la_escalada_contiene_en_el_cortafuegos_y_traza(self):
        estado, buf, ej = tablero.EstadoTablero(), io.StringIO(), self.HostCaido()
        self._ejecutar(estado, buf, ej)
        p = estado.decisiones_pendientes()[0]
        self.assertTrue(estado.resolver_decision(p["id"], "s", paso=p["paso"]))
        self.assertEqual(estado.decisiones_pendientes(), [])
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["escalada"]["resultado"], "mitigado")
        self.assertEqual(r["escalada"]["dispositivo_ejecutor"], "gateway")
        self.assertEqual(r["veredicto_escalada"], "aprobar")
        self.assertIn("192.168.1.1", ej.aplicado)

    def test_la_aprobacion_registra_quien_aprobo(self):
        estado, buf, ej = tablero.EstadoTablero(), io.StringIO(), self.HostCaido()
        self._ejecutar(estado, buf, ej)
        p = estado.decisiones_pendientes()[0]
        self.assertTrue(estado.resolver_decision(p["id"], "s", paso=p["paso"], operador="ana"))
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["veredicto_por"], "ana")           # no repudio: queda quién aprobó

    def test_rechazar_la_escalada_no_contiene_y_traza(self):
        estado, buf, ej = tablero.EstadoTablero(), io.StringIO(), self.HostCaido()
        self._ejecutar(estado, buf, ej)
        p = estado.decisiones_pendientes()[0]
        self.assertTrue(estado.resolver_decision(p["id"], "", paso=p["paso"]))
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["escalada"]["resultado"], "cancelado_por_humano")
        self.assertEqual(r["veredicto_escalada"], "rechazar")
        self.assertEqual(ej.aplicado, set())


class TestPausaCubreLaEscalada(unittest.TestCase):
    """#8: con el kill switch, la escalada de una contención aprobada tampoco se auto-aplica — cada
    salto espera aprobación (antes el bloqueo perimetral de un EXTERNO se aplicaba solo)."""
    class HostCaido:
        def __init__(self): self.aplicado = set()
        def __call__(self, nodo_ip, cmd):
            if nodo_ip == "192.168.1.30":
                return (255, "Connection refused")             # el host no responde -> escala
            if "grep" in cmd:
                return (0, "DROP") if nodo_ip in self.aplicado else (1, "")
            self.aplicado.add(nodo_ip); return (0, "")

    def _perfil(self):
        p = dict(y("perfil.yml"))
        p["topologia"] = {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gateway"},
                          "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1"}}
        p["ip_gestion"] = "192.168.1.100"
        p["redes_internas"] = ["192.168.1.0/24"]               # el atacante 203.0.113.9 es EXTERNO
        return p

    def _ejecutar(self, estado, ej):
        stream.ejecutar([_linea_wazuh("203.0.113.9"), None], hallazgos=j("hallazgos.json"),
                        perfil=self._perfil(), perfil_nombre="prueba", catalogo=CAT, ejecutor=ej,
                        justificar_fn=None, ventana_agrupacion=0, salida_traza=io.StringIO(),
                        escribir=lambda *a, **k: None, leer=lambda *_: "", estado_web=estado)

    def test_sin_pausa_el_perimetro_de_un_externo_se_auto_aplica(self):
        estado, ej = tablero.EstadoTablero(), self.HostCaido()
        self._ejecutar(estado, ej)
        self.assertEqual(estado.decisiones_pendientes(), [])   # se resolvió solo
        self.assertIn("192.168.1.1", ej.aplicado)              # cortafuegos aplicado automáticamente

    def test_con_pausa_la_escalada_tambien_se_difiere_a_humano(self):
        estado, ej = tablero.EstadoTablero(), self.HostCaido()
        estado.pausar(True)
        self._ejecutar(estado, ej)
        c1 = estado.decisiones_pendientes()
        self.assertEqual(len(c1), 1)                            # la decisión de triaje, retenida por la pausa
        estado.resolver_decision(c1[0]["id"], "1", paso=c1[0]["paso"])   # aprobar el nivel superior
        c2 = estado.decisiones_pendientes()
        self.assertEqual(len(c2), 1)
        self.assertEqual(c2[0]["tipo"], "escalada")            # la escalada NO se auto-aplicó: espera humano
        self.assertNotIn("192.168.1.1", ej.aplicado)          # el cortafuegos no se tocó


class TestEscaladaConHumanoEnCadaSalto(unittest.TestCase):
    """En la web, cada salto que el perfil manda preguntar genera su tarjeta: ni aprobar el bloqueo
    en el host aprueba el del cortafuegos, ni aprobar un cortafuegos aprueba el siguiente."""

    class Nodos:
        def __init__(self, caidos): self.caidos, self.aplicado = set(caidos), set()
        def __call__(self, nodo_ip, cmd):
            if nodo_ip in self.caidos:
                return (255, "Connection refused")
            if "grep" in cmd:
                return (0, "DROP") if nodo_ip in self.aplicado else (1, "")
            self.aplicado.add(nodo_ip); return (0, "")

    def _perfil(self, host_humano=False):
        # Atacante INTERNO: host auto, perímetro humano (ver TestEscaladaEnModoWeb._perfil). Con
        # host_humano el host pasa a humano por nivel; el perímetro pide humano en ambos casos.
        p = dict(y("perfil.yml"))
        p["topologia"] = {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gateway"},
                          "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1", "gateway": "edge"},
                          "edge": {"rol": "firewall_perimetral", "ip": "192.168.1.2"}}
        p["ip_gestion"] = "192.168.1.100"
        p["redes_internas"] = ["192.168.1.0/24"]
        p["continuidad"] = {**p["continuidad"], "actores": {"activo_interno": "automatica_si_confianza"}}
        if host_humano:
            p["continuidad"] = {**p["continuidad"], "impacto_localizado": "humano_siempre"}
        return p

    def _ejecutar(self, estado, buf, ej, perfil):
        stream.ejecutar([_linea_wazuh(), None], hallazgos=j("hallazgos.json"), perfil=perfil,
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=ej, justificar_fn=None,
                        ventana_agrupacion=0, salida_traza=buf, escribir=lambda *a, **k: None,
                        leer=lambda *_: (_ for _ in ()).throw(AssertionError("no debe leer")),
                        estado_web=estado)

    def _resolver(self, estado, respuesta):
        p = estado.decisiones_pendientes()[0]
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            self.assertTrue(estado.resolver_decision(p["id"], respuesta, paso=p["paso"]))
        self.assertNotIn("Validación humana", salida.getvalue())     # nada se pregunta por stdout
        return estado.decisiones_pendientes()

    def test_aprobar_el_bloqueo_en_el_host_caido_encola_la_escalada(self):
        estado, buf, ej = tablero.EstadoTablero(), io.StringIO(), self.Nodos({"192.168.1.30"})
        self._ejecutar(estado, buf, ej, self._perfil(host_humano=True))
        self.assertEqual(estado.decisiones_pendientes()[0]["tipo"], "menu")
        cola = self._resolver(estado, "1")
        self.assertEqual([c["tipo"] for c in cola], ["escalada"])
        self.assertTrue(any("en gateway" in l for l in cola[0]["lineas"]))
        self.assertEqual(ej.aplicado, set())                         # el cortafuegos, intacto
        self.assertEqual(_sin_pendientes(buf), [])                 # se traza al resolver la escalada
        cola = self._resolver(estado, "s")
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["veredicto_humano"], "aprobar")
        self.assertEqual(r["escalada"]["dispositivo_ejecutor"], "gateway")

    def test_aprobar_un_cortafuegos_caido_no_aprueba_el_siguiente(self):
        estado, buf, ej = tablero.EstadoTablero(), io.StringIO(), self.Nodos({"192.168.1.30", "192.168.1.1"})
        self._ejecutar(estado, buf, ej, self._perfil())
        cola = estado.decisiones_pendientes()
        self.assertTrue(any("en gateway" in l for l in cola[0]["lineas"]))
        cola = self._resolver(estado, "s")
        self.assertEqual([c["tipo"] for c in cola], ["escalada"])
        self.assertTrue(any("en edge" in l for l in cola[0]["lineas"]), cola[0]["lineas"])
        self.assertEqual(ej.aplicado, set())
        self.assertEqual(_sin_pendientes(buf), [])
        self.assertEqual(self._resolver(estado, "s"), [])
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["escalada"]["resultado"], "mitigado")
        self.assertEqual(r["escalada"]["dispositivo_ejecutor"], "edge")
        self.assertEqual(ej.aplicado, {"192.168.1.2"})


class TestModoAgente(unittest.TestCase):
    def test_ejecutar_delega_al_mitigar_fn_y_cuenta(self):
        buf = io.StringIO()
        def mitigar(decision, alerta, leer, escribir=None, ejecutor=None):
            return {"resultado": "mitigado", "escalado": True, "dispositivo_ejecutor": "gateway"}
        resumen = stream.ejecutar(
            [_linea_wazuh(), None], hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"),
            perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None,
            ventana_agrupacion=0, salida_traza=buf, escribir=lambda *a, **k: None,
            leer=lambda *_: "s", mitigar_fn=mitigar)
        self.assertEqual(resumen["incidentes"], 1)
        self.assertEqual(resumen["ejecutadas"], 1)                 # resultado mitigado -> ejecutada
        traza = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(traza["mitigacion_agente"]["dispositivo_ejecutor"], "gateway")


class TestAgenteEscribeEnLaTarjeta(unittest.TestCase):
    def test_el_agente_usa_el_escribir_que_le_pasa_el_lazo(self):
        from unittest import mock
        from mdr.explicacion import agente_mitigacion as ag, justificador_llm, rag
        visto = {}
        with mock.patch.object(rag, "cargar_indice", return_value=None), \
             mock.patch.object(rag, "embedder_por_defecto", return_value=None), \
             mock.patch.object(justificador_llm, "generador_por_defecto", return_value=lambda p: ""), \
             mock.patch.object(ag, "bucle_react", lambda *a, **k: visto.update(k) or {}):
            fn = stream.construir_mitigar_fn(True, y("perfil.yml"), CAT, lambda *a: (0, ""))
            web = lambda *a: None
            fn({"clase": "vp_intento_acceso"}, {"origen_ip": "1.1.1.1"}, lambda *_: "s", escribir=web)
        self.assertIs(visto["escribir"], web)


class TestAgenteYActividadPropia(unittest.TestCase):
    def test_el_login_del_mdr_tras_contener_con_el_agente_es_actividad_propia(self):
        # El agente ejecutaba con el conector crudo de main: su SSH no quedaba anotado y el eco del
        # login de gestión se triaba como una alerta más (s2 no_soportada, 54 s de LLM en vivo).
        p = {**y("perfil.yml"), "ip_gestion": "10.100.0.10",
             "activos": {**y("perfil.yml")["activos"], "objetivo-vuln": {"ip": "192.168.1.30"}}}
        def mitigar(decision, alerta, leer, escribir=None, ejecutor=None):
            ejecutor("192.168.1.30", "iptables -A INPUT -s 1.1.1.1 -j DROP")
            return {"resultado": "mitigado", "escalado": False, "dispositivo_ejecutor": "objetivo-vuln"}
        eco = json.loads(_linea_wazuh("10.100.0.10", rule_id="5715"))
        eco["rule"]["groups"] = ["sshd", "authentication_success"]
        buf = io.StringIO()
        stream.ejecutar([_linea_wazuh("1.1.1.1"), json.dumps(eco)], hallazgos=j("hallazgos.json"), perfil=p,
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None,
                        ventana_agrupacion=0, salida_traza=buf, escribir=lambda *a, **k: None,
                        leer=lambda *_: "s", mitigar_fn=mitigar)
        tipos = [json.loads(l).get("tipo") for l in buf.getvalue().splitlines() if l.strip()]
        self.assertEqual(tipos, ["decision", "actividad_propia"])


class TestModoAgenteEscalada(unittest.TestCase):
    def test_daemon_delega_y_el_agente_escala_a_firewall(self):
        from mdr.explicacion import agente_mitigacion as ag
        perfil = dict(y("perfil.yml"))
        perfil["topologia"] = {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30"},
                               "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1"}}
        perfil["ip_gestion"] = "192.168.1.100"

        class EjecEscalado:                               # host caído / firewall responde (con estado)
            def __init__(s): s.ap = set()
            def __call__(s, ip, cmd):
                if ip == "192.168.1.30": return (255, "refused")
                if "grep" in cmd: return (0, "DROP") if ip in s.ap else (1, "")
                s.ap.add(ip); return (0, "")

        guion = ['Action: {"tool":"ejecutar_comando","args":{"dispositivo":"objetivo-vuln","accion":"bloquear_ip"}}',
                 'Action: {"tool":"ejecutar_comando","args":{"dispositivo":"gateway","accion":"bloquear_ip"}}',
                 'Final: {"resultado":"mitigado","dispositivo_ejecutor":"gateway"}']
        class Gen:
            def __init__(s): s.i = 0
            def __call__(s, p):
                v = guion[s.i] if s.i < len(guion) else "ruido"; s.i += 1; return v

        ejec = EjecEscalado()
        mitigar = lambda decision, alerta, leer, escribir=None, ejecutor=None: ag.bucle_react(
            alerta, decision["clase"], perfil, CAT, ejec, Gen(), leer=lambda *_: "s",
            autonomo=False, escribir=lambda *a, **k: None)
        buf = io.StringIO()
        stream.ejecutar([_linea_wazuh(), None], hallazgos=j("hallazgos.json"), perfil=perfil,
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=ejec, justificar_fn=None,
                        ventana_agrupacion=0, salida_traza=buf, escribir=lambda *a, **k: None,
                        leer=lambda *_: "s", mitigar_fn=mitigar)
        traza = json.loads(_sin_pendientes(buf)[0])
        self.assertTrue(traza["mitigacion_agente"]["escalado"])                       # host->firewall
        self.assertEqual(traza["mitigacion_agente"]["dispositivo_ejecutor"], "gateway")


class TestVentana(unittest.TestCase):
    def test_rafaga_se_colapsa_en_un_incidente(self):
        # 3 alertas de la misma clave llegan "dentro" de la ventana; luego un tick vence la ventana.
        reloj = iter([0, 0, 1, 2, 100]).__next__   # init + 1 por iteración; el 100 (None) vence ventana=10
        fuente = [_linea_wazuh(), _linea_wazuh(), _linea_wazuh(), None]
        buf = io.StringIO()
        resumen = stream.ejecutar(
            fuente, hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"), perfil_nombre="prueba",
            catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None,
            ventana_agrupacion=10, salida_traza=buf,
            escribir=lambda *a, **k: None, leer=lambda *_: "2", reloj=reloj)
        self.assertEqual(resumen["alertas"], 3)
        self.assertEqual(resumen["incidentes"], 1)          # las 3 -> un incidente (misma clave)
        self.assertEqual(len([l for l in buf.getvalue().splitlines() if l.strip()]), 1)

    def test_fuente_agotada_descarga_lo_pendiente(self):
        reloj = iter([0, 0, 0]).__next__
        resumen = stream.ejecutar(
            [_linea_wazuh(), _linea_wazuh()], hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"),
            perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(),
            ventana_agrupacion=10, salida_traza=None,
            escribir=lambda *a, **k: None, leer=lambda *_: "2", reloj=reloj)
        self.assertEqual(resumen["incidentes"], 1)          # se descarga al agotar la fuente


class TestFuentes(unittest.TestCase):
    def test_fichero_inexistente_rinde_tick_y_no_rompe(self):
        gen = stream.leer_lineas_fichero("/no/existe/aqui.json", intervalo=0,
                                         detener=iter([False, True]).__next__, dormir=lambda s: None)
        self.assertIsNone(next(gen))           # primer yield: tick de reposo, sin excepcion

    def test_fichero_desde_inicio_lee_lineas_existentes(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            f.write('{"a":1}\n{"a":2}\n'); ruta = f.name
        try:
            stop = iter([False, False, False, True]).__next__
            got = list(stream.leer_lineas_fichero(ruta, intervalo=0, desde_inicio=True,
                                                  detener=stop, dormir=lambda s: None))
        finally:
            os.unlink(ruta)
        self.assertEqual([g for g in got if g is not None][:2], ['{"a":1}\n', '{"a":2}\n'])

    def test_stdin_rinde_cada_linea(self):
        got = list(stream.leer_lineas_stdin(io.StringIO("l1\nl2\n")))   # StringIO -> sin ticks, iteración simple
        self.assertEqual(got, ["l1\n", "l2\n"])

    def test_stdin_rinde_ticks_en_reposo_y_lee_la_linea(self):
        r, w = os.pipe()
        rf = os.fdopen(r)
        try:
            gen = stream.leer_lineas_stdin(rf, intervalo=0.02)
            self.assertIsNone(next(gen))            # sin datos -> tick de reposo
            os.write(w, b"hola\n")
            got = None
            for _ in range(50):
                v = next(gen)
                if v is not None:
                    got = v; break
            self.assertEqual(got, "hola\n")
        finally:
            os.close(w); rf.close()

    def _hasta_el_tick(self, gen, maximo=50):
        """Las líneas que rinde el lector antes de su primer tick de reposo (None)."""
        lineas = []
        for _ in range(maximo):
            v = next(gen)
            if v is None:
                if lineas:
                    return lineas
                continue
            lineas.append(v)
        return lineas

    def test_stdin_entrega_todas_las_lineas_de_una_rafaga_antes_del_reposo(self):
        # Wazuh escribe varias alertas de golpe. Con readline sobre un stdin con búfer, las líneas
        # que quedaban en el búfer de Python eran invisibles para select: salían minutos después,
        # con la siguiente alerta, y se agrupaban con otro ataque (tarjetas duplicadas y tardías).
        r, w = os.pipe()
        rf = os.fdopen(r)
        try:
            gen = stream.leer_lineas_stdin(rf, intervalo=0.02)
            os.write(w, b"a1\na2\na3\n")
            self.assertEqual(self._hasta_el_tick(gen), ["a1\n", "a2\n", "a3\n"])
        finally:
            os.close(w); rf.close()

    def test_stdin_recompone_una_linea_partida_entre_dos_escrituras(self):
        r, w = os.pipe()
        rf = os.fdopen(r)
        try:
            gen = stream.leer_lineas_stdin(rf, intervalo=0.02)
            os.write(w, b"a1\nmit")
            self.assertEqual(self._hasta_el_tick(gen), ["a1\n"])       # la mitad no sale sola
            os.write(w, b"ad\n")
            self.assertEqual(self._hasta_el_tick(gen), ["mitad\n"])
        finally:
            os.close(w); rf.close()

    def test_stdin_entrega_la_ultima_linea_sin_salto_al_cerrarse(self):
        r, w = os.pipe()
        rf = os.fdopen(r)
        try:
            gen = stream.leer_lineas_stdin(rf, intervalo=0.02)
            os.write(w, b"a1\nfinal")
            os.close(w); w = None
            self.assertEqual([v for v in gen if v is not None], ["a1\n", "final"])
        finally:
            if w is not None:
                os.close(w)
            rf.close()


class TestCLI(unittest.TestCase):
    def test_parsear_args_defaults_y_flags(self):
        cfg = stream.parsear_args(["alerts.json"])
        self.assertEqual(cfg["ruta"], "alerts.json")
        self.assertFalse(cfg["con_llm"])
        self.assertEqual(cfg["ventana"], 5)
        self.assertEqual(cfg["salida"], "run/trazas-stream.jsonl")  # runtime bajo run/, no en la raíz
        cfg2 = stream.parsear_args(["-", "backend/mdr/perfiles/residencial.yml", "--con-llm",
                                    "--ventana-agrupacion", "20", "--sin-lab"])
        self.assertEqual(cfg2["ruta"], "-")
        self.assertTrue(cfg2["con_llm"])
        self.assertTrue(cfg2["sin_lab"])
        self.assertEqual(cfg2["ventana"], 20)
        self.assertTrue(cfg2["perfil"].endswith("residencial.yml"))

    def test_sin_llm_no_construye_justificador(self):
        self.assertIsNone(stream.construir_justificar_fn(False))

    def test_con_llm_la_justificacion_es_estructurada(self):
        # En vivo se usa la salida JSON restringida: con el 1B, la libre caía casi siempre a plantilla.
        from unittest import mock
        from mdr.explicacion import justificador_llm, rag
        with mock.patch.object(rag, "cargar_indice", return_value={}), \
             mock.patch.object(rag, "embedder_por_defecto", return_value=None), \
             mock.patch.object(rag, "recuperar_fn_agentico", return_value=lambda a, c: []), \
             mock.patch.object(justificador_llm, "justificar_fn_rag") as fn_rag:
            stream.construir_justificar_fn(True, escribir=lambda *_: None)
        self.assertTrue(fn_rag.call_args.kwargs.get("estructurada"))

    def test_sin_servidor_del_modelo_se_arranca_en_modo_determinista(self):
        # B4: con --con-llm/--agente y sin servidor, cada alerta pagaba los plazos del modelo y el
        # banner anunciaba «LLM+RAG». Ahora se avisa y se arranca sin modelo.
        avisos = []
        cfg = stream.ajustar_modo_llm({"con_llm": True, "agente": True}, sondear=lambda url: False,
                                      escribir=avisos.append)
        self.assertEqual((cfg["con_llm"], cfg["agente"]), (False, False))
        self.assertTrue(any("modelo" in a for a in avisos))
        cfg = stream.ajustar_modo_llm({"con_llm": True, "agente": False}, sondear=lambda url: True,
                                      escribir=avisos.append)
        self.assertTrue(cfg["con_llm"])

    def test_parsear_args_agente(self):
        self.assertFalse(stream.parsear_args(["alerts.json"])["agente"])
        self.assertTrue(stream.parsear_args(["-", "p.yml", "--agente"])["agente"])

    def test_sin_agente_no_construye_mitigar_fn(self):
        self.assertIsNone(stream.construir_mitigar_fn(False, {}, CAT, lambda *_: (0, "")))

    def test_banner_menciona_perfil_y_ruta(self):
        b = stream.banner({"perfil": "empresarial.yml", "ruta": "alerts.json", "con_llm": False,
                           "ventana": 5, "sin_lab": True})
        self.assertIn("empresarial", b)
        self.assertIn("alerts.json", b)
        self.assertIn("MDR", b)

    def test_resumen_final_cuenta(self):
        s = stream._resumen_final({"alertas": 4, "incidentes": 2, "aprobadas": 1, "rechazadas": 1,
                                   "reclasificadas": 0, "ejecutadas": 1})
        self.assertIn("2", s); self.assertIn("Incidentes", s)


class TestLecturaInteractiva(unittest.TestCase):
    def test_lee_del_tty_cuando_existe(self):
        # el analista responde por /dev/tty (teclado), no por stdin (el pipe de alertas)
        import builtins
        orig = builtins.open
        fake = io.StringIO("aprobar\n")
        builtins.open = lambda p, *a, **k: fake if p == "/dev/tty" else orig(p, *a, **k)
        try:
            leer = stream._leer_interactivo()
            self.assertEqual(leer("¿aprobar/rechazar? "), "aprobar")
        finally:
            builtins.open = orig

    def test_cae_a_input_si_no_hay_tty(self):
        import builtins
        orig = builtins.open
        def fake(p, *a, **k):
            if p == "/dev/tty":
                raise OSError("no tty")
            return orig(p, *a, **k)
        builtins.open = fake
        try:
            self.assertIs(stream._leer_interactivo(), input)   # sin terminal -> input estándar
        finally:
            builtins.open = orig

    def test_lector_terminal_no_abre_tty_con_fichero_y_stdin_cerrado(self):
        # cuando las alertas vienen de un fichero y stdin no es tty (p. ej. --una-vez </dev/null),
        # no debe abrir /dev/tty para evitar bloquearse esperando el teclado en terminales interactivas
        self.assertIs(stream._lector_terminal("alerta.jsonl", stdin_es_tty=False), input)

    def test_main_help_termina_sin_esperar_fichero(self):
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = stream.main(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("--web", buf.getvalue())


class TestStream(unittest.TestCase):
    def test_linea_decision_muestra_encaminamiento(self):
        from mdr.servicio import stream
        d = {"clase": "amenaza_enrutada", "prioridad": 3, "confianza": 1.0,
             "accion_propuesta": None, "accion_final": None, "resultado_filtro": "sin_accion",
             "version_justificador": "plantilla-0", "ruta": "cola-appsec-banco"}
        linea = stream._linea_decision(d)
        self.assertIn("Enrutado a: cola-appsec-banco", linea)

    def test_linea_decision_muestra_la_consecuencia(self):
        d = {"clase": "vp_intento_acceso", "prioridad": 3, "confianza": 1.0,
             "accion_propuesta": "BLOQUEAR_IP", "accion_final": "BLOQUEAR_IP", "resultado_filtro": "veta",
             "version_justificador": "plantilla-0",
             "impacto_determinado": {"motivo": "bloquea a puesto (activo interno) · 0 servicios detenidos"}}
        self.assertIn("\n  Consecuencia: bloquea a puesto", stream._linea_decision(d))

    def test_linea_decision_prefija_vetada_si_no_hay_accion_final(self):   # F5
        d = {"clase": "vp_intento_acceso", "prioridad": 3, "confianza": 1.0,
             "accion_propuesta": "BLOQUEAR_IP", "accion_final": None, "resultado_filtro": "veta",
             "version_justificador": "plantilla-0",
             "impacto_determinado": {"motivo": "bloquea a puesto (activo interno) · 0 servicios detenidos"}}
        self.assertIn("\n  Consecuencia: (vetada) bloquea a puesto", stream._linea_decision(d))

    def test_linea_decision_muestra_el_filtro_legible(self):
        d = {"clase": "vp_intento_acceso", "prioridad": 3, "confianza": 1.0,
             "accion_propuesta": "BLOQUEAR_IP", "accion_final": "BLOQUEAR_IP", "resultado_filtro": "veta",
             "requiere_humano": True, "version_justificador": "plantilla-0"}
        linea = stream._linea_decision(d)
        self.assertIn("(filtro: retenida — espera tu aprobación)", linea)
        self.assertNotIn("filtro veta", linea)

    def test_mitigar_fn_pasa_los_hallazgos_al_agente(self):
        from unittest import mock
        from mdr.explicacion import agente_mitigacion as ag, justificador_llm, rag
        vistos = {}
        def falso_bucle(*a, **k):
            vistos.update(k)
            return {"resultado": "mitigado"}
        with mock.patch.object(rag, "cargar_indice", return_value=None), \
             mock.patch.object(rag, "embedder_por_defecto", return_value=None), \
             mock.patch.object(justificador_llm, "generador_por_defecto", return_value=lambda p: ""), \
             mock.patch.object(ag, "bucle_react", side_effect=falso_bucle):
            fn = stream.construir_mitigar_fn(True, y("perfil.yml"), CAT, lambda ip, c: (0, ""),
                                             escribir=lambda *a: None, hallazgos={"nodos": {}})
            fn({"clase": "vp_intento_acceso", "timestamp": "t"}, {"origen_ip": "203.0.113.9"}, lambda *_: "s")
        self.assertEqual(vistos["hallazgos"], {"nodos": {}})


class TestWeb(unittest.TestCase):
    def test_parsear_args_web(self):
        self.assertIs(stream.parsear_args(["-", "p"])["web"], False)
        cfg = stream.parsear_args(["-", "p", "--web"])
        self.assertTrue(cfg["web"])
        self.assertEqual(cfg["web_puerto"], 8787)
        self.assertEqual(stream.parsear_args(["-", "p", "--web", "9000"])["web_puerto"], 9000)

    def test_construir_web_liga_a_localhost_e_inyecta_lector(self):
        d = tempfile.mkdtemp()
        cfg = {"web": True, "web_puerto": 0, "salida": os.path.join(d, "t.jsonl")}
        perfil = {"activos": {"middleware": {"depende_de": ["core-db"]}}}
        estado, servidor, escribir_fn, leer_fn = stream.construir_web(cfg, perfil)
        try:
            self.assertEqual(servidor.server_address[0], "127.0.0.1")
            self.assertIsInstance(estado, tablero.EstadoTablero)
            self.assertIsInstance(leer_fn, tablero.LectorWeb)
            self.assertEqual(servidor.dependencias, {"middleware": ["core-db"]})
            with contextlib.redirect_stdout(io.StringIO()):
                escribir_fn("⚠ hola")               # imprime y acumula
            estado.registrar_pendiente("menu", "x")
            self.assertEqual(estado.pendientes()[0]["lineas"], ["⚠ hola"])
        finally:
            servidor.server_close()

    def test_sin_lab_no_aplica_los_recortes_de_conectividad(self):
        # --sin-lab usa el ejecutor simulado: no hay equipos reales, así que lo que la consola sabe de
        # ellos (sin clave del host fijada) no puede omitir contenciones; si no, la demo sale «fallida».
        from mdr.accion import fallos
        self.addCleanup(fallos.configurar_contexto, None)
        for sin_lab, con_contexto in ((True, False), (False, True)):
            with self.subTest(sin_lab=sin_lab):
                fallos.configurar_contexto(None)
                d = tempfile.mkdtemp()
                cfg = {"web": True, "web_puerto": 0, "salida": os.path.join(d, "t.jsonl"), "sin_lab": sin_lab}
                from unittest import mock
                with mock.patch.dict(os.environ, {}):
                    os.environ.pop("TRIAJE_CONECTIVIDAD", None)
                    _, servidor, _, _ = stream.construir_web(cfg, {"activos": {}})
                try:
                    self.assertIs(fallos._proveedor is not None, con_contexto)
                finally:
                    servidor.server_close()


class TestTopeLineaStdin(unittest.TestCase):
    def test_linea_gigante_sin_salto_se_descarta_y_resincroniza(self):
        # #13: una «alerta» enorme sin salto de línea no debe acumularse en memoria sin límite.
        import os, threading
        r, w = os.pipe()
        gigante = b"x" * (stream._MAX_LINEA + 100000)      # supera el tope, sin \n
        payload = gigante + b"\n" + b'{"id":"ok"}' + b"\n"
        # el pipe tiene búfer pequeño: escribir 1 MB bloquea sin lector -> hilo aparte mientras se lee
        threading.Thread(target=lambda: (os.write(w, payload), os.close(w)), daemon=True).start()
        st = os.fdopen(r, "rb")
        lineas = [l for l in stream.leer_lineas_stdin(stream=st, intervalo=0.01) if l is not None]
        self.assertIn('{"id":"ok"}\n', lineas)              # la línea buena posterior sí llega
        self.assertFalse(any(len(l) > stream._MAX_LINEA for l in lineas))   # la gigante se descartó


def _linea_lateral(srcip="10.200.0.10", host="web-banking", seg=0):
    """Fuerza bruta SSH de un equipo interno (taquilla) contra otro (D8, perfil de test_lateral)."""
    d = json.loads(_linea_wazuh(srcip=srcip))
    d["predecoder"]["hostname"] = host
    d["timestamp"] = "2026-08-31T00:00:%02dZ" % seg
    return json.dumps(d)


class TestRespuestaLateral(unittest.TestCase):
    """D8 en el daemon y la cola (§5.2 y §5.5 del diseño): la tarjeta lateral tiene la opción 4 («solo
    bloquear su IP»), un «4» en otra tarjeta no es un rechazo, y un origen ya aislado no reabre tarjeta."""

    def setUp(self):
        from backend.tests.test_lateral import PERFIL
        self.perfil = {**PERFIL,
                       "activos": {**PERFIL["activos"],
                                   "core-db": {"ip": "10.10.0.20", "criticidad": "alta", "servicios_prestados": [22]}},
                       "topologia": {**PERFIL["topologia"],
                                     "core-db": {"ip": "10.10.0.20", "rol": "host_victima", "gateway": "fw-core"}}}

    def _ejecutar(self, fuente, estado, buf, **kw):
        stream.ejecutar(fuente, hallazgos={}, perfil=self.perfil, perfil_nombre="t", catalogo=CAT,
                        ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
                        salida_traza=buf, escribir=lambda *a, **k: None, estado_web=estado, **kw)

    def _tarjeta(self, linea=None):
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        self._ejecutar([linea or _linea_lateral(), None], estado, buf)
        [p] = estado.decisiones_pendientes()
        return estado, buf, p

    def test_menu_lateral_tiene_cuatro_opciones(self):
        _e, _b, p = self._tarjeta()
        self.assertEqual(p["decision"]["accion_final"], "AISLAR_NODO")
        self.assertIn("  4) solo bloquear su IP — en web-banking", p["lineas"][-1])
        self.assertEqual(p["prompt"], "Elige [1-4]: ")
        normal = stream._entrada_cola({"accion_final": "BLOQUEAR_IP"}, {"activo": "x", "origen_ip": "1.2.3.4"})
        self.assertNotIn("4)", normal["lineas"][-1])
        self.assertEqual(normal["prompt"], "Elige [1-3]: ")

    def test_menu_lateral_con_matar_conexion(self):
        lat = {"origen": "taquilla", "atacado": "web-banking", "accion_original": "MATAR_CONEXION", "aislable": True}
        e = stream._entrada_cola({"accion_final": "AISLAR_NODO", "lateral": lat}, {"activo": "web-banking"})
        self.assertIn("  4) solo cortar su conexión — en web-banking", e["lineas"][-1])

    def test_lateral_no_aislable_sigue_con_tres_opciones(self):
        lat = {"origen": "taquilla", "atacado": "web-banking", "accion_original": "BLOQUEAR_IP", "aislable": False}
        e = stream._entrada_cola({"accion_final": "BLOQUEAR_IP", "lateral": lat}, {"activo": "web-banking"})
        self.assertNotIn("4)", e["lineas"][-1])
        self.assertEqual(e["prompt"], "Elige [1-3]: ")

    def test_respuesta_4_sin_lateral_no_rechaza(self):
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        TestColaNoBloqueante._ejecutar(TestColaNoBloqueante(), estado, buf)
        [p] = estado.decisiones_pendientes()
        self.assertNotIn("lateral", p["decision"])
        self.assertFalse(estado.resolver_decision(p["id"], "4"))
        self.assertEqual([q["id"] for q in estado.decisiones_pendientes()], [p["id"]])   # sigue en la cola
        self.assertEqual(_sin_pendientes(buf), [])                                        # sin trazar

    def test_respuesta_4_con_lateral_ejecuta_la_alternativa(self):
        estado, buf, p = self._tarjeta()
        self.assertTrue(estado.resolver_decision(p["id"], "4"))
        self.assertEqual(estado.decisiones_pendientes(), [])
        [r] = [json.loads(l) for l in _sin_pendientes(buf)]
        self.assertEqual(r["veredicto_humano"], "aprobar")
        self.assertEqual(r["accion_elegida"], "BLOQUEAR_IP")
        self.assertEqual(r["orden"]["accion_id"], "BLOQUEAR_IP")
        self.assertEqual(r["orden"]["nodo_objetivo"], "web-banking")

    def test_respuesta_1_con_lateral_aisla_el_origen(self):
        estado, buf, p = self._tarjeta()
        self.assertTrue(estado.resolver_decision(p["id"], "1"))
        [r] = [json.loads(l) for l in _sin_pendientes(buf)]
        self.assertEqual(r["accion_elegida"], "AISLAR_NODO")
        self.assertEqual(r["orden"]["nodo_objetivo"], "taquilla")

    def test_restaurar_tarjeta_lateral_conserva_la_opcion_4(self):
        _e, buf, _p = self._tarjeta()
        regs = [json.loads(l) for l in buf.getvalue().splitlines()]
        restaurables, _perdidas = stream.pendientes_restaurables(regs)
        estado2 = tablero.EstadoTablero()
        self._ejecutar([None], estado2, io.StringIO(), restaurar=restaurables)
        [p] = estado2.decisiones_pendientes()
        self.assertIn("  4) solo bloquear su IP — en web-banking", p["lineas"][-1])
        self.assertEqual(p["prompt"], "Elige [1-4]: ")
        self.assertEqual(tablero._vista_pendiente(p)["lateral"]["origen"], "taquilla")

    class _Equipos:
        """Ejecutor con estado como _EjecutorAuto; con `perdido`, toda verificación dice que la regla ya no
        está (rc 1 del grep): la cuarentena se perdió fuera del MDR."""
        def __init__(self):
            self.auto, self.perdido, self.verificaciones = lazo._EjecutorAuto(), False, 0
        def __call__(self, nodo_ip, comando):
            if "grep" in comando and self.perdido:
                self.verificaciones += 1
                return (1, "")
            if "grep" in comando:
                self.verificaciones += 1
            return self.auto(nodo_ip, comando)

    def _aislar_y_repetir(self, perder=False, host="web-banking"):
        """Aísla taquilla aprobando su tarjeta lateral y repite su ataque contra `host`. Con el seguimiento de
        equipos comprometidos encendido (como en el daemon): taquilla queda marcada y la memoria de
        (IP, activo, familia) no suprime en silencio (medida lógica 2), así que decide la regla de D8."""
        from mdr.servicio import traza as tm
        ej = self._Equipos()
        with tempfile.TemporaryDirectory() as d:
            ruta, comp = os.path.join(d, "t.jsonl"), os.path.join(d, "compromisos.json")
            estado = tablero.EstadoTablero()
            antes = []
            def fuente():
                yield _linea_lateral()                                    # taquilla -> web-banking
                [p] = estado.decisiones_pendientes()
                self.assertTrue(estado.resolver_decision(p["id"], "1"))   # aprobar: aísla taquilla
                ej.perdido = perder
                antes.append(ej.verificaciones)
                yield _linea_lateral(host=host, seg=5)
                yield None
            with open(ruta, "a", encoding="utf-8") as f:
                stream.ejecutar(fuente(), hallazgos={}, perfil=self.perfil, perfil_nombre="t", catalogo=CAT,
                                ejecutor=ej, justificar_fn=None, ventana_agrupacion=0, salida_traza=f,
                                ruta_traza=ruta, escribir=lambda *a, **k: None, estado_web=estado,
                                ruta_compromisos=comp,
                                perfil_fn=lambda: stream.perfil_con_vigilancia(self.perfil, None, comp))
            regs = tm.leer_registros(ruta)
        return estado, regs, ej.verificaciones - antes[0]

    def test_origen_ya_aislado_contra_el_mismo_atacado_no_reabre_tarjeta(self):
        estado, regs, verificaciones = self._aislar_y_repetir()
        self.assertGreaterEqual(verificaciones, 1)                    # se miró en el equipo antes de suprimir
        self.assertEqual(estado.decisiones_pendientes(), [])            # no se abrió otra tarjeta
        aislada = next(r for r in regs if r.get("accion_elegida") == "AISLAR_NODO")
        [sup] = [r for r in regs if r.get("tipo") == "actividad_suprimida"]
        self.assertEqual(sup["referencia"], aislada["id_decision"])
        self.assertEqual(sup["clave"]["activo"], "web-banking")
        self.assertIn("origen taquilla ya aislado", sup["desenlace"])
        self.assertFalse([r for r in regs if r.get("tipo") == "reversion"])
        from mdr.servicio import traza as tm
        self.assertTrue(tm.verificar(regs)["valida"])

    def test_origen_aislado_contra_otro_atacado_abre_tarjeta(self):
        # Revisión final I3: si un origen ya aislado sigue alcanzando a OTRO equipo, la cuarentena no cubre
        # ese camino; la alerta no se suprime en silencio, abre su tarjeta como siempre.
        estado, regs, _v = self._aislar_y_repetir(host="core-db")
        [p] = estado.decisiones_pendientes()
        self.assertEqual(p["decision"]["lateral"]["atacado"], "core-db")
        self.assertFalse([r for r in regs if r.get("tipo") == "actividad_suprimida"])
        self.assertTrue([r for r in regs if r.get("tipo") == "pendiente" and r.get("activo") == "core-db"])

    def test_aislamiento_perdido_no_suprime_y_se_anota(self):
        # «Nunca más permisivo»: si la cuarentena ya no está en el cortafuegos, la alerta lateral siguiente
        # abre su tarjeta (como hoy) y la contención se anota perdida, igual que en la supresión por (IP, familia).
        estado, regs, verificaciones = self._aislar_y_repetir(perder=True)
        self.assertGreaterEqual(verificaciones, 1)
        [p] = estado.decisiones_pendientes()
        self.assertEqual(p["decision"]["lateral"]["atacado"], "web-banking")
        self.assertFalse([r for r in regs if r.get("tipo") == "actividad_suprimida"])
        aislada = next(r for r in regs if r.get("accion_elegida") == "AISLAR_NODO")
        [perdida] = [r for r in regs if r.get("tipo") == "reversion" and r.get("perdida")]
        self.assertEqual(perdida["id_decision_revertida"], aislada["id_decision"])
        self.assertEqual(perdida["accion_id"], "AISLAR_NODO")

    def test_sin_aislamiento_vivo_la_segunda_victima_si_abre_tarjeta(self):
        # Control del anterior: sin el AISLAR_NODO vivo, la misma alerta contra core-db sí se encola.
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "t.jsonl")
            estado = tablero.EstadoTablero()
            with open(ruta, "a", encoding="utf-8") as f:
                self._ejecutar([_linea_lateral(host="core-db"), None], estado, f, ruta_traza=ruta)
        [p] = estado.decisiones_pendientes()
        self.assertEqual(p["decision"]["lateral"]["atacado"], "core-db")

    def test_con_agente_no_hay_sustitucion_lateral(self):
        # Revisión final I2: el agente solo sabe bloquear la IP; con él, el daemon apaga D8 para que
        # «aislar» no se apruebe y luego se ejecute un bloqueo. La decisión es la de antes de D8.
        vistas = []
        def mitigar(decision, alerta, leer, escribir=None, ejecutor=None):
            vistas.append(decision)
            return {"resultado": "mitigado", "escalado": False, "dispositivo_ejecutor": "web-banking"}
        for perfil_fn in (None, lambda: stream.perfil_con_vigilancia(self.perfil, None)):
            buf = io.StringIO()
            stream.ejecutar([_linea_lateral(), None], hallazgos={}, perfil=self.perfil, perfil_nombre="t",
                            catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
                            salida_traza=buf, escribir=lambda *a, **k: None, leer=lambda *_: "1",
                            mitigar_fn=mitigar, perfil_fn=perfil_fn)
            r = json.loads(_sin_pendientes(buf)[0])
            self.assertEqual(r["accion_final"], "BLOQUEAR_IP")
            self.assertNotIn("lateral", r)
            self.assertNotIn("accion_elegida", r)
            self.assertNotIn("lateral", vistas[-1])
            self.assertEqual(vistas[-1]["accion_final"], "BLOQUEAR_IP")

    def test_interruptor_apagado_en_el_daemon(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"TRIAJE_CORRELACION_LATERAL": "0"}):
            self.assertIs(stream.perfil_con_vigilancia(self.perfil, None)["respuesta_lateral"], False)
            estado, buf = tablero.EstadoTablero(), io.StringIO()
            self._ejecutar([_linea_lateral(), None], estado, buf,
                           perfil_fn=lambda: stream.perfil_con_vigilancia(self.perfil, None))
        [p] = estado.decisiones_pendientes()
        self.assertNotIn("lateral", p["decision"])
        self.assertEqual(p["decision"]["accion_final"], "BLOQUEAR_IP")
        with mock.patch.dict(os.environ, {"TRIAJE_CORRELACION_LATERAL": "1"}):
            self.assertIs(stream.perfil_con_vigilancia(self.perfil, None)["respuesta_lateral"], True)


class TestColaQueSobreviveAlReinicio(unittest.TestCase):
    """La cola de Aprobaciones vive en memoria: un reinicio la vaciaba (23/11: 9 tarjetas perdidas). Al
    encolar, el registro `pendiente` guarda lo necesario para reconstruir la tarjeta; al arrancar, las que
    nadie resolvió vuelven a la cola con su id y su hora, si la traza es íntegra."""

    def _primera_sesion(self):
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        TestColaNoBloqueante._ejecutar(TestColaNoBloqueante(), estado, buf)
        return estado, [json.loads(l) for l in buf.getvalue().splitlines()]

    def test_el_registro_pendiente_guarda_la_tarjeta(self):
        _, regs = self._primera_sesion()
        [p] = [r for r in regs if r.get("tipo") == "pendiente"]
        self.assertEqual(p["restaurar"]["tipo"], "menu")
        self.assertEqual(p["restaurar"]["decision"]["id_decision"], p["id_decision"])
        self.assertEqual(p["restaurar"]["alerta"]["activo"], "fantasma")
        self.assertEqual(p["restaurar"]["encolado_en"], p["timestamp"])

    def test_tras_reiniciar_la_tarjeta_vuelve_y_se_resuelve(self):
        estado1, regs = self._primera_sesion()
        encolado = estado1.decisiones_pendientes()[0]["encolado_en"]
        restaurables, perdidas = stream.pendientes_restaurables(regs)
        self.assertEqual((len(restaurables), perdidas), (1, []))
        estado2, buf2 = tablero.EstadoTablero(), io.StringIO()
        stream.ejecutar([None], hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"), perfil_nombre="prueba",
                        catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
                        salida_traza=buf2, escribir=lambda *a, **k: None, estado_web=estado2,
                        restaurar=restaurables)
        [p] = estado2.decisiones_pendientes()
        self.assertEqual(p["decision"]["id_decision"], restaurables[0]["id_decision"])
        self.assertEqual(p["encolado_en"], restaurables[0]["restaurar"]["encolado_en"])   # el SLA no vuelve a cero
        self.assertTrue(estado2.resolver_decision(p["id"], "1"))
        todo = regs + [json.loads(l) for l in buf2.getvalue().splitlines()]
        self.assertEqual(stream.pendientes_sin_resolver(todo), [])        # resuelta, ya no está abierta
        self.assertEqual(json.loads(_sin_pendientes(buf2)[0])["veredicto_humano"], "aprobar")
        self.assertIsNotNone(encolado)

    def test_solo_se_restaura_desde_una_traza_integra_y_con_la_consola_web(self):
        # Una traza manipulada no puede colar una tarjeta que alguien apruebe: si la cadena no verifica,
        # nada se restaura (todas quedan como perdidas). Sin consola web no hay cola a la que volver.
        from mdr.servicio import traza as tz
        _, regs = self._primera_sesion()
        cadena = []
        h = tz.GENESIS
        for r in regs:
            r = tz.encadenar({k: v for k, v in r.items() if k not in ("hash", "hash_previo")}, h)
            h = r["hash"]; cadena.append(r)
        rest, perd = stream.restaurar_al_arrancar(cadena, web=True)
        self.assertEqual((len(rest), len(perd)), (1, 0))
        rest, perd = stream.restaurar_al_arrancar(cadena, web=False)
        self.assertEqual((len(rest), len(perd)), (0, 1))
        alterada = [dict(r) for r in cadena]
        p = next(r for r in alterada if r.get("tipo") == "pendiente")
        p["restaurar"] = {**p["restaurar"], "alerta": {**p["restaurar"]["alerta"], "activo": "otro"}}
        rest, perd = stream.restaurar_al_arrancar(alterada, web=True)
        self.assertEqual((len(rest), len(perd)), (0, 1))

    def test_una_pendiente_antigua_sin_tarjeta_sigue_siendo_perdida(self):
        viejo = {"id_decision": "s5", "tipo": "pendiente", "timestamp": "t", "id_cola": "1", "activo": "web"}
        restaurables, perdidas = stream.pendientes_restaurables([viejo])
        self.assertEqual((restaurables, [p["id_decision"] for p in perdidas]), ([], ["s5"]))


class TestOrigenVigilado(unittest.TestCase):
    """«Revertir y vigilar»: la Consola marca los incidentes de un origen vigilado y, si la política lo pide,
    el motor lo deja a un analista. La watchlist llega al motor dentro del perfil."""

    def test_el_perfil_lleva_la_watchlist(self):
        import tempfile
        from mdr.servicio import watchlist
        ruta = os.path.join(tempfile.mkdtemp(), "watchlist.json")
        watchlist.agregar(ruta, "198.51.100.11", nota="revertida s4")
        p = stream.perfil_con_vigilancia({"activos": {}}, ruta)
        self.assertEqual([e["indicador"] for e in p["origenes_vigilados"]], ["198.51.100.11"])
        self.assertEqual(stream.perfil_con_vigilancia({"activos": {}}, None)["origenes_vigilados"], [])

    def test_la_consola_marca_el_incidente_y_la_politica_lo_retiene(self):
        lineas, estado, buf = [], tablero.EstadoTablero(), io.StringIO()
        p = y("perfil.yml")
        p["origenes_vigilados"] = [{"indicador": "1.1.1.1", "nota": "revertida s4"}]
        p["continuidad"] = {**p["continuidad"], "vigilados": "humano_siempre"}
        stream.ejecutar([_linea("1.1.1.1"), None], hallazgos=j("hallazgos.json"), perfil=p, perfil_nombre="prueba",
                        catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
                        salida_traza=buf, escribir=lambda t, *a, **k: lineas.append(t), estado_web=estado)
        self.assertTrue(any(l.startswith("⚑ origen en vigilancia: 1.1.1.1 → objetivo-vuln · revertida s4") for l in lineas), lineas)
        [pend] = estado.decisiones_pendientes()                     # no se contuvo solo: espera a un analista
        self.assertIn("vigilancia", tablero._vista_pendiente(pend)["motivo"])


class TestReversionYSupresion(unittest.TestCase):
    def test_tras_revertir_en_la_consola_el_mismo_ataque_se_vuelve_a_decidir(self):
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        def fuente():
            yield _linea("198.51.100.11", seg=0)
            # lo que hace /api/revertir al deshacer con éxito la contención de la primera decisión
            primera = [json.loads(l) for l in buf.getvalue().splitlines() if '"decision"' in l or "orden" in l]
            estado.olvidar([primera[0]["id_decision"]])
            yield _linea("198.51.100.11", seg=20)
            yield None
        stream.ejecutar(fuente(), hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"), perfil_nombre="prueba",
                        catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
                        salida_traza=buf, escribir=lambda *a, **k: None, estado_web=estado)
        regs = [json.loads(l) for l in buf.getvalue().splitlines()]
        self.assertFalse([r for r in regs if r.get("tipo") == "actividad_suprimida"])
        self.assertEqual(len([r for r in regs if r.get("tipo") in (None, "decision") and r.get("orden")]), 2)


class TestMemoriaDecisiones(unittest.TestCase):
    def _inc(self, ip="10.200.0.10", familia="acceso_credenciales", conteo=1, nivel=10):
        return {"clave": {"origen_ip": ip, "activo": "web", "servicio": "ssh", "familia": familia},
                "conteo": conteo, "representante": {"nivel_wazuh": nivel},
                "primera_ts": "2026-08-31T00:00:00Z", "ultima_ts": "2026-08-31T00:00:05Z"}

    RECHAZADA = {"id_decision": "s5", "veredicto_humano": "rechazar", "clase": "vp_intento_acceso"}

    def test_clave_nueva_no_decidida_y_tras_recordar_si(self):
        m = stream.MemoriaDecisiones()
        clave = stream._clave_supresion(self._inc())
        self.assertIsNone(m.buscar(clave))
        m.recordar(clave, self.RECHAZADA)
        self.assertEqual(m.buscar(clave)["id_decision"], "s5")

    def test_otra_familia_desde_la_misma_ip_no_esta_decidida(self):
        m = stream.MemoriaDecisiones()
        m.recordar(stream._clave_supresion(self._inc(familia="acceso_credenciales")), self.RECHAZADA)
        self.assertIsNone(m.buscar(stream._clave_supresion(self._inc(familia="reconocimiento"))))

    def test_olvidar_quita_la_decision_tambien_la_perimetral(self):
        # Tras revertir una contención en la consola, su decisión deja de suprimir las repeticiones:
        # si no, el mismo atacante quedaba «ya decidido» sin bloqueo alguno (tanda del 23/11).
        m = stream.MemoriaDecisiones()
        d = {"id_decision": "s4", "clase": "vp_intento_acceso", "accion_final": "BLOQUEAR_IP_FIREWALL",
             "orden": {"accion_id": "BLOQUEAR_IP_FIREWALL", "nodo_objetivo": "fw"}, "ejecucion": {"exito": True},
             "verificacion": {"verificado": True}}
        clave = ("198.51.100.11", "web", "acceso_credenciales")
        m.recordar(clave, d)
        m.recordar(("10.9.9.9", "web", "acceso_credenciales"), {**self.RECHAZADA, "id_decision": "s9"})
        self.assertIsNotNone(m.buscar(clave))
        m.olvidar(["s4"])
        self.assertIsNone(m.buscar(clave))
        self.assertIsNone(m.buscar(("198.51.100.11", "otro", "acceso_credenciales")))   # tampoco la perimetral
        self.assertIsNotNone(m.buscar(("10.9.9.9", "web", "acceso_credenciales")))      # las demás siguen

    def test_un_corte_de_sesion_no_suprime_el_siguiente_acceso(self):
        # MATAR_CONEXION es transitoria: corta la sesión de ahora, no impide la siguiente. Si se recordara,
        # un nuevo login exitoso del mismo atacante saldría «ya decidido» y su sesión no se cortaría
        # (tanda del 23/11: s19~sup).
        m = stream.MemoriaDecisiones()
        corte = {"id_decision": "s19", "clase": "vp_acceso_consumado", "accion_final": "MATAR_CONEXION",
                 "orden": {"accion_id": "MATAR_CONEXION", "nodo_objetivo": "web"}, "ejecucion": {"exito": True},
                 "verificacion": {"verificado": True}}
        clave = ("198.51.100.10", "web", "acceso_consumado")
        m.recordar(clave, corte)
        self.assertIsNone(m.buscar(clave))

    def test_las_transitorias_son_las_del_catalogo(self):
        self.assertEqual(stream._TRANSITORIAS, {k for k, v in CAT.items() if v.get("reversion") == "transitoria"})

    def test_memoria_acota_por_lru(self):
        # #13: un flood de orígenes distintos no hace crecer la memoria de supresión sin límite.
        m = stream.MemoriaDecisiones(max_entradas=3)
        for i in range(20):
            m.recordar((f"10.0.0.{i}", "web", "acceso_credenciales"), self.RECHAZADA)
        self.assertLessEqual(len(m._decididas), 3)
        self.assertIsNotNone(m.buscar(("10.0.0.19", "web", "acceso_credenciales")))   # el reciente sigue
        self.assertIsNone(m.buscar(("10.0.0.0", "web", "acceso_credenciales")))        # el viejo se evictó

    def test_registro_supresion_referencia_la_decision_y_cuenta(self):
        m = stream.MemoriaDecisiones()
        clave = stream._clave_supresion(self._inc())
        m.recordar(clave, self.RECHAZADA)
        reg = m.registro_supresion(self._inc(conteo=3), m.buscar(clave))
        self.assertEqual(reg["tipo"], "actividad_suprimida")
        self.assertEqual(reg["referencia"], "s5")
        self.assertEqual(reg["alertas_suprimidas"], 3)
        self.assertEqual(reg["clave"], {"origen_ip": "10.200.0.10", "activo": "web",
                                        "familia": "acceso_credenciales"})
        self.assertEqual(reg["veredicto_previo"], "rechazar")
        self.assertEqual(reg["desenlace"], "rechazada por el analista")
        self.assertEqual(m.suprimidas, 3)

    def test_ordenar_por_severidad_descendente(self):
        bajo, alto = self._inc(nivel=3), self._inc(nivel=12)
        self.assertEqual(stream._ordenar_por_severidad([bajo, alto]), [alto, bajo])


class TestMemoriaDesdeTraza(unittest.TestCase):
    """#4: al reiniciar, la memoria de supresión se reconstruye de la traza (la repetición de un
    ataque ya decidido sigue suprimida). Una decisión revertida vuelve a ser decidible."""
    def _dec(self, id_decision, ip, activo, familia="acceso_credenciales"):
        return {"tipo": "decision", "id_decision": id_decision, "activo": activo,
                "orden": {"accion_id": "BLOQUEAR_IP", "nodo_objetivo": activo, "params": {"ip": ip}},
                "ejecucion": {"exito": True}, "verificacion": {"verificado": True},
                "clase": "vp_intento_acceso", "veredicto_humano": None,
                "contexto": {"origen_ip": ip, "familia": familia}}

    def test_reproduce_una_decision_cerrada(self):
        m = stream.MemoriaDecisiones.desde_traza([self._dec("s1", "198.51.100.10", "web")])
        self.assertEqual(m.buscar(("198.51.100.10", "web", "acceso_credenciales"))["id_decision"], "s1")

    def test_excluye_las_revertidas(self):
        regs = [self._dec("s2", "198.51.100.11", "db"),
                {"tipo": "reversion", "id_decision_revertida": "s2", "exito": True}]
        m = stream.MemoriaDecisiones.desde_traza(regs)
        self.assertIsNone(m.buscar(("198.51.100.11", "db", "acceso_credenciales")))

    def test_registro_sin_contexto_no_se_puede_reclavar(self):
        reg = self._dec("s3", "198.51.100.12", "x")
        del reg["contexto"]
        m = stream.MemoriaDecisiones.desde_traza([reg])
        self.assertEqual(len(m._decididas), 0)

    def test_reversion_por_indice_no_descarta_la_otra_sesion(self):
        # Traza multi-sesión (--salida estable): "s1" se repite; la reversión apunta por índice al
        # s1 de la 2ª sesión. El s1 de la 1ª mantiene su supresión.
        regs = [self._dec("s1", "198.51.100.10", "web"),                      # índice 0: vive
                self._dec("s1", "203.0.113.9", "db"),                          # índice 1: revertido
                {"tipo": "reversion", "id_decision_revertida": "s1", "indice_revertido": 1, "exito": True}]
        m = stream.MemoriaDecisiones.desde_traza(regs)
        self.assertIsNotNone(m.buscar(("198.51.100.10", "web", "acceso_credenciales")))
        self.assertIsNone(m.buscar(("203.0.113.9", "db", "acceso_credenciales")))


class TestLatido(unittest.TestCase):
    """#5: señal de vida del lazo para el healthcheck. tick() cada iteración (vitalidad), alerta()
    por alerta (silencio de ingesta); estado() marca ok=false si el lazo lleva colgado > umbral."""
    def _reloj(self):
        return self.t[0]

    def setUp(self):
        self.t = [0.0]

    def test_recien_creado_esta_vivo_y_sin_alertas(self):
        lat = stream.Latido(reloj=self._reloj)
        e = lat.estado()
        self.assertTrue(e["ok"])
        self.assertEqual(e["alertas"], 0)
        self.assertIsNone(e["ingesta_silencio_s"])

    def test_alerta_cuenta_y_marca_el_silencio_de_ingesta(self):
        lat = stream.Latido(reloj=self._reloj)
        lat.alerta()
        self.t[0] = 30.0
        e = lat.estado()
        self.assertEqual(e["alertas"], 1)
        self.assertEqual(e["ingesta_silencio_s"], 30.0)

    def test_lazo_colgado_pasa_a_no_ok_y_un_tick_lo_revive(self):
        lat = stream.Latido(reloj=self._reloj)
        self.t[0] = 200.0                                  # 200 s sin tick
        self.assertFalse(lat.estado(umbral_s=120)["ok"])
        lat.tick()                                         # el lazo vuelve a iterar
        self.t[0] = 250.0
        self.assertTrue(lat.estado(umbral_s=120)["ok"])    # 50 s de quietud < umbral


class TestSupresionEnVivo(unittest.TestCase):
    def _correr(self, lineas, ejecutor=None, **kw):
        buf = io.StringIO()
        resumen = stream.ejecutar(
            lineas, hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"), perfil_nombre="prueba",
            catalogo=CAT, ejecutor=ejecutor or lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
            salida_traza=buf, escribir=lambda *a, **k: None, leer=lambda *_: "2", **kw)
        registros = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
        return resumen, registros

    def test_repeticion_se_suprime_cuenta_y_deja_resumen_en_la_traza(self):
        resumen, registros = self._correr([_linea_wazuh("1.1.1.1"), _linea_wazuh("1.1.1.1")])
        self.assertEqual(resumen["incidentes"], 1)                 # solo la primera decide
        self.assertEqual(resumen["suprimidas"], 1)                 # la segunda se cuenta
        sup = [r for r in registros if r.get("tipo") == "actividad_suprimida"]
        self.assertEqual(len(sup), 1)                              # y queda un resumen en la traza
        self.assertEqual(sup[0]["clave"]["origen_ip"], "1.1.1.1")
        from mdr.servicio import traza as tm
        self.assertTrue(tm.verificar(registros)["valida"])         # la cadena sigue integra

    def test_otra_ip_no_se_suprime(self):
        resumen, _ = self._correr([_linea_wazuh("1.1.1.1"), _linea_wazuh("2.2.2.2")])
        self.assertEqual(resumen["incidentes"], 2)
        self.assertEqual(resumen["suprimidas"], 0)

    def test_sin_supresion_procesa_todo(self):
        resumen, _ = self._correr([_linea_wazuh("1.1.1.1"), _linea_wazuh("1.1.1.1")], suprimir=False)
        self.assertEqual(resumen["incidentes"], 2)
        self.assertEqual(resumen["suprimidas"], 0)

    def test_ejecutar_alimenta_el_latido(self):
        # #5: cada alerta procesada incrementa el latido (lo lee /healthz).
        lat = stream.Latido()
        self._correr([_linea_wazuh("1.1.1.1"), _linea_wazuh("2.2.2.2")], latido=lat)
        self.assertEqual(lat.estado()["alertas"], 2)

    def test_reinicio_mantiene_la_supresion(self):
        # #4: run 1 decide; reconstruyo la memoria de su traza; run 2 (reinicio) suprime la repetición.
        # El MISMO equipo en las dos: tras reiniciar, la primera repetición comprueba que la regla sigue
        # (TestContencionPerdida); con un equipo nuevo, sin la regla, se decidiría otra vez.
        equipo = lazo._EjecutorAuto()
        _, run1 = self._correr([_linea_wazuh("1.1.1.1")], ejecutor=equipo)
        self.assertTrue(any(r.get("tipo") == "decision" for r in run1))
        mem = stream.MemoriaDecisiones.desde_traza(run1, perfil=y("perfil.yml"))
        resumen, _ = self._correr([_linea_wazuh("1.1.1.1")], memoria=mem, ejecutor=equipo)
        self.assertEqual(resumen["incidentes"], 0)      # no re-decide tras el reinicio
        self.assertEqual(resumen["suprimidas"], 1)      # la repetición se suprime

    def test_parsear_args_sin_supresion(self):
        self.assertFalse(stream.parsear_args(["-", "p"])["sin_supresion"])
        self.assertTrue(stream.parsear_args(["-", "p", "--sin-supresion"])["sin_supresion"])

    def test_parsear_args_escuchar_y_permitir(self):
        # #1: receptor de red. --escuchar host:puerto + lista blanca de IPs del SIEM.
        cfg = stream.parsear_args(["-", "p", "--escuchar", "0.0.0.0:6514",
                                   "--permitir", "10.0.0.5,10.0.0.6"])
        self.assertEqual(cfg["escuchar"], "0.0.0.0:6514")
        self.assertEqual(cfg["permitir"], ["10.0.0.5", "10.0.0.6"])
        self.assertEqual(cfg["perfil"], "p")
        por_defecto = stream.parsear_args(["-", "p"])
        self.assertIsNone(por_defecto["escuchar"])
        self.assertIsNone(por_defecto["permitir"])        # ausente = None (abierto); [] sería fail-closed



def _linea(srcip="1.1.1.1", host="objetivo-vuln", seg=0):
    d = json.loads(_linea_wazuh(srcip))
    d["predecoder"]["hostname"] = host
    d["timestamp"] = f"2026-08-31T00:00:{seg:02d}Z"
    if srcip is None:
        del d["data"]["srcip"]
    return json.dumps(d)


class TestMemoriaDeSupresion(unittest.TestCase):
    """La supresión recuerda lo decidido por (origen, activo, familia), también lo que resuelve el
    analista en la web, y no congela una decisión que ya no es la que el motor tomaría."""
    HALLAZGOS = {"nodos": {"objetivo-vuln": [{"puerto": 22, "servicio": "ssh", "estado": "open"}],
                           "puesto": [{"puerto": 22, "servicio": "ssh", "estado": "open"}]}}

    def _correr(self, fuente, perfil=None, ejecutor=None, leer=lambda *_: "2", estado_web=None,
                hallazgos=None):
        buf = io.StringIO()
        resumen = stream.ejecutar(
            fuente, hallazgos=hallazgos or self.HALLAZGOS, perfil=perfil or y("perfil.yml"),
            perfil_nombre="prueba", catalogo=CAT, ejecutor=ejecutor or lazo._EjecutorAuto(),
            justificar_fn=None, ventana_agrupacion=0, salida_traza=buf, escribir=lambda *a, **k: None,
            leer=leer, estado_web=estado_web)
        return resumen, [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]

    def _perfil_humano(self):
        p = dict(y("perfil.yml"))
        p["continuidad"] = {**p["continuidad"], "impacto_localizado": "humano_siempre"}
        return p

    def test_lo_rechazado_en_la_web_no_vuelve_a_pedir_tarjeta(self):
        estado = tablero.EstadoTablero()
        def fuente():
            yield _linea()
            p = estado.decisiones_pendientes()[0]
            estado.resolver_decision(p["id"], "2", paso=p["paso"])
            yield _linea(seg=5)
        resumen, regs = self._correr(fuente(), perfil=self._perfil_humano(), estado_web=estado)
        self.assertEqual(estado.decisiones_pendientes(), [])
        self.assertEqual((resumen["incidentes"], resumen["rechazadas"], resumen["suprimidas"]), (1, 1, 1))
        sup = [r for r in regs if r.get("tipo") == "actividad_suprimida"]
        self.assertEqual(sup[0]["clave"]["activo"], "objetivo-vuln")
        self.assertIn("rechazada", sup[0]["desenlace"])

    def test_en_terminal_da_lo_mismo_que_en_la_web(self):
        resumen, _ = self._correr([_linea(), _linea(seg=5)], perfil=self._perfil_humano())
        self.assertEqual((resumen["incidentes"], resumen["rechazadas"], resumen["suprimidas"]), (1, 1, 1))

    def test_el_mismo_atacante_contra_otro_activo_se_decide(self):
        resumen, regs = self._correr([_linea(host="objetivo-vuln"), _linea(host="puesto", seg=5)])
        self.assertEqual((resumen["incidentes"], resumen["suprimidas"]), (2, 0))

    def test_contenido_en_el_perimetro_cubre_a_los_demas_activos(self):
        p = dict(y("perfil.yml"))
        p["topologia"] = {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gateway"},
                          "puesto": {"rol": "host_victima", "ip": "192.168.1.31", "gateway": "gateway"},
                          "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1"}}
        ej = TestEscaladaConHumanoEnCadaSalto.Nodos({"192.168.1.30"})
        resumen, regs = self._correr([_linea(host="objetivo-vuln"), _linea(host="puesto", seg=5)],
                                     perfil=p, ejecutor=ej, leer=lambda *_: "s")
        self.assertEqual(regs[0]["escalada"]["dispositivo_ejecutor"], "gateway")
        self.assertEqual((resumen["incidentes"], resumen["suprimidas"]), (1, 1))

    def test_una_rafaga_lenta_desde_un_origen_legitimo_acaba_decidiendose_como_amenaza(self):
        # La primera alerta sale FP (origen declarado); al pasar el umbral de ráfaga el motor ya no
        # la descarta: la supresión no puede congelar aquella primera decisión.
        p = {**y("perfil.yml"), "origenes_legitimos": ["1.1.1.1"], "rafaga": {"umbral": 9}}
        resumen, regs = self._correr([_linea(seg=2 * i) for i in range(12)], perfil=p)
        clases = [r.get("clase") for r in regs if r.get("tipo") == "decision"]
        self.assertEqual(clases[0], "fp_actividad_legitima")
        self.assertTrue(any(c and c.startswith("vp_") for c in clases), clases)

    def test_las_repeticiones_de_una_tarjeta_pendiente_no_vuelven_a_ejecutar(self):
        estado = tablero.EstadoTablero()
        # Atacante interno (192.168.1.10): host auto, perímetro humano -> la escalada encola una tarjeta.
        p = {**y("perfil.yml"), "ip_gestion": "192.168.1.100", "redes_internas": ["192.168.1.0/24"],
             "continuidad": {**y("perfil.yml")["continuidad"],
                             "actores": {"activo_interno": "automatica_si_confianza"}},
             "topologia": {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gateway"},
                           "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1"}}}
        ej = TestEscaladaConHumanoEnCadaSalto.Nodos({"192.168.1.30"})
        llamadas = []
        def contado(ip, cmd):
            llamadas.append(cmd); return ej(ip, cmd)
        def fuente():
            yield _linea("192.168.1.10")
            self.antes = len(llamadas)
            for i in range(3):
                yield _linea("192.168.1.10", seg=5 + i)
        resumen, regs = self._correr(fuente(), perfil=p, ejecutor=contado, estado_web=estado)
        self.assertEqual(len(llamadas), self.antes)                   # 0 SSH extra contra el host caído
        cola = estado.decisiones_pendientes()
        self.assertEqual(len(cola), 1)
        self.assertEqual(resumen["suprimidas"], 3)
        self.assertEqual(len([r for r in regs if r.get("tipo") == "actividad_suprimida"]), 3)

    def test_sin_ip_de_origen_no_se_suprime(self):
        resumen, _ = self._correr([_linea(srcip=None), _linea(srcip=None, seg=5)])
        self.assertEqual((resumen["incidentes"], resumen["suprimidas"]), (2, 0))

    def test_una_contencion_fallida_no_silencia_al_atacante(self):
        cae = lambda ip, cmd: (255, "Connection refused")
        resumen, _ = self._correr([_linea(), _linea(seg=5)], ejecutor=cae)
        self.assertEqual((resumen["incidentes"], resumen["suprimidas"]), (2, 0))


def _linea_fim(host="objetivo-vuln", seg=0):
    # FIM (syscheck): sin IP de origen; familia integridad_fichero -> AISLAR_NODO, siempre con humano.
    return json.dumps({
        "id": "f1", "rule": {"id": "100400", "level": 12, "description": "fichero critico modificado",
                             "groups": ["ossec", "syscheck"]},
        "predecoder": {"hostname": host}, "data": {}, "location": "syscheck",
        "timestamp": f"2026-08-31T00:00:{seg:02d}Z", "full_log": "File '/etc/passwd' modified"})


class TestRepeticionesSinIpDeUnaTarjetaPendiente(unittest.TestCase):
    """Tercera tanda del 23/11: un FIM/DoS/malware repetido mientras su tarjeta esperaba al analista se
    numeraba, la consola lo anunciaba «En cola» con un id propio y la cola lo sumaba en silencio a la
    tarjeta que ya había: ese id no existía en la traza y la repetición no dejaba rastro."""

    def test_se_suman_a_la_tarjeta_y_quedan_en_la_traza_sin_gastar_id(self):
        from mdr.servicio import identificador
        import datetime
        estado, buf, lineas = tablero.EstadoTablero(), io.StringIO(), []
        p = {**y("perfil.yml"), "ip_gestion": "192.168.1.100",
             "topologia": {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gateway"},
                           "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1"}}}
        num = identificador.Numerador(
            "T", reloj=lambda: datetime.datetime(2026, 8, 31, tzinfo=datetime.timezone.utc))
        resumen = stream.ejecutar(
            [_linea_fim(), _linea_fim(seg=5), _linea_fim(seg=9)], hallazgos={"nodos": {}}, perfil=p,
            perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None,
            ventana_agrupacion=0, salida_traza=buf, escribir=lineas.append, leer=lambda *_: "2",
            estado_web=estado, numerador=num)
        regs = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
        self.assertEqual(len(estado.decisiones_pendientes()), 1)
        self.assertEqual(estado.decisiones_pendientes()[0]["suprimidas"], 2)
        sup = [r for r in regs if r.get("tipo") == "actividad_suprimida"]
        self.assertEqual(len(sup), 2)                                    # cada repetición deja rastro
        self.assertEqual({r["desenlace"] for r in sup}, {"pendiente del analista"})
        self.assertEqual({r["referencia"] for r in sup}, {"T-20260831-0001"})
        self.assertIsNone(sup[0]["clave"]["origen_ip"])
        self.assertEqual(resumen["incidentes"], 1)
        self.assertEqual(num.siguiente(), "T-20260831-0002")             # las repeticiones no gastan id
        self.assertEqual(sum("En cola" in t for t in lineas), 1)         # la consola no anuncia tarjetas fantasma

    def test_sin_tarjeta_pendiente_un_fim_repetido_se_vuelve_a_decidir(self):
        # Fuera de la web (o ya resuelta) no hay tarjeta a la que sumarse: sin IP no se suprime (como antes).
        p = {**y("perfil.yml"), "ip_gestion": "192.168.1.100"}
        buf = io.StringIO()
        resumen = stream.ejecutar(
            [_linea_fim(), _linea_fim(seg=5)], hallazgos={"nodos": {}}, perfil=p, perfil_nombre="prueba",
            catalogo=CAT, ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=0,
            salida_traza=buf, escribir=lambda *a, **k: None, leer=lambda *_: "2")
        self.assertEqual((resumen["incidentes"], resumen["suprimidas"]), (2, 0))


class TestContencionPerdida(unittest.TestCase):
    """Tercera tanda del 23/11: el MDR daba por contenidos ataques cuya regla ya no estaba en el equipo
    (borrada fuera del MDR: `banco.sh restaurar`, un reinicio del equipo) y suprimía sus repeticiones.
    Ahora, al repetirse algo «contenido», vuelve a comprobar la regla (como mucho cada 5 min por
    decisión); si la comprobación corre y no la encuentra, anota la contención como perdida y decide."""

    class Equipo:
        """iptables de mentira: -A añade la regla, -D la quita, el grep de la verificación la busca."""
        def __init__(self):
            self.reglas, self.verificaciones, self.caido = set(), 0, False
        def __call__(self, nodo_ip, cmd):
            if self.caido:
                return (255, "ssh: connect to host 192.168.1.30 port 22: Connection refused")
            if "grep" in cmd:
                self.verificaciones += 1
                return (0, "DROP") if any(r in cmd for r in self.reglas) else (1, "")
            ip = cmd.split(" -s ")[1].split()[0] if " -s " in cmd else None
            if " -A " in cmd and ip:
                self.reglas.add(ip)
            return (0, "")
        def borrar(self):
            self.reglas.clear()

    PERFIL = {"topologia": {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gateway"},
                            "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1"}}}

    def _correr(self, pasos, equipo):
        """`pasos`: lista de (segundos_de_reloj, accion|None, linea). El reloj del lazo es de mentira."""
        t = [0.0]
        def fuente():
            for seg, antes, linea in pasos:
                t[0] = seg
                if antes:
                    antes()
                yield linea
        buf, lineas = io.StringIO(), []
        resumen = stream.ejecutar(
            fuente(), hallazgos=TestMemoriaDeSupresion.HALLAZGOS, perfil={**y("perfil.yml"), **self.PERFIL},
            perfil_nombre="prueba", catalogo=CAT, ejecutor=equipo, justificar_fn=None, ventana_agrupacion=0,
            salida_traza=buf, escribir=lineas.append, leer=lambda *_: "2", reloj_comprobacion=lambda: t[0])
        return resumen, [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()], lineas

    def test_una_regla_que_ya_no_esta_se_anota_perdida_y_el_ataque_se_decide_de_nuevo(self):
        from mdr.accion import contenciones
        from mdr.servicio import traza as tm
        eq = self.Equipo()
        resumen, regs, lineas = self._correr(
            [(0, None, _linea()), (400, eq.borrar, _linea(seg=5))], eq)
        decisiones = [(i, r) for i, r in enumerate(regs) if r.get("tipo") in (None, "decision")]
        self.assertEqual(len(decisiones), 2)                              # se vuelve a decidir
        self.assertEqual(resumen["suprimidas"], 0)
        (i1, d1), (_, d2) = decisiones
        perdida = [r for r in regs if r.get("tipo") == "reversion"]
        self.assertEqual(len(perdida), 1)
        r = perdida[0]
        self.assertTrue(r["perdida"] and r["exito"])
        self.assertEqual((r["id_decision_revertida"], r["indice_revertido"]), (d1["id_decision"], i1))
        self.assertIsNone(r["comando_ejecutado"])                          # no se ejecutó nada para anotarla
        self.assertIn("ya no está", r["motivo"])
        self.assertTrue(regs.index(r) < regs.index(d2))                   # la pérdida va antes de la nueva
        self.assertIn("1.1.1.1", eq.reglas)                               # y el bloqueo vuelve a estar
        self.assertEqual([a["id_decision"] for a in contenciones.activas(regs, CAT)], [d2["id_decision"]])
        linea = next(t for t in lineas if t.startswith("↶"))
        self.assertEqual(linea.count("contención perdida"), 1, linea)
        self.assertTrue(linea.endswith("se decide de nuevo"), linea)
        self.assertTrue(tm.verificar(regs)["valida"])

    def test_si_la_regla_sigue_en_el_equipo_la_repeticion_se_suprime(self):
        eq = self.Equipo()
        resumen, regs, _ = self._correr([(0, None, _linea()), (400, None, _linea(seg=5))], eq)
        self.assertEqual((resumen["incidentes"], resumen["suprimidas"]), (1, 1))
        self.assertFalse([r for r in regs if r.get("tipo") == "reversion"])

    def test_no_se_comprueba_mas_de_una_vez_cada_cinco_minutos(self):
        eq = self.Equipo()
        self._correr([(0, None, _linea())], eq)
        base = eq.verificaciones                                          # las del propio post-check
        eq2 = self.Equipo()
        resumen, _, _ = self._correr(
            [(0, None, _linea()), (400, None, _linea(seg=5)), (450, None, _linea(seg=6)),
             (650, None, _linea(seg=7))], eq2)
        self.assertEqual(eq2.verificaciones - base, 1)                    # 400 comprueba; 450 y 650 no
        self.assertEqual(resumen["suprimidas"], 3)

    def test_justo_despues_de_decidir_no_se_comprueba(self):
        # La ráfaga que sigue llegando tras contener: la regla se acaba de verificar.
        eq = self.Equipo()
        self._correr([(0, None, _linea())], eq)
        base = eq.verificaciones
        eq2 = self.Equipo()
        resumen, _, _ = self._correr([(0, None, _linea()), (30, eq2.borrar, _linea(seg=5))], eq2)
        self.assertEqual(eq2.verificaciones, base)
        self.assertEqual(resumen["suprimidas"], 1)

    def test_si_no_se_puede_comprobar_se_sigue_suprimiendo(self):
        eq = self.Equipo()
        def caer():
            eq.borrar(); eq.caido = True
        resumen, regs, _ = self._correr([(0, None, _linea()), (400, caer, _linea(seg=5))], eq)
        self.assertEqual((resumen["incidentes"], resumen["suprimidas"]), (1, 1))
        self.assertFalse([r for r in regs if r.get("tipo") == "reversion"])

    def test_tras_reiniciar_la_primera_repeticion_se_comprueba(self):
        eq = self.Equipo()
        _, run1, _ = self._correr([(0, None, _linea())], eq)
        mem = stream.MemoriaDecisiones.desde_traza(run1, perfil={**y("perfil.yml"), **self.PERFIL})
        previa = mem.buscar(("1.1.1.1", "objetivo-vuln", "acceso_credenciales"))
        self.assertEqual(previa["indice"], 0)
        self.assertEqual(previa["orden"]["params"]["ip"], "1.1.1.1")
        self.assertIsNone(previa["recordada_en"])                          # sin hora: se comprueba ya


class TestCierreConCtrlC(unittest.TestCase):
    """El daemon en vivo siempre se cierra con Ctrl+C: el resumen tenía que salir con las cifras de la
    sesión (salía a ceros) y lo que esperaba en la ventana de agrupación no podía perderse."""

    def _fuente(self):
        yield _linea("1.1.1.1")
        yield _linea("2.2.2.2", seg=1)
        raise KeyboardInterrupt

    def test_ejecutar_descarga_la_ventana_y_deja_el_resumen(self):
        buf, resumen = io.StringIO(), {}
        with self.assertRaises(KeyboardInterrupt):
            stream.ejecutar(self._fuente(), hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"),
                            perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(),
                            justificar_fn=None, ventana_agrupacion=5, salida_traza=buf,
                            escribir=lambda *a, **k: None, leer=lambda *_: "2",
                            reloj=lambda: 0, resumen=resumen)
        self.assertEqual((resumen["alertas"], resumen["incidentes"]), (2, 2))
        self.assertEqual(len([l for l in buf.getvalue().splitlines() if l.strip()]), 2)

    def test_main_imprime_el_resumen_real(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            salida = io.StringIO()
            with mock.patch.object(stream, "leer_lineas_fichero", lambda ruta, **kw: self._fuente()), \
                 contextlib.redirect_stdout(salida):
                stream.main(["alertas.json", os.path.join(FX, "perfil.yml"), os.path.join(FX, "hallazgos.json"),
                             "--sin-lab", "--ventana-agrupacion", "0", "--salida", os.path.join(d, "t.jsonl")])
        self.assertIn("Alertas vistas: 2 · Incidentes: 2", salida.getvalue())


class TestBarreraDeExcepciones(unittest.TestCase):
    """Una alerta rara o un ejecutor que lanza no pueden tumbar el daemon ni perder una decisión."""

    def _correr(self, lineas, ejecutor, estado_web=None):
        buf = io.StringIO()
        resumen = stream.ejecutar(lineas, hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"),
                                  perfil_nombre="prueba", catalogo=CAT, ejecutor=ejecutor, justificar_fn=None,
                                  ventana_agrupacion=0, salida_traza=buf, escribir=lambda *a, **k: None,
                                  leer=lambda *_: "2", estado_web=estado_web)
        return resumen, [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]

    def test_json_valido_pero_mal_tipado_se_descarta(self):
        raras = ["[1,2]", "null", '"x"', '{"rule": null}',
                 json.dumps({**json.loads(_linea_wazuh()), "data": [1]})]
        resumen, regs = self._correr(raras + [_linea_wazuh()], lazo._EjecutorAuto())
        self.assertEqual(resumen["incidentes"], 1)

    def test_un_ejecutor_que_lanza_deja_un_error_en_la_traza_y_el_daemon_sigue(self):
        def roto(ip, cmd):
            raise OSError("docker: no such file")
        resumen, regs = self._correr([_linea_wazuh("1.1.1.1"), _linea_wazuh("2.2.2.2")], roto)
        errores = [r for r in regs if r.get("tipo") == "error"]
        self.assertEqual(len(errores), 2)
        self.assertIn("docker", errores[0]["error"])
        self.assertEqual(errores[0]["origen_ip"], "1.1.1.1")
        from mdr.servicio import traza as tm
        self.assertTrue(tm.verificar(regs)["valida"])

    def test_un_ejecutor_que_lanza_al_aprobar_en_la_web_deja_la_decision_en_la_traza(self):
        def roto(ip, cmd):
            raise OSError("docker: no such file")
        estado = tablero.EstadoTablero()
        # Activo sin postura del auditor (iot no escaneado) -> confianza 0.5 -> requiere humano; pero
        # con IP valida (IP_DE_NODO: 192.168.1.20), asi la orden supera el guard de nodo_ip y llega al
        # ejecutor (que lanza, para probar la barrera). «fantasma» no servia: sin IP -> guard lo rechaza.
        d = json.loads(_linea_wazuh()); d["predecoder"]["hostname"] = "iot"
        buf = io.StringIO()
        stream.ejecutar([json.dumps(d)], hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"),
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=roto, justificar_fn=None,
                        ventana_agrupacion=0, salida_traza=buf, escribir=lambda *a, **k: None,
                        estado_web=estado)
        p = estado.decisiones_pendientes()[0]
        self.assertTrue(estado.resolver_decision(p["id"], "1", paso=p["paso"]))
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertEqual(r["veredicto_humano"], "aprobar")
        self.assertFalse(r["ejecucion"]["exito"])
        self.assertIn("docker", r["ejecucion"]["error"])


class TestTrazaDelDaemon(unittest.TestCase):
    def test_el_registro_dice_cuando_se_decidio_y_que_agrupa(self):
        import datetime
        buf = io.StringIO()
        stream.ejecutar([_linea("1.1.1.1"), _linea("1.1.1.1", seg=3)], hallazgos=j("hallazgos.json"),
                        perfil=y("perfil.yml"), perfil_nombre="prueba", catalogo=CAT,
                        ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=5,
                        salida_traza=buf, escribir=lambda *a, **k: None, reloj=lambda: 0, suprimir=False)
        r = json.loads(_sin_pendientes(buf)[0])
        self.assertIsNotNone(datetime.datetime.fromisoformat(r["decidido_en"]).tzinfo)
        self.assertEqual(r["incidente"]["conteo"], 2)
        self.assertTrue(r["incidente"]["primera_ts"].startswith("2026-08-31T00:00:00"))


class TestRevertirConElDaemonVivo(unittest.TestCase):
    def test_revertir_desde_la_cli_a_mitad_de_sesion_no_rompe_la_cadena(self):
        from unittest import mock
        from mdr.accion import revertir
        from mdr.servicio import traza as tm
        from backend.tests.iptables_falso import NodoIptables
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "t.jsonl")
            def fuente():
                yield _linea("1.1.1.1")
                with mock.patch("mdr.accion.conector.ejecutor_por_defecto",
                                lambda *a, **k: NodoIptables(drop_input=["1.1.1.1"])), mock.patch("builtins.print"):
                    primera = tm.leer_registros(ruta)[0]["id_decision"]      # BCO-AAAAMMDD-0001 o similar
                    self.assertEqual(revertir._main([ruta, primera]), 0)
                yield _linea("2.2.2.2", seg=5)
            with open(ruta, "a", encoding="utf-8") as f:
                stream.ejecutar(fuente(), hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"),
                                perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(),
                                justificar_fn=None, ventana_agrupacion=0, salida_traza=f, ruta_traza=ruta,
                                escribir=lambda *a, **k: None)
            regs = tm.leer_registros(ruta)
        self.assertEqual([r.get("tipo") for r in regs], ["decision", "reversion", "decision"])
        self.assertTrue(tm.verificar(regs)["valida"])


class TestRevisionFinal(unittest.TestCase):
    """Fallos del camino en vivo encontrados en la revisión final de la tanda 1."""

    def _perfil(self, host_humano=True, topologia=None):
        # redes_internas + actores: un atacante de 192.168.1.0/24 es interno (host auto, perímetro
        # humano); tras «externo -> perímetro automático» ese es el caso que aún escala al humano.
        p = dict(y("perfil.yml"))
        p["ip_gestion"] = "192.168.1.100"
        p["redes_internas"] = ["192.168.1.0/24"]
        p["continuidad"] = {**p["continuidad"], "actores": {"activo_interno": "automatica_si_confianza"}}
        p["topologia"] = topologia or {
            "objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gateway"},
            "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1", "gateway": "edge"},
            "edge": {"rol": "firewall_perimetral", "ip": "192.168.1.2"}}
        if host_humano:
            p["continuidad"] = {**p["continuidad"], "impacto_localizado": "humano_siempre"}
        return p

    def test_una_repeticion_mientras_se_ejecuta_la_aprobacion_no_duplica_la_tarjeta(self):
        import threading
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        dentro, seguir = threading.Event(), threading.Event()
        base = lazo._EjecutorAuto()
        def lento(ip, cmd):
            if threading.current_thread() is not threading.main_thread() and not seguir.is_set():
                dentro.set(); seguir.wait(5)
            return base(ip, cmd)
        hilo = []
        def fuente():
            yield _linea()
            p = estado.decisiones_pendientes()[0]
            t = threading.Thread(target=estado.resolver_decision, args=(p["id"], "1"), kwargs={"paso": p["paso"]})
            t.start(); hilo.append(t)
            self.assertTrue(dentro.wait(5))            # el analista aprobó y el SSH está en curso
            yield _linea(seg=5)                        # llega una repetición del mismo ataque
            seguir.set(); t.join(5)
        resumen = stream.ejecutar(fuente(), hallazgos=j("hallazgos.json"), perfil=self._perfil(topologia={}),
                                  perfil_nombre="prueba", catalogo=CAT, ejecutor=lento, justificar_fn=None,
                                  ventana_agrupacion=0, salida_traza=buf, escribir=lambda *a, **k: None,
                                  estado_web=estado)
        regs = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
        self.assertEqual(estado.decisiones_pendientes(), [])          # sin tarjeta duplicada
        self.assertEqual(resumen["incidentes"], 1)
        self.assertEqual(sorted(r.get("tipo") for r in regs), ["actividad_suprimida", "decision", "pendiente"])

    def test_la_traza_conserva_los_saltos_de_una_escalada_diferida_varias_veces(self):
        # gateway aplica la regla pero no la verifica; edge contiene. La regla puesta en gateway tiene
        # que quedar en la traza (y su reversión), y el tiempo de espera cuenta desde la primera tarjeta.
        aplicado = set()
        def nodos(ip, cmd):
            if ip == "192.168.1.30": return (255, "Connection refused")
            if "grep" in cmd: return (0, "DROP") if (ip in aplicado and ip != "192.168.1.1") else (1, "")
            aplicado.add(ip); return (0, "")
        estado, buf = tablero.EstadoTablero(), io.StringIO()
        stream.ejecutar([_linea("192.168.1.10")], hallazgos=j("hallazgos.json"), perfil=self._perfil(host_humano=False),
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=nodos, justificar_fn=None,
                        ventana_agrupacion=0, salida_traza=buf, escribir=lambda *a, **k: None, estado_web=estado)
        primera = estado.decisiones_pendientes()[0]
        estado.resolver_decision(primera["id"], "s", paso=primera["paso"])
        segunda = estado.decisiones_pendientes()[0]
        estado.resolver_decision(segunda["id"], "s", paso=segunda["paso"])
        r = json.loads(_sin_pendientes(buf)[0])
        esc = r["escalada"]
        self.assertEqual(esc["dispositivo_ejecutor"], "edge")
        self.assertIn("gateway", [p["dispositivo"] for p in esc["pasos"]])
        self.assertIn("iptables -D FORWARD -s 192.168.1.10 -j DROP", esc["reversiones"])
        self.assertEqual(len(esc["reversiones"]), 2)
        self.assertEqual(r["veredictos_escalada"], ["aprobar", "aprobar"])
        self.assertEqual(r["recibido_en"], primera["recibido_en"])

    def test_ctrl_c_a_mitad_de_un_lote_no_lo_vuelve_a_procesar(self):
        preguntas = []
        def leer(*_):
            preguntas.append(1); raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            stream.ejecutar([_linea("1.1.1.1"), _linea("2.2.2.2", seg=1)], hallazgos=j("hallazgos.json"),
                            perfil=self._perfil(topologia={}), perfil_nombre="prueba", catalogo=CAT,
                            ejecutor=lazo._EjecutorAuto(), justificar_fn=None, ventana_agrupacion=5,
                            salida_traza=io.StringIO(), escribir=lambda *a, **k: None, leer=leer, reloj=lambda: 0)
        self.assertEqual(len(preguntas), 1)

    def test_si_la_aprobacion_falla_la_amenaza_no_queda_como_cerrada(self):
        estado = tablero.EstadoTablero()
        def roto(ip, cmd):
            raise OSError("docker: no such file")
        def fuente():
            yield _linea()
            p = estado.decisiones_pendientes()[0]
            estado.resolver_decision(p["id"], "1", paso=p["paso"])
            yield _linea(seg=5)
        resumen = stream.ejecutar(fuente(), hallazgos=j("hallazgos.json"), perfil=self._perfil(topologia={}),
                                  perfil_nombre="prueba", catalogo=CAT, ejecutor=roto, justificar_fn=None,
                                  ventana_agrupacion=0, salida_traza=io.StringIO(), escribir=lambda *a, **k: None,
                                  estado_web=estado)
        self.assertEqual(resumen["suprimidas"], 0)
        self.assertEqual(len(estado.decisiones_pendientes()), 1)       # vuelve a pedir al analista

class TestAvisosRed(unittest.TestCase):
    def test_lineas_avisos_red(self):
        self.assertEqual(stream.lineas_avisos_red({"activos": {"a": {}}}), [])
        ls = stream.lineas_avisos_red({"activos": {"a": {}}, "red": "si"})
        self.assertEqual(len(ls), 1)
        self.assertTrue(ls[0].startswith("[aviso] perfil, sección red: "))


class TestAgenteEnModoWeb(unittest.TestCase):
    """Modo --agente web: cada incidente se resuelve en su hilo (el agente aprueba paso a paso), de
    modo que el daemon no se congela y varias tarjetas coexisten, cada una con su propio contexto."""

    def _mitigar(self, llamadas):
        def fn(decision, alerta, leer, escribir=print, ejecutor=None):
            escribir(f"🤖 agente contra {alerta.get('origen_ip')}")   # línea propia del incidente
            llamadas.append(alerta.get("origen_ip"))
            resp = leer("¿aprobar la ejecución? [s/N] ")              # bloquea hasta que el analista responde
            return {"pasos": [], "reversiones": [], "dispositivo_ejecutor": "objetivo-vuln",
                    "escalado": False, "degradado": False,
                    "resultado": "mitigado" if resp.lower().startswith("s") else "fallido"}
        return fn

    def _correr(self, estado, buf, mitigar_fn, lineas):
        stream.ejecutar(lineas, hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"),
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(),
                        justificar_fn=None, ventana_agrupacion=0, salida_traza=buf,
                        escribir=lambda *a, **k: None, leer=lambda *_: "s", mitigar_fn=mitigar_fn,
                        lector_incidente=lambda b: tablero.LectorWeb(estado, lineas=b))

    def _esperar(self, cond, msg):
        for _ in range(400):
            if cond():
                return
            time.sleep(0.005)
        self.fail(msg)

    def test_no_bloquea_y_cada_tarjeta_trae_su_contexto(self):
        estado, buf, llamadas = tablero.EstadoTablero(), io.StringIO(), []
        self._correr(estado, buf, self._mitigar(llamadas),
                     [_linea_wazuh(srcip="192.168.1.10"), None, _linea_wazuh(srcip="192.168.1.11"), None])
        # ejecutar ya volvió (no se congeló) con los dos agentes esperando aprobación en su hilo
        self._esperar(lambda: len(estado.pendientes()) >= 2, "no llegaron las dos tarjetas")
        contextos = [" ".join(p["lineas"]) for p in estado.pendientes()]
        self.assertTrue(any("192.168.1.10" in c for c in contextos))
        self.assertTrue(any("192.168.1.11" in c for c in contextos))
        for c in contextos:                                  # cada tarjeta trae SOLO su incidente
            self.assertFalse("192.168.1.10" in c and "192.168.1.11" in c)
        for p in estado.pendientes():
            estado.resolver(p["id"], "s")
        self._esperar(lambda: len([l for l in buf.getvalue().splitlines() if l.strip()]) >= 2,
                      "no se trazaron las dos mitigaciones")
        trazas = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
        self.assertTrue(all(t["mitigacion_agente"]["resultado"] == "mitigado" for t in trazas))
        self.assertEqual(sorted(llamadas), ["192.168.1.10", "192.168.1.11"])

    def test_repeticion_en_vuelo_no_lanza_un_segundo_agente(self):
        estado, buf, llamadas = tablero.EstadoTablero(), io.StringIO(), []
        # el mismo (ip, activo, familia) dos veces: la segunda llega mientras el agente sigue pendiente
        self._correr(estado, buf, self._mitigar(llamadas),
                     [_linea_wazuh(srcip="192.168.1.10"), None, _linea_wazuh(srcip="192.168.1.10"), None])
        self._esperar(lambda: len(estado.pendientes()) >= 1, "no llegó la tarjeta del agente")
        time.sleep(0.05)                                     # margen por si apareciera una segunda
        self.assertEqual(len(estado.pendientes()), 1)        # un solo agente; la repetición se suprimió
        self.assertEqual(llamadas, ["192.168.1.10"])
        estado.resolver(estado.pendientes()[0]["id"], "s")



class TestRobustezV11(unittest.TestCase):
    def test_lanzar_acotado_aplica_backpressure(self):
        # V1.1 #2: el pool acota los hilos del agente. Con tope 1, un 2º lanzamiento se BLOQUEA en
        # el acquire (backpressure) hasta que el primero libera.
        import threading
        pool = threading.BoundedSemaphore(1)
        corriendo, soltar, segundo = threading.Event(), threading.Event(), threading.Event()
        stream._lanzar_acotado(pool, lambda: (corriendo.set(), soltar.wait(2)))
        self.assertTrue(corriendo.wait(1))
        threading.Thread(target=lambda: (stream._lanzar_acotado(pool, lambda: None), segundo.set()),
                         daemon=True).start()
        self.assertFalse(segundo.wait(0.3))     # pool lleno: el 2º no pasa del acquire todavía
        soltar.set()                            # el 1º termina y libera
        self.assertTrue(segundo.wait(2))        # ahora el 2º sí arranca

    def test_lanzar_acotado_mantiene_el_latido_en_backpressure(self):
        # Revisión V1.1: mientras el pool está lleno, el acquire NO debe congelar el latido (si no, el
        # healthcheck daría el lazo por colgado y un watchdog reiniciaría el daemon en pleno aluvión).
        import threading
        pool = threading.BoundedSemaphore(1)
        soltar = threading.Event()
        ticks = {"n": 0}
        class LatidoFalso:
            def tick(self): ticks["n"] += 1
            def alerta(self): pass
        stream._lanzar_acotado(pool, lambda: soltar.wait(3))          # ocupa el único permiso
        hecho = threading.Event()
        threading.Thread(target=lambda: (stream._lanzar_acotado(
            pool, lambda: None, latido=LatidoFalso(), espera_tick=0.03), hecho.set()), daemon=True).start()
        time.sleep(0.2)                                              # varios intentos con timeout corto
        self.assertGreater(ticks["n"], 0)                           # ha tickeado durante el backpressure
        soltar.set()
        self.assertTrue(hecho.wait(3))

    def test_leer_fichero_una_vez_termina_en_eof(self):
        # V1.1 #6: con --una-vez un fichero finito se lee hasta EOF y PARA (no se queda como tail -f).
        d = tempfile.mkdtemp(); ruta = os.path.join(d, "a.jsonl")
        with open(ruta, "w", encoding="utf-8") as f:
            f.write('{"x":1}\n{"x":2}\n')
        lineas = list(stream.leer_lineas_fichero(ruta, una_vez=True, dormir=lambda s: None))
        self.assertEqual([l.strip() for l in lineas], ['{"x":1}', '{"x":2}'])

    def test_leer_fichero_una_vez_sin_fichero_no_cuelga(self):
        self.assertEqual(list(stream.leer_lineas_fichero("/no/existe/x.jsonl", una_vez=True,
                                                          dormir=lambda s: None)), [])


class TestParsearFrontera(unittest.TestCase):
    def test_json_anidado_profundo_se_descarta_sin_tumbar_el_daemon(self):
        # Una línea hostil bajo el tope de 1 MiB ('['*60000) hace que json.loads lance
        # RecursionError, no JSONDecodeError: debe descartarse como cualquier línea corrupta.
        self.assertIsNone(stream._parsear("[" * 60000 + "]" * 60000))


class TestValidarEscucha(unittest.TestCase):
    """M2 de la auditoría 20/10: escuchar fuera de loopback sin lista blanca era la postura por
    defecto (solo un aviso por consola). Ahora es un error de arranque: fail-closed."""

    def test_loopback_sin_lista_se_permite(self):
        self.assertEqual(stream.validar_escucha("127.0.0.1:5514", None), ("127.0.0.1", 5514))

    def test_puerto_solo_liga_a_todas_y_exige_lista(self):
        with self.assertRaises(SystemExit):
            stream.validar_escucha(":5514", None)          # host vacío = 0.0.0.0

    def test_no_loopback_sin_lista_aborta(self):
        with self.assertRaises(SystemExit):
            stream.validar_escucha("0.0.0.0:5514", None)

    def test_no_loopback_con_lista_se_permite(self):
        self.assertEqual(stream.validar_escucha("10.0.0.5:5514", ["10.0.0.9"]), ("10.0.0.5", 5514))

    def test_formato_y_lista_vacia_abortan(self):
        with self.assertRaises(SystemExit):
            stream.validar_escucha("sin-puerto", None)
        with self.assertRaises(SystemExit):
            stream.validar_escucha("127.0.0.1:5514", [])   # lista dada pero vacía: fail-closed

    def test_ipv6_se_rechaza_limpiamente(self):
        # El receptor es IPv4 (AF_INET): '::1' pasaba por loopback y luego moría con un gaierror
        # crudo al ligar. Mejor un error de arranque claro.
        with self.assertRaises(SystemExit):
            stream.validar_escucha("::1:5514", ["10.0.0.9"])

    def test_registro_descarte_tiene_forma_de_error(self):
        # El desalojo por tope de la cola (M3) se traza con tipo "error": forma que el visor ya
        # tolera (está en NO_DECISIONES) y texto honesto de lo que se perdió.
        entrada = {"id": "7", "suprimidas": 2,
                   "decision": {"id_decision": "d9", "accion_final": "BLOQUEAR_IP"},
                   "alerta": {"timestamp": "t", "activo": "srv", "origen_ip": "1.2.3.4", "familia": "f"}}
        reg = stream._registro_descarte(entrada)
        self.assertEqual(reg["tipo"], "error")
        self.assertEqual(reg["id_decision"], "d9~tope")
        self.assertEqual(reg["alertas"], 3)                # la tarjeta + sus 2 suprimidas
        self.assertIn("tope", reg["error"])

    def test_tls_ca_sin_tls_cert_aborta(self):
        # Un --tls-ca colgante NO puede ignorarse en silencio: el operador creería tener mTLS
        # y el receptor correría en claro.
        with self.assertRaises(SystemExit):
            stream.validar_escucha("127.0.0.1:5514", None, tls_cert=None, tls_ca="ca.pem")
        self.assertEqual(stream.validar_escucha("127.0.0.1:5514", None,
                                                tls_cert="c.pem", tls_ca="ca.pem"),
                         ("127.0.0.1", 5514))




class TestTerminalSinEscapes(unittest.TestCase):
    def test_el_resumen_del_incidente_no_deja_pasar_escapes(self):
        # B3: origen_ip/activo/servicio vienen del log del atacante; una secuencia ANSI podía
        # alterar u ocultar lo que ve el analista en la terminal.
        inc = {"clave": {"origen_ip": "1.2.3.4\x1b[2J", "activo": "srv\x1b]0;x\x07", "servicio": "ssh"},
               "conteo": 1, "reglas": {"5760": 1}}
        r = stream._resumen_incidente(inc)
        self.assertNotIn("\x1b", r)
        self.assertNotIn("\x07", r)


class TestBannerClaveHmac(unittest.TestCase):
    def test_avisa_si_falta_la_clave_de_la_traza(self):
        # B4: sin TRIAJE_TRAZA_CLAVE la cadena corre sin firma; el banner avisaba del ancla
        # pero no de la clave — una producción mal configurada arrancaba degradada en silencio.
        from unittest import mock
        cfg = stream.parsear_args([])
        with mock.patch.dict(os.environ):
            os.environ.pop("TRIAJE_TRAZA_CLAVE", None)
            self.assertIn("TRIAJE_TRAZA_CLAVE", stream.banner(cfg))
            os.environ["TRIAJE_TRAZA_CLAVE"] = "secreto"
            self.assertNotIn("TRIAJE_TRAZA_CLAVE", stream.banner(cfg))


class TestActividadCompartida(unittest.TestCase):
    def test_ejecutar_usa_la_actividad_que_le_pasan(self):
        # B7: el servidor web necesita el MISMO envoltorio ActividadMDR que el lazo; sin
        # compartirlo, los SSH de /api/revertir-todo se triaban como alertas fantasma.
        act = stream.ActividadMDR()
        stream.ejecutar([_linea_wazuh(), None], hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"),
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(),
                        justificar_fn=None, ventana_agrupacion=0, salida_traza=io.StringIO(),
                        escribir=lambda *a, **k: None, leer=lambda *_: "1", actividad=act)
        self.assertTrue(act._ultima)   # la ejecución quedó registrada en la instancia compartida


class TestLineasDeTerminalSaneadas(unittest.TestCase):
    def test_la_linea_de_error_y_la_de_actividad_propia_sin_escapes(self):
        # Revisión de B3: estas dos líneas también interpolan campos del log del atacante.
        reg_e = {"id_decision": "e1", "origen_ip": "1.1.1.1\x1b[2J", "activo": "a\x07",
                 "error": "TypeError: \x1b]0;x\x07"}
        reg_p = {"id_decision": "p1", "activo": "srv\x1b[2J", "alertas": 2}
        for linea in (stream._linea_error(reg_e), stream._linea_propia(reg_p)):
            self.assertNotIn("\x1b", linea)
            self.assertNotIn("\x07", linea)


if __name__ == "__main__":
    unittest.main()


class TestNarracionCajaNegra(unittest.TestCase):
    """La Consola narra la caja negra: el porqué de la política y la ejecución de la respuesta,
    como formateadores PUROS sobre el registro estructurado (la traza sigue siendo la verdad)."""

    REG = {"id_decision": "s12", "resultado_filtro": "permite", "requiere_humano": False,
           "accion_propuesta": "BLOQUEAR_IP", "accion_final": "BLOQUEAR_IP",
           "impacto_determinado": {"motivo": "bloquea a 198.51.100.9 (origen no inventariado)"},
           "contexto": {"rafaga_60s": 6, "umbral_rafaga": 9, "origen_legitimo": False,
                        "criticidad": "media", "servicio": "ssh", "postura": {"expuesto": True}},
           "orden": {"accion_id": "BLOQUEAR_IP", "nodo_objetivo": "objetivo-vuln", "nodo_ip": "192.168.1.30"},
           "ejecucion": {"exito": True, "idempotente": False,
                         "comando_ejecutado": "iptables -A INPUT -s 198.51.100.9 -j DROP"},
           "verificacion": {"verificado": True}}

    def test_porque_narra_senales_y_politica(self):
        d = dict(self.REG, resultado_filtro="retenida", requiere_humano=True)
        lineas = stream._lineas_porque(d)
        self.assertTrue(any(l.startswith("· s12 señales:") and "ráfaga 6/60 s (umbral 9)" in l
                            and "ssh expuesto" in l for l in lineas), lineas)
        self.assertTrue(any(l.startswith("· s12 política:") and "origen no inventariado" in l
                            for l in lineas), lineas)

    def test_la_politica_calla_cuando_permite_en_automatico(self):
        lineas = stream._lineas_porque(self.REG)
        self.assertFalse([l for l in lineas if "política:" in l], lineas)   # el resumen ya lo dice

    def test_ejecucion_narra_comando_y_verificacion(self):
        lineas = stream._lineas_ejecucion(self.REG)
        self.assertTrue(any(l.startswith("▶ s12 BLOQUEAR_IP en objetivo-vuln (192.168.1.30): "
                                         "iptables -A INPUT") for l in lineas), lineas)
        self.assertTrue(any(l.startswith("✔ s12 verificada") for l in lineas), lineas)

    def test_no_verificada_se_dice_sin_adornos(self):
        d = dict(self.REG, verificacion={"verificado": False})
        self.assertTrue(any(l.startswith("✗ s12 NO verificada") for l in stream._lineas_ejecucion(d)))

    def test_idempotente_y_escalada_tienen_su_linea(self):
        d = dict(self.REG, ejecucion=dict(self.REG["ejecucion"], idempotente=True),
                 escalada={"resultado": "mitigado", "dispositivo_ejecutor": "fw-core",
                           "orden_efectiva": {"accion_id": "BLOQUEAR_IP_FIREWALL"}})
        lineas = stream._lineas_ejecucion(d)
        self.assertTrue(any("ya estaba aplicada" in l for l in lineas), lineas)
        self.assertTrue(any(l.startswith("⇪ s12") and "fw-core" in l and "BLOQUEAR_IP_FIREWALL" in l
                            for l in lineas), lineas)

    def test_sin_ejecucion_no_hay_lineas(self):
        d = {"id_decision": "s1", "clase": "fp_actividad_legitima"}
        self.assertEqual(stream._lineas_ejecucion(d), [])


class TestNarracionVeredictos(unittest.TestCase):
    """El diario del operador en la Consola: el veredicto humano narrado (quién y qué decidió),
    como formateador PURO sobre el registro. En el camino automático no hay línea."""

    REG = {"id_decision": "s12", "clase": "vp_intento_acceso", "accion_final": "BLOQUEAR_IP"}

    def test_aprobar_nombra_al_operador_y_la_accion(self):
        d = dict(self.REG, veredicto_humano="aprobar", veredicto_por="ana")
        self.assertEqual(stream._linea_veredicto(d),
                         "✓ s12 aprobada por ana → ejecutando BLOQUEAR_IP")

    def test_aprobar_sin_operador_ni_accion(self):
        # Consola abierta (sin token→nombre) y acción vetada: la línea no inventa nada.
        d = dict(self.REG, veredicto_humano="aprobar", accion_final=None)
        self.assertEqual(stream._linea_veredicto(d), "✓ s12 aprobada")

    def test_rechazar_dice_que_se_retiene(self):
        d = dict(self.REG, veredicto_humano="rechazar", veredicto_por="ana")
        self.assertEqual(stream._linea_veredicto(d),
                         "✋ s12 rechazada por ana — retenida sin ejecutar")

    def test_reclasificar_muestra_el_cambio_de_clase(self):
        d = dict(self.REG, veredicto_humano="reclasificar", veredicto_por="luis",
                 clase_reclasificada="fp_actividad_legitima")
        self.assertEqual(stream._linea_veredicto(d),
                         "↻ s12 reclasificada por luis: vp_intento_acceso → fp_actividad_legitima"
                         " — retenida sin ejecutar")

    def test_el_veredicto_de_escalada_manda_sobre_el_de_la_tarjeta(self):
        # La tarjeta se aprobó antes (quedó diferida al escalar); el último gesto humano es el del salto.
        d = dict(self.REG, veredicto_humano="aprobar", veredicto_escalada="rechazar",
                 veredicto_por="ana")
        self.assertEqual(stream._linea_veredicto(d),
                         "✋ s12 escalada rechazada por ana — el salto no se ejecuta")
        d2 = dict(d, veredicto_escalada="aprobar")
        self.assertEqual(stream._linea_veredicto(d2), "✓ s12 escalada aprobada por ana")

    def test_automatico_no_narra_veredicto(self):
        self.assertIsNone(stream._linea_veredicto(self.REG))

    def test_el_operador_viaja_saneado(self):
        # B3 también aquí: el nombre puede venir del cuerpo (consola abierta) con controles.
        d = dict(self.REG, veredicto_humano="aprobar", veredicto_por="an\x1b[2Ja")
        self.assertNotIn("\x1b", stream._linea_veredicto(d))

    def test_el_resolutor_web_narra_el_veredicto(self):
        # Integración: al resolver desde la web, la línea del veredicto sale ANTES del resumen.
        salidas, trazas = [], []
        estado = tablero.EstadoTablero()
        resolver = stream._construir_resolutor(estado, {}, {"acciones": {}}, lazo._EjecutorAuto(),
                                               trazas.append, salidas.append)
        estado.fijar_resolutor(resolver)
        estado.encolar_decision({"id": "p1", "paso": "menu", "severidad": 1, "clave": ("i", "f"),
                                 "decision": dict(self.REG, requiere_humano=True, accion_final=None,
                                                  resultado_filtro="retenida", prioridad=3,
                                                  confianza="media", accion_propuesta="BLOQUEAR_IP"),
                                 "alerta": {"timestamp": ""}, "recibido_en": 0.0})
        p = estado.decisiones_pendientes()[0]
        self.assertTrue(estado.resolver_decision(p["id"], "2", paso=p["paso"], operador="ana"))
        self.assertTrue(any(l.startswith("✋ s12 rechazada por ana") for l in salidas), salidas)


class TestLineasInicio(unittest.TestCase):
    def test_el_arranque_deja_su_contexto_en_el_feed(self):
        # D: el banner solo vive en la terminal; la Consola del visor arranca ciega sin estas líneas.
        from unittest import mock
        cfg = stream.parsear_args(["--sin-lab"])
        with mock.patch.dict(os.environ):
            os.environ.pop("TRIAJE_TRAZA_CLAVE", None)
            lineas = stream._lineas_inicio(cfg)
        self.assertEqual(len(lineas), 2)
        self.assertTrue(all(l.startswith("[inicio]") for l in lineas), lineas)
        self.assertIn(os.path.basename(cfg["perfil"]), lineas[0])
        self.assertIn("simulado (--sin-lab)", lineas[0])
        self.assertIn("SIN firma HMAC", lineas[1])


class TestFuenteDeSalud(unittest.TestCase):
    """De dónde lee Estado de servicios la salud de los servicios del cliente."""

    def test_con_TRIAJE_SALUD_lee_ese_fichero_local(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"TRIAJE_SALUD": "/var/lib/mdr/salud.jsonl"}):
            self.assertEqual(stream.fuente_salud(), {"ruta": "/var/lib/mdr/salud.jsonl"})

    def test_TRIAJE_SALUD_CONTENEDOR_lee_dentro_del_contenedor(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"TRIAJE_SALUD_CONTENEDOR": "monitor:/var/log/salud.jsonl"}):
            os.environ.pop("TRIAJE_SALUD", None)
            self.assertEqual(stream.fuente_salud(),
                             {"contenedor": "monitor", "fichero_en_contenedor": "/var/log/salud.jsonl"})

    def test_sin_fuente_no_intenta_nada_y_la_vista_dice_sin_datos(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("TRIAJE_SALUD", None)
            os.environ.pop("TRIAJE_SALUD_CONTENEDOR", None)
            self.assertEqual(stream.fuente_salud(), {})
            llamadas = []
            muestra = tablero.leer_salud(ejecutar=lambda *a, **k: llamadas.append(a), **stream.fuente_salud())
            self.assertIsNone(muestra)
            self.assertEqual(llamadas, [])          # ni docker ni nada: no hay fuente
            self.assertEqual(tablero.estado_salud(muestra), {"sin_datos": True})


class TestLineaGeoip(unittest.TestCase):
    def tearDown(self):
        from mdr.motor import geoip
        geoip.reiniciar()

    def _lineas(self, entorno):
        from unittest import mock
        from mdr.motor import geoip
        with mock.patch.dict(os.environ, entorno, clear=False):
            for v in ("TRIAJE_GEOIP", "TRIAJE_ASN"):
                if v not in entorno:
                    os.environ.pop(v, None)
            geoip.reiniciar()
            return stream.lineas_geoip()

    def test_sin_bases_avisa_de_las_dos(self):
        pais, asn = self._lineas({})
        self.assertIn("sin base (TRIAJE_GEOIP)", pais)
        self.assertIn("sin base (TRIAJE_ASN)", asn)

    def test_con_base_dice_cuantos_rangos(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as f:
            f.write("8.8.8.0,8.8.8.255,US\n1.0.0.0,1.0.0.255,AU\n")
        self.addCleanup(os.unlink, f.name)
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as g:
            g.write('8.8.8.0,8.8.8.255,15169,"Google LLC"\n')
        self.addCleanup(os.unlink, g.name)
        pais, asn = self._lineas({"TRIAJE_GEOIP": f.name, "TRIAJE_ASN": g.name})
        self.assertIn("· 2 rangos", pais)
        self.assertIn("[inicio] ASN:", asn)
        self.assertIn("· 1 rangos", asn)

    def test_base_ilegible_avisa_con_el_motivo(self):
        pais, _ = self._lineas({"TRIAJE_GEOIP": "/no/existe.csv"})
        self.assertIn("no se pudo cargar la base", pais)


class TestRutaConectividad(unittest.TestCase):
    def test_dentro_del_directorio_de_la_traza_vale(self):
        self.assertEqual(stream.validar_ruta_conectividad("/var/lib/mdr/conectividad-operativa.yml",
                                                          "/var/lib/mdr/trazas-cliente.jsonl"),
                         "/var/lib/mdr/conectividad-operativa.yml")

    def test_fuera_no_arranca(self):
        for ruta in ("/tmp/otro.yml", "/var/lib/mdr/../../etc/x.yml", "/var/lib/mdr-otro/c.yml"):
            with self.assertRaises(SystemExit):
                stream.validar_ruta_conectividad(ruta, "/var/lib/mdr/trazas-cliente.jsonl")


class TestSecuenciaTrasReinicio(unittest.TestCase):
    """Los id_decision (`s<N>`) no se repiten al retomar una traza existente (producción escribe
    siempre en el mismo fichero; antes cada arranque volvía a `s1`)."""

    def test_ultima_secuencia(self):
        from mdr.servicio import traza as traza_mod
        regs = [{"id_decision": "s3"}, {"id_decision": "s7~sup"}, {"id_decision": "d12"},
                {"tipo": "actualizacion_caso"}, {"id_decision": None}, {"id_decision": "s5"}]
        self.assertEqual(traza_mod.ultima_secuencia(regs), 7)
        self.assertEqual(traza_mod.ultima_secuencia([]), 0)

    def test_ejecutar_sigue_la_secuencia(self):
        # El id es PREFIJO-AAAAMMDD-NNNN (diseno-identificadores-estructurados.md): retomando una traza del
        # mismo día, sigue desde el mayor número de ese día.
        import datetime
        from mdr.servicio import identificador
        hoy = datetime.datetime(2026, 11, 23, 15, 0, tzinfo=datetime.timezone.utc)
        num = identificador.desde_traza([{"id_decision": "BCO-20261123-0041"}], "BCO", reloj=lambda: hoy)
        buf = io.StringIO()
        stream.ejecutar([_linea_wazuh(), None], hallazgos=j("hallazgos.json"), perfil=y("perfil.yml"),
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(),
                        justificar_fn=None, ventana_agrupacion=0, salida_traza=buf, numerador=num,
                        escribir=lambda *a, **k: None, leer=lambda *_: "2")
        ids = [json.loads(l)["id_decision"] for l in buf.getvalue().splitlines() if l.strip()]
        self.assertEqual(ids, ["BCO-20261123-0042"])

    def test_sin_numerador_usa_el_prefijo_del_perfil(self):
        import re
        p = {**y("perfil.yml"), "prefijo_id": "bco"}
        buf = io.StringIO()
        stream.ejecutar([_linea_wazuh(), None], hallazgos=j("hallazgos.json"), perfil=p,
                        perfil_nombre="prueba", catalogo=CAT, ejecutor=lazo._EjecutorAuto(),
                        justificar_fn=None, ventana_agrupacion=0, salida_traza=buf,
                        escribir=lambda *a, **k: None, leer=lambda *_: "2")
        [r] = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
        self.assertRegex(r["id_decision"], r"^BCO-\d{8}-0001$")


class TestConectividadEsActividadPropia(unittest.TestCase):
    """24/11: cada «Probar» de Conectividad entraba por SSH en el equipo y Wazuh registraba ese login (regla
    5715 desde la IP de gestión); como no pasaba por ActividadMDR, el MDR lo triaba como ajeno y dejaba una
    decisión «no soportada» por equipo probado."""

    def test_los_ssh_de_conectividad_cuentan_como_actividad_del_mdr(self):
        llamadas = []

        class Srv:
            pass
        srv = Srv()
        srv.conectividad_ejecutor = lambda modo, **kw: (lambda ip, cmd: llamadas.append((modo, kw, ip, cmd)) or (0, ""))
        actividad = stream.ActividadMDR()
        stream.marcar_conectividad(srv, actividad)
        self.assertFalse(actividad.reciente("10.20.0.10"))
        rc, _ = srv.conectividad_ejecutor("clave", usuario="triaje", puerto=22, sudo=False)("10.20.0.10", "true")
        self.assertEqual(rc, 0)
        self.assertEqual(llamadas, [("clave", {"usuario": "triaje", "puerto": 22, "sudo": False}, "10.20.0.10", "true")])
        self.assertTrue(actividad.reciente("10.20.0.10"))

    def test_sin_servidor_no_hace_nada(self):
        stream.marcar_conectividad(None, stream.ActividadMDR())


class TestRutasDeInstalacion(unittest.TestCase):
    """24/11: «Siguientes pasos» del asistente decía /etc/mdr/… también en el laboratorio; ahora enseña de dónde
    lee ESTE MDR su perfil, su postura y su política."""

    def test_las_del_daemon(self):
        r = stream.rutas_instalacion({"perfil": "run/banco-nuevo/perfil.yml", "hallazgos": "run/banco-nuevo/postura.json"}, {})
        self.assertEqual(r, {"perfil": "run/banco-nuevo/perfil.yml", "postura": "run/banco-nuevo/postura.json",
                             "politica": "run/banco-nuevo/politica.yml"})

    def test_la_politica_de_triaje_politica_si_esta_fijada(self):
        r = stream.rutas_instalacion({"perfil": "/etc/mdr/perfil.yml", "hallazgos": "/var/lib/mdr/postura.json"},
                                     {"TRIAJE_POLITICA": "/etc/mdr/politica.yml"})
        self.assertEqual(r["politica"], "/etc/mdr/politica.yml")


class TestEsperaHumanaNoBloqueaPoolAgente(unittest.TestCase):
    """Regresión: en --web --agente, las tarjetas esperando al analista (LectorWeb) deben ceder su
    permiso del pool de hilos para que la ingesta nunca se congele aunque se llenen las aprobaciones."""

    def test_pendientes_en_lector_web_no_detienen_incidentes_nuevos(self):
        estado = tablero.EstadoTablero()
        buf = io.StringIO()
        perfil_auto = {
            "activos": {"objetivo-vuln": {"ip": "192.168.1.30", "criticidad": "alta", "servicios_prestados": [22]}},
            "redes_internas": ["192.168.1.0/24"],
            "ip_gestion": "192.168.1.254",
            "continuidad": {
                "impacto_ninguno": "automatica",
                "impacto_localizado": "automatica_si_confianza",
                "impacto_alcanza_servicio": "humano_siempre",
                "umbral_confianza": 0.9,
                "actores": {"activo_interno": "humano_siempre"},
            },
        }
        # 2 ataques internos (piden humano) seguidos de 1 externo (automático) con pool de tamaño 1:
        # sin ceder el permiso durante ev.wait(), el 2.º ya congelaría el lazo.
        lineas = [_linea("192.168.1.10"), _linea("192.168.1.11", seg=1), _linea("203.0.113.77", seg=2)]
        resumen = stream._resumen_nuevo()
        mitigar = lambda dec, al, leer, escribir=print, ejecutor=None: {"resultado": "mitigado", "pasos": [], "reversiones": []}
        import threading, time
        from unittest import mock
        with mock.patch.object(stream, "_MAX_HILOS_AGENTE", 1):
            hilo = threading.Thread(
                target=stream.ejecutar,
                args=(lineas, j("hallazgos.json"), perfil_auto, "prueba", CAT, lazo._EjecutorAuto()),
                kwargs={"justificar_fn": None, "ventana_agrupacion": 0, "salida_traza": buf,
                        "escribir": lambda *a, **k: None, "mitigar_fn": mitigar,
                        "lector_incidente": lambda b: tablero.LectorWeb(estado, timeout=5, lineas=b),
                        "estado_tablero": estado, "resumen": resumen},
                daemon=True,
            )
            hilo.start()
            # Las 2 internas deben llegar a pendientes Y la 3.ª externa debe terminar sin esperar a ellas.
            ok_externa = False
            for _ in range(200):
                if len(estado.pendientes()) == 2 and resumen["incidentes"] >= 1:
                    ok_externa = True
                    break
                time.sleep(0.02)
            for p in estado.pendientes():
                estado.resolver(p["id"], "2", operador="ana")
            hilo.join(timeout=5)
            for _ in range(100):
                if resumen["incidentes"] == 3:
                    break
                time.sleep(0.02)
        self.assertTrue(ok_externa, f"el lazo se bloqueó: pendientes={len(estado.pendientes())}, resumen={resumen}")
        self.assertEqual(resumen["incidentes"], 3)
