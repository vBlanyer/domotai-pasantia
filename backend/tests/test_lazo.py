import json, os, unittest, yaml
from mdr.accion import catalogo
from mdr.servicio import lazo

FX = os.path.join(os.path.dirname(__file__), "fixtures")
CAT = catalogo.cargar_catalogo(os.path.join(os.path.dirname(__file__), "..", "mdr", "catalogo.yml"))
def j(n):
    with open(os.path.join(FX, n), encoding="utf-8") as f: return json.loads(f.read().strip())
def y(n):
    with open(os.path.join(FX, n), encoding="utf-8") as f: return yaml.safe_load(f)

def ejecutor_ok(nodo_ip, comando):
    # verificación: no está antes de aplicar, sí después; aplicar: rc 0
    if "grep" in comando: return (1, "")   # primera verificación: no está
    return (0, "")

class TestLazo(unittest.TestCase):
    def test_lazo_vp_ejecuta_y_traza(self):
        # alerta_vp: fuerza bruta SSH contra objetivo-vuln con SSH expuesto -> vp_intento -> BLOQUEAR_IP -> permite
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), y("perfil.yml"),
                               "prueba", CAT, ejecutor_ok, "d1", "2026-08-31T00:00:00Z")
        self.assertEqual(r["clase"], "vp_intento_acceso")
        self.assertIsNotNone(r["orden"])
        self.assertEqual(r["orden"]["accion_id"], "BLOQUEAR_IP")
        self.assertIsNotNone(r["ejecucion"])
        self.assertIn("verificacion", r)
        self.assertIsNone(r["veredicto_humano"])   # confianza alta, no requiere humano

    def test_abuso_de_cuenta_bloquea_la_cuenta_y_pide_humano(self):
        # Familia nueva de punta a punta: evento de cuenta (useradd/sudo) -> clase vp_abuso_cuenta ->
        # FORZAR_CAMBIO_PASS sobre el USUARIO (no la IP), retenido para humano por impacto (passwd -l
        # es alcanza_servicio -> humano_siempre en el perfil).
        a = {"id_alerta": "u1", "activo": "objetivo-vuln", "servicio": "ssh", "familia": "abuso_de_cuenta",
             "usuario": "backdoor", "origen_ip": None, "mitre": ["T1136"], "timestamp": "t", "rafaga_60s": 0}
        pedido = []
        r = lazo.procesar_lazo(a, j("hallazgos.json"), y("perfil.yml"), "prueba", CAT,
                               lambda ip, c: (0, ""), "u1", "t",
                               leer=lambda *_: (pedido.append(1), "1")[1])
        self.assertEqual(r["clase"], "vp_abuso_cuenta")
        self.assertEqual(r["orden"]["accion_id"], "FORZAR_CAMBIO_PASS")
        self.assertEqual(r["orden"]["params"], {"usuario": "backdoor"})   # la cuenta, no la IP ni el servicio
        self.assertEqual(r["veredicto_humano"], "aprobar")                # el perfil lo retuvo al humano
        self.assertTrue(pedido)                                           # se pidió aprobación

    def test_sin_ip_de_origen_no_se_ejecuta_nada(self):
        # Una alerta de acceso sin srcip no puede producir 'iptables -A INPUT -s None -j DROP'.
        a = dict(j("alerta_vp.json")); a["origen_ip"] = None
        llamadas = []
        r = lazo.procesar_lazo(a, j("hallazgos.json"), y("perfil.yml"), "prueba", CAT,
                               lambda ip, c: (llamadas.append(c), (0, ""))[1], "d1", "t",
                               leer=lambda *_: "1")
        self.assertIsNone(r["accion_final"])
        self.assertEqual(llamadas, [])

    def test_reanudar_una_escalada_no_aprueba_el_salto_siguiente(self):
        # La respuesta del analista vale para el salto que vio. Sin quien difiera el siguiente,
        # ese salto no se aprueba; con él, se encola desde el cortafuegos recién intentado.
        # Atacante interno (192.168.1.10): host auto, perímetro humano -> la escalada pide por salto.
        perfil = {**y("perfil.yml"), "ip_gestion": "192.168.1.100",
                  "redes_internas": ["192.168.1.0/24"],
                  "continuidad": {**y("perfil.yml")["continuidad"],
                                  "actores": {"activo_interno": "automatica_si_confianza"}},
                  "topologia": {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gw"},
                                "gw": {"rol": "firewall_perimetral", "ip": "192.168.1.1", "gateway": "edge"},
                                "edge": {"rol": "firewall_perimetral", "ip": "192.168.1.2"}}}
        caidos = {"192.168.1.30", "192.168.1.1"}
        aplicado = set()
        def ej(ip, cmd):
            if ip in caidos: return (255, "")
            if "grep" in cmd: return (0, "DROP") if ip in aplicado else (1, "")
            aplicado.add(ip); return (0, "")
        a = j("alerta_vp.json")
        r = lazo.reanudar_escalada({"id_decision": "d1", "clase": "vp_intento_acceso"}, a, perfil, CAT, ej,
                                   "s", "objetivo-vuln", "t")
        self.assertEqual(r["escalada"]["resultado"], "cancelado_por_humano")
        self.assertEqual(aplicado, set())
        diferidas = []
        r = lazo.reanudar_escalada({"id_decision": "d1", "clase": "vp_intento_acceso"}, a, perfil, CAT, ej,
                                   "s", "objetivo-vuln", "t",
                                   diferir_escalada=lambda *args: diferidas.append(args))
        self.assertTrue(r["en_cola"])
        self.assertEqual(diferidas[0][2], "gw")                     # se reanuda tras el intentado
        self.assertTrue(diferidas[0][3][0].startswith("── Validación humana ── BLOQUEAR_IP_FIREWALL en edge"))

    def test_lazo_rechazo_humano_no_ejecuta(self):
        # forzamos requiere_humano con confianza baja: activo desconocido -> postura None -> confianza 0.5 -> veta
        a = dict(j("alerta_vp.json")); a["activo"] = "fantasma"
        r = lazo.procesar_lazo(a, j("hallazgos.json"), y("perfil.yml"), "prueba", CAT,
                               ejecutor_ok, "d2", "2026-08-31T00:00:00Z", leer=lambda _: "2")  # 2) rechazar
        self.assertEqual(r["veredicto_humano"], "rechazar")
        self.assertIsNone(r["ejecucion"])          # rechazada -> no se ejecuta

    def test_aplicar_veredicto_aprobar_ejecuta_y_rechazar_retiene(self):
        # `aplicar_veredicto` es la 2ª fase (ejecutar+verificar+traza), separada de la decisión.
        d = lazo.decidir_incidente(j("alerta_vp.json"), j("hallazgos.json"), y("perfil.yml"),
                                   "prueba", CAT, "d1", "t")
        self.assertEqual(d["clase"], "vp_intento_acceso")
        ap = lazo.aplicar_veredicto(d, j("alerta_vp.json"), y("perfil.yml"), CAT, ejecutor_ok, "d1", "t",
                                    veredicto="aprobar")
        self.assertIsNotNone(ap["orden"])
        self.assertEqual(ap["veredicto_humano"], "aprobar")
        re = lazo.aplicar_veredicto(d, j("alerta_vp.json"), y("perfil.yml"), CAT, ejecutor_ok, "d1", "t",
                                    veredicto="rechazar")
        self.assertIsNone(re["orden"])           # rechazar no ejecuta
        self.assertIsNone(re["ejecucion"])
        self.assertEqual(re["veredicto_humano"], "rechazar")

    def test_procesar_lazo_con_encolar_difiere_la_decision_humana(self):
        # Modo web no bloqueante: si requiere humano y hay `encolar`, se encola y NO se ejecuta.
        a = dict(j("alerta_vp.json")); a["activo"] = "fantasma"
        encolados = []
        r = lazo.procesar_lazo(a, j("hallazgos.json"), y("perfil.yml"), "prueba", CAT, ejecutor_ok,
                               "d8", "t", encolar=lambda d, al: encolados.append((d, al)))
        self.assertTrue(r["en_cola"])
        self.assertIsNone(r["orden"])            # no se ejecutó nada
        self.assertEqual(len(encolados), 1)      # se encoló la decisión + alerta

    def test_procesar_lazo_con_encolar_pero_automatico_no_encola(self):
        # confianza alta -> no requiere humano -> se ejecuta inline aunque haya `encolar`.
        encolados = []
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), y("perfil.yml"), "prueba", CAT,
                               ejecutor_ok, "d7", "t", encolar=lambda *_: encolados.append(1))
        self.assertFalse(r.get("en_cola", False))
        self.assertEqual(encolados, [])
        self.assertIsNotNone(r["orden"])

    def test_pausa_fuerza_humano_en_una_decision_automatica(self):
        # #8 kill switch: con la pausa activa, una decisión que se auto-ejecutaría pasa a esperar humano.
        encolados = []
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), y("perfil.yml"), "prueba", CAT,
                               ejecutor_ok, "d9", "t", encolar=lambda d, al: encolados.append(d),
                               pausa=lambda: True)
        self.assertTrue(r["en_cola"])               # se encola en vez de ejecutarse
        self.assertIsNone(r["orden"])
        self.assertEqual(len(encolados), 1)
        self.assertTrue(encolados[0].get("pausa_automatizacion"))   # marcado: retenido por la pausa

    def test_pausa_no_marca_una_decision_sin_accion(self):
        # La pausa solo retiene lo que se AUTO-EJECUTARÍA; sin accion_final no se marca por la pausa.
        a = dict(j("alerta_vp.json")); a["origen_ip"] = None        # sin IP -> veta -> accion_final None
        encolados = []
        r = lazo.procesar_lazo(a, j("hallazgos.json"), y("perfil.yml"), "prueba", CAT, ejecutor_ok,
                               "d10", "t", encolar=lambda d, al: encolados.append(d), pausa=lambda: True)
        self.assertIsNone(r["accion_final"])
        for d in encolados:
            self.assertFalse(d.get("pausa_automatizacion"))

    def test_procesar_lazo_pasa_escribir_a_la_validacion_humana(self):
        # El bloque de validación (con la Consecuencia/cascada) debe salir por `escribir`, no por
        # print: si no, el panel Aprobaciones de la web no lo captura (solo ve la línea del incidente).
        a = dict(j("alerta_vp.json")); a["activo"] = "fantasma"
        lineas = []
        lazo.procesar_lazo(a, j("hallazgos.json"), y("perfil.yml"), "prueba", CAT, ejecutor_ok,
                           "d9", "t", leer=lambda _: "2", escribir=lineas.append)  # 2) rechazar
        texto = "\n".join(lineas)
        self.assertIn("Validación humana requerida", texto)
        self.assertIn("Acción final:", texto)

    def test_procesar_lazo_propaga_justificar_fn_a_la_traza(self):
        # el justificador inyectado (dict) fluye a la traza (RF-09): version + pasajes.
        def just_dict(a, c, cl):
            return {"texto": "TEXTO-LLM", "version_justificador": "llm-1b-0:m.gguf", "pasajes_usados": ["p1"]}
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), y("perfil.yml"), "prueba", CAT,
                               lazo._EjecutorAuto(), "d5", "t", leer=lambda *_: "2",  # 2) rechazar
                               justificar_fn=just_dict)
        self.assertEqual(r["justificacion"], "TEXTO-LLM")
        self.assertEqual(r["version_justificador"], "llm-1b-0:m.gguf")
        self.assertEqual(r["pasajes_usados"], ["p1"])

    def test_lazo_reclasificar_registra_la_clase_y_no_ejecuta(self):
        # RF-08: "reclasificar" retiene sin ejecutar y registra la clase corregida como feedback (RF-12).
        a = dict(j("alerta_vp.json")); a["activo"] = "fantasma"
        # menú cerrado por número: 3) reclasificar, luego 1) la 1ª clase distinta de la actual
        guion = iter(["3", "1"]); leer = lambda *_: next(guion)
        r = lazo.procesar_lazo(a, j("hallazgos.json"), y("perfil.yml"), "prueba", CAT,
                               ejecutor_ok, "d3", "2026-08-31T00:00:00Z", leer=leer)
        self.assertEqual(r["veredicto_humano"], "reclasificar")
        self.assertEqual(r["clase_reclasificada"], "fp_actividad_legitima")
        self.assertIsNone(r["ejecucion"])
        self.assertIsNone(r["orden"])


class TestMitigarFn(unittest.TestCase):
    def test_delega_al_agente_cuando_hay_accion(self):
        # vp con accion_final -> se llama a mitigar_fn (agente), no al conector; la traza lleva el plan
        llamadas = []
        def mitigar(decision, alerta, leer, escribir=None, ejecutor=None):
            llamadas.append(decision["clase"])
            return {"resultado": "mitigado", "escalado": True, "dispositivo_ejecutor": "gateway"}
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), y("perfil.yml"), "prueba", CAT,
                               ejecutor_ok, "d1", "t", mitigar_fn=mitigar)
        self.assertEqual(llamadas, ["vp_intento_acceso"])          # el agente decidió
        self.assertEqual(r["mitigacion_agente"]["dispositivo_ejecutor"], "gateway")
        self.assertIsNone(r["ejecucion"])                          # no pasó por el conector

    def test_en_modo_agente_el_analista_ve_la_decision_y_el_agente_escribe_por_el_mismo_canal(self):
        # En la web, la tarjeta del agente se arma con lo que escribe el daemon: sin el resumen de la
        # decisión (clase, justificación) ni las preguntas del agente, solo quedaba «Aprobar/Rechazar».
        lineas, recibido = [], {}
        def mitigar(decision, alerta, leer, escribir=None, ejecutor=None):
            recibido["escribir"] = escribir
            return {"resultado": "mitigado", "escalado": False, "dispositivo_ejecutor": "objetivo-vuln"}
        escribir = lineas.append
        lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), y("perfil.yml"), "prueba", CAT,
                           ejecutor_ok, "d1", "t", mitigar_fn=mitigar, escribir=escribir)
        self.assertTrue(any("Justificación:" in l for l in lineas), lineas)
        self.assertIs(recibido["escribir"], escribir)

    def test_en_modo_agente_lo_retenido_se_pregunta_antes_de_delegar(self):
        # B4: una decisión que el perfil retiene para el humano pasa por el menú antes de que el
        # agente actúe; rechazar no lo invoca, aprobar queda como veredicto en la traza.
        a = dict(j("alerta_vp.json")); a["activo"] = "fantasma"          # confianza 0.5: requiere humano
        llamado = []
        mitigar = lambda *args, **kw: (llamado.append(1), {"resultado": "mitigado"})[1]
        r = lazo.procesar_lazo(a, j("hallazgos.json"), y("perfil.yml"), "prueba", CAT, ejecutor_ok, "d1", "t",
                               mitigar_fn=mitigar, leer=lambda *_: "2", escribir=lambda *_: None)
        self.assertEqual(llamado, [])
        self.assertEqual(r["veredicto_humano"], "rechazar")
        r = lazo.procesar_lazo(a, j("hallazgos.json"), y("perfil.yml"), "prueba", CAT, ejecutor_ok, "d1", "t",
                               mitigar_fn=mitigar, leer=lambda *_: "1", escribir=lambda *_: None)
        self.assertEqual(llamado, [1])
        self.assertEqual(r["veredicto_humano"], "aprobar")
        self.assertEqual(r["mitigacion_agente"]["resultado"], "mitigado")

    def test_no_llama_al_agente_si_no_hay_accion(self):
        # alerta fuera de perímetro -> no_soportada -> accion_final None -> el agente NO se invoca
        a = dict(j("alerta_vp.json")); a["familia"] = "plataforma"
        llamado = []
        r = lazo.procesar_lazo(a, j("hallazgos.json"), y("perfil.yml"), "prueba", CAT, ejecutor_ok,
                               "d2", "t", mitigar_fn=lambda *args: llamado.append(1))
        self.assertEqual(llamado, [])
        self.assertNotIn("mitigacion_agente", r)


class TestEjecutorAuto(unittest.TestCase):
    def test_ejecutor_auto_confirma_verificacion_tras_aplicar(self):
        ej = lazo._EjecutorAuto()
        # pre-check: aún no aplicado -> rc1
        rc1, _ = ej("192.168.1.30", "iptables -L -n | grep 192.168.1.10")
        self.assertEqual(rc1, 1)
        # aplicar la acción
        rc2, _ = ej("192.168.1.30", "iptables -A INPUT -s 192.168.1.10 -j DROP")
        self.assertEqual(rc2, 0)
        # re-verificación posterior: ya aplicado -> rc0
        rc3, _ = ej("192.168.1.30", "iptables -L -n | grep 192.168.1.10")
        self.assertEqual(rc3, 0)

    def test_lazo_auto_completo_da_ejecucion_exitosa_y_verificada(self):
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), y("perfil.yml"),
                               "prueba", CAT, lazo._EjecutorAuto(), "d4", "2026-08-31T00:00:00Z")
        self.assertTrue(r["ejecucion"]["exito"])
        self.assertTrue(r["verificacion"]["verificado"])


class TestIpDelActivoDesdeElPerfil(unittest.TestCase):
    def test_la_orden_usa_la_ip_del_inventario(self):
        # Un activo que el mapa heredado del laboratorio no conoce: su IP sale del perfil.
        a = dict(j("alerta_vp.json")); a["activo"] = "web-banking"
        h = {"nodos": {"web-banking": [{"puerto": 22, "servicio": "ssh", "estado": "open"}]}}
        p = y("perfil.yml"); p["activos"]["web-banking"] = {"ip": "10.10.0.10", "criticidad": "alta"}
        llamadas = []
        def ej(nodo_ip, cmd):
            llamadas.append(nodo_ip)
            return ejecutor_ok(nodo_ip, cmd)
        r = lazo.procesar_lazo(a, h, p, "prueba", CAT, ej, "d1", "t")
        self.assertEqual(r["orden"]["nodo_ip"], "10.10.0.10")
        self.assertIn("10.10.0.10", llamadas)


class TestActivoFueraDelPerfil(unittest.TestCase):
    """El SIEM nombra un equipo que el perfil no tiene (una errata en el perfil): sin su IP no se intenta
    nada, y la causa lo dice con el parecido, no «nodo_ip rechazado»."""

    def _perfil(self):
        p = y("perfil.yml")
        p["activos"] = {**p["activos"], "web-packing": {"ip": "10.10.0.10", "criticidad": "media"}}
        return p

    def _alerta(self):
        a = dict(j("alerta_vp.json")); a["activo"] = "web-banking"
        return a

    def test_no_se_intenta_y_la_causa_nombra_el_equipo_y_el_parecido(self):
        llamadas = []
        r = lazo.aplicar_veredicto(lazo.decidir_incidente(self._alerta(), {"nodos": {}}, self._perfil(), "prueba",
                                                          CAT, "d1", "t"),
                                   self._alerta(), self._perfil(), CAT,
                                   lambda ip, c: (llamadas.append(ip), (0, ""))[1], "d1", "t", veredicto="aprobar")
        self.assertEqual(llamadas, [])                                   # ninguna conexión salió
        self.assertEqual(r["ejecucion"]["omitido"], "fuera_de_perfil")
        self.assertFalse(r["ejecucion"]["exito"])
        self.assertIn("web-banking no está en el perfil", r["ejecucion"]["salida"])
        self.assertIn("¿quizá «web-packing»?", r["ejecucion"]["salida"])
        self.assertNotIn("nodo_ip", r["ejecucion"]["salida"])
        self.assertEqual(r["verificacion"]["evidencia"], "sin verificar: no se intentó en el equipo")
        self.assertEqual(r["causa_fallo"]["clase"], "F1")
        self.assertEqual(r["causa_fallo"]["descripcion"], "equipo fuera del perfil")
        self.assertIn("corrige su nombre", r["causa_fallo"]["accion"])
        self.assertIn("¿quizá «web-packing»?", r["causa_fallo"]["evidencia"])

    def test_la_consola_dice_el_motivo_sin_None(self):
        from mdr.servicio import stream
        d = lazo.decidir_incidente(self._alerta(), {"nodos": {}}, self._perfil(), "prueba", CAT, "d1", "t")
        r = lazo.aplicar_veredicto(d, self._alerta(), self._perfil(), CAT, lambda ip, c: (0, ""), "d1", "t",
                                   veredicto="aprobar")
        lineas = stream._lineas_ejecucion(r)
        self.assertFalse(any("None" in l for l in lineas), lineas)
        self.assertIn("(sin IP)", lineas[0])
        self.assertTrue(any("equipo fuera del perfil" in l for l in lineas), lineas)
        self.assertTrue(any("¿quizá «web-packing»?" in l for l in lineas), lineas)

    def test_sin_parecido_no_inventa_uno(self):
        a = self._alerta(); a["activo"] = "zz-desconocido"
        d = lazo.decidir_incidente(a, {"nodos": {}}, self._perfil(), "prueba", CAT, "d1", "t")
        r = lazo.aplicar_veredicto(d, a, self._perfil(), CAT, lambda ip, c: (0, ""), "d1", "t", veredicto="aprobar")
        self.assertEqual(r["ejecucion"]["omitido"], "fuera_de_perfil")
        self.assertNotIn("quizá", r["ejecucion"]["salida"])


class TestEscaladaPorDefecto(unittest.TestCase):
    """Requisito del tutor industrial: si no se puede cortar en el host, saltar al cortafuegos."""

    def _perfil_con_topologia(self):
        # El atacante (192.168.1.10) es un equipo INTERNO comprometido: se auto-contiene en su propio
        # host (actores.activo_interno automático), pero cortarlo en el cortafuegos perimetral —que lo
        # aísla de toda la red— sigue exigiendo humano. Es el escenario donde la escalada pide
        # aprobación tras el cambio «externo -> perímetro automático»: un externo ya no se retiene ahí.
        p = dict(y("perfil.yml"))
        p["topologia"] = {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "gateway"},
                          "gateway": {"rol": "firewall_perimetral", "ip": "192.168.1.1"}}
        p["ip_gestion"] = "192.168.1.100"
        p["redes_internas"] = ["192.168.1.0/24"]
        p["continuidad"] = {**p["continuidad"], "actores": {"activo_interno": "automatica_si_confianza"}}
        return p

    class HostCaido:
        def __init__(self): self.aplicado = set()
        def __call__(self, nodo_ip, cmd):
            if nodo_ip == "192.168.1.30":
                return (255, "Connection refused")
            if "grep" in cmd:
                return (0, "DROP") if nodo_ip in self.aplicado else (1, "")
            self.aplicado.add(nodo_ip); return (0, "")

    def test_si_el_host_no_responde_escala_al_cortafuegos_y_lo_anota(self):
        preguntas = []
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), self._perfil_con_topologia(),
                               "prueba", CAT, self.HostCaido(), "d1", "t",
                               leer=lambda p: (preguntas.append(p), "s")[1])
        self.assertFalse(r["ejecucion"]["exito"])                 # el host fallo, y consta
        self.assertEqual(r["escalada"]["resultado"], "mitigado")
        self.assertEqual(r["escalada"]["dispositivo_ejecutor"], "gateway")
        self.assertEqual(r["escalada"]["orden_efectiva"]["accion_id"], "BLOQUEAR_IP_FIREWALL")
        self.assertEqual(len(preguntas), 1)                       # el perfil exige humano en el cortafuegos

    def test_un_bloqueo_de_cuenta_fallido_no_escala_a_bloqueo_de_ip(self):
        # La escalada contiene el ORIGEN subiendo por la cadena (bloquear IP). Para una acción sobre
        # CUENTA (FORZAR_CAMBIO_PASS) eso sería una respuesta cruzada sin sentido: no se escala.
        a = {"id_alerta": "u2", "activo": "objetivo-vuln", "servicio": "ssh", "familia": "abuso_de_cuenta",
             "usuario": "backdoor", "origen_ip": "203.0.113.9", "mitre": ["T1136"], "timestamp": "t", "rafaga_60s": 0}
        r = lazo.procesar_lazo(a, j("hallazgos.json"), self._perfil_con_topologia(), "prueba", CAT,
                               lambda ip, c: (1, ""), "u2", "t", leer=lambda *_: "1")   # todo falla
        self.assertEqual(r["orden"]["accion_id"], "FORZAR_CAMBIO_PASS")
        self.assertFalse(r["ejecucion"]["exito"])
        self.assertIsNone(r["escalada"])                 # no cruza a bloquear la IP

    def _alerta_fim(self):
        # FIM contra objetivo-vuln (host con cortafuegos de borde en _perfil_con_topologia). Sin
        # origen_ip: un cambio de fichero no tiene IP atacante.
        return {"id_alerta": "f1", "activo": "objetivo-vuln", "servicio": "ssh", "familia": "integridad_fichero",
                "origen_ip": None, "mitre": ["T1565"], "timestamp": "t", "rafaga_60s": 0}

    def test_aislar_la_cuarentena_se_ejecuta_en_el_cortafuegos_de_borde(self):
        # 6ª familia (FIM): AISLAR_NODO corta el reenvío del host en su cortafuegos (nodo_ip = el borde,
        # ip_nodo = la IP del host). nunca_automatica -> se pregunta al humano; aprobado, se ejecuta.
        r = lazo.procesar_lazo(self._alerta_fim(), j("hallazgos.json"), self._perfil_con_topologia(),
                               "prueba", CAT, lazo._EjecutorAuto(), "f1", "t", leer=lambda *_: "1")
        self.assertEqual(r["clase"], "vp_integridad")
        self.assertEqual(r["orden"]["accion_id"], "AISLAR_NODO")
        self.assertEqual(r["orden"]["nodo_ip"], "192.168.1.1")               # el cortafuegos de borde
        # la IP del host (del inventario) y la de gestión, que la cuarentena deja pasar: sin ella, el MDR no
        # podría ni verificar ni deshacer nada en el equipo aislado (23/11, web-banking)
        self.assertEqual(r["orden"]["params"], {"ip_nodo": "192.168.1.30", "ip_gestion": "192.168.1.100"})
        self.assertEqual(r["veredicto_humano"], "aprobar")
        self.assertTrue(r["ejecucion"]["exito"])
        self.assertIsNone(r["escalada"])                 # verificada: no hace falta escalar

    def test_una_cuarentena_fallida_no_escala_bloqueando_el_origen(self):
        # Si la cuarentena no se verifica, NO se escala bloqueando la IP de origen (un FIM no la tiene;
        # sería una respuesta cruzada, como con las acciones sobre cuenta).
        r = lazo.procesar_lazo(self._alerta_fim(), j("hallazgos.json"), self._perfil_con_topologia(),
                               "prueba", CAT, lambda ip, c: (1, ""), "f1", "t", leer=lambda *_: "1")
        self.assertEqual(r["orden"]["accion_id"], "AISLAR_NODO")
        self.assertFalse(r["ejecucion"]["exito"])
        self.assertIsNone(r["escalada"])                 # no cruza a bloquear el origen

    def test_dos_acota_la_banda_en_la_victima_y_no_escala(self):
        # 7ª familia (DoS): LIMITAR_BANDA corre en el host víctima sobre su interfaz; alcanza_servicio
        # -> pregunta al humano; aprobado, ejecuta. No escala por origen (un flood no tiene IP única).
        a = {"id_alerta": "d1", "activo": "objetivo-vuln", "servicio": "https", "familia": "denegacion_servicio",
             "origen_ip": None, "mitre": ["T1499"], "timestamp": "t", "rafaga_60s": 0}
        p = {**self._perfil_con_topologia(),
             "activos": {"objetivo-vuln": {"ip": "192.168.1.30", "interfaz": "eth1"}},
             "continuidad": {**y("perfil.yml")["continuidad"], "limite_banda": "2mbit"}}
        r = lazo.procesar_lazo(a, j("hallazgos.json"), p, "prueba", CAT, lazo._EjecutorAuto(), "d1", "t",
                               leer=lambda *_: "1")
        self.assertEqual(r["clase"], "vp_denegacion_servicio")
        self.assertEqual(r["orden"]["accion_id"], "LIMITAR_BANDA")
        self.assertEqual(r["orden"]["nodo_ip"], "192.168.1.30")          # el propio host víctima
        self.assertEqual(r["orden"]["params"], {"if": "eth1", "rate": "2mbit"})
        self.assertEqual(r["veredicto_humano"], "aprobar")
        self.assertTrue(r["ejecucion"]["exito"])
        self.assertIsNone(r["escalada"])

    def test_sin_topologia_no_hay_a_donde_escalar(self):
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), y("perfil.yml"),
                               "prueba", CAT, self.HostCaido(), "d1", "t")
        self.assertFalse(r["ejecucion"]["exito"])
        self.assertIsNone(r["escalada"])

    def test_si_el_host_responde_y_verifica_no_se_escala(self):
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), self._perfil_con_topologia(),
                               "prueba", CAT, lazo._EjecutorAuto(), "d1", "t")
        self.assertTrue(r["ejecucion"]["exito"]); self.assertTrue(r["verificacion"]["verificado"])
        self.assertIsNone(r["escalada"])

    def test_si_el_host_ejecuta_pero_no_se_verifica_tambien_se_escala(self):
        # Contencion no verificada = no contencion: el cortafuegos entra, con la pregunta del perfil.
        preguntas = []
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), self._perfil_con_topologia(),
                               "prueba", CAT, ejecutor_ok, "d1", "t",
                               leer=lambda p: (preguntas.append(p), "n")[1])
        self.assertFalse(r["verificacion"]["verificado"])
        self.assertEqual(r["escalada"]["resultado"], "cancelado_por_humano")
        self.assertEqual(len(preguntas), 1)

    def test_con_diferir_la_pregunta_de_escalada_no_bloquea(self):
        # Modo web: el lazo no puede quedarse esperando una respuesta (congelaría el daemon). La
        # escalada que necesita humano se difiere con su contexto y el cortafuegos no se toca.
        def no_preguntes(p):
            raise AssertionError("el lazo no debe bloquearse preguntando")
        diferidas, ej = [], self.HostCaido()
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), self._perfil_con_topologia(),
                               "prueba", CAT, ej, "d1", "t", leer=no_preguntes,
                               diferir_escalada=lambda *a: diferidas.append(a))
        self.assertTrue(r["en_cola"])
        self.assertFalse(r["ejecucion"]["exito"])                  # el host falló, y consta
        self.assertEqual(ej.aplicado, set())                       # el cortafuegos no se tocó
        self.assertEqual(len(diferidas), 1)
        parcial, alerta, desde, lineas = diferidas[0]
        self.assertEqual(desde, "objetivo-vuln")
        self.assertFalse(parcial["ejecucion"]["exito"])
        self.assertTrue(any("BLOQUEAR_IP_FIREWALL" in l and "gateway" in l for l in lineas))

    def test_reanudar_escalada_aprobada_contiene_en_el_cortafuegos(self):
        diferidas, ej = [], self.HostCaido()
        lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), self._perfil_con_topologia(),
                           "prueba", CAT, ej, "d1", "t", diferir_escalada=lambda *a: diferidas.append(a))
        parcial, alerta, desde, _ = diferidas[0]
        r = lazo.reanudar_escalada(parcial, alerta, self._perfil_con_topologia(), CAT, ej, "s", desde, "t")
        self.assertEqual(r["escalada"]["resultado"], "mitigado")
        self.assertEqual(r["escalada"]["dispositivo_ejecutor"], "gateway")
        self.assertFalse(r["ejecucion"]["exito"])                  # conserva el intento en el host
        self.assertNotIn("en_cola", r)

    def test_reanudar_escalada_rechazada_no_toca_el_cortafuegos(self):
        diferidas, ej = [], self.HostCaido()
        lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), self._perfil_con_topologia(),
                           "prueba", CAT, ej, "d1", "t", diferir_escalada=lambda *a: diferidas.append(a))
        parcial, alerta, desde, _ = diferidas[0]
        r = lazo.reanudar_escalada(parcial, alerta, self._perfil_con_topologia(), CAT, ej, "", desde, "t")
        self.assertEqual(r["escalada"]["resultado"], "cancelado_por_humano")
        self.assertEqual(ej.aplicado, set())

    def test_la_reversion_de_una_escalada_sale_de_la_orden_efectiva(self):
        from mdr.accion import revertir
        ej = self.HostCaido()
        r = lazo.procesar_lazo(j("alerta_vp.json"), j("hallazgos.json"), self._perfil_con_topologia(),
                               "prueba", CAT, ej, "d1", "t", leer=lambda p: "s")
        llamadas = []
        def ej_rev(nodo_ip, cmd):
            llamadas.append((nodo_ip, cmd))
            if cmd.startswith("iptables -D"):
                ej.aplicado.discard(nodo_ip); return (0, "")
            return ej(nodo_ip, cmd)
        rev = revertir.revertir(r, CAT, ej_rev, "t2", motivo="prueba")
        self.assertTrue(rev["exito"]); self.assertTrue(rev.get("escalada"))
        self.assertEqual(rev["nodo"], "gateway")
        self.assertIn("iptables -D FORWARD -s 192.168.1.10 -j DROP", rev["comando_ejecutado"])
        self.assertTrue(all(ip == "192.168.1.1" for ip, _ in llamadas))   # nunca toca al host caido



class TestPermisosDeLaTraza(unittest.TestCase):
    def test_la_traza_batch_nace_sin_permisos_de_grupo_ni_otros(self):
        # #5-low-b del pentest: la ruta batch abría la traza con 0644; la del daemon ya iba 0600.
        import contextlib, io, tempfile
        d = tempfile.mkdtemp()
        alertas = os.path.join(d, "a.jsonl"); open(alertas, "w").close()
        salida = os.path.join(d, "t.jsonl")
        with contextlib.redirect_stdout(io.StringIO()):
            lazo.main(["lazo", alertas, os.path.join(FX, "perfil.yml"),
                       os.path.join(FX, "hallazgos.json"), salida, "--auto"])
        self.assertEqual(os.stat(salida).st_mode & 0o077, 0)


class TestFronteraDeFicheros(unittest.TestCase):
    def test_una_entrada_inexistente_no_trunca_la_traza_previa(self):
        # Revisión: abrir la salida con O_TRUNC ANTES que la entrada destruía una traza existente
        # cuando la ruta de alertas estaba mal escrita.
        import tempfile
        d = tempfile.mkdtemp()
        salida = os.path.join(d, "t.jsonl")
        with open(salida, "w", encoding="utf-8") as f:
            f.write("{\"previa\": true}\n")
        with self.assertRaises(FileNotFoundError):
            lazo.main(["lazo", os.path.join(d, "no-existe.jsonl"), os.path.join(FX, "perfil.yml"),
                       os.path.join(FX, "hallazgos.json"), salida, "--auto"])
        with open(salida, encoding="utf-8") as f:
            self.assertIn("previa", f.read())            # intacta

    def test_rehacer_una_traza_vieja_0644_la_deja_0600(self):
        # Revisión: O_TRUNC no cambia los permisos de un inodo existente — una traza 0644 de antes
        # del arreglo seguía legible por el grupo al regenerarla. fchmod cierra el caso común.
        import contextlib, io, tempfile
        d = tempfile.mkdtemp()
        alertas = os.path.join(d, "a.jsonl"); open(alertas, "w").close()
        salida = os.path.join(d, "t.jsonl")
        open(salida, "w").close(); os.chmod(salida, 0o644)
        with contextlib.redirect_stdout(io.StringIO()):
            lazo.main(["lazo", alertas, os.path.join(FX, "perfil.yml"),
                       os.path.join(FX, "hallazgos.json"), salida, "--auto"])
        self.assertEqual(os.stat(salida).st_mode & 0o077, 0)


class TestRespuestaLateral(unittest.TestCase):
    """D8 (§5.5 del diseño de la respuesta lateral): aprobar aísla al origen interno; la alternativa
    ejecuta la acción original (bloquear su IP en la víctima) con su verificación y escalada de siempre."""
    TS = "2026-12-15T10:00:00Z"

    def _decision(self, perfil=None):
        from mdr.motor import triaje
        from backend.tests.test_lateral import PERFIL, alerta
        perfil = perfil or PERFIL
        a = alerta()
        return triaje.procesar(a, {}, perfil, "t", CAT, "ID-1", self.TS), a, perfil

    def _aprobar(self, d, a, perfil, **kw):
        return lazo.aplicar_veredicto(d, a, perfil, CAT, lazo._EjecutorAuto(), "ID-1", self.TS,
                                      veredicto="aprobar", **kw)

    def test_aprobar_lateral_aisla_el_origen(self):
        d, a, perfil = self._decision()
        r = self._aprobar(d, a, perfil)
        self.assertEqual(r["orden"]["accion_id"], "AISLAR_NODO")
        self.assertEqual(r["orden"]["nodo_objetivo"], "taquilla")
        self.assertEqual(r["accion_elegida"], "AISLAR_NODO")
        self.assertEqual(r["veredicto_humano"], "aprobar")

    def test_alternativa_bloquea_en_la_victima(self):
        d, a, perfil = self._decision()
        r = self._aprobar(d, a, perfil, alternativa=True)
        self.assertEqual(r["orden"]["accion_id"], "BLOQUEAR_IP")
        self.assertEqual(r["orden"]["nodo_objetivo"], "web-banking")
        self.assertEqual(r["orden"]["params"]["ip"], "10.200.0.10")
        self.assertEqual(r["veredicto_humano"], "aprobar")
        self.assertEqual(r["accion_elegida"], "BLOQUEAR_IP")
        self.assertEqual(r["accion_final"], "BLOQUEAR_IP")
        self.assertTrue(r["ejecucion"]["exito"])
        self.assertTrue(r["verificacion"]["verificado"])
        self.assertEqual(r["lateral"]["origen"], "taquilla")      # la traza sigue contando qué se propuso

    def test_alternativa_lleva_el_impacto_y_el_filtro_del_bloqueo(self):
        # RF-17: el registro de la alternativa describe la consecuencia del bloqueo que se ejecutó (en la
        # víctima), no la del aislamiento del origen que se propuso.
        from mdr.motor import perfil as perfilm
        from backend.tests.test_lateral import alerta
        d, a, perfil = self._decision()
        original = perfilm.filtrar(perfil, "BLOQUEAR_IP", {"ip": "10.200.0.10"}, CAT, "web-banking", "ssh",
                                   d["confianza"], hallazgos={}, familia=a.get("familia"))
        self.assertNotEqual(d["impacto_determinado"], original["impacto"])     # la decisión enseña el aislamiento
        r = self._aprobar(d, a, perfil, alternativa=True)
        self.assertEqual(r["impacto_determinado"], original["impacto"])
        self.assertEqual(r["resultado_filtro"], original["resultado"])
        self.assertEqual(r["accion_propuesta"], "AISLAR_NODO")                  # lo que se propuso
        self.assertEqual(self._aprobar(d, a, perfil)["impacto_determinado"], d["impacto_determinado"])

    def test_alternativa_conserva_el_ttl_del_filtro_original(self):
        from backend.tests.test_lateral import PERFIL
        perfil = {**PERFIL, "politicas_equipo": {"web-banking": {"ttl_defecto_min": 30}}}
        d, a, perfil = self._decision(perfil)
        self.assertEqual(d["accion_final"], "AISLAR_NODO")
        self.assertNotIn("ttl_min", d)                           # la sustitución lo sacó de la decisión
        r = self._aprobar(d, a, perfil, alternativa=True)
        self.assertEqual(r["orden"]["accion_id"], "BLOQUEAR_IP")
        self.assertEqual(r["orden"]["ttl_min"], 30)
        self.assertEqual(r["ttl_min"], 30)

    def test_aprobar_sin_lateral_no_anade_accion_elegida(self):
        r = lazo.aplicar_veredicto({"id_decision": "x", "activo": "objetivo-vuln", "accion_final": "BLOQUEAR_IP"},
                                   {"origen_ip": "1.2.3.4", "activo": "objetivo-vuln"}, y("perfil.yml"), CAT,
                                   lazo._EjecutorAuto(), "x", self.TS, veredicto="aprobar")
        self.assertNotIn("accion_elegida", r)

    def test_aprobar_lateral_no_aislable_no_anade_accion_elegida(self):
        # Revisión final I1: si el origen no se pudo aislar no hubo elección; la decisión es la de hoy.
        from backend.tests.test_lateral import PERFIL
        sin_gestion = {k: v for k, v in PERFIL.items() if k != "ip_gestion"}
        d, a, perfil = self._decision(sin_gestion)
        self.assertIs(d["lateral"]["aislable"], False)
        r = self._aprobar(d, a, perfil)
        self.assertEqual(r["orden"]["accion_id"], "BLOQUEAR_IP")
        self.assertNotIn("accion_elegida", r)
        self.assertEqual(r["lateral"]["origen"], "taquilla")         # el bloque sigue en la traza

    def test_pedir_por_terminal_ofrece_la_alternativa(self):
        from mdr.servicio import validacion
        d, a, _perfil = self._decision()
        salida = []
        respuestas = iter(["4", ""])                    # sin la opción 4, el «4» repregunta y el vacío rechaza
        v = validacion.pedir(d, a, leer=lambda *_: next(respuestas), escribir=salida.append)
        self.assertEqual(v, {"veredicto": "aprobar", "clase_nueva": None, "alternativa": True})
        self.assertTrue(any("4) solo bloquear su IP — en web-banking" in s for s in salida))

    def test_procesar_lazo_bloqueante_con_la_opcion_4(self):
        from backend.tests.test_lateral import PERFIL, alerta
        respuestas = iter(["4", ""])
        r = lazo.procesar_lazo(alerta(), {}, PERFIL, "t", CAT, lazo._EjecutorAuto(), "ID-1", self.TS,
                               leer=lambda *_: next(respuestas), escribir=lambda *_: None)
        self.assertEqual(r["orden"]["accion_id"], "BLOQUEAR_IP")
        self.assertEqual(r["accion_elegida"], "BLOQUEAR_IP")


if __name__ == "__main__":
    unittest.main()
