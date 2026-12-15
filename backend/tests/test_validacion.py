import os, unittest
from mdr.motor import impacto, perfil
from mdr.accion import catalogo
from mdr.servicio import validacion

DECISION = {"clase": "vp_intento_acceso", "prioridad": 3, "confianza": 0.5,
            "justificacion": "Alerta 5760 desde 192.168.1.10 ...", "accion_propuesta": "BLOQUEAR_IP",
            "accion_final": "BLOQUEAR_IP", "impacto": "localizado", "resultado_filtro": "veta"}
ALERTA = {"activo": "objetivo-vuln", "origen_ip": "192.168.1.10", "servicio": "ssh"}

CAT = catalogo.cargar_catalogo(os.path.join(os.path.dirname(__file__), "..", "mdr", "catalogo.yml"))
PERFIL_BANCARIO = perfil.cargar(os.path.join(os.path.dirname(__file__), "..", "mdr", "perfiles", "bancario.yml"))


class _Leer:
    """Lector de prueba: devuelve las respuestas en orden, ignorando el prompt (los dos menús —el de
    veredicto y el de clase— piden ambos 'Elige [1-N]', así que no se distinguen por el texto)."""
    def __init__(self, *respuestas):
        self.respuestas = list(respuestas)

    def __call__(self, prompt=""):
        return self.respuestas.pop(0)


class TestFiltroLegible(unittest.TestCase):
    """El valor de la traza (`resultado_filtro`) no cambia; lo que se muestra al analista dice qué
    pasa de verdad: `veta` con acción final es RETENIDA (se ejecuta si apruebas), sin ella es VETADA."""
    def _d(self, resultado, final="BLOQUEAR_IP", humano=True):
        return {"resultado_filtro": resultado, "accion_final": final, "requiere_humano": humano}

    def test_veta_con_accion_final_es_retenida(self):
        self.assertEqual(validacion.filtro_legible(self._d("veta")), "retenida — espera tu aprobación")

    def test_veta_sin_accion_final_es_vetada(self):
        self.assertEqual(validacion.filtro_legible(self._d("veta", final=None)),
                         "vetada — no se puede ejecutar")

    def test_permite_es_automatica(self):
        self.assertEqual(validacion.filtro_legible(self._d("permite", humano=False)), "automática")

    def test_degrada_dice_por_que_se_sustituye_y_si_espera(self):
        self.assertEqual(validacion.filtro_legible(self._d("degrada", final="CERRAR_PUERTO", humano=False)),
                         "degradada — se sustituye por CERRAR_PUERTO")
        self.assertEqual(validacion.filtro_legible(self._d("degrada", final="CERRAR_PUERTO")),
                         "degradada — se sustituye por CERRAR_PUERTO; espera tu aprobación")

    def test_sin_accion_y_valor_desconocido(self):
        self.assertEqual(validacion.filtro_legible(self._d("sin_accion", final=None, humano=False)), "sin acción")
        self.assertEqual(validacion.filtro_legible(self._d("otro")), "otro")

    def test_mostrar_ya_no_dice_veta_a_secas(self):
        txt = validacion.mostrar(DECISION, ALERTA)
        self.assertIn("Filtro: retenida — espera tu aprobación", txt)
        self.assertNotIn("Filtro: veta", txt)


class TestValidacion(unittest.TestCase):
    def test_una_accion_vetada_sin_sustituta_no_se_muestra_como_none(self):
        txt = validacion.mostrar({**DECISION, "accion_final": None}, ALERTA)
        self.assertNotIn("None", txt)
        self.assertIn("Acción final: ninguna (vetada)", txt)

    def test_mostrar_dice_si_el_modelo_respondio_y_se_descarto(self):
        d = {**DECISION, "justificacion_descartada": {"texto": "x", "motivo": "no citaba ningún dato de la alerta"}}
        self.assertIn("El modelo respondió, pero su texto se descartó: no citaba ningún dato de la alerta",
                      validacion.mostrar(d, ALERTA))

    def test_mostrar_incluye_lo_esencial(self):
        txt = validacion.mostrar(DECISION, ALERTA)
        for frag in ("vp_intento_acceso", "0.5", "BLOQUEAR_IP", "192.168.1.10", "objetivo-vuln"):
            self.assertIn(frag, txt)

    def test_mostrar_incluye_la_tecnica_mitre_estructurada(self):
        dec = dict(DECISION)
        dec["justificacion_estructurada"] = {"tecnica_mitre": ["T1110.001"], "accion_sugerida": "BLOQUEAR_IP"}
        txt = validacion.mostrar(dec, ALERTA)
        self.assertIn("Técnica MITRE", txt)
        self.assertIn("T1110.001", txt)
        self.assertIn("Acción sugerida", txt)

    def test_mostrar_incluye_la_consecuencia(self):
        dec = dict(DECISION)
        dec["impacto_determinado"] = {"motivo": "bloquea a puesto (activo interno: puesto de trabajo de un "
                                                "empleado) · 0 servicios detenidos"}
        txt = validacion.mostrar(dec, ALERTA)
        self.assertIn("Consecuencia: bloquea a puesto (activo interno", txt)

    def test_mostrar_sin_impacto_determinado_no_la_inventa(self):
        self.assertNotIn("Consecuencia", validacion.mostrar(DECISION, ALERTA))

    def test_mostrar_prefija_vetada_si_no_hay_accion_final(self):   # F5
        dec = dict(DECISION)
        dec["accion_final"] = None
        dec["impacto_determinado"] = {"motivo": "bloquea a la gestion del MDR"}
        txt = validacion.mostrar(dec, ALERTA)
        self.assertIn("Consecuencia: (vetada) bloquea a la gestion del MDR", txt)

    def test_mostrar_no_prefija_vetada_si_hay_accion_final(self):
        dec = dict(DECISION)
        dec["impacto_determinado"] = {"motivo": "bloquea a puesto · 0 servicios detenidos"}
        txt = validacion.mostrar(dec, ALERTA)
        self.assertIn("Consecuencia: bloquea a puesto", txt)
        self.assertNotIn("(vetada)", txt)

    def test_mostrar_incluye_la_cascada_del_perfil_bancario(self):   # M4: guardia end-to-end
        # Aislar el middleware del banco afecta en cascada a la API móvil y a la banca en línea
        # (bancario.yml declara depende_de: [middleware] en ambos): la traza debe llegar hasta el
        # texto que ve el analista, no solo hasta el dict interno.
        det = impacto.determinar("AISLAR_NODO", {}, "middleware", PERFIL_BANCARIO, CAT)
        dec = dict(DECISION, impacto_determinado=det, accion_final="AISLAR_NODO")
        txt = validacion.mostrar(dec, ALERTA)
        self.assertIn("en cascada: api-movil, web-banking", txt)

    def test_mostrar_cascada_se_ve_incluso_vetada(self):   # M4
        det = impacto.determinar("AISLAR_NODO", {}, "middleware", PERFIL_BANCARIO, CAT)
        dec = dict(DECISION, impacto_determinado=det, accion_final=None)
        txt = validacion.mostrar(dec, ALERTA)
        self.assertIn("(vetada)", txt)
        self.assertIn("en cascada: api-movil, web-banking", txt)

    # --- primer prompt (veredicto) por número: 1) aprobar 2) rechazar 3) reclasificar ---
    def test_pedir_aprobar_por_numero(self):
        v = validacion.pedir(DECISION, ALERTA, leer=_Leer("1"), escribir=lambda _: None)
        self.assertEqual(v["veredicto"], "aprobar")
        self.assertIsNone(v["clase_nueva"])

    def test_pedir_rechazar_por_numero(self):
        v = validacion.pedir(DECISION, ALERTA, leer=_Leer("2"), escribir=lambda _: None)
        self.assertEqual(v["veredicto"], "rechazar")

    def test_primer_prompt_invalido_repregunta(self):
        # un número fuera de rango no se cuela: repregunta; luego 1 -> aprobar
        v = validacion.pedir(DECISION, ALERTA, leer=_Leer("9", "1"), escribir=lambda _: None)
        self.assertEqual(v["veredicto"], "aprobar")

    def test_primer_prompt_en_blanco_es_rechazar(self):
        # Enter en blanco en el veredicto -> rechazar seguro (por defecto conservador)
        v = validacion.pedir(DECISION, ALERTA, leer=_Leer(""), escribir=lambda _: None)
        self.assertEqual(v["veredicto"], "rechazar")
        self.assertIsNone(v["clase_nueva"])

    # --- submenú de clase (reclasificar = 3) ---
    def test_pedir_reclasificar_captura_la_clase_por_numero(self):
        # RF-08: 3) reclasificar y luego 1) la primera clase distinta de la actual (fp_actividad_legitima).
        # Menú cerrado: sin typos ni clases inexistentes en el feedback (RF-12).
        v = validacion.pedir(DECISION, ALERTA, leer=_Leer("3", "1"), escribir=lambda _: None)
        self.assertEqual(v["veredicto"], "reclasificar")
        self.assertEqual(v["clase_nueva"], "fp_actividad_legitima")

    def test_menu_excluye_la_clase_actual_del_incidente(self):
        # Reclasificar es cambiar la clase, no repetirla: la actual no aparece en el submenú.
        salida = []
        validacion.pedir(DECISION, ALERTA, leer=_Leer("3", "1"), escribir=salida.append)
        menu = next(s for s in salida if s.startswith("Nueva clase:"))
        self.assertNotIn("vp_intento_acceso", menu)          # la clase actual del incidente
        for c in ("fp_actividad_legitima", "fp_exposicion_inexistente", "no_soportada"):
            self.assertIn(c, menu)

    def test_reclasificar_entrada_invalida_repregunta(self):
        # 3) reclasificar; en el submenú, 99 (fuera de rango, robusto a que crezca el menú) y 'dos' no
        # se cuelan -> repregunta; luego 2.
        v = validacion.pedir(DECISION, ALERTA, leer=_Leer("3", "99", "dos", "2"), escribir=lambda _: None)
        self.assertEqual(v["veredicto"], "reclasificar")
        self.assertEqual(v["clase_nueva"], "fp_exposicion_inexistente")   # la 2) del submenú

    def test_reclasificar_en_blanco_cancela_a_rechazar(self):
        # Enter en blanco en el submenú de clase = el analista se echa atrás -> rechazar, sin corregir.
        v = validacion.pedir(DECISION, ALERTA, leer=_Leer("3", ""), escribir=lambda _: None)
        self.assertEqual(v["veredicto"], "rechazar")
        self.assertIsNone(v["clase_nueva"])


class TestRecomendacion(unittest.TestCase):
    def test_mostrar_incluye_la_recomendacion(self):
        d = {**DECISION, "recomendacion": {"respuesta": "endurecer_servicio", "servicio": "rdp",
                                           "accion_sugerida": "CERRAR_SERVICIO", "ruta": None,
                                           "nota": "RDP expuesto: alto riesgo"}}
        txt = validacion.mostrar(d, ALERTA)
        self.assertIn("Recomendado:", txt)
        self.assertIn("rdp", txt)

    def test_mostrar_sin_recomendacion_no_pone_la_linea(self):
        self.assertNotIn("Recomendado:", validacion.mostrar(DECISION, ALERTA))

    def test_lateral_aislable_recomienda_aislar_el_origen(self):
        # Revisión final M4: con AISLAR_NODO del origen propuesto, «bloquear la IP atacante» contradecía la tarjeta.
        lat = {"origen": "taquilla", "atacado": "web-banking", "accion_original": "BLOQUEAR_IP", "aislable": True}
        rec = {"respuesta": "contener_origen", "accion_sugerida": "BLOQUEAR_IP", "ruta": None, "servicio": "ssh", "nota": ""}
        d = {**DECISION, "accion_final": "AISLAR_NODO", "lateral": lat, "recomendacion": rec}
        txt = validacion.mostrar(d, {**ALERTA, "activo": "web-banking"})
        self.assertIn("Recomendado: aislar el equipo de origen taquilla", txt)
        self.assertNotIn("bloquear la IP atacante", txt)
        # sin poder aislarlo, la recomendación es la de siempre
        d2 = {**DECISION, "lateral": {**lat, "aislable": False}, "recomendacion": rec}
        self.assertIn("contener el origen (bloquear la IP atacante)", validacion.mostrar(d2, ALERTA))

    def test_aislar_host_se_rotula_como_aislar_no_como_observar(self):
        # M2: la respuesta 'aislar_host' (FIM) se lee "aislar el host afectado"; antes era 'observar',
        # que renderizaba "observar/vigilar" y contradecía la acción de cuarentena de la tarjeta.
        d = {**DECISION, "recomendacion": {"respuesta": "aislar_host", "accion_sugerida": "AISLAR_NODO",
                                           "ruta": None, "servicio": None, "nota": "fichero crítico modificado"}}
        txt = validacion.mostrar(d, ALERTA)
        self.assertIn("aislar el host", txt)
        self.assertNotIn("observar", txt)

    def test_limitar_banda_se_rotula_como_acotar_la_banda(self):   # 7ª familia (DoS)
        d = {**DECISION, "recomendacion": {"respuesta": "limitar_banda", "accion_sugerida": "LIMITAR_BANDA",
                                           "ruta": None, "servicio": None, "nota": "flujo volumétrico"}}
        txt = validacion.mostrar(d, ALERTA)
        self.assertIn("acotar la banda", txt)

    def test_cortar_sesion_se_rotula_como_cortar_la_conexion(self):   # 8ª familia (acceso consumado)
        d = {**DECISION, "recomendacion": {"respuesta": "cortar_sesion", "accion_sugerida": "MATAR_CONEXION",
                                           "ruta": None, "servicio": None, "nota": "login tras fuerza bruta"}}
        txt = validacion.mostrar(d, ALERTA)
        self.assertIn("cortar la conexión", txt)


class TestTextoTerminal(unittest.TestCase):
    def test_sustituye_c0_c1_y_bidi(self):
        # Revisión de B3: los C1 de 8 bits (\x9b = CSI) y los overrides bidi (U+202E) también
        # manipulan la terminal; el filtro `>= " "` los dejaba pasar.
        v = validacion.texto_terminal
        self.assertEqual(v("a\x1b[2Jb"), "a·[2Jb")
        self.assertEqual(v("a\x9b2Jb"), "a·2Jb")
        self.assertEqual(v("a‮b"), "a·b")
        self.assertEqual(v("a\x7fb"), "a·b")
        self.assertEqual(v("con\ttab y ñ"), "con\ttab y ñ")   # lo legítimo pasa intacto
