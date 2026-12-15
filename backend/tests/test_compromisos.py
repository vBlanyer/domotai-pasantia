"""Pruebas del ciclo de vida de equipos posiblemente comprometidos (post-explotación) y sus 4 medidas lógicas."""
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from mdr.accion import catalogo as catm
from mdr.motor import analisis, triaje
from mdr.servicio import asistente_ia, compromisos, persistencia_db, stream, tablero, traza

PERFIL = {
    "version": "v1",
    "ip_gestion": "10.100.0.10",
    "origenes_legitimos": ["10.100.0.10", "10.20.0.20"],
    "redes_internas": ["10.10.0.0/24", "10.20.0.0/24", "10.100.0.0/24"],
    "activos": {
        "web-banking": {"ip": "10.10.0.10", "criticidad": "alta", "servicios_prestados": [443, 22]},
        "middleware": {"ip": "10.20.0.20", "criticidad": "media", "servicios_prestados": [22, 8080]},
        "core-db": {"ip": "10.20.0.30", "criticidad": "critica", "servicios_prestados": [5432, 22]},
        "fw-borde": {"ip": "10.10.0.1", "criticidad": "critica", "servicios_prestados": []},
    },
    "topologia": {
        "web-banking": {"ip": "10.10.0.10", "rol": "host_victima", "gateway": "fw-borde"},
        "middleware": {"ip": "10.20.0.20", "rol": "host_victima", "gateway": "fw-borde"},
        "core-db": {"ip": "10.20.0.30", "rol": "host_victima", "gateway": "fw-borde"},
        "fw-borde": {"ip": "10.10.0.1", "rol": "firewall_perimetral"},
    },
    "continuidad": {"reversibilidad_obligatoria": True, "no_cortar_gestion": True},
}

# Variante con contención automática: con PERFIL todo se retiene ya (impacto_localizado por defecto =
# humano_siempre), y una prueba de «no retiene» no distinguiría nada.
PERFIL_AUTO = {**PERFIL, "continuidad": {**PERFIL["continuidad"], "impacto_localizado": "automatica",
                                         "impacto_alcanza_servicio": "automatica"}}

HALLAZGOS = {
    "nodos": {
        "web-banking": [{"servicio": "ssh", "puerto": 22, "estado": "open"}, {"servicio": "https", "puerto": 443, "estado": "open"}],
        "middleware": [{"servicio": "ssh", "puerto": 22, "estado": "open"}],
        "core-db": [{"servicio": "ssh", "puerto": 22, "estado": "open"}],
    }
}

CATALOGO = catm.cargar_catalogo(os.path.join(os.path.dirname(__file__), "..", "mdr", "catalogo.yml"))


class TestCicloCompromisos(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta = os.path.join(self.tmp.name, "compromisos.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_apertura_automatica_postexplotacion_y_lateral_k1(self):
        # 1. Exfiltración en web-banking marca el activo destino
        dec_exfil = {
            "id_decision": "d1",
            "timestamp": "2026-12-14T10:00:00Z",
            "activo": "web-banking",
            "clase": "vp_exfiltracion",
            "contexto": {"origen_ip": "10.10.0.10"},
        }
        eventos = []
        cambios = compromisos.registrar_desde_decision(
            dec_exfil, perfil=PERFIL, ruta=self.ruta, escribir_traza=eventos.append, ahora="2026-12-14T10:00:05Z",
        )
        self.assertEqual(len(cambios), 1)
        self.assertEqual(cambios[0]["activo"], "web-banking")
        self.assertEqual(cambios[0]["estado_nuevo"], "posiblemente_comprometido")
        self.assertEqual(eventos[0]["tipo"], "compromiso_activo")

        # 2. Silencio de 10 días NO cierra automáticamente un equipo comprometido
        mapa_despues = compromisos.cargar(ruta=self.ruta, ahora="2026-12-24T10:00:00Z")
        self.assertEqual(mapa_despues["web-banking"]["estado"], "posiblemente_comprometido")

        # 3. Ataque lateral interno (K1): middleware (10.20.0.20) ataca a core-db -> marca middleware
        dec_lat = {
            "id_decision": "d2",
            "timestamp": "2026-12-14T10:05:00Z",
            "activo": "core-db",
            "clase": "vp_intento_acceso",
            "contexto": {"origen_ip": "10.20.0.20"},
        }
        cambios_lat = compromisos.registrar_desde_decision(
            dec_lat, perfil=PERFIL, ruta=self.ruta, ahora="2026-12-14T10:05:01Z",
        )
        self.assertEqual([c["activo"] for c in cambios_lat], ["middleware"])
        self.assertEqual(cambios_lat[0]["registro"]["motivo_inicial"], "movimiento_lateral_interno")

    def test_un_id_de_un_ciclo_cerrado_vuelve_a_marcar(self):
        # Visto al levantar la demo del 14/12: una traza nueva el mismo día vuelve a numerar desde 0001 y la
        # FIM nueva traía un id que ya figuraba en un ciclo cerrado del equipo: se descartaba por repetida.
        dec = {"id_decision": "BCO-20261214-0001", "timestamp": "2026-12-14T10:00:00Z", "activo": "middleware",
               "clase": "vp_integridad"}
        compromisos.registrar_desde_decision(dec, perfil=PERFIL, ruta=self.ruta, ahora="2026-12-14T10:00:01Z")
        compromisos.transicionar("middleware", "remediar", nota="no era nada", criterio="falso_positivo",
                                 perfil=PERFIL, ruta=self.ruta, ahora="2026-12-14T11:00:00Z")
        otra = {**dec, "timestamp": "2026-12-14T12:00:00Z"}
        cambios = compromisos.registrar_desde_decision(otra, perfil=PERFIL, ruta=self.ruta, ahora="2026-12-14T12:00:01Z")
        self.assertEqual([c["estado_nuevo"] for c in cambios], ["posiblemente_comprometido"])

    def test_la_misma_decision_dos_veces_en_el_ciclo_abierto_no_duplica(self):
        dec = {"id_decision": "d20", "timestamp": "2026-12-14T10:00:00Z", "activo": "middleware", "clase": "vp_integridad"}
        compromisos.registrar_desde_decision(dec, perfil=PERFIL, ruta=self.ruta, ahora="2026-12-14T10:00:01Z")
        self.assertEqual(compromisos.registrar_desde_decision(dec, perfil=PERFIL, ruta=self.ruta,
                                                              ahora="2026-12-14T10:00:02Z"), [])

    def test_remediacion_erradicado_vigilancia_reapertura_y_vencimiento(self):
        dec = {"id_decision": "d10", "timestamp": "2026-12-14T10:00:00Z", "activo": "middleware", "clase": "vp_acceso_consumado"}
        compromisos.registrar_desde_decision(dec, perfil=PERFIL, ruta=self.ruta, ahora="2026-12-14T10:00:00Z")

        # Validaciones fail-closed: sin nota o horas fuera de 24-72 falla
        with self.assertRaises(ValueError):
            compromisos.transicionar("middleware", "remediar", nota="", criterio="erradicado", ruta=self.ruta)
        with self.assertRaises(ValueError):
            compromisos.transicionar("middleware", "remediar", nota="ok", criterio="erradicado", horas_vigilancia=12, ruta=self.ruta)

        # Erradicado -> vigilancia 48 h
        reg, ev = compromisos.transicionar(
            "middleware", "remediar", nota="Proceso malicioso eliminado y claves SSH rotadas",
            criterio="erradicado", horas_vigilancia=48, verificaciones=["OBS_PROCESOS", "OBS_CONEXIONES"],
            operador="laura", perfil=PERFIL, ruta=self.ruta, ahora="2026-12-14T12:00:00Z",
        )
        self.assertEqual(reg["estado"], "vigilancia")
        self.assertEqual(reg["vigilancia_hasta"], "2026-12-16T12:00:00Z")
        self.assertEqual(ev["criterio"], "erradicado")
        self.assertEqual(ev["verificaciones"], ["OBS_PROCESOS", "OBS_CONEXIONES"])

        # Si llega otra señal durante vigilancia -> REAPERTURA automática
        dec2 = {"id_decision": "d11", "timestamp": "2026-12-15T08:00:00Z", "activo": "middleware", "clase": "vp_exfiltracion"}
        cambios = compromisos.registrar_desde_decision(dec2, perfil=PERFIL, ruta=self.ruta, ahora="2026-12-15T08:00:01Z")
        self.assertEqual(cambios[0]["evento"], "reapertura_automatica")
        self.assertEqual(cambios[0]["estado_nuevo"], "posiblemente_comprometido")
        self.assertEqual(cambios[0]["registro"]["reaperturas"], 1)

        # Erradicar de nuevo (24 h) y dejar vencer sin señales -> normal
        compromisos.transicionar(
            "middleware", "remediar", nota="Segunda limpieza + cron persistente borrado",
            criterio="erradicado", horas_vigilancia=24, verificaciones=["OBS_PUERTOS"], operador="laura", ruta=self.ruta, ahora="2026-12-15T10:00:00Z",
        )
        mapa_fin = compromisos.cargar(ruta=self.ruta, ahora="2026-12-16T11:00:00Z")
        self.assertEqual(mapa_fin["middleware"]["estado"], "normal")

    def test_cierre_directo_reconstruido_y_falso_positivo(self):
        compromisos.transicionar("web-banking", "marcar", nota="Hallazgo forense manual", operador="ana", ruta=self.ruta)
        reg, _ = compromisos.transicionar(
            "web-banking", "remediar", nota="Re-imaging desde plantilla dorada",
            criterio="reconstruido", operador="ana", ruta=self.ruta,
        )
        self.assertEqual(reg["estado"], "normal")
        self.assertEqual(reg["ultimo_criterio"], "reconstruido")


class TestMedidasLogicasMotorYStream(unittest.TestCase):
    def test_medida1_suspende_origen_legitimo_y_sube_prioridad(self):
        alerta = {
            "id_alerta": "a1", "timestamp": "2026-12-14T10:10:00Z", "regla_id": "5763",
            "activo": "web-banking", "servicio": "ssh", "familia": "acceso_credenciales",
            "origen_ip": "10.20.0.20", "mitre": ["T1110"],
        }
        # Sin compromiso: 10.20.0.20 está en origenes_legitimos -> fp_actividad_legitima
        ctx_normal = analisis.enriquecer(alerta, HALLAZGOS, PERFIL)
        clas_normal = analisis.clasificar(alerta, ctx_normal)
        self.assertTrue(ctx_normal["origen_legitimo"])
        self.assertEqual(clas_normal["clase"], "fp_actividad_legitima")

        # Con middleware marcado comprometido: confianza suspendida + prioridad elevada (+1)
        perfil_comp = {
            **PERFIL,
            "activos_comprometidos": {
                "middleware": {"activo": "middleware", "ip": "10.20.0.20", "estado": "posiblemente_comprometido", "desde": "2026-12-14T10:00:00Z"},
            },
        }
        # Contra activo de criticidad media para verificar +1 (de P3 -> P4)
        alerta_med = {**alerta, "activo": "middleware", "origen_ip": "10.20.0.20"}
        ctx_comp = analisis.enriquecer(alerta_med, HALLAZGOS, perfil_comp)
        clas_comp = analisis.clasificar(alerta_med, ctx_comp)
        self.assertFalse(ctx_comp["origen_legitimo"])
        self.assertTrue(ctx_comp["origen_legitimo_suspendido"])
        self.assertEqual(clas_comp["clase"], "vp_intento_acceso")
        self.assertEqual(clas_comp["prioridad"], 4)  # base 3 + 1 por origen comprometido

    def test_aviso_lleva_la_hora_corta(self):
        import time
        from unittest import mock
        with mock.patch.dict(os.environ, {"TZ": "America/Mexico_City"}):
            time.tzset()
            texto = analisis.aviso_compromiso({"activo_comprometido": {
                "activo": "web-banking", "estado": "posiblemente_comprometido", "desde": "2026-12-14T09:10:09-0600"}},
                "vp_intento_acceso", "BLOQUEAR_IP")["texto"]
        time.tzset()
        self.assertIn("desde 09:10", texto)
        self.assertNotIn("2026-12-14T", texto)

    def test_aviso_lleva_la_hora_local_del_servidor_como_la_consola(self):
        # un marcado a mano se guarda en UTC («Z»); el aviso lo dice en la hora local, la de la consola
        import time
        from unittest import mock
        with mock.patch.dict(os.environ, {"TZ": "America/Mexico_City"}):
            time.tzset()
            texto = analisis.aviso_compromiso({"activo_comprometido": {
                "activo": "web-banking", "estado": "posiblemente_comprometido", "desde": "2026-12-14T15:57:36Z"}},
                "vp_intento_acceso", "BLOQUEAR_IP")["texto"]
        time.tzset()
        self.assertIn("desde 09:57", texto)

    def test_nunca_relaja_ni_retiene(self):
        """RNF-C02: con equipos marcados nada se vuelve más permisivo. Contra el equipo atacado no cambia nada
        (D1); desde el origen comprometido solo endurece (deja de ser legítimo). La prioridad no baja."""
        import yaml
        with open(os.path.join(os.path.dirname(__file__), "..", "mdr", "familias.yml"), encoding="utf-8") as f:
            familias = sorted(yaml.safe_load(f))
        with tempfile.TemporaryDirectory() as td:
            ruta_comp = os.path.join(td, "compromisos.json")
            for equipo in ("web-banking", "middleware"):
                compromisos.transicionar(equipo, "marcar", nota="prueba", operador="laura", perfil=PERFIL_AUTO, ruta=ruta_comp,
                                         ahora="2026-12-14T10:00:00Z")
            perfil_vivo = stream.perfil_con_vigilancia(PERFIL_AUTO, None, ruta_comp)
            automaticas = 0
            for familia in familias:
                for origen in ("198.51.100.77", "10.20.0.20"):   # externo y el middleware marcado
                    with self.subTest(familia=familia, origen=origen):
                        alerta = {"id_alerta": f"r-{familia}", "timestamp": "2026-12-14T10:05:00Z", "regla_id": "1",
                                  "activo": "web-banking", "servicio": "ssh", "familia": familia,
                                  "origen_ip": origen, "destino_ip": "203.0.113.66", "mitre": []}
                        sin = triaje.procesar(alerta, HALLAZGOS, PERFIL_AUTO, "banco", CATALOGO, "r", alerta["timestamp"])
                        con = triaje.procesar(alerta, HALLAZGOS, perfil_vivo, "banco", CATALOGO, "r", alerta["timestamp"])
                        self.assertGreaterEqual(con.get("prioridad") or 0, sin.get("prioridad") or 0)
                        if origen == "198.51.100.77":
                            # equipo atacado comprometido (D1): ni retiene ni relaja, nada cambia
                            for campo in ("accion_final", "requiere_humano", "resultado_filtro"):
                                self.assertEqual(con.get(campo), sin.get(campo), campo)
                            automaticas += bool(sin.get("accion_final") and not sin.get("requiere_humano"))
                        else:
                            # origen comprometido: deja de ser legítimo (RF-C07a), así que puede endurecer
                            # (acción nueva, analista), pero nunca hace solo algo que sin compromiso no hacía
                            if con.get("accion_final") and not con.get("requiere_humano"):
                                self.assertEqual(con.get("accion_final"), sin.get("accion_final"))
                                self.assertFalse(sin.get("requiere_humano"))
                            if sin.get("requiere_humano"):
                                self.assertTrue(con.get("requiere_humano"))
            self.assertGreater(automaticas, 0)   # la prueba distingue: hay contenciones automáticas que retener

    def test_medida2_avisa_sin_retener_y_stream_no_suprime(self):
        with tempfile.TemporaryDirectory() as td:
            ruta_comp = os.path.join(td, "compromisos.json")
            ruta_traza = os.path.join(td, "traza.jsonl")
            # Marcar web-banking como comprometido
            compromisos.transicionar(
                "web-banking", "marcar", nota="Exfiltración C2 detectada",
                operador="laura", perfil=PERFIL_AUTO, ruta=ruta_comp, ahora="2026-12-14T10:00:00Z",
            )
            perfil_vivo = stream.perfil_con_vigilancia(PERFIL_AUTO, None, ruta_comp)
            alerta = {
                "id_alerta": "a2", "timestamp": "2026-12-14T10:05:00Z", "regla_id": "5763",
                "activo": "web-banking", "servicio": "ssh", "familia": "acceso_credenciales",
                "origen_ip": "198.51.100.77", "mitre": ["T1110"],
            }
            dec = triaje.procesar(alerta, HALLAZGOS, perfil_vivo, "banco", CATALOGO, "d2", alerta["timestamp"])
            sin = triaje.procesar(alerta, HALLAZGOS, PERFIL_AUTO, "banco", CATALOGO, "d2", alerta["timestamp"])
            self.assertFalse(sin["requiere_humano"])                            # sin compromiso: automática
            self.assertEqual(dec["requiere_humano"], sin["requiere_humano"])   # D1: avisa, no retiene
            self.assertTrue(dec["compromiso_contexto"]["sugerir_aislar"])
            self.assertIn("AISLAR_NODO", dec["compromiso_contexto"]["texto"])

            # En stream.ejecutar: dos alertas idénticas contra equipo comprometido NO se suprimen en silencio
            lineas = [
                json.dumps({"id": "1", "timestamp": "2026-12-14T10:05:00+0000", "rule": {"id": "5763", "level": 10, "groups": ["sshd", "authentication_failures"]}, "agent": {"name": "web-banking"}, "predecoder": {"hostname": "web-banking"}, "data": {"srcip": "198.51.100.77"}}),
                json.dumps({"id": "2", "timestamp": "2026-12-14T10:05:10+0000", "rule": {"id": "5763", "level": 10, "groups": ["sshd", "authentication_failures"]}, "agent": {"name": "web-banking"}, "predecoder": {"hostname": "web-banking"}, "data": {"srcip": "198.51.100.77"}}),
            ]
            with open(ruta_traza, "w", encoding="utf-8") as f:
                res = stream.ejecutar(
                    lineas, HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"),
                    salida_traza=f, escribir=lambda *_: None, leer=lambda *_: "2",
                    suprimir=True, ruta_traza=ruta_traza, ruta_compromisos=ruta_comp,
                    perfil_fn=lambda: stream.perfil_con_vigilancia(PERFIL, None, ruta_comp),
                )
            self.assertEqual(res["suprimidas"], 0)
            self.assertEqual(res["incidentes"], 2)


class TestPrioridadElevadaHonesta(unittest.TestCase):
    """«prioridad elevada +1» solo cuando el número subió de verdad: no si ya estaba en el máximo, ni en una
    tarjeta decidida antes de marcar el equipo (Aprobaciones recalcula el aviso al mostrarla)."""
    MAPA = {"middleware": {"activo": "middleware", "ip": "10.20.0.20", "estado": "posiblemente_comprometido",
                           "desde": "2026-12-14T10:00:00Z"}}
    ALERTA = {"id_alerta": "a1", "timestamp": "2026-12-14T10:10:00Z", "regla_id": "5763", "servicio": "ssh",
              "familia": "acceso_credenciales", "origen_ip": "10.20.0.20", "mitre": ["T1110"]}

    def _decidir(self, activo):
        alerta = {**self.ALERTA, "activo": activo}
        return triaje.procesar(alerta, HALLAZGOS, {**PERFIL, "activos_comprometidos": self.MAPA}, "t", CATALOGO,
                               "T-1", alerta["timestamp"])

    def test_sube_de_3_a_4_y_lo_dice(self):
        d = self._decidir("middleware")                     # criticidad media: base 3
        self.assertEqual(d["prioridad"], 4)
        self.assertTrue(d["compromiso_contexto"]["prioridad_elevada"])
        self.assertIn("prioridad subida de 3 a 4", d["compromiso_contexto"]["texto"])

    def test_en_el_maximo_no_dice_que_sube(self):
        d = self._decidir("core-db")                        # criticidad crítica: ya en 4 sin compromiso
        self.assertEqual(d["prioridad"], 4)
        self.assertFalse(d["compromiso_contexto"]["prioridad_elevada"])
        self.assertNotIn("+1", d["compromiso_contexto"]["texto"])
        self.assertIn("prioridad ya en el máximo (4)", d["compromiso_contexto"]["texto"])

    def test_la_tarjeta_decidida_antes_de_marcar_no_dice_que_subio(self):
        # decidida sin compromiso (sin compromiso_contexto); el equipo se marca después
        dec = {"clase": "vp_intento_acceso", "prioridad": 3, "accion_final": "BLOQUEAR_IP"}
        alerta = {**self.ALERTA, "activo": "middleware"}
        ctx = tablero._compromiso_para_pendiente(dec, alerta, PERFIL, self.MAPA)
        self.assertFalse(ctx["prioridad_elevada"])
        self.assertNotIn("+1", ctx["texto"])
        self.assertIn("marcado después de esta decisión", ctx["texto"])


class TestQuienSeMarcaYQuienSeDesmarca(unittest.TestCase):
    """D2 (reclasificar como FP desmarca; rechazar no) y D3 (lateral solo desde activos internos)."""

    def _decision_lateral(self, origen_ip):
        return {"id_decision": "L-1", "clase": "vp_intento_acceso", "activo": "core-db",
                "timestamp": "2026-12-14T10:00:00Z", "contexto": {"origen_ip": origen_ip}}

    def test_lateral_no_marca_dispositivos_de_red(self):
        disp = compromisos.detectar_disparadores(self._decision_lateral("10.10.0.1"), perfil=PERFIL)   # fw-borde
        self.assertNotIn("fw-borde", [d["activo"] for d in disp])

    def test_lateral_marca_activo_interno(self):
        disp = compromisos.detectar_disparadores(self._decision_lateral("10.20.0.20"), perfil=PERFIL)  # middleware
        d = next(d for d in disp if d["activo"] == "middleware")
        self.assertEqual(d["motivo"], "movimiento_lateral_interno")

    def test_post_explotacion_no_marca_dispositivos_de_red_ni_desconocidos(self):
        # revisión final, punto 7: el activo de una alerta puede ser un sensor de borde o un nombre sin resolver
        fim = {"id_decision": "X-1", "clase": "vp_integridad", "timestamp": "2026-12-14T10:00:00Z"}
        self.assertEqual(compromisos.detectar_disparadores({**fim, "activo": "desconocido"}, perfil=PERFIL), [])
        self.assertEqual(compromisos.detectar_disparadores({**fim, "activo": "fw-borde"}, perfil=PERFIL), [])

    def test_exfiltracion_vista_en_el_borde_marca_el_origen_interno(self):
        dec = {"id_decision": "X-2", "clase": "vp_exfiltracion", "activo": "fw-borde",
               "timestamp": "2026-12-14T10:00:00Z", "contexto": {"origen_ip": "10.10.0.10"}}
        disp = compromisos.detectar_disparadores(dec, perfil=PERFIL)
        self.assertEqual([(d["activo"], d["motivo"]) for d in disp], [("web-banking", "vp_exfiltracion")])

    def _marcar_por(self, ruta, *ids):
        for i, id_dec in enumerate(ids):
            compromisos.registrar_desde_decision(
                {"id_decision": id_dec, "clase": "vp_exfiltracion", "activo": "web-banking",
                 "timestamp": f"2026-12-14T10:0{i}:00Z"}, perfil=PERFIL, ruta=ruta, ahora=f"2026-12-14T10:0{i}:05Z")

    def test_reclasificar_fp_desmarca_si_era_la_unica_senal(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "c.json")
            self._marcar_por(ruta, "D-1")
            trazas = []
            cambios = compromisos.anular_por_reclasificacion("D-1", operador="laura", ruta=ruta,
                                                             escribir_traza=trazas.append, ahora="2026-12-14T11:00:00Z")
            reg = compromisos.cargar(ruta=ruta)["web-banking"]
            self.assertEqual(reg["estado"], "normal")
            self.assertEqual(reg["historial"][-1]["evento"], "anulado_por_reclasificacion")
            self.assertEqual(reg["cerrado_en"], "2026-12-14T11:00:00Z")
            self.assertEqual([c["estado_nuevo"] for c in cambios], ["normal"])
            self.assertEqual(trazas[0]["tipo"], "compromiso_activo")
            self.assertEqual(trazas[0]["id_decision_origen"], "D-1")
            self.assertEqual(trazas[0]["operador"], "laura")

    def test_reclasificar_fp_con_mas_senales_no_desmarca(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "c.json")
            self._marcar_por(ruta, "D-1", "D-2")
            cambios = compromisos.anular_por_reclasificacion("D-1", ruta=ruta, ahora="2026-12-14T11:00:00Z")
            reg = compromisos.cargar(ruta=ruta)["web-banking"]
            self.assertEqual(reg["estado"], "posiblemente_comprometido")
            self.assertFalse(any(d.get("id_decision") == "D-1" for d in reg["disparadores"]))
            self.assertEqual(reg["historial"][-1]["evento"], "senal_retirada")
            self.assertEqual([c["evento"] for c in cambios], ["senal_retirada"])

    def test_reclasificar_fp_no_desmarca_un_marcado_manual(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "c.json")
            compromisos.transicionar("web-banking", "marcar", nota="lo vi yo", operador="ana", perfil=PERFIL,
                                     ruta=ruta, ahora="2026-12-14T09:00:00Z")
            self._marcar_por(ruta, "D-1")
            compromisos.anular_por_reclasificacion("D-1", ruta=ruta, ahora="2026-12-14T11:00:00Z")
            self.assertEqual(compromisos.cargar(ruta=ruta)["web-banking"]["estado"], "posiblemente_comprometido")

    def test_marcado_manual_se_respeta_con_zona_positiva(self):
        # apertura con la hora de Wazuh en +0100 (09:30Z); marcado manual a las 09:45Z: comparar como texto
        # daba «manual anterior a la apertura» y el FP deshacía el juicio del analista
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "c.json")
            compromisos.registrar_desde_decision(
                {"id_decision": "D-1", "clase": "vp_exfiltracion", "activo": "web-banking",
                 "timestamp": "2026-12-14T10:30:00+0100"}, perfil=PERFIL, ruta=ruta, ahora="2026-12-14T09:30:05Z")
            compromisos.transicionar("web-banking", "marcar", nota="lo vi yo", operador="laura", perfil=PERFIL,
                                     ruta=ruta, ahora="2026-12-14T09:45:00Z")
            compromisos.anular_por_reclasificacion("D-1", ruta=ruta, ahora="2026-12-14T10:00:00Z")
            self.assertEqual(compromisos.cargar(ruta=ruta)["web-banking"]["estado"], "posiblemente_comprometido")

    def test_fp_en_un_segundo_ciclo_desmarca(self):
        # D-1 marca, se cierra como FP; D-2 lo vuelve a marcar: reclasificar D-2 lo desmarca (RF-C06)
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "c.json")
            self._marcar_por(ruta, "D-1")
            compromisos.transicionar("web-banking", "remediar", criterio="falso_positivo", nota="cambio autorizado",
                                     perfil=PERFIL, ruta=ruta, ahora="2026-12-14T10:30:00Z")
            compromisos.registrar_desde_decision(
                {"id_decision": "D-2", "clase": "vp_exfiltracion", "activo": "web-banking",
                 "timestamp": "2026-12-14T11:00:00Z"}, perfil=PERFIL, ruta=ruta, ahora="2026-12-14T11:00:05Z")
            cambios = compromisos.anular_por_reclasificacion("D-2", ruta=ruta, ahora="2026-12-14T11:30:00Z")
            self.assertEqual(compromisos.cargar(ruta=ruta)["web-banking"]["estado"], "normal")
            self.assertEqual([c["evento"] for c in cambios], ["anulado_por_reclasificacion"])

    def test_anular_no_toca_equipos_ya_cerrados(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "c.json")
            self._marcar_por(ruta, "D-1")
            compromisos.transicionar("web-banking", "remediar", criterio="falso_positivo", nota="x",
                                     perfil=PERFIL, ruta=ruta, ahora="2026-12-14T10:30:00Z")
            self.assertEqual(compromisos.anular_por_reclasificacion("D-1", ruta=ruta), [])

    def test_anular_una_decision_que_no_marco_nada_no_cambia_nada(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "c.json")
            self._marcar_por(ruta, "D-1")
            self.assertEqual(compromisos.anular_por_reclasificacion("D-9", ruta=ruta), [])
            self.assertEqual(compromisos.cargar(ruta=ruta)["web-banking"]["estado"], "posiblemente_comprometido")

    def _stream_web_exfil(self, td):
        """Una exfiltración desde web-banking que va a Aprobaciones (PERFIL retiene); devuelve (estado, pid, ruta)."""
        ruta_comp = os.path.join(td, "compromisos.json")
        linea = json.dumps({"id": "e1", "timestamp": "2026-12-14T10:05:00+0000",
                            "rule": {"id": "100700", "level": 12, "groups": ["ids", "attack", "c2"]},
                            "agent": {"name": "web-banking"}, "predecoder": {"hostname": "web-banking"},
                            "data": {"srcip": "10.10.0.10", "dstip": "203.0.113.66"}})
        estado = tablero.EstadoTablero()
        stream.ejecutar([linea, None], HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"),
                        salida_traza=io.StringIO(), escribir=lambda *_: None, estado_web=estado,
                        ruta_compromisos=ruta_comp, perfil_fn=lambda: stream.perfil_con_vigilancia(PERFIL, None, ruta_comp))
        pend = estado.decisiones_pendientes()
        self.assertEqual(len(pend), 1)
        self.assertEqual(compromisos.cargar(ruta=ruta_comp)["web-banking"]["estado"], "posiblemente_comprometido")
        return estado, pend[0]["id"], ruta_comp

    def test_rechazar_no_desmarca(self):
        with tempfile.TemporaryDirectory() as td:
            estado, pid, ruta_comp = self._stream_web_exfil(td)
            self.assertTrue(estado.resolver_decision(pid, "2", operador="laura"))   # rechazar
            self.assertEqual(compromisos.cargar(ruta=ruta_comp)["web-banking"]["estado"], "posiblemente_comprometido")

    def test_reclasificar_fp_en_stream_desmarca(self):
        with tempfile.TemporaryDirectory() as td:
            estado, pid, ruta_comp = self._stream_web_exfil(td)
            self.assertTrue(estado.resolver_decision(pid, "3", operador="laura"))   # reclasificar -> clases
            clases = estado.ver_decision(pid)["clases"]
            i = next(n for n, c in enumerate(clases, 1) if c.startswith("fp_"))
            self.assertTrue(estado.resolver_decision(pid, str(i), operador="laura"))
            reg = compromisos.cargar(ruta=ruta_comp)["web-banking"]
            self.assertEqual(reg["estado"], "normal")
            self.assertEqual(reg["historial"][-1]["evento"], "anulado_por_reclasificacion")


class TestReaperturaConTarjetaPendiente(unittest.TestCase):
    """Visto en vivo (14/12): la FIM repetida durante la vigilancia se plegaba sobre la tarjeta FIM
    original, aún pendiente, y el equipo no se reabría."""

    def _fim(self, n):
        return json.dumps({"id": f"f{n}", "timestamp": f"2026-12-14T10:0{n}:00+0000",
                           "rule": {"id": "100400", "level": 10, "groups": ["syscheck"]},
                           "agent": {"name": "middleware"}, "predecoder": {"hostname": "middleware"},
                           "full_log": "ossec-fim[1200]: integridad: checksum de '/etc/x' cambiado"})

    def test_fim_durante_la_vigilancia_reabre_aunque_su_tarjeta_siga_pendiente(self):
        with tempfile.TemporaryDirectory() as td:
            ruta_comp = os.path.join(td, "compromisos.json")
            estado = tablero.EstadoTablero()
            from mdr.servicio import identificador
            # un solo numerador, como en el daemon (dos ejecutar() repetirían el id 0001)
            kw = dict(salida_traza=io.StringIO(), escribir=lambda *_: None, estado_web=estado,
                      ruta_compromisos=ruta_comp, perfil_fn=lambda: stream.perfil_con_vigilancia(PERFIL, None, ruta_comp),
                      numerador=identificador.Numerador(identificador.prefijo_de(PERFIL)))
            stream.ejecutar([self._fim(1), None], HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"), **kw)
            self.assertEqual(compromisos.cargar(ruta=ruta_comp)["middleware"]["estado"], "posiblemente_comprometido")
            compromisos.transicionar("middleware", "remediar", nota="limpio", criterio="erradicado",
                                     verificaciones=["OBS_PROCESOS"], perfil=PERFIL, ruta=ruta_comp)
            self.assertEqual(compromisos.cargar(ruta=ruta_comp)["middleware"]["estado"], "vigilancia")
            stream.ejecutar([self._fim(2), None], HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"), **kw)
            reg = compromisos.cargar(ruta=ruta_comp)["middleware"]
            self.assertEqual(reg["estado"], "posiblemente_comprometido")
            self.assertEqual(reg["reaperturas"], 1)
            # la decisión que reabre tiene su propia tarjeta y está en la traza (revisión final, punto 1)
            origen = reg["disparadores"][-1]["id_decision"]
            self.assertIn(origen, [p["decision"]["id_decision"] for p in estado.decisiones_pendientes()])
            traza_txt = kw["salida_traza"].getvalue()
            self.assertIn(f'"id_decision": "{origen}"', traza_txt)
            # y una tercera FIM se suma a la tarjeta nueva, no a la de antes de remediar
            stream.ejecutar([self._fim(3), None], HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"), **kw)
            self.assertEqual(len(estado.decisiones_pendientes()), 2)

    def test_fim_tras_cerrar_como_falso_positivo_vuelve_a_marcar_aunque_su_tarjeta_siga_pendiente(self):
        # Prueba de QA del 14/12 (fallo 1): el compromiso se cerró como falso positivo con la tarjeta que lo
        # abrió aún en cola; la FIM nueva se sumaba a esa tarjeta y el equipo se quedaba en normal.
        with tempfile.TemporaryDirectory() as td:
            ruta_comp = os.path.join(td, "compromisos.json")
            estado = tablero.EstadoTablero()
            from mdr.servicio import identificador
            kw = dict(salida_traza=io.StringIO(), escribir=lambda *_: None, estado_web=estado,
                      ruta_compromisos=ruta_comp, perfil_fn=lambda: stream.perfil_con_vigilancia(PERFIL, None, ruta_comp),
                      numerador=identificador.Numerador(identificador.prefijo_de(PERFIL)))
            stream.ejecutar([self._fim(1), None], HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"), **kw)
            compromisos.transicionar("middleware", "remediar", nota="no era nada", criterio="falso_positivo",
                                     perfil=PERFIL, ruta=ruta_comp)
            self.assertEqual(compromisos.cargar(ruta=ruta_comp)["middleware"]["estado"], "normal")
            stream.ejecutar([self._fim(2), None], HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"), **kw)
            self.assertEqual(compromisos.cargar(ruta=ruta_comp)["middleware"]["estado"], "posiblemente_comprometido")
            self.assertEqual(len(estado.decisiones_pendientes()), 2)
            # lo que llega después se suma a la tarjeta nueva
            stream.ejecutar([self._fim(3), None], HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"), **kw)
            self.assertEqual(len(estado.decisiones_pendientes()), 2)

    def test_tras_reiniciar_la_tarjeta_restaurada_de_antes_del_cierre_no_absorbe(self):
        # El caso de QA tal cual: cierre como falso positivo, reinicio del daemon (la tarjeta vuelve a la
        # cola con su hora de encolado original) y FIM nueva.
        with tempfile.TemporaryDirectory() as td:
            ruta_comp = os.path.join(td, "compromisos.json")
            from mdr.servicio import identificador
            traza1 = io.StringIO()
            kw = dict(escribir=lambda *_: None, ruta_compromisos=ruta_comp,
                      perfil_fn=lambda: stream.perfil_con_vigilancia(PERFIL, None, ruta_comp))
            stream.ejecutar([self._fim(1), None], HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"),
                            salida_traza=traza1, estado_web=tablero.EstadoTablero(), **kw)
            compromisos.transicionar("middleware", "remediar", nota="no era nada", criterio="falso_positivo",
                                     perfil=PERFIL, ruta=ruta_comp)
            previos = [json.loads(l) for l in traza1.getvalue().splitlines() if l.strip()]
            restaurables, _ = stream.pendientes_restaurables(previos)
            self.assertEqual(len(restaurables), 1)
            estado = tablero.EstadoTablero()
            stream.ejecutar([self._fim(2), None], HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"),
                            salida_traza=io.StringIO(), estado_web=estado, restaurar=restaurables,
                            numerador=identificador.desde_traza(previos, identificador.prefijo_de(PERFIL)), **kw)
            self.assertEqual(compromisos.cargar(ruta=ruta_comp)["middleware"]["estado"], "posiblemente_comprometido")
            self.assertEqual(len(estado.decisiones_pendientes()), 2)

    def test_una_tarjeta_encolada_despues_del_cierre_sigue_recogiendo_repeticiones(self):
        with tempfile.TemporaryDirectory() as td:
            ruta_comp = os.path.join(td, "compromisos.json")
            compromisos.transicionar("middleware", "marcar", nota="baliza", perfil=PERFIL, ruta=ruta_comp)
            compromisos.transicionar("middleware", "remediar", nota="no era nada", criterio="falso_positivo",
                                     perfil=PERFIL, ruta=ruta_comp, ahora="2026-12-14T09:00:00Z")
            estado = tablero.EstadoTablero()
            kw = dict(salida_traza=io.StringIO(), escribir=lambda *_: None, estado_web=estado,
                      ruta_compromisos=ruta_comp, perfil_fn=lambda: stream.perfil_con_vigilancia(PERFIL, None, ruta_comp))
            stream.ejecutar([self._fim(1), self._fim(2), None], HALLAZGOS, PERFIL, "banco", CATALOGO,
                            lambda *_: (0, "ok"), **kw)
            self.assertEqual(len(estado.decisiones_pendientes()), 1)

    def test_sin_vigilancia_la_repeticion_se_suma_a_su_tarjeta(self):
        with tempfile.TemporaryDirectory() as td:
            ruta_comp = os.path.join(td, "compromisos.json")
            estado = tablero.EstadoTablero()
            kw = dict(salida_traza=io.StringIO(), escribir=lambda *_: None, estado_web=estado,
                      ruta_compromisos=ruta_comp, perfil_fn=lambda: stream.perfil_con_vigilancia(PERFIL, None, ruta_comp))
            stream.ejecutar([self._fim(1), self._fim(2), None], HALLAZGOS, PERFIL, "banco", CATALOGO,
                            lambda *_: (0, "ok"), **kw)
            self.assertEqual(len(estado.decisiones_pendientes()), 1)


class TestApiRbacYPersistenciaDb(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta_traza = os.path.join(self.tmp.name, "traza.jsonl")
        self.ruta_comp = os.path.join(self.tmp.name, "compromisos.json")
        self.db_url = f"sqlite:///{os.path.join(self.tmp.name, 'mdr.db')}"
        self.puente = persistencia_db.abrir_desde_entorno(ruta_traza=self.ruta_traza, url=self.db_url)
        op_an = self.puente.crear_operador_con_token("ana_lectura", rol="analista")
        op_op = self.puente.crear_operador_con_token("carlos_op", rol="operador")
        self.tok_an = op_an["token"]["token_plano"]
        self.tok_op = op_op["token"]["token_plano"]

        self.estado = tablero.EstadoTablero()
        self.traza_f = traza.abrir_append(self.ruta_traza)
        self.cadena = traza.Cadena(self.traza_f, ruta=self.ruta_traza, puente_db=self.puente)
        self.estado.fijar_auditor(self.cadena.escribir)

        self.srv = tablero.crear_servidor(
            self.estado, self.ruta_traza, puerto=0, async_web=True, perfil=PERFIL,
            catalogo=CATALOGO, compromisos_ruta=self.ruta_comp, puente_db=self.puente,
        )
        self.puerto = self.srv.server_address[1]
        self.hilo = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.hilo.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.traza_f.close()
        self.puente.cerrar()
        self.tmp.cleanup()

    def _req(self, metodo, ruta, token, cuerpo=None):
        data = json.dumps(cuerpo).encode("utf-8") if cuerpo is not None else None
        headers = {"Authorization": f"Bearer {token}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"http://127.0.0.1:{self.puerto}{ruta}", data=data, headers=headers, method=metodo)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_rbac_api_red_pendientes_asistente_ia_y_traza_sha256(self):
        # Analista puede leer GET /api/compromisos pero NO escribir POST /api/compromisos (403)
        st, body = self._req("GET", "/api/compromisos", self.tok_an)
        self.assertEqual(st, 200)
        self.assertEqual(body, [])

        st, body = self._req("POST", "/api/compromisos", self.tok_an, {
            "activo": "web-banking", "accion": "marcar", "nota": "Intento de analista",
        })
        self.assertEqual(st, 403)
        self.assertEqual(body["rol_requerido"], "operador")

        # Operador marca web-banking como comprometido -> 200 + traza SHA-256 + auditoría BD
        st, body = self._req("POST", "/api/compromisos", self.tok_op, {
            "activo": "web-banking", "accion": "marcar", "nota": "Baliza C2 confirmada en proxy",
        })
        self.assertEqual(st, 200)
        self.assertEqual(body["registro"]["estado"], "posiblemente_comprometido")

        # GET /api/red expone `compromiso` en el nodo web-banking
        st, red = self._req("GET", "/api/red", self.tok_an)
        self.assertEqual(st, 200)
        nodo_wb = next(n for n in red["nodos"] if n["nombre"] == "web-banking")
        self.assertEqual(nodo_wb["compromiso"]["estado"], "posiblemente_comprometido")

        # Asistente IA incluye `activos_comprometidos_abiertos`
        snap, res = asistente_ia.recopilar_contexto(self.srv)
        self.assertIn("web-banking", snap["posibles_equipos_vulnerados_o_comprometidos"]["activos_comprometidos_abiertos"])
        self.assertEqual(res["activos_comprometidos_abiertos"], 1)

        # Operador remedia -> vigilancia 48 h; la cadena SHA-256 y la BD siguen válidas
        st, body = self._req("POST", "/api/compromisos", self.tok_op, {
            "activo": "web-banking", "accion": "remediar", "criterio": "erradicado",
            "horas_vigilancia": 48, "verificaciones": ["OBS_PROCESOS", "OBS_PUERTOS"],
            "nota": "Backdoor eliminado y verificado",
        })
        self.assertEqual(st, 200)
        self.assertEqual(body["registro"]["estado"], "vigilancia")

        ver = traza.verificar(traza.leer_registros(self.ruta_traza))
        self.assertTrue(ver["valida"])
        self.assertEqual(ver["n"], 2)
        self.assertTrue(self.puente.verificar_cadena()["valida"])

    def test_erradicado_sin_verificaciones_es_400(self):
        self._req("POST", "/api/compromisos", self.tok_op, {"activo": "web-banking", "accion": "marcar", "nota": "C2"})
        remediar = {"activo": "web-banking", "accion": "remediar", "criterio": "erradicado",
                    "horas_vigilancia": 48, "nota": "limpio"}
        st, body = self._req("POST", "/api/compromisos", self.tok_op, {**remediar, "verificaciones": []})
        self.assertEqual(st, 400)
        self.assertIn("erradicado exige al menos una verificación de solo lectura "
                      "(OBS_PROCESOS, OBS_CONEXIONES u OBS_PUERTOS)", json.dumps(body, ensure_ascii=False))
        st, body = self._req("POST", "/api/compromisos", self.tok_op, {**remediar, "verificaciones": ["OBS_PROCESOS"]})
        self.assertEqual(st, 200)
        self.assertEqual(body["registro"]["estado"], "vigilancia")


class TestVencimientoEnLaTraza(unittest.TestCase):
    """Revisión final, punto 4: el paso vigilancia → normal (el equipo «se da por limpio») queda en la traza."""

    def tearDown(self):
        compromisos.fijar_auditor(None)

    def test_vencimiento_de_la_vigilancia_deja_registro(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "c.json")
            compromisos.transicionar("web-banking", "marcar", nota="x", perfil=PERFIL, ruta=ruta,
                                     ahora="2026-12-14T10:00:00Z")
            compromisos.transicionar("web-banking", "remediar", criterio="erradicado", horas_vigilancia=24,
                                     verificaciones=["OBS_PROCESOS"], nota="limpio", perfil=PERFIL, ruta=ruta,
                                     ahora="2026-12-14T10:05:00Z")
            ev = []
            compromisos.fijar_auditor(ev.append)
            compromisos.cargar(ruta=ruta, ahora="2026-12-15T11:00:00Z")
            self.assertEqual([(e["tipo"], e["evento"], e["estado_anterior"], e["estado_nuevo"]) for e in ev],
                             [("compromiso_activo", "vigilancia_completada", "vigilancia", "normal")])
            compromisos.cargar(ruta=ruta, ahora="2026-12-15T12:00:00Z")
            self.assertEqual(len(ev), 1)       # una sola vez

    def test_un_auditor_que_falla_no_rompe_la_lectura(self):
        import contextlib
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "c.json")
            compromisos.transicionar("web-banking", "marcar", nota="x", perfil=PERFIL, ruta=ruta, ahora="2026-12-14T10:00:00Z")
            compromisos.transicionar("web-banking", "remediar", criterio="erradicado", horas_vigilancia=24,
                                     verificaciones=["OBS_PROCESOS"], nota="l", perfil=PERFIL, ruta=ruta,
                                     ahora="2026-12-14T10:05:00Z")
            def roto(_):
                raise ValueError("I/O operation on closed file")
            compromisos.fijar_auditor(roto)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(compromisos.cargar(ruta=ruta, ahora="2026-12-16T00:00:00Z")["web-banking"]["estado"], "normal")

    def test_ejecutar_fija_el_auditor_de_la_traza(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "c.json")
            stream.ejecutar([], HALLAZGOS, PERFIL, "banco", CATALOGO, lambda *_: (0, "ok"),
                            salida_traza=io.StringIO(), escribir=lambda *_: None, ruta_compromisos=ruta)
            self.assertIsNotNone(compromisos._AUDITOR)


class TestFicheroDeCompromisos(unittest.TestCase):
    """RNF-C03/RNF-C04: el fichero queda 0600 y uno ilegible se aparta, nunca se pisa en silencio."""

    DEC = {"id_decision": "D-1", "timestamp": "2026-12-14T10:00:00Z", "activo": "web-banking", "clase": "vp_exfiltracion"}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta = os.path.join(self.tmp.name, "compromisos.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_fichero_con_permisos_0600(self):
        import stat
        compromisos.registrar_desde_decision(self.DEC, perfil=PERFIL, ruta=self.ruta)
        self.assertEqual(stat.S_IMODE(os.stat(self.ruta).st_mode), 0o600)
        compromisos.transicionar("core-db", "marcar", nota="x", perfil=PERFIL, ruta=self.ruta)
        self.assertEqual(stat.S_IMODE(os.stat(self.ruta).st_mode), 0o600)

    def test_fichero_corrupto_no_se_pisa(self):
        import contextlib, glob
        with open(self.ruta, "w", encoding="utf-8") as f:
            f.write("{no es json")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            compromisos.registrar_desde_decision(self.DEC, perfil=PERFIL, ruta=self.ruta)
        apartados = glob.glob(self.ruta + ".corrupto-*")
        self.assertEqual(len(apartados), 1)
        with open(apartados[0], encoding="utf-8") as f:
            self.assertEqual(f.read(), "{no es json")
        self.assertIn("web-banking", compromisos.cargar(ruta=self.ruta))
        self.assertIn("corrupto", err.getvalue())

    def test_caida_de_la_bd_no_hace_olvidar_marcas(self):
        """Revisión final, punto 2: con BD y fichero, lo marcado mientras la BD estaba caída no se pierde
        cuando vuelve con su copia vieja."""
        class BD:
            caida, valor = False, None
            def obtener_estado_sistema(self, clave, defecto=None):
                return defecto if self.caida else (json.loads(json.dumps(self.valor)) if self.valor else defecto)
            def guardar_estado_sistema(self, clave, valor, operador=None, ts=None):
                if self.caida:
                    return False
                self.valor = json.loads(json.dumps(valor)); return True
        bd = BD()
        compromisos.registrar_desde_decision(self.DEC, perfil=PERFIL, ruta=self.ruta, puente_db=bd,
                                             ahora="2026-12-14T10:00:05Z")
        bd.caida = True
        compromisos.transicionar("core-db", "marcar", nota="x", perfil=PERFIL, ruta=self.ruta, puente_db=bd,
                                 ahora="2026-12-14T10:05:00Z")
        bd.caida = False
        mapa = compromisos.cargar(ruta=self.ruta, puente_db=bd, ahora="2026-12-14T10:06:00Z")
        self.assertEqual(sorted(mapa), ["core-db", "web-banking"])
        # y lo más reciente gana por equipo: una transición hecha con la BD caída no se revierte
        bd.caida = True
        compromisos.transicionar("web-banking", "investigar", perfil=PERFIL, ruta=self.ruta, puente_db=bd,
                                 ahora="2026-12-14T10:07:00Z")
        bd.caida = False
        self.assertEqual(compromisos.cargar(ruta=self.ruta, puente_db=bd)["web-banking"]["estado"], "en_investigacion")

    def test_fichero_que_no_existe_es_un_mapa_vacio_sin_aviso(self):
        import contextlib, glob
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(compromisos.cargar(ruta=self.ruta), {})
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(glob.glob(self.ruta + ".corrupto-*"), [])


class TestRegistroDeTraza(unittest.TestCase):
    """El registro `compromiso_activo` es del sistema: id propio y nunca cuenta como decisión."""

    DEC = {"id_decision": "D-1", "timestamp": "2026-12-14T10:00:00Z", "activo": "web-banking",
           "clase": "vp_exfiltracion", "contexto": {"origen_ip": "10.10.0.10"}}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta = os.path.join(self.tmp.name, "compromisos.json")

    def tearDown(self):
        self.tmp.cleanup()

    def _eventos(self):
        cambios = compromisos.registrar_desde_decision(self.DEC, perfil=PERFIL, ruta=self.ruta,
                                                       ahora="2026-12-14T10:00:05Z")
        return [c["evento_traza"] for c in cambios]

    def test_registro_lleva_id_propio_y_la_decision_en_origen(self):
        ev = self._eventos()[0]
        self.assertTrue(ev["id_decision"].startswith("compromiso~web-banking~"))
        self.assertEqual(ev["id_decision_origen"], "D-1")

    def test_registros_del_mismo_segundo_tienen_ids_distintos(self):
        ahora = "2026-12-14T11:00:00Z"
        _, ev1 = compromisos.transicionar("web-banking", "marcar", nota="a", perfil=PERFIL,
                                          ruta=self.ruta, ahora=ahora)
        _, ev2 = compromisos.transicionar("core-db", "marcar", nota="b", perfil=PERFIL,
                                          ruta=self.ruta, ahora=ahora)
        self.assertNotEqual(ev1["id_decision"], ev2["id_decision"])

    def test_mismo_equipo_mismo_segundo_ids_distintos(self):
        """Foco 1 de la revisión: apertura, nueva señal e investigar del MISMO equipo en el mismo segundo."""
        ev = []
        ahora = "2026-12-14T10:00:05Z"
        compromisos.registrar_desde_decision(self.DEC, perfil=PERFIL, ruta=self.ruta, escribir_traza=ev.append, ahora=ahora)
        compromisos.registrar_desde_decision({**self.DEC, "id_decision": "D-2"}, perfil=PERFIL, ruta=self.ruta,
                                             escribir_traza=ev.append, ahora=ahora)
        compromisos.transicionar("web-banking", "investigar", perfil=PERFIL, ruta=self.ruta,
                                 escribir_traza=ev.append, ahora=ahora)
        self.assertEqual(len(ev), 3)
        self.assertEqual(len({e["id_decision"] for e in ev}), 3)

    def test_no_cuenta_como_decision(self):
        eventos = self._eventos()
        self.assertEqual(tablero.metricas([self.DEC] + eventos)["total"], 1)
        self.assertEqual(tablero.relaciones(eventos[0], tablero.ips_de(PERFIL)), {})

    def test_traza_con_registros_de_compromiso_verifica(self):
        import io
        buf = io.StringIO()
        cadena = traza.Cadena(buf)
        for r in [self.DEC] + self._eventos():
            cadena.escribir(r)
        regs = [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]
        self.assertTrue(traza.verificar(regs)["valida"])


class TestInterruptorLateral(unittest.TestCase):
    """D6: TRIAJE_CORRELACION_LATERAL=0 apaga el seguimiento (ni marca, ni inyecta, ni deja transicionar)."""

    def setUp(self):
        from unittest import mock
        self.tmp = tempfile.TemporaryDirectory()
        self.ruta = os.path.join(self.tmp.name, "compromisos.json")
        self.apagado = mock.patch.dict(os.environ, {"TRIAJE_CORRELACION_LATERAL": "0"})

    def tearDown(self):
        self.tmp.cleanup()

    def test_habilitado_por_defecto_y_solo_0_lo_apaga(self):
        self.assertTrue(compromisos.habilitado({}))
        self.assertTrue(compromisos.habilitado({"TRIAJE_CORRELACION_LATERAL": "1"}))
        self.assertFalse(compromisos.habilitado({"TRIAJE_CORRELACION_LATERAL": "0"}))

    def test_apagado_no_marca(self):
        linea = json.dumps({"id": "e1", "timestamp": "2026-12-14T10:05:00+0000",
                            "rule": {"id": "100700", "level": 12, "groups": ["ids", "attack", "c2"]},
                            "agent": {"name": "web-banking"}, "predecoder": {"hostname": "web-banking"},
                            "data": {"srcip": "10.10.0.10", "dstip": "203.0.113.66"}})
        with self.apagado:
            stream.ejecutar([linea], HALLAZGOS, PERFIL_AUTO, "banco", CATALOGO, lambda *_: (0, "ok"),
                            salida_traza=io.StringIO(), escribir=lambda *_: None, leer=lambda *_: "1",
                            ruta_compromisos=self.ruta,
                            perfil_fn=lambda: stream.perfil_con_vigilancia(PERFIL_AUTO, None, self.ruta))
        self.assertFalse(os.path.exists(self.ruta))

    def test_apagado_no_inyecta_medidas(self):
        compromisos.transicionar("web-banking", "marcar", nota="x", perfil=PERFIL, ruta=self.ruta)
        self.assertIn("web-banking", stream.perfil_con_vigilancia(PERFIL, None, self.ruta)["activos_comprometidos"])
        with self.apagado:
            self.assertNotIn("activos_comprometidos", stream.perfil_con_vigilancia(PERFIL, None, self.ruta))

    def test_apagado_post_409_y_get_lista(self):
        compromisos.transicionar("web-banking", "marcar", nota="x", perfil=PERFIL, ruta=self.ruta)
        srv = tablero.crear_servidor(tablero.EstadoTablero(), os.path.join(self.tmp.name, "traza.jsonl"), puerto=0,
                                     async_web=True, perfil=PERFIL, catalogo=CATALOGO, compromisos_ruta=self.ruta)
        hilo = threading.Thread(target=srv.serve_forever, daemon=True); hilo.start()
        self.addCleanup(srv.server_close); self.addCleanup(srv.shutdown)
        base = f"http://127.0.0.1:{srv.server_address[1]}/api/compromisos"
        with self.apagado:
            req = urllib.request.Request(base, data=json.dumps({"activo": "core-db", "accion": "marcar", "nota": "x"}).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(req)
            self.assertEqual(cm.exception.code, 409)
            with urllib.request.urlopen(base) as r:
                self.assertEqual([c["activo"] for c in json.loads(r.read())], ["web-banking"])
        self.assertNotIn("core-db", compromisos.cargar(ruta=self.ruta))


if __name__ == "__main__":
    unittest.main()
