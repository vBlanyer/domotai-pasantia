import http.client
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock
from mdr.servicio import tablero, traza


class TestEstadoYLector(unittest.TestCase):
    def test_registrar_pendiente_y_resolver_devuelve_la_respuesta(self):
        estado = tablero.EstadoTablero()
        lector = tablero.LectorWeb(estado)
        salida = {}
        hilo = threading.Thread(target=lambda: salida.setdefault("r", lector("Elige [1-3]: ")))
        hilo.start()
        pid = None
        for _ in range(200):                       # esperar a que el lector registre la pendiente
            p = estado.pendientes()
            if p:
                pid = p[0]["id"]; break
            time.sleep(0.005)
        self.assertIsNotNone(pid)
        self.assertTrue(estado.resolver(pid, "1"))
        hilo.join(timeout=2)
        self.assertEqual(salida["r"], "1")
        self.assertEqual(estado.pendientes(), [])  # se quita al resolverse

    def test_registrar_pendiente_con_lineas_propias_no_usa_el_buffer_compartido(self):
        # Con agentes concurrentes, cada tarjeta trae su propio contexto, no el buffer global.
        estado = tablero.EstadoTablero()
        estado.anotar_linea("⚠ Incidente compartido")
        buf = ["⚠ Incidente del agente A", "  paso 1"]
        pid, _ = estado.registrar_pendiente("menu", "x", lineas=buf)
        p = [q for q in estado.pendientes() if q["id"] == pid][0]
        self.assertEqual(p["lineas"], ["⚠ Incidente del agente A", "  paso 1"])
        buf.append("  paso 2")                                  # la tarjeta guarda una copia
        self.assertEqual([q for q in estado.pendientes() if q["id"] == pid][0]["lineas"],
                         ["⚠ Incidente del agente A", "  paso 1"])

    def test_lector_web_con_buffer_propio_registra_esas_lineas(self):
        estado = tablero.EstadoTablero()
        buf = ["⚠ A", "paso"]
        lector = tablero.LectorWeb(estado, lineas=buf)
        hilo = threading.Thread(target=lambda: lector("Elige [1-3]: "))
        hilo.start()
        pid = None
        for _ in range(200):
            p = estado.pendientes()
            if p:
                pid = p[0]["id"]; break
            time.sleep(0.005)
        self.assertEqual(estado.pendientes()[0]["lineas"], ["⚠ A", "paso"])
        estado.resolver(pid, "1"); hilo.join(timeout=2)

    def test_resolver_decision_pasa_el_operador_al_resolutor(self):
        estado = tablero.EstadoTablero()
        cap = {}
        estado.fijar_resolutor(lambda pid, respuesta, paso=None, operador=None:
                               (cap.update(operador=operador, resp=respuesta), True)[1])
        self.assertTrue(estado.resolver_decision("1", "s", paso=0, operador="ana"))
        self.assertEqual(cap["operador"], "ana")

    def test_clasifica_escalada_y_menu_como_lector(self):
        estado = tablero.EstadoTablero()
        estado.registrar_pendiente(*("escalada", "¿aprobar? [s/N] "))
        # el tipo lo pone LectorWeb; aqui comprobamos la regla directamente
        self.assertEqual(tablero.LectorWeb(estado)._tipo("¿aprobar? [s/N] "), "escalada")
        self.assertEqual(tablero.LectorWeb(estado)._tipo("Elige [1-3]: "), "menu")

    def test_resolver_id_desconocido_es_falso(self):
        self.assertFalse(tablero.EstadoTablero().resolver("999", "1"))

    def test_timeout_devuelve_respuesta_segura_vacia(self):
        estado = tablero.EstadoTablero()
        r = tablero.LectorWeb(estado, timeout=0.05)("Elige [1-3]: ")
        self.assertEqual(r, "")

    def test_anotar_linea_reinicia_en_cada_incidente(self):
        estado = tablero.EstadoTablero()
        estado.anotar_linea("⚠ Incidente A"); estado.anotar_linea("  detalle")
        pid, _ = estado.registrar_pendiente("menu", "x")
        self.assertEqual(estado.pendientes()[0]["lineas"], ["⚠ Incidente A", "  detalle"])
        estado.anotar_linea("⚠ Incidente B")   # nueva marca -> reinicia
        pid2, _ = estado.registrar_pendiente("menu", "y")
        self.assertEqual([p["lineas"] for p in estado.pendientes() if p["id"] == pid2][0],
                         ["⚠ Incidente B"])

    def test_cola_encola_ordena_por_severidad_y_deduplica(self):
        e = tablero.EstadoTablero()
        a = e.encolar_decision({"clave": ("1.1.1.1", "acceso_credenciales"), "severidad": 4, "activo": "core-db"})
        b = e.encolar_decision({"clave": ("2.2.2.2", "acceso_credenciales"), "severidad": 7, "activo": "hsm"})
        a2 = e.encolar_decision({"clave": ("1.1.1.1", "acceso_credenciales"), "severidad": 4, "activo": "core-db"})
        self.assertEqual(a2, a)                                   # misma clave -> no duplica
        cola = e.decisiones_pendientes()
        self.assertEqual([p["id"] for p in cola], [b, a])        # severidad 7 antes que 4
        self.assertEqual(next(p["suprimidas"] for p in cola if p["id"] == a), 1)

    def test_sacar_decision_la_quita_de_la_cola(self):
        e = tablero.EstadoTablero()
        a = e.encolar_decision({"clave": None, "severidad": 1, "activo": "x"})
        self.assertEqual(e.sacar_decision(a)["activo"], "x")
        self.assertEqual(e.decisiones_pendientes(), [])
        self.assertIsNone(e.sacar_decision(a))                   # ya no está

    def test_encolar_siembra_el_paso_en_cero(self):
        # El paso identifica qué menú vio el analista: una respuesta a un menú ya superado se rechaza.
        e = tablero.EstadoTablero()
        e.encolar_decision({"clave": None, "severidad": 1, "activo": "x"})
        self.assertEqual(e.decisiones_pendientes()[0]["paso"], 0)

    def test_encolar_sella_la_hora_y_se_serializa_al_visor(self):
        # SLA del analista: `encolado_en` (hora de pared ISO) se sella al encolar y llega a la web
        # (no está en _INTERNO_PENDIENTE). Es la base del «lleva esperando X»; vive en la cola en
        # memoria, no en la traza. Se valida que es ISO parseable, no un valor exacto.
        from datetime import datetime
        e = tablero.EstadoTablero()
        e.encolar_decision({"clave": None, "severidad": 1, "activo": "x", "alerta": {"activo": "x", "origen_ip": "1.2.3.4"}})
        p = e.decisiones_pendientes()[0]
        datetime.fromisoformat(p["encolado_en"])                 # no lanza -> ISO válido
        vista = tablero._vista_pendiente(p)
        self.assertIn("encolado_en", vista)                      # se serializa al visor
        self.assertNotIn("alerta", vista)                        # el contexto interno no

    def test_vista_pendiente_lleva_la_cadena_del_origen(self):
        # La cadena del origen (motor/correlacion) se enseña en el detalle de Aprobaciones.
        cad = {"regla": "fuerza_bruta→acceso", "fase_actual": "acceso", "fase_avanzada": True, "prioridad_antes": 3,
               "fases": [{"fase": "fuerza_bruta", "hora": "2026-11-24T19:20:45+0000", "id_decision": "d-6",
                          "activo": "web", "desenlace": "contenida"}]}
        e = tablero.EstadoTablero()
        e.encolar_decision({"clave": None, "severidad": 4, "alerta": {"activo": "web", "origen_ip": "1.2.3.4"},
                            "decision": {"id_decision": "d-7", "cadena": cad}})
        e.encolar_decision({"clave": ("x",), "severidad": 1, "alerta": {"activo": "web"}, "decision": {"id_decision": "d-8"}})
        vistas = {v["id_decision"]: v for v in map(tablero._vista_pendiente, e.decisiones_pendientes())}
        self.assertEqual(vistas["d-7"]["cadena"], cad)
        self.assertIsNone(vistas["d-8"]["cadena"])

    def test_vista_pendiente_expone_el_resumen_de_la_decision(self):
        # La bandeja de Aprobaciones explica «por qué» (clase, confianza, ATT&CK, motivo) y anota la
        # traza con el id de la decisión; la decisión completa (contexto interno) sigue sin salir.
        e = tablero.EstadoTablero()
        e.encolar_decision({"clave": None, "severidad": 3, "alerta": {"activo": "web", "origen_ip": "1.2.3.4"},
                            "decision": {"id_decision": "d-7", "clase": "vp_fuerza_bruta", "confianza": 0.97,
                                         "tecnica_mitre": ["T1110"], "impacto_determinado": {"motivo": "crítico"},
                                         "justificacion_estructurada": {"secreto": "x"}}})
        vista = tablero._vista_pendiente(e.decisiones_pendientes()[0])
        self.assertEqual(vista["id_decision"], "d-7")
        self.assertEqual(vista["clase"], "vp_fuerza_bruta")
        self.assertEqual(vista["confianza"], 0.97)
        self.assertEqual(vista["tecnica_mitre"], ["T1110"])
        self.assertEqual(vista["motivo"], "crítico")
        self.assertNotIn("decision", vista)
        self.assertNotIn("justificacion_estructurada", vista)

    def test_vista_pendiente_lleva_el_bloque_lateral(self):
        # D8: la consola necesita `lateral` para el detalle («Por qué es lateral») y el botón de la opción 4.
        lat = {"origen": "taquilla", "atacado": "web-banking", "accion_original": "BLOQUEAR_IP", "aislable": True}
        e = tablero.EstadoTablero()
        e.encolar_decision({"clave": None, "severidad": 3, "alerta": {"activo": "web-banking"},
                            "decision": {"id_decision": "d-9", "lateral": lat}})
        e.encolar_decision({"clave": ("x",), "severidad": 1, "alerta": {"activo": "web"}, "decision": {"id_decision": "d-10"}})
        vistas = {v["id_decision"]: v for v in map(tablero._vista_pendiente, e.decisiones_pendientes())}
        self.assertEqual(vistas["d-9"]["lateral"], lat)
        self.assertIsNone(vistas["d-10"]["lateral"])

    def test_vista_pendiente_sin_decision_no_rompe(self):
        e = tablero.EstadoTablero()
        e.encolar_decision({"clave": None, "severidad": 1, "alerta": {"activo": "x"}})
        vista = tablero._vista_pendiente(e.decisiones_pendientes()[0])
        self.assertIsNone(vista["id_decision"])
        self.assertIsNone(vista["clase"])

    def test_resolver_decision_pasa_el_paso_al_resolutor(self):
        e = tablero.EstadoTablero()
        vistos = []
        e.fijar_resolutor(lambda pid, resp, paso=None, operador=None: vistos.append((pid, resp, paso, operador)) or True)
        self.assertTrue(e.resolver_decision("1", "2", paso=3, operador="ana"))
        self.assertTrue(e.resolver_decision("1", "2"))            # sin paso ni operador -> None (rutas viejas)
        self.assertEqual(vistos, [("1", "2", 3, "ana"), ("1", "2", None, None)])

    def test_actualizar_caso_pasa_al_actualizador_y_propaga_el_operador(self):
        # Ciclo de caso: el estado/nota/asignado se delegan al actualizador del daemon (añade a la
        # cadena); el operador (del token) viaja para el no repudio.
        e = tablero.EstadoTablero()
        vistos = []
        e.fijar_actualizador(lambda idd, **kw: vistos.append((idd, kw)) or True)
        self.assertTrue(e.actualizar_caso("d1", estado="resuelto", nota="ok", operador="ana"))
        self.assertEqual(vistos[0][0], "d1")
        self.assertEqual(vistos[0][1], {"estado": "resuelto", "asignado": None, "nota": "ok", "operador": "ana"})

    def test_actualizar_caso_sin_actualizador_es_falso(self):
        # Ruta bloqueante (sin daemon web): no hay dónde anotar -> False, sin reventar.
        self.assertFalse(tablero.EstadoTablero().actualizar_caso("d1", estado="resuelto"))

    def test_escribir_web_imprime_y_acumula(self):
        estado = tablero.EstadoTablero()
        vistas = []
        esc = tablero.escribir_web(estado, escribir=vistas.append)
        esc("⚠ Incidente"); esc("linea 2")
        self.assertEqual(vistas, ["⚠ Incidente", "linea 2"])
        pid, _ = estado.registrar_pendiente("menu", "x")
        self.assertEqual(estado.pendientes()[0]["lineas"], ["⚠ Incidente", "linea 2"])


class TestLectoresDeDatos(unittest.TestCase):
    def _traza_tmp(self, registros):
        f = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8")
        for r in registros:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_lista_trazas_conserva_actividad_suprimida(self):
        ruta = self._traza_tmp([{"id_decision": "s5~sup", "tipo": "actividad_suprimida",
                                 "referencia": "s5", "alertas_suprimidas": 3}])
        r = tablero.lista_trazas(ruta)[0]
        self.assertEqual(r["tipo"], "actividad_suprimida")
        self.assertEqual(r["alertas_suprimidas"], 3)

    def test_lista_trazas_conserva_el_cambio_de_un_compromiso(self):
        ruta = self._traza_tmp([{"id_decision": "compromiso~web-banking~t", "tipo": "compromiso_activo",
                                 "activo": "web-banking", "evento": "marcar", "estado_anterior": "normal",
                                 "estado_nuevo": "posiblemente_comprometido", "criterio": None,
                                 "id_decision_origen": "D-1", "operador": "sistema"}])
        r = tablero.lista_trazas(ruta)[0]
        self.assertEqual(r["estado_anterior"], "normal")
        self.assertEqual(r["estado_nuevo"], "posiblemente_comprometido")
        self.assertEqual(r["evento"], "marcar")
        self.assertEqual(r["id_decision_origen"], "D-1")

    def test_la_reversion_trae_su_registro_completo(self):
        # Trazas enseña quién, por qué, el comando exacto y su resultado (antes, solo «aplicada en X»).
        ruta = self._traza_tmp([{"tipo": "reversion", "id_decision_revertida": "s7", "motivo": "des-bloqueo individual",
                                 "timestamp": "t9", "accion_id": "BLOQUEAR_IP", "nodo": "atm",
                                 "comando_ejecutado": "iptables -D INPUT -s 198.51.100.14 -j DROP",
                                 "codigo_salida": 0, "salida": "x" * 900, "exito": True, "indice_revertido": 0,
                                 "operador": "ana"}])
        r = tablero.lista_trazas(ruta)[0]
        self.assertEqual((r["motivo_reversion"], r["comando_ejecutado"], r["codigo_salida"], r["operador"]),
                         ("des-bloqueo individual", "iptables -D INPUT -s 198.51.100.14 -j DROP", 0, "ana"))
        self.assertLessEqual(len(r["salida"]), 500)                 # acotada: la fila no carga megas

    def test_la_decision_revertida_lleva_su_reversion(self):
        # Decisiones dice «contenida y revertida a las … por …». Se casa por el ÍNDICE de la cadena (los
        # id_decision se repiten entre reinicios); una reversión fallida no la da por revertida.
        ruta = self._traza_tmp([
            {"id_decision": "s7", "activo": "atm", "accion_final": "BLOQUEAR_IP"},
            {"id_decision": "s7", "activo": "web", "accion_final": "BLOQUEAR_IP"},          # mismo id, otro índice
            {"tipo": "reversion", "id_decision_revertida": "s7", "indice_revertido": 0, "exito": False, "timestamp": "t2"},
            {"tipo": "reversion", "id_decision_revertida": "s7", "indice_revertido": 0, "exito": True, "timestamp": "t3",
             "operador": "ana", "motivo": "des-bloqueo individual", "comando_ejecutado": "iptables -D INPUT -s 1.2.3.4 -j DROP",
             "nodo": "atm", "codigo_salida": 0}])
        lst = tablero.lista_trazas(ruta)
        self.assertEqual(lst[0]["reversion"], {"timestamp": "t3", "operador": "ana", "motivo": "des-bloqueo individual", "indice": 3,
                                               "comando": "iptables -D INPUT -s 1.2.3.4 -j DROP", "nodo": "atm", "codigo": 0})
        self.assertIsNone(lst[1].get("reversion"))
        self.assertEqual(lst[0]["contencion"], lst[1]["contencion"])      # el desenlace del motor no se toca

    def test_una_contencion_perdida_se_distingue_de_la_que_revierte_un_operador(self):
        # La anota el MDR al comprobar que la regla ya no está (sin comando ni operador): el visor lo cuenta así.
        ruta = self._traza_tmp([
            {"id_decision": "BCO-20261123-0004", "activo": "atm", "accion_final": "BLOQUEAR_IP"},
            {"tipo": "reversion", "perdida": True, "id_decision_revertida": "BCO-20261123-0004", "indice_revertido": 0,
             "exito": True, "timestamp": "t5", "comando_ejecutado": None, "nodo": "atm",
             "motivo": "contención perdida: BLOQUEAR_IP 198.51.100.14 ya no está en atm"}])
        lst = tablero.lista_trazas(ruta)
        self.assertTrue(lst[0]["reversion"]["perdida"])
        self.assertIsNone(lst[0]["reversion"]["operador"])
        self.assertTrue(lst[1]["perdida"])

    def test_estado_salud_convierte_y_decora_dependencias(self):
        muestra = {"t": "2026-09-22T10:00:00Z", "estados": {"core-db": "ok", "middleware": "caido"}}
        r = tablero.estado_salud(muestra, {"middleware": ["core-db"]})
        self.assertEqual(r["caidos"], 1)
        self.assertEqual(r["total"], 2)
        mid = [s for s in r["servicios"] if s["nombre"] == "middleware"][0]
        self.assertEqual(mid["estado"], "caido")
        self.assertEqual(mid["depende_de"], ["core-db"])

    def test_estado_salud_sin_muestra(self):
        self.assertEqual(tablero.estado_salud(None), {"sin_datos": True})

    def test_leer_salud_de_fichero_toma_la_ultima_linea(self):
        ruta = self._traza_tmp([{"t": "1", "estados": {}}, {"t": "2", "estados": {"a": "ok"}}])
        self.assertEqual(tablero.leer_salud(ruta=ruta)["t"], "2")

    def test_leer_salud_por_docker_exec(self):
        linea = json.dumps({"t": "9", "estados": {"a": "ok"}})
        def ejec(args, **kw):
            self.assertEqual(args[:3], ["docker", "exec", "cont"])
            return subprocess.CompletedProcess(args, 0, linea + "\n", "")
        r = tablero.leer_salud(contenedor="cont", fichero_en_contenedor="/x", ejecutar=ejec)
        self.assertEqual(r["t"], "9")

    def test_leer_salud_fichero_ausente_es_none(self):
        self.assertIsNone(tablero.leer_salud(ruta="/no/existe.jsonl"))

    def test_lista_y_detalle_de_trazas(self):
        ruta = self._traza_tmp([
            {"id_decision": "s1", "timestamp": "t1", "activo": "web", "clase": "vp_intento_acceso",
             "confianza": 1.0, "accion_final": "BLOQUEAR_IP", "requiere_humano": False},
            {"id_decision": "s2", "timestamp": "t2", "activo": "core-db", "clase": "no_soportada"}])
        lst = tablero.lista_trazas(ruta)
        self.assertEqual([d["id_decision"] for d in lst], ["s1", "s2"])
        self.assertEqual(tablero.lista_trazas(ruta, n=1)[0]["id_decision"], "s2")
        self.assertEqual(tablero.traza_detalle(ruta, "s1")["accion_final"], "BLOQUEAR_IP")
        self.assertIsNone(tablero.traza_detalle(ruta, "zzz"))

    def test_lista_trazas_arrastra_los_campos_de_caso_y_se_pliegan(self):
        # Integración (hueco de la revisión Opus): el registro `actualizacion_caso` debe llegar al
        # visor por /api/trazas con sus campos (si _resumen_traza los descarta, el panel de caso
        # muestra siempre 'nuevo' vacío). Se comprueba que lista_trazas los conserva Y que
        # casos.estado_de_casos los pliega al estado correcto.
        from mdr.servicio import casos
        ruta = self._traza_tmp([
            {"id_decision": "s1", "timestamp": "t1", "activo": "web", "clase": "vp_intento_acceso"},
            casos.construir_actualizacion("s1", estado="en_revision", asignado="ana", ts="t2"),
            casos.construir_actualizacion("s1", nota="parece C2 real", operador="ana", ts="t3"),
            casos.construir_actualizacion("s1", estado="resuelto", ts="t4")])
        lst = tablero.lista_trazas(ruta)
        caso = casos.estado_de_casos(lst)["s1"]            # el mismo pliegue que hace el visor
        self.assertEqual(caso["estado"], "resuelto")
        self.assertEqual(caso["asignado"], "ana")
        self.assertEqual([n["texto"] for n in caso["notas"]], ["parece C2 real"])

    def test_traza_detalle_fallback_ignora_las_actualizaciones_de_caso(self):
        # MEDIO de la revisión: sin índice, el fallback debe devolver la DECISIÓN (con su contenido),
        # no un `actualizacion_caso` que comparte el id_decision y no trae justificacion/ejecucion.
        from mdr.servicio import casos
        ruta = self._traza_tmp([
            {"id_decision": "s1", "timestamp": "t1", "activo": "web", "accion_final": "BLOQUEAR_IP"},
            casos.construir_actualizacion("s1", estado="resuelto", ts="t2")])
        d = tablero.traza_detalle(ruta, "s1")              # sin indice -> fallback
        self.assertEqual(d["accion_final"], "BLOQUEAR_IP")  # la decisión, no la actualización de caso
        self.assertNotEqual(d.get("tipo"), "actualizacion_caso")

    def test_lista_trazas_fichero_ausente_es_vacia(self):
        self.assertEqual(tablero.lista_trazas("/no/existe.jsonl"), [])

    def test_metricas_calcula_los_indicadores_del_periodo(self):
        regs = [
            {"tipo": "actividad_suprimida", "alertas_suprimidas": 5},
            {"clase": "vp_intento_acceso", "requiere_humano": False, "activo": "web-banking",
             "timestamp": "2026-09-24T10:00:00Z", "contexto": {"familia": "acceso_credenciales"}},
            {"clase": "vp_intento_acceso", "requiere_humano": True, "veredicto_humano": "aprobar",
             "activo": "core-db", "timestamp": "2026-09-24T11:00:00Z", "recibido_en": 100.0, "resuelto_en": 112.0,
             "contexto": {"familia": "acceso_credenciales"}},
            {"clase": "fp_actividad_legitima", "requiere_humano": True, "veredicto_humano": "rechazar",
             "activo": "web-banking", "timestamp": "2026-09-23T09:00:00Z", "contexto": {"familia": "reconocimiento"}},
        ]
        m = tablero.metricas(regs)
        self.assertEqual(m["total"], 3)                 # sin la suprimida
        self.assertEqual(m["fp"], 1)
        self.assertEqual(m["tasa_fp"], round(1 / 3, 3))
        self.assertEqual(m["auto"], 1)                  # 1 de 3 sin humano
        self.assertEqual(m["suprimidas"], 5)
        self.assertEqual(m["veredictos"], {"aprobar": 1, "rechazar": 1})
        self.assertEqual(m["mttr_seg"], 12.0)           # (112-100) de la única con marcas
        self.assertEqual(m["por_clase"]["vp_intento_acceso"], 2)
        self.assertEqual({a["nombre"]: a["n"] for a in m["top_activos"]}["web-banking"], 2)
        # mitre = COBERTURA POR FAMILIA: cada decisión cuenta por TODAS las técnicas de su familia
        # (familias.yml), no solo la que trajo la regla. 2 acceso_credenciales -> T1110 y T1078 = 2 c/u.
        mit = {t["tecnica"]: t["n"] for t in m["mitre"]}
        self.assertEqual(mit["T1110"], 2)
        self.assertEqual(mit["T1078"], 2)
        self.assertEqual(mit["T1595"], 1)               # 1 reconocimiento -> T1595 y T1046
        self.assertEqual([d["n"] for d in m["por_dia"]], [1, 2])   # 23 (1) antes que 24 (2)
        # Métricas de valor: carga del analista y cuánto corrige al motor.
        self.assertEqual(m["escalado_humano"], 2)                  # 2 de 3 fueron a un humano
        self.assertEqual(m["pct_humano"], round(2 / 3, 3))
        self.assertEqual(m["resueltos_humano"], 2)                 # aprobar + rechazar
        self.assertEqual(m["override"], 1)                         # 1 rechazar (corrigió al motor)
        self.assertEqual(m["tasa_override"], round(1 / 2, 3))

    def test_metricas_incluye_por_familia(self):
        regs = [
            {"clase": "vp_intento_acceso", "contexto": {"familia": "acceso_credenciales"}},
            {"clase": "vp_intento_acceso", "contexto": {"familia": "acceso_credenciales"}},
            {"clase": "vp_integridad", "contexto": {"familia": "integridad_fichero"}},
            {"tipo": "actividad_suprimida", "alertas_suprimidas": 3},            # no es decisión: no cuenta
        ]
        pf = {d["familia"]: d["n"] for d in tablero.metricas(regs)["por_familia"]}
        self.assertEqual(pf, {"acceso_credenciales": 2, "integridad_fichero": 1})

    def test_metricas_incluye_por_pais_offline(self):
        from backend.tests.geo_prueba import con_base_geo
        con_base_geo(self)
        # geolocaliza OFFLINE (base de TRIAJE_GEOIP, sin egreso): IP pública conocida -> su país;
        # privada/sin IP -> "Sin geolocalizar".
        regs = [
            {"clase": "vp_intento_acceso", "origen_ip": "8.8.8.8", "contexto": {"familia": "acceso_credenciales"}},
            {"clase": "vp_intento_acceso", "origen_ip": "10.0.0.5", "contexto": {"familia": "acceso_credenciales"}},
        ]
        pp = {d["pais"]: d["n"] for d in tablero.metricas(regs)["por_pais"]}
        self.assertEqual(pp.get("Estados Unidos"), 1)
        self.assertEqual(pp.get("Sin geolocalizar"), 1)

    def test_metricas_por_familia_respeta_el_rango(self):
        regs = [
            {"clase": "vp_intento_acceso", "timestamp": "2026-09-24T10:00:00Z", "contexto": {"familia": "acceso_credenciales"}},
            {"clase": "vp_intento_acceso", "timestamp": "2026-10-01T10:00:00Z", "contexto": {"familia": "reconocimiento"}},
        ]
        m = tablero.metricas(regs, desde="2026-09-01", hasta="2026-09-30")
        self.assertEqual([d["familia"] for d in m["por_familia"]], ["acceso_credenciales"])   # solo septiembre

    def test_metricas_mitre_es_cobertura_por_familia_incluidas_fim_y_dos(self):
        # Un ataque por familia enciende TODAS las técnicas de esa familia -> la matriz se llena.
        regs = [
            {"clase": "vp_integridad", "contexto": {"familia": "integridad_fichero"}},
            {"clase": "vp_denegacion_servicio", "contexto": {"familia": "denegacion_servicio"}},
            {"clase": "no_soportada", "contexto": {"familia": "plataforma"}},   # familia sin técnicas -> no cuenta
        ]
        mit = {t["tecnica"]: t["n"] for t in tablero.metricas(regs)["mitre"]}
        self.assertEqual(mit.get("T1565"), 1)   # integridad_fichero
        self.assertEqual(mit.get("T1070"), 1)
        self.assertEqual(mit.get("T1498"), 1)   # denegacion_servicio
        self.assertEqual(mit.get("T1499"), 1)
        self.assertNotIn("T9999", mit)          # plataforma no aporta técnicas

    def test_metricas_filtra_por_rango_de_fechas_para_el_informe(self):
        regs = [
            {"id_decision": "s1", "clase": "vp_intento_acceso", "requiere_humano": False, "timestamp": "2026-09-23T09:00:00Z"},
            {"id_decision": "s2", "clase": "vp_intento_acceso", "requiere_humano": False, "timestamp": "2026-09-24T10:00:00Z"},
            {"id_decision": "s3", "clase": "no_soportada", "timestamp": "2026-10-05T10:00:00Z"},
        ]
        self.assertEqual(tablero.metricas(regs)["total"], 3)                 # sin filtro: todo (intacto)
        m = tablero.metricas(regs, desde="2026-09-24", hasta="2026-09-30")
        self.assertEqual(m["total"], 1)                                      # solo s2 (24 sep)
        self.assertEqual((m["desde"], m["hasta"]), ("2026-09-24", "2026-09-30"))  # el periodo viaja en la respuesta
        self.assertIsNone(tablero.metricas(regs)["desde"])                   # sin filtro -> sin periodo

    def test_registros_periodo_agrega_todas_las_trazas_del_directorio(self):
        # El informe por periodo cubre el histórico (una traza por ejecución), no solo la actual.
        import tempfile, os, json
        with tempfile.TemporaryDirectory() as d:
            for nombre, regs in [("trazas-2026-10-05-1000.jsonl", [{"id_decision": "a"}, {"id_decision": "b"}]),
                                 ("trazas-2026-10-06-1000.jsonl", [{"id_decision": "c"}])]:
                with open(os.path.join(d, nombre), "w", encoding="utf-8") as f:
                    for r in regs:
                        f.write(json.dumps(r) + "\n")
            open(os.path.join(d, "otro.jsonl"), "w").close()        # un fichero que no es traza no entra
            regs = tablero._registros_periodo(os.path.join(d, "trazas-2026-10-06-1000.jsonl"))
            self.assertEqual(sorted(r.get("id_decision") for r in regs), ["a", "b", "c"])

    def test_metricas_override_cuenta_reclasificar_y_sin_resueltos_no_divide(self):
        regs = [{"clase": "vp_intento_acceso", "requiere_humano": True, "veredicto_humano": "reclasificar"},
                {"clase": "vp_intento_acceso", "requiere_humano": True, "veredicto_humano": "aprobar"}]
        m = tablero.metricas(regs)
        self.assertEqual(m["override"], 1)                         # reclasificar también es override
        self.assertEqual(m["tasa_override"], 0.5)
        self.assertEqual(tablero.metricas([])["tasa_override"], 0.0)   # sin decisiones, no divide

    def test_metricas_no_cuentan_los_errores_ni_las_reversiones_como_decisiones(self):
        m = tablero.metricas([{"id_decision": "s1", "clase": "vp_intento_acceso", "requiere_humano": False},
                              {"id_decision": "s2", "tipo": "error", "error": "boom"},
                              {"tipo": "reversion", "id_decision_revertida": "s1", "exito": True}])
        self.assertEqual((m["total"], m["por_clase"]), (1, {"vp_intento_acceso": 1}))

    def test_leer_salud_con_docker_colgado_es_none_y_con_plazo(self):
        visto = {}
        def colgado(args, **kw):
            visto.update(kw); raise subprocess.TimeoutExpired(args, kw.get("timeout"))
        self.assertIsNone(tablero.leer_salud(contenedor="c", fichero_en_contenedor="/x", ejecutar=colgado))
        self.assertTrue(visto.get("timeout"))

    def test_metricas_no_cuentan_la_actividad_propia_del_mdr_como_decision(self):
        m = tablero.metricas([{"id_decision": "s1", "clase": "vp_intento_acceso", "requiere_humano": False},
                              {"id_decision": "p1", "tipo": "actividad_propia", "activo": "web-banking"}])
        self.assertEqual(m["total"], 1)
        self.assertEqual(m["por_clase"], {"vp_intento_acceso": 1})

    def test_metricas_sin_decisiones_no_divide_por_cero(self):
        m = tablero.metricas([])
        self.assertEqual((m["total"], m["tasa_fp"], m["pct_auto"], m["mttr_seg"]), (0, 0.0, 0.0, None))

    def test_resumen_traza_expone_justificador_mitre_rag_y_motivo(self):
        ruta = self._traza_tmp([{
            "id_decision": "s1", "timestamp": "t1", "activo": "web", "clase": "vp_intento_acceso",
            "confianza": 1.0, "accion_final": "BLOQUEAR_IP", "requiere_humano": False,
            "impacto": "localizado", "version_justificador": "plantilla-0",
            "justificacion_estructurada": {"tecnica_mitre": ["T1110.001", "T1021.004"],
                                           "evidencia": {"origen_ip": "198.51.100.10"}},
            "pasajes_usados": [], "consulta_rag": "",
            "impacto_determinado": {"nivel": "localizado", "motivo": "bloquea a 1.2.3.4 · 0 servicios detenidos"}}])
        r = tablero.lista_trazas(ruta)[0]
        self.assertEqual(r["version_justificador"], "plantilla-0")
        self.assertEqual(r["origen_ip"], "198.51.100.10")
        self.assertEqual(r["tecnica_mitre"], ["T1110.001", "T1021.004"])
        self.assertFalse(r["con_rag"])                                  # pasajes_usados vacío
        self.assertEqual(r["impacto"], "localizado")                   # antes leía el campo equivocado (None)
        self.assertEqual(r["motivo"], "bloquea a 1.2.3.4 · 0 servicios detenidos")

    def test_resumen_traza_expone_la_cascada_para_avisar_en_la_fila(self):
        ruta = self._traza_tmp([{"id_decision": "s1", "impacto_determinado": {
            "nivel": "localizado", "activos_afectados_en_cascada": ["api-movil", "middleware", "web-banking"]}}])
        self.assertEqual(tablero.lista_trazas(ruta)[0]["cascada"], ["api-movil", "middleware", "web-banking"])

    def test_resumen_traza_cascada_vacia_por_defecto(self):
        ruta = self._traza_tmp([{"id_decision": "s2", "impacto_determinado": {"nivel": "localizado"}}])
        self.assertEqual(tablero.lista_trazas(ruta)[0]["cascada"], [])

    def test_resumen_traza_expone_la_reversion_y_el_error(self):
        rev = tablero._resumen_traza({"tipo": "reversion", "id_decision_revertida": "s3", "indice_revertido": 4,
                                      "exito": True, "accion_id": "BLOQUEAR_IP", "nodo": "web-banking"})
        self.assertEqual((rev["id_decision_revertida"], rev["indice_revertido"], rev["exito"], rev["nodo"]),
                         ("s3", 4, True, "web-banking"))
        err = tablero._resumen_traza({"tipo": "error", "id_decision": "s5", "error": "OSError: docker"})
        self.assertEqual(err["error"], "OSError: docker")

    def test_resumen_traza_expone_la_cadena_de_hashes(self):
        ruta = self._traza_tmp([{"id_decision": "s1", "hash": "abc123", "hash_previo": "0" * 64,
                                 "impacto_determinado": {}}])
        r = tablero.lista_trazas(ruta)[0]
        self.assertEqual(r["hash"], "abc123")
        self.assertEqual(r["hash_previo"], "0" * 64)

    def test_traza_detalle_por_indice_distingue_ids_repetidos(self):
        # Relanzar el daemon sobre la misma traza repite los id_decision: la fila sabe su índice y el
        # detalle debe ser el de ESE registro, no el del último con el mismo id.
        ruta = self._traza_tmp([{"id_decision": "s1", "justificacion": "antigua"},
                                {"id_decision": "s1", "justificacion": "nueva"}])
        self.assertEqual(tablero.traza_detalle(ruta, "s1", indice=0)["justificacion"], "antigua")
        self.assertEqual(tablero.traza_detalle(ruta, "s1")["justificacion"], "nueva")         # sin índice: la última
        self.assertEqual(tablero.traza_detalle(ruta, "s1", indice=9)["justificacion"], "nueva")   # fuera de rango
        self.assertEqual(tablero.traza_detalle(ruta, "s2", indice=0), None)                   # índice de otro id

    def test_lista_trazas_anota_el_indice_global_en_la_cadena(self):
        # Con la cota, la ventana empieza a mitad de la traza: el índice global identifica cada
        # registro (los id_decision se repiten) y casa con el roto_en de /api/verificar.
        ruta = self._traza_tmp([{"id_decision": "s1"}, {"id_decision": "s1"}, {"id_decision": "s2"}])
        self.assertEqual([r["indice"] for r in tablero.lista_trazas(ruta)], [0, 1, 2])
        self.assertEqual([r["indice"] for r in tablero.lista_trazas(ruta, n=2)], [1, 2])
        self.assertEqual([r["indice"] for r in tablero.lista_trazas(ruta, n=9)], [0, 1, 2])

    def test_resumen_traza_expone_prioridad_veredicto_y_filtro(self):
        # Lo que el analista necesita en la fila: gravedad, qué decidió el humano (y a qué clase
        # corrigió) y si la acción propuesta se vetó o degradó antes de ser la final.
        ruta = self._traza_tmp([{
            "id_decision": "s1", "prioridad": 7, "veredicto_humano": "reclasificar",
            "clase_reclasificada": "fp_actividad_legitima", "resultado_filtro": "degrada",
            "accion_propuesta": "AISLAR_NODO", "accion_final": "BLOQUEAR_IP", "impacto_determinado": {}}])
        r = tablero.lista_trazas(ruta)[0]
        self.assertEqual(r["prioridad"], 7)
        self.assertEqual(r["veredicto_humano"], "reclasificar")
        self.assertEqual(r["clase_reclasificada"], "fp_actividad_legitima")
        self.assertEqual(r["resultado_filtro"], "degrada")
        self.assertEqual(r["accion_propuesta"], "AISLAR_NODO")

    def test_resumen_traza_sin_los_campos_nuevos_los_deja_en_none(self):
        # Registros antiguos o de supresión no los traen: el resumen no debe romper.
        r = tablero.lista_trazas(self._traza_tmp([{"id_decision": "s1~sup", "tipo": "actividad_suprimida"}]))[0]
        for campo in ("prioridad", "veredicto_humano", "clase_reclasificada", "resultado_filtro",
                      "accion_propuesta"):
            self.assertIn(campo, r)
            self.assertIsNone(r[campo])

    def test_resumen_traza_marca_con_rag_cuando_hay_pasajes(self):
        ruta = self._traza_tmp([{"id_decision": "s2", "pasajes_usados": ["mitre-T1110"],
                                 "impacto_determinado": {"nivel": "localizado"}}])
        self.assertTrue(tablero.lista_trazas(ruta)[0]["con_rag"])

    def test_hidratar_pasajes_resuelve_ids_contra_el_corpus(self):
        corpus = {"mitre-T1110": {"id": "mitre-T1110", "titulo": "T1110", "texto": "fuerza bruta"},
                  "mapeo-x": {"id": "mapeo-x", "titulo": "Mapeo", "texto": "acceso credenciales"}}
        reg = {"id_decision": "s1", "pasajes_usados": ["mitre-T1110", "ausente", "mapeo-x"]}
        r = tablero._hidratar_pasajes(reg, corpus)
        self.assertEqual([p["id"] for p in r["pasajes"]], ["mitre-T1110", "mapeo-x"])  # 'ausente' se omite
        self.assertEqual(r["pasajes"][0]["texto"], "fuerza bruta")
        self.assertEqual(r["pasajes_usados"], ["mitre-T1110", "ausente", "mapeo-x"])   # los IDs se conservan

    def test_hidratar_pasajes_sin_pasajes_es_lista_vacia(self):
        self.assertEqual(tablero._hidratar_pasajes({}, {})["pasajes"], [])

    def test_verificar_traza_cadena_integra_y_rota(self):
        r1 = traza.encadenar({"id_decision": "s1", "x": 1}, traza.GENESIS)
        r2 = traza.encadenar({"id_decision": "s2", "x": 2}, r1["hash"])
        buena = self._traza_tmp([r1, r2])
        self.assertTrue(tablero.verificar_traza(buena)["ok"])
        r2_malo = dict(r2, x=999)                      # contenido alterado, hash ya no cuadra
        rota = self._traza_tmp([r1, r2_malo])
        v = tablero.verificar_traza(rota)
        self.assertFalse(v["ok"])
        self.assertEqual(v["roto_en"], 1)


class TestQuienDecidio(unittest.TestCase):
    REGS = [
        {"id_decision": "s1", "veredicto_humano": "aprobar", "veredicto_por": "ana", "recibido_en": 100.0, "resuelto_en": 124.4},
        {"id_decision": "s2", "veredicto_humano": "rechazar", "veredicto_por": "ana", "recibido_en": 100.0, "resuelto_en": 1100.0},
        {"id_decision": "s3", "veredicto_humano": "aprobar", "veredicto_por": "leo", "recibido_en": 100.0, "resuelto_en": 160.0},
        {"id_decision": "s4", "veredicto_humano": "aprobar", "recibido_en": 100.0, "resuelto_en": 130.0},
        {"id_decision": "s5", "requiere_humano": False},
    ]

    def test_el_resumen_lleva_quien_decidio_y_cuanto_espero(self):
        r = tablero._resumen_traza(self.REGS[0])
        self.assertEqual((r["veredicto_por"], r["espera_humana_s"]), ("ana", 24.4))
        r = tablero._resumen_traza(self.REGS[4])
        self.assertEqual((r["veredicto_por"], r["espera_humana_s"]), (None, None))

    def test_metricas_por_analista(self):
        filas = tablero.metricas(self.REGS)["por_analista"]
        self.assertEqual([f["analista"] for f in filas], ["ana", "leo", None])     # sin nombre, al final
        self.assertEqual(filas[0], {"analista": "ana", "aprobar": 1, "rechazar": 1, "reclasificar": 0, "total": 2,
                                    "mediana_seg": 512.2, "fuera_sla": 1})
        self.assertEqual(filas[2]["mediana_seg"], 30.0)


class TestIntentos(unittest.TestCase):
    def test_ventana_y_fin_del_bloqueo(self):
        t = [0.0]
        i = tablero.Intentos(maximo=2, ventana_s=10, bloqueo_s=5, reloj=lambda: t[0])
        self.assertFalse(i.fallo("o", "a"))
        t[0] = 11                                         # el primer fallo ya salió de la ventana
        self.assertFalse(i.fallo("o", "b"))
        self.assertTrue(i.fallo("o", "c"))                # dos distintos dentro de la ventana
        self.assertEqual(i.restante("o"), 5)
        self.assertEqual(i.restante("otro"), 0)           # por origen
        t[0] = 16.5
        self.assertEqual(i.restante("o"), 0)


class TestAuth(unittest.TestCase):
    # V1.1 #6/#8: auth OPCIONAL de la consola. Sin token -> abierto (como hoy). Con token -> Bearer exacto.
    def test_sin_token_configurado_todo_pasa(self):
        self.assertTrue(tablero.autorizado(None, None))
        self.assertTrue(tablero.autorizado("", "Bearer lo-que-sea"))

    def test_token_configurado_exige_bearer_correcto(self):
        self.assertTrue(tablero.autorizado("secreto", "Bearer secreto"))
        self.assertFalse(tablero.autorizado("secreto", "Bearer otro"))
        self.assertFalse(tablero.autorizado("secreto", None))
        self.assertFalse(tablero.autorizado("secreto", "secreto"))      # falta el prefijo 'Bearer '

    def test_operador_derivado_del_token(self):
        ops = {"tok-ana": "ana", "tok-leo": "leo"}
        self.assertEqual(tablero.operador_de(ops, "Bearer tok-ana"), "ana")
        self.assertIsNone(tablero.operador_de(ops, "Bearer desconocido"))
        self.assertIsNone(tablero.operador_de({}, "Bearer x"))
        self.assertIsNone(tablero.operador_de([1, 2], "Bearer x"))      # no-dict -> None, no revienta

    def test_autorizado_acepta_coleccion_de_tokens(self):
        # un token por persona (#8): cualquiera de la colección autentica
        self.assertTrue(tablero.autorizado(["tok-ana", "tok-leo"], "Bearer tok-leo"))
        self.assertFalse(tablero.autorizado(["tok-ana", "tok-leo"], "Bearer nadie"))
        self.assertTrue(tablero.autorizado([None, "x"], "Bearer x"))
        self.assertTrue(tablero.autorizado([], "Bearer x"))             # sin tokens -> abierta

    def test_token_no_ascii_no_revienta(self):
        # compare_digest sobre bytes: un token con tildes no debe lanzar TypeError
        self.assertTrue(tablero.autorizado("café", "Bearer café"))
        self.assertFalse(tablero.autorizado("café", "Bearer latte"))

    def test_bearer_es_case_insensitive(self):
        self.assertTrue(tablero.autorizado("s", "bearer s"))


class TestServidor(unittest.TestCase):
    def _servidor(self, estado=None, ruta_traza="/no/existe.jsonl", salud=None,
                  dependencias=None, salud_ejecutar=subprocess.run, estaticos=None,
                  token=None, operadores=None):
        estaticos = estaticos or tempfile.mkdtemp()
        with open(os.path.join(estaticos, "index.html"), "w", encoding="utf-8") as f:
            f.write("<html>tablero</html>")
        srv = tablero.crear_servidor(estado or tablero.EstadoTablero(), ruta_traza, salud=salud,
                                     dependencias=dependencias, estaticos=estaticos, puerto=0,
                                     salud_ejecutar=salud_ejecutar, token=token, operadores=operadores)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv, srv.server_address[1]

    def _get_h(self, puerto, ruta, headers):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("GET", ruta, headers=headers); r = c.getresponse(); cuerpo = r.read(); c.close()
        return r.status, cuerpo

    def test_con_token_la_api_exige_autorizacion(self):
        _, puerto = self._servidor(token="s3creto")
        self.assertEqual(self._get(puerto, "/api/pendientes")[0], 401)                       # sin cabecera
        self.assertEqual(self._get_h(puerto, "/api/pendientes", {"Authorization": "Bearer malo"})[0], 401)
        self.assertEqual(self._get_h(puerto, "/api/pendientes", {"Authorization": "Bearer s3creto"})[0], 200)

    def test_sin_token_la_api_sigue_abierta(self):
        _, puerto = self._servidor()                                   # comportamiento actual intacto
        self.assertEqual(self._get(puerto, "/api/pendientes")[0], 200)

    def test_token_por_persona_autentica(self):
        # #8: cada persona con su token; todos autentican, uno desconocido no (no-repudio real)
        _, puerto = self._servidor(operadores={"tok-ana": "ana", "tok-leo": "leo"})
        self.assertEqual(self._get(puerto, "/api/pendientes")[0], 401)
        self.assertEqual(self._get_h(puerto, "/api/pendientes", {"Authorization": "Bearer tok-ana"})[0], 200)
        self.assertEqual(self._get_h(puerto, "/api/pendientes", {"Authorization": "Bearer tok-leo"})[0], 200)
        self.assertEqual(self._get_h(puerto, "/api/pendientes", {"Authorization": "Bearer nadie"})[0], 401)

    def test_sesion_dice_si_exige_token_y_quien_firma(self):
        # pantalla de acceso del visor: consola abierta, token por persona y token compartido
        _, puerto = self._servidor()
        st, c = self._get(puerto, "/api/sesion")
        self.assertEqual(st, 200)
        d = json.loads(c)
        self.assertEqual((d["requiere_token"], d["operador"]), (False, None))
        _, puerto = self._servidor(token="compartido", operadores={"tok-ana": "ana"})
        self.assertEqual(self._get(puerto, "/api/sesion")[0], 401)
        st, c = self._get_h(puerto, "/api/sesion", {"Authorization": "Bearer tok-ana"})
        self.assertEqual(st, 200)
        d = json.loads(c)
        self.assertEqual((d["requiere_token"], d["operador"]), (True, "ana"))
        st, c = self._get_h(puerto, "/api/sesion", {"Authorization": "Bearer compartido"})
        d = json.loads(c)
        self.assertEqual((d["requiere_token"], d["operador"]), (True, None))

    def test_tokens_distintos_fallidos_bloquean_el_origen(self):
        srv, puerto = self._servidor(operadores={"tok-ana": "ana"})
        srv.intentos = tablero.Intentos(maximo=3, ventana_s=60, bloqueo_s=30)
        mal = lambda t: self._get_h(puerto, "/api/sesion", {"Authorization": f"Bearer {t}"})
        self.assertEqual(mal("a")[0], 401)
        self.assertEqual(mal("b")[0], 401)
        st, _ = mal("c")                                                   # el tercero distinto bloquea
        self.assertEqual(st, 429)
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("GET", "/api/sesion", headers={"Authorization": "Bearer tok-ana"}); r = c.getresponse(); r.read(); c.close()
        self.assertEqual(r.status, 429)                                     # durante el bloqueo ni el bueno se evalúa
        self.assertTrue(1 <= int(r.getheader("Retry-After")) <= 30)
        self.assertEqual(self._get(puerto, "/healthz")[0], 200)             # la salud sigue respondiendo

    def test_el_mismo_token_caducado_repetido_no_bloquea(self):
        # el visor sondea varias rutas a la vez con el token viejo: eso no es adivinar
        srv, puerto = self._servidor(operadores={"tok-ana": "ana"})
        srv.intentos = tablero.Intentos(maximo=3)
        for _ in range(10):
            self.assertEqual(self._get_h(puerto, "/api/pendientes", {"Authorization": "Bearer viejo"})[0], 401)
        self.assertEqual(self._get_h(puerto, "/api/pendientes", {"Authorization": "Bearer tok-ana"})[0], 200)

    def test_sin_cabecera_no_cuenta_como_intento(self):
        srv, puerto = self._servidor(token="s")
        srv.intentos = tablero.Intentos(maximo=1)
        for _ in range(3):
            self.assertEqual(self._get(puerto, "/api/sesion")[0], 401)
        self.assertEqual(self._get_h(puerto, "/api/sesion", {"Authorization": "Bearer s"})[0], 200)

    def test_consola_abierta_nunca_bloquea(self):
        srv, puerto = self._servidor()
        srv.intentos = tablero.Intentos(maximo=1)
        self.assertEqual(self._get_h(puerto, "/api/sesion", {"Authorization": "Bearer lo-que-sea"})[0], 200)

    def _get(self, puerto, ruta):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("GET", ruta); r = c.getresponse(); cuerpo = r.read(); c.close()
        return r.status, cuerpo

    def _post(self, puerto, ruta, obj):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("POST", ruta, json.dumps(obj), {"Content-Type": "application/json"})
        r = c.getresponse(); cuerpo = r.read(); c.close()
        return r.status, json.loads(cuerpo)

    def test_liga_solo_a_localhost(self):
        srv, _ = self._servidor()
        self.assertEqual(srv.server_address[0], "127.0.0.1")

    def test_raiz_sirve_index(self):
        _, puerto = self._servidor()
        estado, cuerpo = self._get(puerto, "/")
        self.assertEqual(estado, 200)
        self.assertIn(b"tablero", cuerpo)

    def test_pendientes_vacio_y_aprobar_resuelve(self):
        estado = tablero.EstadoTablero()
        _, puerto = self._servidor(estado=estado)
        self.assertEqual(json.loads(self._get(puerto, "/api/pendientes")[1]), [])
        salida = {}
        hilo = threading.Thread(target=lambda: salida.setdefault("r", tablero.LectorWeb(estado)("¿aprobar? [s/N] ")))
        hilo.start()
        pid = None
        for _ in range(200):
            p = json.loads(self._get(puerto, "/api/pendientes")[1])
            if p:
                pid = p[0]["id"]; self.assertEqual(p[0]["tipo"], "escalada"); break
            time.sleep(0.005)
        self.assertIsNotNone(pid)
        self.assertEqual(self._post(puerto, "/api/aprobar", {"id": pid, "respuesta": "s"}), (200, {"ok": True}))
        hilo.join(timeout=2)
        self.assertEqual(salida["r"], "s")
        self.assertEqual(self._post(puerto, "/api/aprobar", {"id": pid, "respuesta": "s"})[0], 409)

    def test_aprobar_async_propaga_el_paso_del_cuerpo(self):
        estado = tablero.EstadoTablero()
        vistos = []
        estado.fijar_resolutor(lambda pid, resp, paso=None, operador=None: vistos.append((pid, resp, paso, operador)) or True)
        srv = tablero.crear_servidor(estado, "/no/existe.jsonl", puerto=0, estaticos=tempfile.mkdtemp(),
                                     async_web=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        puerto = srv.server_address[1]
        self.assertEqual(self._post(puerto, "/api/aprobar", {"id": "1", "respuesta": "1", "paso": 2, "operador": "ana"})[0], 200)
        self.assertEqual(self._post(puerto, "/api/aprobar", {"id": "1", "respuesta": "1"})[0], 200)
        self.assertEqual(vistos, [("1", "1", 2, "ana"), ("1", "1", None, None)])

    def _traza_n(self, n):
        regs, previo = [], traza.GENESIS
        for i in range(1, n + 1):
            r = traza.encadenar({"id_decision": f"s{i}"}, previo)
            regs.append(r); previo = r["hash"]
        f = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8")
        f.write("".join(json.dumps(r) + "\n" for r in regs)); f.close(); self.addCleanup(os.unlink, f.name)
        return f.name

    def test_detalle_http_acepta_el_indice(self):
        regs = [traza.encadenar({"id_decision": "s1", "justificacion": "antigua"}, traza.GENESIS)]
        regs.append(traza.encadenar({"id_decision": "s1", "justificacion": "nueva"}, regs[0]["hash"]))
        f = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8")
        f.write("".join(json.dumps(r) + "\n" for r in regs)); f.close(); self.addCleanup(os.unlink, f.name)
        _, puerto = self._servidor(ruta_traza=f.name)
        self.assertEqual(json.loads(self._get(puerto, "/api/traza/s1?indice=0")[1])["justificacion"], "antigua")
        self.assertEqual(json.loads(self._get(puerto, "/api/traza/s1")[1])["justificacion"], "nueva")

    def test_trazas_se_acotan_a_los_ultimos_por_defecto(self):
        # El visor sondea /api/trazas cada 2 s: sin cota, cada tick relee y envía la traza entera.
        _, puerto = self._servidor(ruta_traza=self._traza_n(3))
        with mock.patch.object(tablero, "LIMITE_TRAZAS", 2):
            ids = [r["id_decision"] for r in json.loads(self._get(puerto, "/api/trazas")[1])]
        self.assertEqual(ids, ["s2", "s3"])

    def test_decisiones_ven_la_misma_ventana_que_trazas_y_red(self):
        # Red cuenta los ataques de un equipo sobre /api/trazas (los últimos LIMITE_TRAZAS) y pivota a
        # Decisiones: con una ventana de 50, faltaban ataques del equipo al pivotar (18/11).
        _, puerto = self._servidor(ruta_traza=self._traza_n(60))
        ids = lambda ruta: [r["id_decision"] for r in json.loads(self._get(puerto, ruta)[1])]
        self.assertEqual(len(ids("/api/decisiones")), 60)
        self.assertEqual(ids("/api/decisiones"), ids("/api/trazas"))
        self.assertEqual(ids("/api/decisiones?limite=2"), ["s59", "s60"])

    def test_trazas_aceptan_limite_en_la_consulta(self):
        _, puerto = self._servidor(ruta_traza=self._traza_n(3))
        ids = lambda q: [r["id_decision"] for r in json.loads(self._get(puerto, "/api/trazas" + q)[1])]
        self.assertEqual(ids("?limite=1"), ["s3"])
        self.assertEqual(ids("?limite=abc"), ["s1", "s2", "s3"])   # inválido -> la cota por defecto
        self.assertEqual(ids("?limite=0"), ["s1", "s2", "s3"])

    def test_salud_desde_ejecutor_falso(self):
        def ejec(args, **kw):
            return subprocess.CompletedProcess(args, 0, json.dumps({"t": "1", "estados": {"a": "ok"}}) + "\n", "")
        _, puerto = self._servidor(salud={"contenedor": "c", "fichero_en_contenedor": "/x"}, salud_ejecutar=ejec)
        cuerpo = json.loads(self._get(puerto, "/api/salud")[1])
        self.assertEqual(cuerpo["total"], 1)

    def test_trazas_y_verificar(self):
        r1 = traza.encadenar({"id_decision": "s1"}, traza.GENESIS)
        f = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8")
        f.write(json.dumps(r1) + "\n"); f.close(); self.addCleanup(os.unlink, f.name)
        _, puerto = self._servidor(ruta_traza=f.name)
        self.assertEqual(json.loads(self._get(puerto, "/api/trazas")[1])[0]["id_decision"], "s1")
        self.assertEqual(self._get(puerto, "/api/traza/s1")[0], 200)
        self.assertEqual(self._get(puerto, "/api/traza/zzz")[0], 404)
        self.assertTrue(json.loads(self._get(puerto, "/api/verificar")[1])["ok"])

    def test_api_red(self):
        srv, puerto = self._servidor()
        srv.perfil = TestVistaRed.PERFIL
        estado, cuerpo = self._get(puerto, "/api/red")
        self.assertEqual(estado, 200)
        r = json.loads(cuerpo)
        self.assertEqual({n["nombre"] for n in r["nodos"]}, {"web-banking", "middleware", "taquilla", "fw-core"})


class TestPausaEstado(unittest.TestCase):
    """#8: interruptor de pausa de la automatización en EstadoTablero (seguro entre hilos)."""
    def test_pausar_y_consultar(self):
        e = tablero.EstadoTablero()
        self.assertFalse(e.pausada())
        e.pausar(True)
        self.assertTrue(e.pausada())
        e.pausar(False)
        self.assertFalse(e.pausada())

    def test_la_pausa_sobrevive_al_reinicio(self):
        # Un freno de seguridad no puede soltarse solo: reiniciar (actualizar, dar de alta a un
        # analista, una caída con Restart=always) dejaba la automatización encendida otra vez.
        d = tempfile.mkdtemp()
        ruta = os.path.join(d, "pausa.json")
        e = tablero.EstadoTablero(ruta_pausa=ruta)
        e.pausar(True, operador="ana")
        tras_reinicio = tablero.EstadoTablero(ruta_pausa=ruta)
        self.assertTrue(tras_reinicio.pausada())
        self.assertTrue(any("EN PAUSA" in l["linea"] for l in tras_reinicio.consola()[1]))
        tras_reinicio.pausar(False)
        self.assertFalse(tablero.EstadoTablero(ruta_pausa=ruta).pausada())

    def test_un_fichero_de_pausa_ilegible_no_suelta_el_freno_en_silencio(self):
        d = tempfile.mkdtemp()
        ruta = os.path.join(d, "pausa.json")
        with open(ruta, "w") as f:
            f.write("{roto")
        e = tablero.EstadoTablero(ruta_pausa=ruta)
        self.assertTrue(e.pausada())                 # ante la duda, lo más grave: en pausa
        self.assertTrue(any("no se pudo leer" in l["linea"] for l in e.consola()[1]))


class TestPausaAPI(unittest.TestCase):
    """#8: GET /api/pausa lee el estado; POST lo fija (kill switch)."""
    def _servidor(self, estado):
        srv = tablero.crear_servidor(estado, "/no/existe.jsonl", puerto=0,
                                     estaticos=tempfile.mkdtemp(), async_web=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv.server_address[1]

    def _get(self, puerto, ruta):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("GET", ruta); r = c.getresponse(); cuerpo = r.read(); c.close()
        return r.status, json.loads(cuerpo)

    def _post(self, puerto, ruta, obj):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("POST", ruta, json.dumps(obj), {"Content-Type": "application/json"})
        r = c.getresponse(); cuerpo = r.read(); c.close()
        return r.status, json.loads(cuerpo)

    def test_get_y_post_pausa(self):
        estado = tablero.EstadoTablero()
        puerto = self._servidor(estado)
        self.assertEqual(self._get(puerto, "/api/pausa"), (200, {"pausada": False}))
        self.assertEqual(self._post(puerto, "/api/pausa", {"pausar": True}), (200, {"pausada": True}))
        self.assertTrue(estado.pausada())
        self.assertEqual(self._get(puerto, "/api/pausa"), (200, {"pausada": True}))
        self.assertEqual(self._post(puerto, "/api/pausa", {"pausar": False}), (200, {"pausada": False}))
        self.assertFalse(estado.pausada())


class TestRevertirTodoAPI(unittest.TestCase):
    """#8: POST /api/revertir-todo des-bloquea en masa las contenciones activas de la traza."""
    CAT = {"BLOQUEAR_IP": {"reversion": "definida", "comando": "iptables -A INPUT -s {ip} -j DROP",
                           "reversion_cmd": "iptables -D INPUT -s {ip} -j DROP",
                           "verificacion": "iptables -L -n | grep {ip}"}}

    def _ej(self, nodo_ip, cmd):
        return (0, "") if cmd.startswith("iptables -D") else (1, "")   # -D ok; la regla ya no aparece

    def _traza_un_bloqueo(self):
        ruta = os.path.join(tempfile.mkdtemp(), "trazas.jsonl")
        reg = {"tipo": "decision", "id_decision": "s1", "activo": "objetivo-vuln",
               "orden": {"accion_id": "BLOQUEAR_IP", "nodo_objetivo": "objetivo-vuln",
                         "nodo_ip": "192.168.1.30", "params": {"ip": "198.51.100.10"}},
               "ejecucion": {"exito": True}, "verificacion": {"verificado": True}}
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(json.dumps(traza.encadenar(reg, traza.GENESIS)) + "\n")
        return ruta

    def _post(self, puerto, ruta, obj):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=5)
        c.request("POST", ruta, json.dumps(obj), {"Content-Type": "application/json"})
        r = c.getresponse(); cuerpo = r.read(); c.close()
        return r.status, json.loads(cuerpo)

    def test_revertir_todo_desbloquea_las_activas(self):
        ruta = self._traza_un_bloqueo()
        srv = tablero.crear_servidor(tablero.EstadoTablero(), ruta, puerto=0,
                                     estaticos=tempfile.mkdtemp(), catalogo=self.CAT, ejecutor=self._ej)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        olvidadas = []
        srv.estado.fijar_olvido(olvidadas.extend)
        estado, cuerpo = self._post(srv.server_address[1], "/api/revertir-todo",
                                    {"operador": "ana", "confirmar": True})
        self.assertEqual(estado, 200)
        self.assertEqual(cuerpo["revertidas"], 1)
        self.assertEqual(olvidadas, ["s1"])
        self.assertEqual(cuerpo["fallidas"], 0)
        # y la Consola lo narra (caja negra): el des-bloqueo en masa deja su línea ↶ en el feed
        _, lineas = srv.estado.consola()
        self.assertTrue(any(l["linea"].startswith("↶ des-bloqueo en masa: 1 revertida(s)")
                            for l in lineas), lineas)
        # y queda registrado en la traza, con la cadena íntegra
        regs = traza.leer_registros(ruta)
        self.assertTrue(any(r.get("tipo") == "reversion" and r.get("operador") == "ana" for r in regs))
        self.assertTrue(traza.verificar(regs)["valida"])

    def test_sin_confirmar_no_desbloquea_nada(self):
        # B2 de la auditoría: el des-bloqueo en masa levanta TODOS los bloqueos del atacante — un
        # solo POST sin gesto explícito no puede dispararlo (y un POST ciego cross-origin tampoco).
        ruta = self._traza_un_bloqueo()
        srv = tablero.crear_servidor(tablero.EstadoTablero(), ruta, puerto=0,
                                     estaticos=tempfile.mkdtemp(), catalogo=self.CAT, ejecutor=self._ej)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        estado, cuerpo = self._post(srv.server_address[1], "/api/revertir-todo", {"operador": "ana"})
        self.assertEqual(estado, 400)
        regs = traza.leer_registros(ruta)
        self.assertFalse(any(r.get("tipo") == "reversion" for r in regs))

    def test_dos_a_la_vez_solo_uno_ejecuta(self):
        # B2: sin exclusión mutua, dos POST concurrentes calculaban la misma lista de activas y
        # ejecutaban los `iptables -D` dos veces. El segundo debe recibir 409, no duplicar SSH.
        from unittest import mock
        ruta = self._traza_un_bloqueo()
        lento = threading.Event()
        def _revertir_lenta(*a, **kw):
            lento.wait(5)
            return {"revertidas": 1, "fallidas": 0}
        srv = tablero.crear_servidor(tablero.EstadoTablero(), ruta, puerto=0,
                                     estaticos=tempfile.mkdtemp(), catalogo=self.CAT, ejecutor=self._ej)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        puerto = srv.server_address[1]
        estados = []
        with mock.patch("mdr.accion.revertir.revertir_todas", side_effect=_revertir_lenta):
            hilos = [threading.Thread(target=lambda: estados.append(
                self._post(puerto, "/api/revertir-todo", {"confirmar": True})[0])) for _ in range(2)]
            for h in hilos: h.start()
            for _ in range(50):
                if 409 in estados: break
                import time as _t; _t.sleep(0.05)
            lento.set()
            for h in hilos: h.join(5)
        self.assertEqual(sorted(estados), [200, 409])


class TestRevertirUnaAPI(unittest.TestCase):
    """POST /api/revertir {indice} des-bloquea UNA contención concreta (botón por fila del panel)."""
    CAT = {"BLOQUEAR_IP": {"reversion": "definida", "comando": "iptables -A INPUT -s {ip} -j DROP",
                           "reversion_cmd": "iptables -D INPUT -s {ip} -j DROP",
                           "verificacion": "iptables -L -n | grep {ip}"}}

    def _ej(self, nodo_ip, cmd):
        return (0, "") if cmd.startswith("iptables -D") else (1, "")

    def _traza_dos_bloqueos(self):
        ruta = os.path.join(tempfile.mkdtemp(), "trazas.jsonl")
        prev = traza.GENESIS
        with open(ruta, "w", encoding="utf-8") as f:
            for i, ip in enumerate(("198.51.100.10", "203.0.113.9")):
                reg = {"tipo": "decision", "id_decision": f"s{i + 1}", "activo": "objetivo-vuln",
                       "orden": {"accion_id": "BLOQUEAR_IP", "nodo_objetivo": "objetivo-vuln",
                                 "nodo_ip": "192.168.1.30", "params": {"ip": ip}},
                       "ejecucion": {"exito": True}, "verificacion": {"verificado": True}}
                enc = traza.encadenar(reg, prev); prev = enc["hash"]
                f.write(json.dumps(enc) + "\n")
        return ruta

    def _srv(self, ruta):
        srv = tablero.crear_servidor(tablero.EstadoTablero(), ruta, puerto=0,
                                     estaticos=tempfile.mkdtemp(), catalogo=self.CAT, ejecutor=self._ej)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv

    def _post(self, puerto, ruta, obj):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=5)
        c.request("POST", ruta, json.dumps(obj), {"Content-Type": "application/json"})
        r = c.getresponse(); cuerpo = r.read(); c.close()
        return r.status, json.loads(cuerpo)

    def test_revierte_solo_el_indice_pedido_y_lo_narra(self):
        ruta = self._traza_dos_bloqueos()
        srv = self._srv(ruta)
        olvidadas = []
        srv.estado.fijar_olvido(olvidadas.extend)          # el lazo olvida la decisión: no suprime más
        estado, cuerpo = self._post(srv.server_address[1], "/api/revertir",
                                    {"indice": 1, "confirmar": True, "operador": "ana"})
        self.assertEqual(estado, 200)
        self.assertTrue(cuerpo["revertida"])
        self.assertEqual(olvidadas, [cuerpo["detalle"]["id_decision"]])
        # solo la del índice 1; la del índice 0 sigue activa
        from mdr.accion import contenciones
        activas = contenciones.activas(traza.leer_registros(ruta), self.CAT)
        self.assertEqual([a["indice"] for a in activas], [0])
        # la Consola lo narra (↶ con operador)
        _, lineas = srv.estado.consola()
        self.assertTrue(any(l["linea"].startswith("↶") and "por ana" in l["linea"] for l in lineas), lineas)

    def test_sin_confirmar_no_revierte(self):
        ruta = self._traza_dos_bloqueos()
        srv = self._srv(ruta)
        estado, _ = self._post(srv.server_address[1], "/api/revertir", {"indice": 1})
        self.assertEqual(estado, 400)
        self.assertFalse(any(r.get("tipo") == "reversion" for r in traza.leer_registros(ruta)))

    def test_indice_no_activo_da_409(self):
        ruta = self._traza_dos_bloqueos()
        srv = self._srv(ruta)
        estado, _ = self._post(srv.server_address[1], "/api/revertir", {"indice": 99, "confirmar": True})
        self.assertEqual(estado, 409)

    def test_indice_invalido_da_400(self):
        ruta = self._traza_dos_bloqueos()
        srv = self._srv(ruta)
        estado, _ = self._post(srv.server_address[1], "/api/revertir", {"indice": "x", "confirmar": True})
        self.assertEqual(estado, 400)


class TestResolucionDeOperador(unittest.TestCase):
    """M5 de la auditoría 20/10: con mapa de operadores, el campo `operador` del cuerpo NO puede
    identificar — el usuario del token compartido atribuía su veredicto a cualquier nombre."""

    def test_sin_mapa_cae_al_cuerpo_con_tope(self):
        self.assertEqual(tablero.resolver_operador(None, None, {"operador": "ana"}), "ana")
        largo = tablero.resolver_operador(None, None, {"operador": "x" * 100000})
        self.assertLessEqual(len(largo), 64)

    def test_con_mapa_el_token_identifica(self):
        ops = {"tok-ana": "ana"}
        self.assertEqual(tablero.resolver_operador(ops, "Bearer tok-ana", {"operador": "mallory"}), "ana")

    def test_con_mapa_un_token_no_mapeado_no_cae_al_cuerpo(self):
        ops = {"tok-ana": "ana"}
        self.assertIsNone(tablero.resolver_operador(ops, "Bearer compartido", {"operador": "mallory"}))

    def test_sin_operador_en_ningun_sitio_es_none(self):
        self.assertIsNone(tablero.resolver_operador(None, None, {}))


class TestOrigenPorPuerto(unittest.TestCase):
    """B1 de la auditoría: _HOSTS_OK ignoraba el puerto — cualquier página en localhost:<lo que sea>
    (otro dashboard, un dev-server con XSS) pasaba el CORS y podía LEER y forzar la API."""

    def _srv(self):
        srv = tablero.crear_servidor(tablero.EstadoTablero(), os.path.join(tempfile.mkdtemp(), "t.jsonl"),
                                     puerto=0, estaticos=tempfile.mkdtemp())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv.server_address[1]

    def _get(self, puerto, origen):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("GET", "/api/pendientes", headers={"Origin": origen})
        r = c.getresponse(); r.read(); cab = dict(r.getheaders()); c.close()
        return r.status, cab

    def test_otro_puerto_local_no_recibe_cors(self):
        puerto = self._srv()
        _, cab = self._get(puerto, "http://localhost:4444")
        self.assertNotIn("Access-Control-Allow-Origin", cab)

    def test_el_propio_puerto_si(self):
        puerto = self._srv()
        origen = f"http://localhost:{puerto}"
        _, cab = self._get(puerto, origen)
        self.assertEqual(cab.get("Access-Control-Allow-Origin"), origen)

    def test_el_puerto_dev_es_opt_in(self):
        # Revisión de B1: con :5173 SIEMPRE permitido, cualquier proceso local podía ligar ese
        # puerto en producción (sin Vite corriendo) y heredar el CORS. Opt-in por TRIAJE_CORS_DEV.
        from unittest import mock
        puerto = self._srv()
        with mock.patch.dict(os.environ):
            os.environ.pop("TRIAJE_CORS_DEV", None)
            _, cab = self._get(puerto, "http://127.0.0.1:5173")
            self.assertNotIn("Access-Control-Allow-Origin", cab)
            os.environ["TRIAJE_CORS_DEV"] = "5173"
            _, cab = self._get(puerto, "http://127.0.0.1:5173")
            self.assertEqual(cab.get("Access-Control-Allow-Origin"), "http://127.0.0.1:5173")

    def test_un_origin_malformado_no_tumba_el_handler(self):
        # Revisión: urlsplit valida el puerto PEREZOSAMENTE — u.port lanza ValueError con
        # «http://localhost:evil» y el guard endurecido moría con traceback en vez de negar.
        puerto = self._srv()
        for origen in ("http://localhost:evil", "http://localhost:99999999"):
            estado, cab = self._get(puerto, origen)
            self.assertEqual(estado, 200, origen)
            self.assertNotIn("Access-Control-Allow-Origin", cab)


class Test500SinDetalle(unittest.TestCase):
    def test_un_error_interno_no_filtra_la_excepcion(self):
        # B5: los handlers devolvían str(e) — detalle interno (rutas, tipos) a cualquier cliente.
        srv = tablero.crear_servidor(tablero.EstadoTablero(), os.path.join(tempfile.mkdtemp(), "t.jsonl"),
                                     puerto=0, estaticos=tempfile.mkdtemp())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        from unittest import mock
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
        with mock.patch.object(srv.estado, "pausar", side_effect=RuntimeError("fallo en /etc/mdr/secreto")):
            c.request("POST", "/api/pausa", '{"pausar": true}', {"Content-Type": "application/json"})
            r = c.getresponse(); texto = r.read().decode(); c.close()
        self.assertEqual(r.status, 500)
        self.assertEqual(json.loads(texto)["error"], "error interno")
        self.assertNotIn("secreto", texto)


class TestHealthz(unittest.TestCase):
    """#5: /healthz expone la salud del propio daemon (vitalidad del lazo + ingesta) para un monitor."""
    def _get(self, puerto, ruta):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("GET", ruta); r = c.getresponse(); cuerpo = r.read(); c.close()
        return r.status, json.loads(cuerpo)

    def test_healthz_devuelve_la_salud_del_daemon(self):
        from mdr.servicio import stream
        lat = stream.Latido()
        lat.alerta()
        srv = tablero.crear_servidor(tablero.EstadoTablero(), "/no/existe.jsonl", puerto=0,
                                     estaticos=tempfile.mkdtemp(), latido=lat)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        estado, cuerpo = self._get(srv.server_address[1], "/healthz")
        self.assertEqual(estado, 200)
        self.assertTrue(cuerpo["ok"])
        self.assertEqual(cuerpo["alertas"], 1)
        self.assertIn("lazo_quietud_s", cuerpo)


class TestContencionesAPI(unittest.TestCase):
    """#4: /api/contenciones lista las contenciones activas reconstruidas de la traza (el daemon
    'recuerda' qué tiene bloqueado aunque se reinicie)."""
    CAT = {"BLOQUEAR_IP": {"reversion": "definida", "reversion_cmd": "iptables -D INPUT -s {ip} -j DROP"}}

    def _traza(self, registros):
        d = tempfile.mkdtemp()
        ruta = os.path.join(d, "trazas.jsonl")
        with open(ruta, "w", encoding="utf-8") as f:
            for r in registros:
                f.write(json.dumps(r) + "\n")
        return ruta

    def _get(self, puerto, ruta):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("GET", ruta); r = c.getresponse(); cuerpo = r.read(); c.close()
        return r.status, json.loads(cuerpo)

    def test_lista_un_bloqueo_activo(self):
        ruta = self._traza([{"tipo": "decision", "id_decision": "s1", "activo": "api-movil",
                             "orden": {"accion_id": "BLOQUEAR_IP", "nodo_objetivo": "api-movil",
                                       "params": {"ip": "198.51.100.10"}},
                             "ejecucion": {"exito": True}, "verificacion": {"verificado": True}}])
        srv = tablero.crear_servidor(tablero.EstadoTablero(), ruta, puerto=0,
                                     estaticos=tempfile.mkdtemp(), catalogo=self.CAT)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        estado, cuerpo = self._get(srv.server_address[1], "/api/contenciones")
        self.assertEqual(estado, 200)
        self.assertEqual(len(cuerpo), 1)
        self.assertEqual(cuerpo[0]["ip"], "198.51.100.10")
        self.assertEqual(cuerpo[0]["accion_id"], "BLOQUEAR_IP")


class TestEstaticosReales(unittest.TestCase):
    def test_sirve_estaticos_de_un_directorio(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "index.html"), "w", encoding="utf-8") as f:
            f.write("<html>Tablero MDR</html>")
        srv = tablero.crear_servidor(tablero.EstadoTablero(), "/no/existe.jsonl", puerto=0, estaticos=d)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
        c.request("GET", "/"); r = c.getresponse(); html = r.read(); c.close()
        self.assertEqual(r.status, 200)
        self.assertIn(b"Tablero", html)


class TestServirBuild(unittest.TestCase):
    def _srv(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "assets"))
        with open(os.path.join(d, "index.html"), "w", encoding="utf-8") as f:
            f.write("<html>Tablero MDR</html>")
        with open(os.path.join(d, "assets", "app.js"), "w", encoding="utf-8") as f:
            f.write("console.log(1)")
        srv = tablero.crear_servidor(tablero.EstadoTablero(), "/no/existe.jsonl", puerto=0, estaticos=d)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv.server_address[1]

    def _get(self, puerto, ruta):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("GET", ruta); r = c.getresponse(); r.read(); c.close()
        return r.status, r.getheader("Content-Type")

    def test_sirve_index_y_un_asset_en_subdir(self):
        puerto = self._srv()
        self.assertEqual(self._get(puerto, "/")[0], 200)
        est, ct = self._get(puerto, "/assets/app.js")
        self.assertEqual(est, 200)
        self.assertIn("javascript", ct or "")

    def test_rechaza_travesia_de_rutas(self):
        puerto = self._srv()
        self.assertEqual(self._get(puerto, "/../../../etc/passwd")[0], 404)


class TestCORS(unittest.TestCase):
    def _srv(self, estaticos=None):
        srv = tablero.crear_servidor(tablero.EstadoTablero(), "/no/existe.jsonl", puerto=0,
                                     estaticos=estaticos or tempfile.mkdtemp())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv.server_address[1]

    def _req(self, puerto, metodo, ruta, headers=None, obj=None):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        cuerpo = json.dumps(obj) if obj is not None else None
        c.request(metodo, ruta, cuerpo, headers or {})
        r = c.getresponse(); r.read()
        h = {k.lower(): v for k, v in r.getheaders()}
        c.close()
        return r.status, h

    def test_cors_refleja_origen_localhost_no_asterisco(self):
        puerto = self._srv()
        st, h = self._req(puerto, "GET", "/api/pendientes", {"Origin": f"http://localhost:{puerto}"})
        self.assertEqual(st, 200)
        self.assertEqual(h.get("access-control-allow-origin"), f"http://localhost:{puerto}")

    def test_cors_no_refleja_origen_ajeno(self):     # #6: una web de terceros no puede leer la respuesta
        puerto = self._srv()
        _, h = self._req(puerto, "GET", "/api/pendientes", {"Origin": "http://evil.com"})
        self.assertIsNone(h.get("access-control-allow-origin"))

    def test_options_preflight_204_con_cors_localhost(self):
        puerto = self._srv()
        st, h = self._req(puerto, "OPTIONS", "/api/aprobar", {"Origin": f"http://127.0.0.1:{puerto}"})
        self.assertEqual(st, 204)
        self.assertEqual(h.get("access-control-allow-origin"), f"http://127.0.0.1:{puerto}")
        self.assertIn("POST", h.get("access-control-allow-methods") or "")

    def test_host_ajeno_se_rechaza(self):            # anti DNS-rebinding (el Host no es localhost)
        puerto = self._srv()
        st, _ = self._req(puerto, "GET", "/api/pendientes", {"Host": "evil.com"})
        self.assertEqual(st, 403)

    def test_post_origen_ajeno_no_ejecuta(self):     # anti-CSRF: 403 ANTES del resolutor
        puerto = self._srv()
        st, _ = self._req(puerto, "POST", "/api/aprobar",
                          {"Content-Type": "application/json", "Origin": "http://evil.com"},
                          {"id": "1", "respuesta": "s"})
        self.assertEqual(st, 403)

    def test_post_origen_localhost_pasa_el_guardia(self):   # llega al resolutor (409: sin pendiente)
        puerto = self._srv()
        st, _ = self._req(puerto, "POST", "/api/aprobar",
                          {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{puerto}"},
                          {"id": "1", "respuesta": "s"})
        self.assertEqual(st, 409)

    def test_post_sin_origen_se_permite(self):       # cliente no-navegador (sin Origin) no se bloquea
        puerto = self._srv()
        st, _ = self._req(puerto, "POST", "/api/aprobar",
                          {"Content-Type": "application/json"}, {"id": "1", "respuesta": "s"})
        self.assertEqual(st, 409)

    def test_cuerpo_demasiado_grande_se_rechaza(self):   # #16: DoS por cuerpo sin límite
        puerto = self._srv()
        st, _ = self._req(puerto, "POST", "/api/aprobar",
                          {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{puerto}"},
                          {"id": "x" * 70000, "respuesta": "s"})
        self.assertEqual(st, 413)

    def test_content_length_negativo_se_rechaza(self):   # #16: un CL<0 hacía read(n) leer hasta EOF
        import socket
        puerto = self._srv()
        req = (f"POST /api/aprobar HTTP/1.1\r\nHost: 127.0.0.1:{puerto}\r\n"
               f"Origin: http://127.0.0.1:{puerto}\r\nContent-Type: application/json\r\n"
               f"Content-Length: -1\r\nConnection: close\r\n\r\n" + '{"id":"1"}')
        s = socket.create_connection(("127.0.0.1", puerto), timeout=3)
        s.sendall(req.encode()); resp = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            resp += chunk
        s.close()
        self.assertIn(b"413", resp.split(b"\r\n", 1)[0])

    def test_dist_ausente_da_404_claro(self):
        puerto = self._srv(estaticos="/directorio/que/no/existe")
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("GET", "/"); r = c.getresponse(); r.read(); c.close()
        self.assertEqual(r.status, 404)




class TestVistaRed(unittest.TestCase):
    PERFIL = {"activos": {"web-banking": {"ip": "10.10.0.10", "depende_de": ["middleware"]},
                          "middleware": {"ip": "10.40.0.10"},
                          "taquilla": {"ip": "10.200.0.10"}},
              "topologia": {"web-banking": {"rol": "host_victima", "ip": "10.10.0.10", "gateway": "fw-core"},
                            "fw-core": {"rol": "firewall_perimetral", "ip": "10.0.0.1"}}}

    def _dec(self, **kw):
        return {"tipo": "decision", "id_decision": "s1", "activo": "web-banking", "clase": "vp_intento_acceso",
                "timestamp": "2026-09-30T10:00:00Z", "contexto": {"origen_ip": "198.51.100.10"}, **kw}

    def test_contencion_de(self):
        self.assertEqual(tablero.contencion_de(self._dec(
            orden={"nodo_objetivo": "web-banking"}, ejecucion={"exito": True}, verificacion={"verificado": True})),
            ("contenida", "web-banking"))
        self.assertEqual(tablero.contencion_de(self._dec(
            orden={"nodo_objetivo": "web-banking"}, ejecucion={"exito": False}, verificacion={"verificado": False},
            escalada={"resultado": "mitigado", "dispositivo_ejecutor": "fw-core"})), ("contenida", "fw-core"))
        self.assertEqual(tablero.contencion_de(self._dec(orden=None, ruta="cola-appsec")), ("enrutada", "cola-appsec"))
        self.assertEqual(tablero.contencion_de(self._dec(orden=None, veredicto_humano="rechazar")), ("retenida", None))
        self.assertEqual(tablero.contencion_de(self._dec(orden=None)), ("sin_accion", None))

    def test_relaciones_objetivo_origen_y_contuvo_aqui(self):
        ips = tablero.ips_de(self.PERFIL)
        reg = self._dec(contexto={"origen_ip": "::ffff:10.200.0.10"}, orden={"nodo_objetivo": "web-banking"},
                        ejecucion={"exito": False}, verificacion={"verificado": False},
                        escalada={"resultado": "mitigado", "dispositivo_ejecutor": "fw-core"})
        self.assertEqual(tablero.relaciones(reg, ips),
                         {"web-banking": ["objetivo"], "taquilla": ["origen"], "fw-core": ["contuvo_aqui"]})
        propio = self._dec(orden={"nodo_objetivo": "web-banking"}, ejecucion={"exito": True},
                           verificacion={"verificado": True})
        self.assertEqual(tablero.relaciones(propio, ips)["web-banking"], ["objetivo", "contuvo_aqui"])

    def test_relaciones_ignora_lo_que_no_es_decision_y_registros_antiguos(self):
        ips = tablero.ips_de(self.PERFIL)
        for tipo in ("actividad_suprimida", "actividad_propia", "error", "reversion"):
            self.assertEqual(tablero.relaciones({"tipo": tipo, "activo": "web-banking"}, ips), {})
        antiguo = {"id_decision": "s1", "activo": "web-banking",
                   "justificacion_estructurada": {"evidencia": {"origen_ip": "10.200.0.10"}}}
        self.assertEqual(tablero.relaciones(antiguo, ips), {"web-banking": ["objetivo"], "taquilla": ["origen"]})
        self.assertEqual(tablero.relaciones({"activo": "web-banking", "contexto": {"origen_ip": None}}, ips),
                         {"web-banking": ["objetivo"]})

    def test_estado_red_precedencia(self):
        pend = [{"alerta": {"activo": "web-banking", "origen_ip": "10.200.0.10"}}]
        regs = [self._dec(orden=None)]                                   # atacado sin contener
        e = {n["nombre"]: n["actividad"]["estado"] for n in tablero.estado_red(self.PERFIL, regs, [], None)["nodos"]}
        self.assertEqual(e["web-banking"], "atacado")
        e = {n["nombre"]: n for n in tablero.estado_red(self.PERFIL, regs, pend, None)["nodos"]}
        self.assertEqual(e["web-banking"]["actividad"]["estado"], "pendiente")
        self.assertEqual(e["taquilla"]["actividad"]["pendientes"], 1)          # también como origen
        salud = {"servicios": [{"nombre": "web-banking", "estado": "caido"}]}
        e = {n["nombre"]: n["actividad"]["estado"] for n in tablero.estado_red(self.PERFIL, regs, pend, salud)["nodos"]}
        self.assertEqual(e["web-banking"], "caido")
        contenida = [self._dec(orden={"nodo_objetivo": "web-banking"}, ejecucion={"exito": True},
                               verificacion={"verificado": True})]
        e = {n["nombre"]: n["actividad"]["estado"] for n in tablero.estado_red(self.PERFIL, contenida, [], None)["nodos"]}
        self.assertEqual((e["web-banking"], e["middleware"]), ("contenido", "sin_actividad"))
        rechazada = [self._dec(orden=None, veredicto_humano="rechazar")]
        e = {n["nombre"]: n["actividad"]["estado"] for n in tablero.estado_red(self.PERFIL, rechazada, [], None)["nodos"]}
        self.assertEqual(e["web-banking"], "sin_actividad")

    def test_estado_red_equipo_solo_de_origen_es_origen_no_contenido(self):
        reg = self._dec(contexto={"origen_ip": "10.200.0.10"}, orden={"nodo_objetivo": "web-banking"},
                        ejecucion={"exito": True}, verificacion={"verificado": True})
        e = {n["nombre"]: n["actividad"] for n in tablero.estado_red(self.PERFIL, [reg], [], None)["nodos"]}
        self.assertEqual(e["web-banking"]["estado"], "contenido")
        # taquilla originó el ataque: estado «origen», nunca «contenido» ni «sin actividad»
        self.assertEqual((e["taquilla"]["estado"], e["taquilla"]["origen"]), ("origen", 1))

    def test_relaciones_origen_externo_se_atribuye_al_nodo_externo(self):
        ips = {"web-banking": "10.10.0.10", "taquilla": "10.200.0.10"}
        reg = self._dec(contexto={"origen_ip": "198.51.100.10"})      # IP externa: no casa con nadie interno
        self.assertEqual(tablero.relaciones(reg, ips), {"web-banking": ["objetivo"]})           # sin externos
        self.assertEqual(tablero.relaciones(reg, ips, externos=["internet"]),
                         {"web-banking": ["objetivo"], "internet": ["origen"]})                 # con externos
        interno = self._dec(contexto={"origen_ip": "10.200.0.10"})    # origen interno NO va a internet
        self.assertEqual(tablero.relaciones(interno, ips, externos=["internet"]),
                         {"web-banking": ["objetivo"], "taquilla": ["origen"]})

    def test_estado_red_internet_cuenta_como_origen_externo(self):
        perfil = {**self.PERFIL, "red": {"nodos": {"internet": {"tipo": "externo"}},
                                         "enlaces": {"web-banking": "fw-core", "fw-core": "internet"}}}
        reg = self._dec(contexto={"origen_ip": "198.51.100.10"}, orden={"nodo_objetivo": "web-banking"},
                        ejecucion={"exito": True}, verificacion={"verificado": True})
        nodos = {n["nombre"]: n["actividad"] for n in tablero.estado_red(perfil, [reg], [], None)["nodos"]}
        self.assertEqual(nodos["internet"]["origen"], 1)              # ya no sale originados 0
        self.assertEqual(nodos["internet"]["estado"], "origen")       # ya no sale «sin actividad»
        self.assertEqual(nodos["web-banking"]["estado"], "contenido")

    def test_estado_nodo_origen_informa_pero_objetivo_manda(self):
        base = {"pendientes": 0, "origen": 2, "_ultima_objetivo": None, "_contenido": False}
        self.assertEqual(tablero._estado_nodo(None, base), "origen")
        atacado = {**base, "_ultima_objetivo": self._dec(orden=None)}  # objetivo sin contener gana
        self.assertEqual(tablero._estado_nodo(None, atacado), "atacado")
        contenido = {**base, "_contenido": True}                       # contenido gana sobre origen
        self.assertEqual(tablero._estado_nodo(None, contenido), "contenido")

    def test_estado_red_forma_y_pendientes_sin_alerta(self):
        r = tablero.estado_red(self.PERFIL, [{"tipo": "error"}], [{"id": "1", "tipo": "escalada"}], None)
        self.assertEqual(r["enlaces"], [["web-banking", "fw-core"]])
        self.assertEqual(r["dependencias"], [["web-banking", "middleware"]])
        self.assertEqual(r["zonas"], [{"nombre": "Red", "nodos": ["middleware", "taquilla", "web-banking"]}])
        nodo = [n for n in r["nodos"] if n["nombre"] == "web-banking"][0]
        self.assertEqual(nodo["actividad"]["objetivo"], 0)

    def test_registros_cacheados_reusa_mientras_no_cambia_el_fichero(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "t.jsonl")
            with open(ruta, "w", encoding="utf-8") as f:
                f.write(json.dumps(self._dec(orden=None)) + "\n")
            a = tablero._registros_cacheados(ruta)
            self.assertIs(tablero._registros_cacheados(ruta), a)   # no cambió: mismo objeto (cache)
            with open(ruta, "a", encoding="utf-8") as f:           # crece el fichero
                f.write(json.dumps(self._dec(orden=None)) + "\n")
            b = tablero._registros_cacheados(ruta)
            self.assertEqual(len(b), 2)                            # cambió: relee
            self.assertEqual(tablero._registros_cacheados("/no/existe.jsonl"), [])

    def test_resumen_traza_expone_relaciones_y_contencion(self):
        reg = self._dec(orden={"nodo_objetivo": "web-banking"}, ejecucion={"exito": True}, verificacion={"verificado": True})
        r = tablero._resumen_traza(reg, tablero.ips_de(self.PERFIL))
        self.assertEqual(r["relaciones"], {"web-banking": ["objetivo", "contuvo_aqui"]})
        self.assertEqual((r["contencion"], r["dispositivo"]), ("contenida", "web-banking"))

    def test_estado_red_reclasificada_como_fp_no_pinta_atacado(self):
        reg = self._dec(orden=None, veredicto_humano="reclasificar", clase_reclasificada="fp_actividad_legitima")
        e = {n["nombre"]: n["actividad"]["estado"] for n in tablero.estado_red(self.PERFIL, [reg], [], None)["nodos"]}
        self.assertEqual(e["web-banking"], "sin_actividad")

    def test_red_mal_formada_no_tumba_trazas_ni_estado(self):
        perfil = {**self.PERFIL, "red": {"enlaces": ["a", "b"]}}
        r = tablero.estado_red(perfil, [self._dec(orden=None)], [], None)
        self.assertTrue(r["avisos"])
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "t.jsonl")
            with open(ruta, "w", encoding="utf-8") as f:
                f.write(json.dumps(self._dec(orden=None)) + "\n")
            self.assertEqual(len(tablero.lista_trazas(ruta, perfil=perfil)), 1)

    def test_red_que_revienta_cae_a_la_reconstruccion_con_aviso(self):
        from unittest import mock
        real = tablero.red.red_de
        def rota(p):
            if "red" in (p or {}):
                raise RuntimeError("boom")
            return real(p)
        with mock.patch.object(tablero.red, "red_de", rota):
            perfil = {**self.PERFIL, "red": {"zonas": {}}}
            self.assertIn("web-banking", tablero.ips_de(perfil))
            r = tablero.estado_red(perfil, [], [], None)
            self.assertTrue(any("boom" in a for a in r["avisos"]))

    def test_la_vista_de_pendientes_expone_activo_y_origen(self):
        v = tablero._vista_pendiente({"id": "1", "alerta": {"activo": "web-banking", "origen_ip": "10.200.0.10"},
                                      "decision": {}, "clave": ("x",)})
        self.assertEqual((v["activo"], v["origen_ip"]), ("web-banking", "10.200.0.10"))
        self.assertNotIn("alerta", v)

    def test_la_vista_de_pendientes_incluye_la_ubicacion_del_origen(self):
        from backend.tests.geo_prueba import con_base_geo
        con_base_geo(self)
        # para mostrar y filtrar por ubicación en Aprobaciones: el pendiente lleva el enriquecimiento
        v = tablero._vista_pendiente({"id": "1", "alerta": {"activo": "web-banking", "origen_ip": "8.8.8.8"}},
                                     perfil={})
        enr = v["enriquecimiento_origen"]
        self.assertEqual(enr["alcance"], "externo")
        self.assertEqual(enr["geo"]["pais"], "Estados Unidos")
        self.assertEqual(v["sla_seg"], tablero._SLA_SEG)     # la consola usa el mismo SLA que las métricas

    def test_la_vista_de_pendientes_sin_origen_no_revienta(self):
        v = tablero._vista_pendiente({"id": "1", "alerta": {"activo": "web-banking"}}, perfil={})
        self.assertIsNone(v["enriquecimiento_origen"])


class TestResumenRecomendacion(unittest.TestCase):
    def test_resumen_traza_expone_la_recomendacion(self):
        reg = {"id_decision": "d1", "recomendacion": {"respuesta": "endurecer_servicio", "servicio": "rdp"}}
        self.assertEqual(tablero._resumen_traza(reg)["recomendacion"],
                         {"respuesta": "endurecer_servicio", "servicio": "rdp"})

    def test_resumen_traza_sin_recomendacion_es_none(self):
        self.assertIsNone(tablero._resumen_traza({"id_decision": "d1"})["recomendacion"])


class TestCasoAPI(unittest.TestCase):
    """A4 del visor: GET /api/caso/<id> pliega el ciclo de caso sobre el fichero COMPLETO de la traza
    (como /api/metricas), para que el caso no «rejuvenezca» cuando sus actualizaciones salen de la
    ventana de los últimos registros que sirve /api/trazas."""

    def _servir(self, registros):
        d = tempfile.mkdtemp()
        ruta = os.path.join(d, "trazas.jsonl")
        with open(ruta, "w", encoding="utf-8") as f:
            for r in registros:
                f.write(json.dumps(r) + "\n")
        srv = tablero.crear_servidor(tablero.EstadoTablero(), ruta, puerto=0, estaticos=tempfile.mkdtemp())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv.server_address[1]

    def _get(self, puerto, ruta, cabeceras=None):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("GET", ruta, headers=cabeceras or {})
        r = c.getresponse(); cuerpo = r.read(); cab = dict(r.getheaders()); c.close()
        return r.status, json.loads(cuerpo), cab

    def test_pliega_el_caso_completo(self):
        puerto = self._servir([
            {"tipo": "actualizacion_caso", "id_decision": "s1", "estado": "en_revision",
             "operador": "ana", "decidido_en": "t1"},
            {"tipo": "actualizacion_caso", "id_decision": "s1", "nota": "visto con red",
             "operador": "ana", "decidido_en": "t2"},
        ])
        estado, cuerpo, _ = self._get(puerto, "/api/caso/s1")
        self.assertEqual(estado, 200)
        self.assertEqual(cuerpo["estado"], "en_revision")
        self.assertEqual(cuerpo["notas"][0]["texto"], "visto con red")

    def test_sin_actualizaciones_el_caso_es_nuevo(self):
        puerto = self._servir([])
        estado, cuerpo, _ = self._get(puerto, "/api/caso/zz")
        self.assertEqual(estado, 200)
        self.assertEqual(cuerpo, {"estado": "nuevo", "asignado": None, "notas": []})

    def test_cors_expone_la_cabecera_date(self):
        # A3 del visor: el SLA se ancla a la cabecera `Date`; el navegador solo la deja leer en
        # cross-origin si va en Access-Control-Expose-Headers (p. ej. el visor dev con
        # TRIAJE_CORS_DEV; aquí se comprueba con un origen permitido: el del propio tablero).
        puerto = self._servir([])
        _, _, cab = self._get(puerto, "/api/pausa", {"Origin": f"http://localhost:{puerto}"})
        self.assertIn("date", cab.get("Access-Control-Expose-Headers", "").lower())


class TestColaAcotada(unittest.TestCase):
    """M3 de la auditoría 20/10: la cola de pendientes tiene tope — un atacante que fabrique claves
    infinitas (un srcip distinto por alerta) no agota la memoria del daemon. Al llenarse se desaloja
    la tarjeta MENOS severa y más vieja (la que el analista vería la última), nunca una en curso."""

    def _entrada(self, n, severidad):
        return {"clave": (f"ip{n}", "fam"), "severidad": severidad}

    def test_al_tope_desaloja_la_menos_severa_mas_vieja_y_lo_cuenta(self):
        import contextlib, io
        estado = tablero.EstadoTablero(max_pendientes=3)
        for n, sev in ((1, 5), (2, 2), (3, 7)):
            estado.encolar_decision(self._entrada(n, sev))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            estado.encolar_decision(self._entrada(4, 4))   # llena: cae la de severidad 2
        pend = estado.decisiones_pendientes()
        self.assertEqual(len(pend), 3)
        self.assertEqual({p["clave"] for p in pend}, {("ip1", "fam"), ("ip3", "fam"), ("ip4", "fam")})
        self.assertEqual(estado.descartadas_tope, 1)
        self.assertIn("tope", err.getvalue())              # el desalojo deja rastro, no es silencioso

    def test_a_igual_severidad_cae_la_mas_vieja(self):
        import contextlib, io
        estado = tablero.EstadoTablero(max_pendientes=2)
        a = estado.encolar_decision(self._entrada(1, 3))
        estado.encolar_decision(self._entrada(2, 3))
        with contextlib.redirect_stderr(io.StringIO()):
            estado.encolar_decision(self._entrada(3, 3))
        self.assertIsNone(estado.ver_decision(a))          # la primera en llegar fue la desalojada

    def test_una_decision_en_curso_no_se_desaloja(self):
        import contextlib, io
        estado = tablero.EstadoTablero(max_pendientes=1)
        a = estado.encolar_decision(self._entrada(1, 1))
        estado.tomar_decision(a)                           # el analista ya respondió: ejecutándose
        with contextlib.redirect_stderr(io.StringIO()):
            b = estado.encolar_decision(self._entrada(2, 9))
        self.assertIsNotNone(estado.ver_decision(a))       # la en curso sobrevive (el tope se excede)
        self.assertIsNotNone(estado.ver_decision(b))

    def test_el_desalojo_se_traza_via_descartador(self):
        # RF-09: una tarjeta que el analista nunca verá no puede desaparecer del rastro auditado.
        import contextlib, io
        estado = tablero.EstadoTablero(max_pendientes=1)
        trazadas = []
        estado.fijar_descartador(trazadas.append)
        estado.encolar_decision(self._entrada(1, 2))
        with contextlib.redirect_stderr(io.StringIO()):
            estado.encolar_decision(self._entrada(2, 5))
        self.assertEqual(len(trazadas), 1)
        self.assertEqual(trazadas[0]["clave"], ("ip1", "fam"))

    def test_un_descartador_que_falla_no_rompe_el_encolado(self):
        import contextlib, io
        estado = tablero.EstadoTablero(max_pendientes=1)
        estado.fijar_descartador(lambda e: (_ for _ in ()).throw(OSError("disco lleno")))
        estado.encolar_decision(self._entrada(1, 2))
        with contextlib.redirect_stderr(io.StringIO()):
            b = estado.encolar_decision(self._entrada(2, 5))
        self.assertIsNotNone(estado.ver_decision(b))       # la nueva entró pese al fallo al trazar


if __name__ == "__main__":
    unittest.main()


class TestConsolaAPI(unittest.TestCase):
    """Vista «Consola» del visor: el registro vivo del daemon (lo que hoy solo narra la terminal)
    en un buffer circular ACOTADO, servido incremental por /api/consola?desde=N."""

    def test_anota_con_secuencia_hora_y_saneado(self):
        estado = tablero.EstadoTablero()
        estado.anotar_linea("⚠ Incidente: 1 alerta(s)")
        estado.anotar_linea("linea con escape \x1b[2J hostil")
        hasta, lineas = estado.consola()
        self.assertEqual(hasta, 2)
        self.assertEqual([l["n"] for l in lineas], [1, 2])
        self.assertTrue(all(l["t"] for l in lineas))             # hora del servidor por línea
        self.assertNotIn("\x1b", lineas[1]["linea"])             # B3 también en esta superficie

    def test_el_contexto_de_las_tarjetas_tambien_va_saneado(self):
        # Revisión: _lineas (el contexto del incidente en las tarjetas de Aprobaciones) también
        # viaja al navegador — el saneo B3 cubre AMBAS superficies, no solo el feed.
        estado = tablero.EstadoTablero()
        estado.anotar_linea("contexto con \x1b[2J escape")
        pid, _ = estado.registrar_pendiente("menu", "Elige:")
        self.assertNotIn("\x1b", "".join(estado.pendientes()[0]["lineas"]))

    def test_incremental_por_desde(self):
        estado = tablero.EstadoTablero()
        for i in range(5):
            estado.anotar_linea(f"linea {i}")
        _, nuevas = estado.consola(desde=3)
        self.assertEqual([l["linea"] for l in nuevas], ["linea 3", "linea 4"])

    def test_el_buffer_esta_acotado(self):
        estado = tablero.EstadoTablero(consola_max=50)
        for i in range(120):
            estado.anotar_linea(f"l{i}")
        hasta, lineas = estado.consola()
        self.assertEqual(hasta, 120)
        self.assertEqual(len(lineas), 50)
        self.assertEqual(lineas[0]["linea"], "l70")              # se desalojan las más viejas

    def test_endpoint_sirve_el_feed(self):
        estado = tablero.EstadoTablero()
        estado.anotar_linea("⚠ Incidente: x")
        estado.anotar_linea("  Clase: vp_intento_acceso")
        srv = tablero.crear_servidor(estado, os.path.join(tempfile.mkdtemp(), "t.jsonl"),
                                     puerto=0, estaticos=tempfile.mkdtemp())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=3)
        c.request("GET", "/api/consola?desde=1")
        r = c.getresponse(); cuerpo = json.loads(r.read()); c.close()
        self.assertEqual(r.status, 200)
        self.assertEqual(cuerpo["hasta"], 2)
        self.assertEqual(len(cuerpo["lineas"]), 1)
        self.assertEqual(cuerpo["lineas"][0]["linea"], "  Clase: vp_intento_acceso")


class TestDiarioDelOperador(unittest.TestCase):
    """Los gestos del operador también dejan línea en la Consola: el kill switch (⏻) y el ciclo
    de caso (☰). Solo se narra el CAMBIO: reenvíos idempotentes no hacen ruido."""

    def _servir(self, estado):
        srv = tablero.crear_servidor(estado, os.path.join(tempfile.mkdtemp(), "t.jsonl"),
                                     puerto=0, estaticos=tempfile.mkdtemp())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv.server_address[1]

    def _post(self, puerto, ruta, obj):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=3)
        c.request("POST", ruta, body=json.dumps(obj), headers={"Content-Type": "application/json"})
        r = c.getresponse(); cuerpo = json.loads(r.read()); c.close()
        return r.status, cuerpo

    def test_el_kill_switch_narra_solo_el_cambio(self):
        estado = tablero.EstadoTablero()
        estado.pausar(True, operador="ana")
        estado.pausar(True, operador="ana")        # reenvío: el estado no cambia, sin línea
        estado.pausar(False)
        _, lineas = estado.consola()
        textos = [l["linea"] for l in lineas]
        self.assertEqual(len(textos), 2, textos)
        self.assertTrue(textos[0].startswith("⏻") and "EN PAUSA" in textos[0]
                        and "por ana" in textos[0], textos)
        self.assertTrue(textos[1].startswith("⏻") and "reanudada" in textos[1], textos)

    def test_post_pausa_lleva_el_operador_al_feed(self):
        estado = tablero.EstadoTablero()
        st, cuerpo = self._post(self._servir(estado), "/api/pausa",
                                {"pausar": True, "operador": "ana"})
        self.assertEqual(st, 200)
        self.assertTrue(cuerpo["pausada"])
        _, lineas = estado.consola()
        self.assertIn("por ana", lineas[-1]["linea"])

    def test_actualizar_caso_narra_el_ciclo(self):
        estado = tablero.EstadoTablero()
        estado.fijar_actualizador(lambda idd, **kw: True)
        st, _ = self._post(self._servir(estado), "/api/caso",
                           {"id": "s1", "estado": "en_revision", "asignado": "luis",
                            "operador": "ana"})
        self.assertEqual(st, 200)
        _, lineas = estado.consola()
        self.assertEqual(lineas[-1]["linea"],
                         "☰ s1 caso: estado → en_revision · asignado a luis · por ana")

    def test_el_caso_rechazado_no_deja_linea(self):
        estado = tablero.EstadoTablero()          # sin actualizador: ruta bloqueante → 409
        st, _ = self._post(self._servir(estado), "/api/caso", {"id": "s1", "nota": "x"})
        self.assertEqual(st, 409)
        self.assertEqual(estado.consola(), (0, []))

    def test_el_caso_acota_id_y_asignado_del_cuerpo(self):
        # id/asignado vienen del cuerpo HTTP (hasta 64 KiB): la línea del feed no los repite enteros.
        estado = tablero.EstadoTablero()
        estado.fijar_actualizador(lambda idd, **kw: True)
        st, _ = self._post(self._servir(estado), "/api/caso",
                           {"id": "x" * 500, "asignado": "y" * 500})
        self.assertEqual(st, 200)
        _, lineas = estado.consola()
        self.assertLess(len(lineas[-1]["linea"]), 200, lineas[-1]["linea"])


class TestEnriquecimientoOrigenEnElResumen(unittest.TestCase):
    """_resumen_traza/lista_trazas exponen `enriquecimiento_origen` reutilizando el actor del motor."""
    def _traza_tmp(self, registros):
        f = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8")
        for r in registros:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_resumen_clasifica_el_origen_no_el_actor_de_la_accion(self):
        # Guarda de regresión: en AISLAR_NODO el `impacto_determinado.actor` es el NODO aislado
        # (interno); el enriquecimiento debe clasificar la IP de ORIGEN (externa), no reusar ese actor.
        reg = {"id_decision": "s1", "clase": "vp_malware", "accion_final": "AISLAR_NODO",
               "justificacion_estructurada": {"evidencia": {"origen_ip": "198.51.100.10"}},
               "impacto_determinado": {"actor": {"tipo": "activo_interno", "nombre": "web-banking", "por": "inventario"}},
               "contexto": {"origen_legitimo": False}}
        ruta = self._traza_tmp([reg])
        e = tablero.lista_trazas(ruta, perfil={"redes_internas": ["10.0.0.0/8"]})[0]["enriquecimiento_origen"]
        self.assertEqual(e["alcance"], "externo")              # el ORIGEN, no el nodo aislado
        self.assertFalse(e["inventariado"])
        self.assertEqual(e["clasificacion_ip"], "documentacion")
        self.assertFalse(e["geolocalizable"])


class TestMetricasSLA(unittest.TestCase):
    """Tiempos de respuesta: MTTR mediano + SLA (% dentro / incumplidos) de los timestamps de la cola."""
    def _dec(self, dt):
        return {"tipo": "decision", "clase": "vp_intento_acceso", "requiere_humano": True,
                "recibido_en": 100.0, "resuelto_en": 100.0 + dt}

    def test_mttr_mediano_y_sla(self):
        m = tablero.metricas([self._dec(10), self._dec(20), self._dec(1000)])   # 10s, 20s, 1000s
        self.assertEqual(m["mttr_mediano_seg"], 20)
        self.assertEqual(m["sla_umbral_seg"], 900)        # def. 15 min
        self.assertEqual(m["sla_dentro"], 2)
        self.assertEqual(m["sla_incumplidos"], 1)
        self.assertAlmostEqual(m["sla_pct"], 0.667, places=2)

    def test_sin_resueltos_los_tiempos_son_none(self):
        m = tablero.metricas([{"tipo": "decision", "clase": "vp_reconocimiento", "requiere_humano": False}])
        self.assertIsNone(m["mttr_mediano_seg"])
        self.assertIsNone(m["sla_pct"])
        self.assertEqual(m["sla_incumplidos"], 0)


class TestWatchlistAPI(unittest.TestCase):
    """GET/POST /api/watchlist: alta/baja de indicadores (IP/CIDR). Anotación, no toca el motor."""
    def _srv(self):
        d = tempfile.mkdtemp()
        srv = tablero.crear_servidor(tablero.EstadoTablero(), os.path.join(d, "t.jsonl"), puerto=0,
                                     estaticos=tempfile.mkdtemp(), watchlist_ruta=os.path.join(d, "wl.json"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv.server_address[1]

    def _req(self, puerto, metodo, obj=None):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=5)
        c.request(metodo, "/api/watchlist", json.dumps(obj) if obj is not None else None,
                  {"Content-Type": "application/json"} if obj is not None else {})
        r = c.getresponse(); cuerpo = json.loads(r.read()); c.close()
        return r.status, cuerpo

    def test_alta_baja_y_validacion(self):
        p = self._srv()
        self.assertEqual(self._req(p, "GET")[1], [])
        st, lista = self._req(p, "POST", {"indicador": "198.51.100.10", "nota": "C2"})
        self.assertEqual(st, 200)
        self.assertEqual(lista[0]["indicador"], "198.51.100.10")
        self.assertEqual(self._req(p, "GET")[1][0]["nota"], "C2")
        # indicador inválido → 400
        self.assertEqual(self._req(p, "POST", {"indicador": "no-ip"})[0], 400)
        # quitar
        st, lista = self._req(p, "POST", {"quitar": "198.51.100.10"})
        self.assertEqual(lista, [])


class TestRdnsAPI(unittest.TestCase):
    """GET /api/rdns?ip=: DNS inverso opt-in. Apagado por defecto (sin TRIAJE_RDNS) → rdns null."""
    def _srv(self):
        srv = tablero.crear_servidor(tablero.EstadoTablero(), os.path.join(tempfile.mkdtemp(), "t.jsonl"),
                                     puerto=0, estaticos=tempfile.mkdtemp())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv.server_address[1]

    def _get(self, puerto, ruta):
        c = http.client.HTTPConnection("127.0.0.1", puerto, timeout=5)
        c.request("GET", ruta); r = c.getresponse(); cuerpo = json.loads(r.read()); c.close()
        return r.status, cuerpo

    def test_apagado_devuelve_rdns_null(self):
        st, cuerpo = self._get(self._srv(), "/api/rdns?ip=8.8.8.8")
        self.assertEqual(st, 200)
        self.assertEqual(cuerpo, {"ip": "8.8.8.8", "rdns": None})

    def test_ip_invalida_da_400(self):
        self.assertEqual(self._get(self._srv(), "/api/rdns?ip=nope")[0], 400)


class TestPolitica(unittest.TestCase):
    """`politica_resumen` serializa, por familia, el playbook estático (clase→acción→automatización+
    vetos) desde el catálogo + el perfil, reutilizando el clasificador real. Solo lectura, determinista."""
    @classmethod
    def setUpClass(cls):
        from mdr.accion import catalogo as catm
        from mdr.motor import perfil as perfilm
        raiz = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
        cls.catalogo = catm.cargar_catalogo(os.path.join(raiz, "backend", "mdr", "catalogo.yml"))
        cls.perfil = perfilm.cargar(os.path.join(raiz, "backend", "mdr", "perfiles", "bancario.yml"))

    def _por_familia(self):
        return {f["familia"]: f for f in tablero.politica_resumen(self.catalogo, self.perfil)}

    def test_serializa_clase_accion_y_automatizacion_por_familia(self):
        pf = self._por_familia()
        self.assertEqual(pf["acceso_credenciales"]["clase_tipica"], "vp_intento_acceso")
        self.assertEqual(pf["acceso_credenciales"]["accion"], "BLOQUEAR_IP")
        self.assertEqual(pf["acceso_credenciales"]["automatizacion"], "automatica_si_confianza")
        self.assertEqual(pf["abuso_de_cuenta"]["accion"], "FORZAR_CAMBIO_PASS")
        self.assertEqual(pf["abuso_de_cuenta"]["automatizacion"], "nunca_automatica")
        self.assertIsNone(pf["explotacion_conocida"]["accion"])
        self.assertEqual(pf["explotacion_conocida"]["nivel"], "triar_y_enrutar")
        self.assertEqual(pf["explotacion_conocida"]["ruta"], "appsec")
        self.assertEqual(pf["explotacion_conocida"]["automatizacion"], "requiere_humano")

    def test_vetos_y_mitre_por_familia(self):
        pf = self._por_familia()
        self.assertEqual(pf["integridad_fichero"]["accion"], "AISLAR_NODO")
        self.assertEqual(pf["integridad_fichero"]["automatizacion"], "nunca_automatica")
        self.assertTrue(any("nunca autom" in v.lower() for v in pf["integridad_fichero"]["vetos"]))
        self.assertTrue(pf["acceso_credenciales"]["mitre"])   # no vacío

    def test_cada_fila_trae_todas_las_claves(self):
        claves = {"familia", "clase_tipica", "accion", "impacto", "automatizacion",
                  "mitre", "nivel", "ruta", "vetos", "recomendacion"}
        for fila in tablero.politica_resumen(self.catalogo, self.perfil):
            self.assertEqual(set(fila) & claves, claves, fila.get("familia"))

    def test_orden_estable(self):
        una = [f["familia"] for f in tablero.politica_resumen(self.catalogo, self.perfil)]
        otra = [f["familia"] for f in tablero.politica_resumen(self.catalogo, self.perfil)]
        self.assertEqual(una, otra)
        self.assertEqual(len(una), len(set(una)))   # una fila por familia


class TestPoliticaAPI(unittest.TestCase):
    def test_endpoint_sirve_la_politica(self):
        import http.client as _h
        raiz = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
        from mdr.accion import catalogo as catm
        from mdr.motor import perfil as perfilm
        cat = catm.cargar_catalogo(os.path.join(raiz, "backend", "mdr", "catalogo.yml"))
        perf = perfilm.cargar(os.path.join(raiz, "backend", "mdr", "perfiles", "bancario.yml"))
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "trazas.jsonl")
            open(ruta, "w").close()
            srv = tablero.crear_servidor(tablero.EstadoTablero(), ruta, perfil=perf, catalogo=cat, puerto=0)
            th = threading.Thread(target=srv.handle_request, daemon=True); th.start()
            c = _h.HTTPConnection("127.0.0.1", srv.server_address[1]); c.request("GET", "/api/politica")
            r = c.getresponse(); cuerpo = json.loads(r.read()); c.close(); th.join(timeout=2)
            srv.server_close()
            self.assertEqual(r.status, 200)
            self.assertTrue(any(f["familia"] == "acceso_credenciales" for f in cuerpo["familias"]))


class TestPoliticaEstado(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from mdr.accion import catalogo as catm
        from mdr.motor import perfil as perfilm
        raiz = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
        cls.catalogo = catm.cargar_catalogo(os.path.join(raiz, "backend", "mdr", "catalogo.yml"))
        cls.perfil = perfilm.cargar(os.path.join(raiz, "backend", "mdr", "perfiles", "bancario.yml"))

    def _disp(self, estado, activo):
        for z in estado["zonas"]:
            for d in z["dispositivos"]:
                if d["activo"] == activo:
                    return d

    def test_get_politica_devuelve_objeto_con_familias_y_zonas(self):
        import http.client as _h
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "trazas.jsonl")
            open(ruta, "w").close()
            srv = tablero.crear_servidor(tablero.EstadoTablero(), ruta, perfil=self.perfil,
                                         catalogo=self.catalogo, puerto=0)
            th = threading.Thread(target=srv.handle_request, daemon=True); th.start()
            c = _h.HTTPConnection("127.0.0.1", srv.server_address[1]); c.request("GET", "/api/politica")
            r = c.getresponse(); cuerpo = json.loads(r.read()); c.close(); th.join(timeout=2)
            srv.server_close()
        self.assertIsInstance(cuerpo, dict)
        self.assertIn("familias", cuerpo)
        self.assertIn("zonas", cuerpo)

    def test_zona_core_humano_marca_postura_efectiva(self):
        import copy
        perf = copy.deepcopy(self.perfil)
        perf["politicas_por_zona"] = {"Core": {"automatizacion": "humano_siempre"}}
        est = tablero.politica_estado(self.catalogo, perf)
        self.assertEqual(self._disp(est, "middleware")["postura_efectiva"], "humano_siempre")

    def test_cascada_hsm_lista_cuatro(self):
        est = tablero.politica_estado(self.catalogo, self.perfil)
        self.assertEqual(self._disp(est, "hsm")["radio"], 4)

    def test_atm_cascada_posiblemente_incompleta(self):
        est = tablero.politica_estado(self.catalogo, self.perfil)
        self.assertIs(self._disp(est, "atm")["cascada_posiblemente_incompleta"], True)
        self.assertIs(self._disp(est, "hsm")["cascada_posiblemente_incompleta"], False)


class TestPostPolitica(unittest.TestCase):
    """POST /api/politica: fail-closed (403 sin operador real), validación (400), aplica en vivo + auditoría."""
    CAT = {"BLOQUEAR_IP": {"reversion": "definida", "impacto": "bajo"},
           "AISLAR_NODO": {"reversion": "definida", "impacto": "alto", "nunca_automatica": True}}
    PERFIL = {"ip_gestion": "10.0.0.1",
              "activos": {"srv": {"ip": "10.0.0.5", "criticidad": "media"}},
              "red": {"zonas": {"Core": ["srv"]}}}

    def _srv(self, operadores=None):
        import copy
        d = tempfile.mkdtemp()
        self.ov, self.au = os.path.join(d, "overlay.yml"), os.path.join(d, "audit.jsonl")
        srv = tablero.crear_servidor(tablero.EstadoTablero(), os.path.join(d, "t.jsonl"), puerto=0,
                                     estaticos=tempfile.mkdtemp(), perfil=copy.deepcopy(self.PERFIL),
                                     catalogo=self.CAT, operadores=operadores,
                                     ruta_overlay=self.ov, ruta_auditoria=self.au)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv

    def _req(self, srv, metodo, ruta, obj=None, token=None):
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = f"Bearer {token}"
        c.request(metodo, ruta, json.dumps(obj) if obj is not None else None, h)
        r = c.getresponse(); cuerpo = r.read(); c.close()
        return r.status, json.loads(cuerpo)

    def _fam(self, srv, fam):
        _, est = self._req(srv, "GET", "/api/politica", token="tok")
        return next(f for f in est["familias"] if f["familia"] == fam)

    OK = {"dimension": "familia", "clave": "reconocimiento", "automatizacion": "humano_siempre"}

    def test_post_sin_operador_es_403(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("TRIAJE_POLITICA_ABIERTA", None)
            srv = self._srv()
            self.assertEqual(self._req(srv, "POST", "/api/politica", {**self.OK, "operador": "x"})[0], 403)
        self.assertFalse(os.path.exists(self.ov))

    def test_post_token_no_mapeado_es_403(self):
        srv = self._srv({"tok": "ana"})
        self.assertIn(self._req(srv, "POST", "/api/politica", self.OK, token="otro")[0], (401, 403))
        self.assertFalse(os.path.exists(self.ov))

    def test_post_familia_destructiva_auto_400(self):
        srv = self._srv({"tok": "ana"})
        st, _ = self._req(srv, "POST", "/api/politica", {"dimension": "familia", "clave": "malware",
                          "automatizacion": "automatica_si_confianza"}, token="tok")
        self.assertEqual(st, 400)
        self.assertFalse(os.path.exists(self.ov))

    def test_post_clave_desconocida_400(self):
        srv = self._srv({"tok": "ana"})
        for dim in ("familia", "zona", "activo"):
            st, _ = self._req(srv, "POST", "/api/politica", {"dimension": dim, "clave": "no-existe",
                              "automatizacion": "humano_siempre"}, token="tok")
            self.assertEqual(st, 400, dim)
        st, _ = self._req(srv, "POST", "/api/politica", {**self.OK, "automatizacion": "automatica"}, token="tok")
        self.assertEqual(st, 400)

    def test_post_aplica_y_get_lo_refleja(self):
        srv = self._srv({"tok": "ana"})
        st, _ = self._req(srv, "POST", "/api/politica", {**self.OK, "operador": "falso"}, token="tok")
        self.assertEqual(st, 200)
        f = self._fam(srv, "reconocimiento")
        self.assertEqual(f["postura_familia"], "humano_siempre")
        self.assertEqual(f["automatizacion_efectiva"], "humano_siempre")
        self.assertTrue(os.path.exists(self.ov))
        with open(self.au, encoding="utf-8") as fh:
            linea = json.loads(fh.readline())
        self.assertEqual(linea["operador"], "ana")     # el del token, no el del cuerpo
        # volver a heredar (null) se propaga
        st, _ = self._req(srv, "POST", "/api/politica", {**self.OK, "automatizacion": None}, token="tok")
        self.assertEqual(st, 200)
        self.assertIsNone(self._fam(srv, "reconocimiento")["postura_familia"])

    def test_optin_de_laboratorio_sin_mapa(self):
        with mock.patch.dict(os.environ, {"TRIAJE_POLITICA_ABIERTA": "1"}):
            srv = self._srv()
            self.assertEqual(self._req(srv, "POST", "/api/politica", {**self.OK, "operador": "lab"})[0], 200)

    def test_post_overlay_invalido_no_aplica(self):
        # validar se evalúa sobre el candidato ANTES de aplicar: si falla, 400 y nada cambia.
        srv = self._srv({"tok": "ana"})
        antes = srv.perfil
        # validar ve el candidato (con overlay) con un aviso que el perfil base no tiene
        falla = lambda p: ["aviso nuevo"] if "automatizacion_por_familia" in p else []
        with mock.patch("mdr.motor.perfil.validar", side_effect=falla):
            st, _ = self._req(srv, "POST", "/api/politica", self.OK, token="tok")
        self.assertEqual(st, 400)
        self.assertIs(srv.perfil, antes)
        self.assertFalse(os.path.exists(self.ov))
        self.assertFalse(os.path.exists(self.au))


class TestRegresionValidacion(unittest.TestCase):
    def test_reversion_con_escalada_booleana_no_rompe_trazas(self):
        # Regresión: POST /api/revertir sobre una contención de agente/escalada escribe
        # `"escalada": True` (bool). causa_de/contencion_de no pueden hacer .get() sobre bool.
        reg = {"tipo": "reversion", "id_decision_revertida": "BCO-20261130-0001",
               "escalada": True, "accion_id": "BLOQUEAR_IP", "nodo": "web-banking", "exito": True}
        self.assertIsNone(tablero.causa_de(reg))
        self.assertEqual(tablero.contencion_de(reg), ("sin_accion", None))

    def test_lector_web_propaga_operador_en_modo_bloqueante(self):
        # Regresión: en --web --agente (ruta bloqueante de LectorWeb), POST /api/aprobar debe
        # conservar el operador para que stream.py lo anote en veredicto_por.
        estado = tablero.EstadoTablero()
        lector = tablero.LectorWeb(estado, timeout=2)
        res = {}
        def correr():
            res["resp"] = lector("Elige [1-3]: ")
            res["op"] = lector.ultimo_operador
        hilo = threading.Thread(target=correr)
        hilo.start()
        for _ in range(50):
            pends = estado.pendientes()
            if pends:
                self.assertTrue(estado.resolver(pends[0]["id"], "2", operador="qa.validator"))
                break
            time.sleep(0.01)
        hilo.join(timeout=2)
        self.assertEqual(res.get("resp"), "2")
        self.assertEqual(res.get("op"), "qa.validator")

    def test_registros_periodo_incluye_salida_personalizada(self):
        d = tempfile.mkdtemp()
        ruta = os.path.join(d, "qa-custom.jsonl")
        reg = {"tipo": "decision", "id_decision": "BCO-1", "timestamp": "2026-12-01T14:31:16.000+0000",
               "activo": "web-banking", "clase": "vp_intento_acceso", "requiere_humano": False}
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(json.dumps(reg) + "\n")
        regs = tablero._registros_periodo(ruta)
        self.assertEqual(len(regs), 1)
        m = tablero.metricas(regs, desde="2026-12-01", hasta="2026-12-01")
        self.assertEqual(m["total"], 1)

    def test_resumen_traza_supresion_hereda_timestamp_origen_y_activo(self):
        reg = {"tipo": "actividad_suprimida", "id_decision": "BCO-1~sup",
               "clave": {"origen_ip": "203.0.113.45", "activo": "web-banking", "familia": "acceso_credenciales"},
               "alertas_suprimidas": 1, "ultima_ts": "2026-12-01T14:37:31+00:00"}
        res = tablero._resumen_traza(reg)
        self.assertEqual(res["timestamp"], "2026-12-01T14:37:31+00:00")
        self.assertEqual(res["origen_ip"], "203.0.113.45")
        self.assertEqual(res["activo"], "web-banking")

    def test_lector_web_fijar_contexto_expone_metadatos_en_pendientes(self):
        estado = tablero.EstadoTablero()
        lector = tablero.LectorWeb(estado, timeout=2)
        dec = {"id_decision": "BCO-2", "clase": "vp_intento_acceso", "prioridad": 4, "confianza": 1.0,
               "accion_final": "BLOQUEAR_IP", "impacto_determinado": {"motivo": "bloquea a taquilla"}}
        alerta = {"origen_ip": "10.200.0.10", "activo": "web-banking", "mitre": ["T1110.001"]}
        lector.fijar_contexto(dec, alerta)
        vista = {}
        def correr():
            lector("Elige [1-3]: ")
        hilo = threading.Thread(target=correr)
        hilo.start()
        for _ in range(50):
            pends = estado.pendientes()
            if pends:
                vista.update(pends[0])
                estado.resolver(pends[0]["id"], "2", operador="ana")
                break
            time.sleep(0.01)
        hilo.join(timeout=2)
        self.assertEqual(vista.get("origen_ip"), "10.200.0.10")
        self.assertEqual(vista.get("activo"), "web-banking")
        self.assertEqual(vista.get("prioridad"), 4)
        self.assertEqual(vista.get("severidad"), 4)

    def test_lector_web_fijar_contexto_lleva_lateral_a_la_tarjeta(self):
        estado = tablero.EstadoTablero()
        lector = tablero.LectorWeb(estado, timeout=2)
        lateral = {"origen": "taquilla", "origen_ip": "10.200.0.10", "atacado": "web-banking",
                   "accion_original": "BLOQUEAR_IP", "aislable": True}
        dec = {"id_decision": "BCO-3", "clase": "vp_intento_acceso", "prioridad": 3,
               "accion_final": "AISLAR_NODO", "lateral": lateral}
        lector.fijar_contexto(dec, {"origen_ip": "10.200.0.10", "activo": "web-banking"})
        vista = {}
        hilo = threading.Thread(target=lambda: lector("Elige [1-4]: "))
        hilo.start()
        for _ in range(50):
            pends = estado.pendientes()
            if pends:
                vista.update(pends[0])
                estado.resolver(pends[0]["id"], "2", operador="ana")
                break
            time.sleep(0.01)
        hilo.join(timeout=2)
        self.assertEqual(vista.get("lateral"), lateral)

    def test_memoria_olvidar_origen_y_conectividad_sin_nodo_alcanzable(self):
        from mdr.servicio import stream, conectividad_web
        mem = stream.MemoriaDecisiones()
        mem._decididas[("203.0.113.45", "web-banking", "acceso_credenciales")] = {"id_decision": "BCO-1"}
        mem._decididas[("203.0.113.45", "*", "acceso_credenciales")] = {"id_decision": "BCO-1"}
        mem._decididas[("198.51.100.7", "web-banking", "acceso_credenciales")] = {"id_decision": "BCO-2"}
        mem.olvidar_origen("203.0.113.0/24")
        self.assertIsNone(mem.buscar(("203.0.113.45", "web-banking", "acceso_credenciales")))
        self.assertIsNotNone(mem.buscar(("198.51.100.7", "web-banking", "acceso_credenciales")))
        motivo = conectividad_web._motivo_no_editable("sin_configurar", alcanzable=False)
        self.assertNotIn("Generar la clave del conector", motivo)
