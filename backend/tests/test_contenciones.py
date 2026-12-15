import unittest

from mdr.accion import contenciones

# Catálogo mínimo: contenciones con estado (reversibles) y una transitoria (no deja estado).
CAT = {
    "BLOQUEAR_IP": {"reversion": "definida", "reversion_cmd": "iptables -D INPUT -s {ip} -j DROP"},
    "BLOQUEAR_IP_FIREWALL": {"reversion": "definida", "reversion_cmd": "iptables -D FORWARD -s {ip} -j DROP"},
    "FORZAR_CAMBIO_PASS": {"reversion": "definida", "reversion_cmd": "passwd -u {usuario}"},
    "CERRAR_SERVICIO": {"reversion": "definida", "reversion_cmd": "service {servicio} start"},
    "MATAR_CONEXION": {"reversion": "transitoria", "reversion_cmd": "x"},
    "OBS_CONEXIONES": {"reversion": "no_aplica"},
}


def _accion(id_decision, accion, params, activo="api-movil", exito=True, verificado=True):
    return {
        "tipo": "decision", "id_decision": id_decision, "activo": activo, "accion_final": accion,
        "orden": {"accion_id": accion, "nodo_objetivo": activo, "params": params},
        "ejecucion": {"accion_id": accion, "nodo": activo, "exito": exito},
        "verificacion": {"verificado": verificado},
        "contexto": {"origen_ip": params.get("ip"), "familia": "x"}, "timestamp": "2026-10-07T10:00:00Z",
    }


def _bloqueo(id_decision, ip, activo, nodo="api-movil", accion="BLOQUEAR_IP", exito=True, verificado=True):
    return {
        "tipo": "decision", "id_decision": id_decision, "activo": activo,
        "accion_final": accion, "veredicto_humano": None,
        "orden": {"accion_id": accion, "nodo_objetivo": nodo, "params": {"ip": ip}},
        "ejecucion": {"accion_id": accion, "nodo": nodo, "exito": exito},
        "verificacion": {"verificado": verificado},
        "contexto": {"origen_ip": ip, "familia": "acceso_credenciales"},
        "timestamp": "2026-10-07T10:00:00Z",
    }


class TestContencionesActivas(unittest.TestCase):
    def test_bloqueo_verificado_sale_como_activa(self):
        act = contenciones.activas([_bloqueo("s1", "198.51.100.10", "api-movil")], CAT)
        self.assertEqual(len(act), 1)
        self.assertEqual(act[0]["ip"], "198.51.100.10")
        self.assertEqual(act[0]["activo"], "api-movil")
        self.assertEqual(act[0]["accion_id"], "BLOQUEAR_IP")
        self.assertEqual(act[0]["nodo"], "api-movil")
        self.assertEqual(act[0]["id_decision"], "s1")

    def test_revertida_no_sale(self):
        regs = [
            _bloqueo("s1", "198.51.100.10", "api-movil"),
            {"tipo": "reversion", "id_decision_revertida": "s1", "exito": True},
        ]
        self.assertEqual(contenciones.activas(regs, CAT), [])

    def test_ejecucion_fallida_o_no_verificada_no_sale(self):
        regs = [
            _bloqueo("s1", "198.51.100.10", "a", exito=False),
            _bloqueo("s2", "198.51.100.11", "b", verificado=False),
        ]
        self.assertEqual(contenciones.activas(regs, CAT), [])

    def test_accion_transitoria_no_deja_estado(self):
        # MATAR_CONEXION no es reversible-con-estado: no se lista como contención activa.
        regs = [_bloqueo("s1", "198.51.100.10", "a", accion="MATAR_CONEXION")]
        self.assertEqual(contenciones.activas(regs, CAT), [])

    def test_escalada_perimetral_cuenta_en_el_firewall(self):
        # El paso en el activo falló y la escalada contuvo en el cortafuegos (orden_efectiva).
        reg = _bloqueo("s1", "198.51.100.10", "core-db", exito=False, verificado=False)
        reg["escalada"] = {
            "resultado": "mitigado", "dispositivo_ejecutor": "fw-core",
            "orden_efectiva": {"accion_id": "BLOQUEAR_IP_FIREWALL", "nodo_objetivo": "fw-core",
                               "params": {"ip": "198.51.100.10"}},
        }
        act = contenciones.activas([reg], CAT)
        self.assertEqual(len(act), 1)
        self.assertEqual(act[0]["accion_id"], "BLOQUEAR_IP_FIREWALL")
        self.assertEqual(act[0]["nodo"], "fw-core")

    def test_dedup_por_ip_nodo_accion_conserva_la_ultima(self):
        regs = [
            _bloqueo("s1", "198.51.100.10", "api-movil"),
            _bloqueo("s7", "198.51.100.10", "api-movil"),   # mismo (ip,nodo,accion): un re-bloqueo
        ]
        act = contenciones.activas(regs, CAT)
        self.assertEqual(len(act), 1)
        self.assertEqual(act[0]["id_decision"], "s7")

    def test_revertida_por_indice_en_traza_multisesion(self):
        # Dos sesiones reutilizan el mismo fichero (--salida estable): el id "s1" se repite. La
        # reversión apunta por indice_revertido al s1 de la 2ª sesión; el de la 1ª sigue activo.
        regs = [
            _bloqueo("s1", "198.51.100.10", "api-movil"),                         # índice 0: vive
            _bloqueo("s1", "203.0.113.9", "core-db", nodo="core-db"),             # índice 1: revertido
            {"tipo": "reversion", "id_decision_revertida": "s1", "indice_revertido": 1, "exito": True},
        ]
        act = contenciones.activas(regs, CAT)
        self.assertEqual([a["ip"] for a in act], ["198.51.100.10"])

    def test_revertir_una_de_dos_con_la_misma_clave_las_cierra_ambas(self):
        # Revisión final I4: dos registros vivos con la misma (accion, nodo, objetivo) comparten UNA regla en
        # el equipo. Revertir la que se lista quitaba la regla, pero la anterior volvía a listarse viva.
        regs = [
            _bloqueo("s1", "198.51.100.10", "api-movil"),                         # índice 0
            _bloqueo("s2", "198.51.100.10", "api-movil"),                         # índice 1: la listada
            {"tipo": "reversion", "id_decision_revertida": "s2", "indice_revertido": 1, "exito": True},
        ]
        self.assertEqual(contenciones.activas(regs, CAT), [])

    def test_revertir_la_anterior_de_la_misma_clave_tambien_cierra_la_listada(self):
        regs = [
            _bloqueo("s1", "198.51.100.10", "api-movil"),
            _bloqueo("s2", "198.51.100.10", "api-movil"),
            {"tipo": "reversion", "id_decision_revertida": "s1", "indice_revertido": 0, "exito": True},
        ]
        self.assertEqual(contenciones.activas(regs, CAT), [])

    def test_un_rebloqueo_posterior_a_la_reversion_sigue_vivo(self):
        regs = [
            _bloqueo("s1", "198.51.100.10", "api-movil"),
            _bloqueo("s2", "198.51.100.10", "api-movil"),
            {"tipo": "reversion", "id_decision_revertida": "s2", "indice_revertido": 1, "exito": True},
            _bloqueo("s3", "198.51.100.10", "api-movil"),                         # nueva regla
            _bloqueo("s4", "203.0.113.9", "api-movil"),                           # otra clave: no se toca
        ]
        self.assertEqual(sorted(a["id_decision"] for a in contenciones.activas(regs, CAT)), ["s3", "s4"])

    def test_reversion_fallida_no_cierra_nada(self):
        regs = [
            _bloqueo("s1", "198.51.100.10", "api-movil"),
            _bloqueo("s2", "198.51.100.10", "api-movil"),
            {"tipo": "reversion", "id_decision_revertida": "s2", "indice_revertido": 1, "exito": False},
        ]
        self.assertEqual([a["id_decision"] for a in contenciones.activas(regs, CAT)], ["s2"])

    def test_contencion_sobre_cuenta_no_se_colapsa_y_expone_el_usuario(self):
        # Familia abuso_de_cuenta: FORZAR_CAMBIO_PASS sobre dos usuarios en el mismo nodo (ip None).
        act = contenciones.activas([
            _accion("s1", "FORZAR_CAMBIO_PASS", {"usuario": "admin"}),
            _accion("s2", "FORZAR_CAMBIO_PASS", {"usuario": "operador"}),
        ], CAT)
        self.assertEqual(len(act), 2)                                  # no se colapsan por (None,nodo,accion)
        self.assertEqual(sorted(a["objetivo"] for a in act), ["admin", "operador"])
        self.assertEqual(sorted(a["usuario"] for a in act), ["admin", "operador"])

    def test_contencion_sobre_servicio_usa_el_servicio_como_objetivo(self):
        act = contenciones.activas([
            _accion("s1", "CERRAR_SERVICIO", {"servicio": "telnet"}),
            _accion("s2", "CERRAR_SERVICIO", {"servicio": "ftp"}),
        ], CAT)
        self.assertEqual(sorted(a["objetivo"] for a in act), ["ftp", "telnet"])

    def test_registros_no_decision_se_ignoran(self):
        regs = [
            {"tipo": "actividad_propia", "id_decision": "x"},
            {"tipo": "actividad_suprimida", "id_decision": "y"},
            _bloqueo("s1", "198.51.100.10", "a"),
        ]
        self.assertEqual(len(contenciones.activas(regs, CAT)), 1)


class TestObjetivoDeAislar(unittest.TestCase):
    def test_contencion_de_aislar_lleva_la_ip_del_host_como_objetivo(self):
        cat = {"AISLAR_NODO": {"reversion": "definida",
                               "reversion_cmd": "iptables -D FORWARD -s {ip_nodo} ! -d {ip_gestion} -j DROP"}}
        reg = {
            "tipo": "decision", "id_decision": "X", "activo": "web-banking", "accion_final": "AISLAR_NODO",
            "orden": {"accion_id": "AISLAR_NODO", "nodo_objetivo": "taquilla", "nodo_ip": "10.10.0.1",
                      "params": {"ip_nodo": "10.200.0.10", "ip_gestion": "10.100.0.10"}},
            "ejecucion": {"accion_id": "AISLAR_NODO", "nodo": "taquilla", "exito": True},
            "verificacion": {"verificado": True}, "timestamp": "2026-10-07T10:00:00Z",
        }
        act = contenciones.activas([reg], cat)
        self.assertEqual(len(act), 1)
        self.assertEqual(act[0]["objetivo"], "10.200.0.10")
        self.assertEqual(act[0]["nodo"], "taquilla")       # el host aislado, no el activo atacado
        self.assertEqual(act[0]["activo"], "web-banking")


class TestReglaYReversion(unittest.TestCase):
    """Cada contención activa lleva la regla aplicada y la que la quita, del catálogo con sus
    parámetros: el visor las enseña antes de revertir (no tiene el catálogo)."""
    CAT2 = {**CAT, "BLOQUEAR_IP": {**CAT["BLOQUEAR_IP"], "comando": "iptables -A INPUT -s {ip} -j DROP"}}

    def test_regla_y_reversion_con_los_parametros(self):
        [a] = contenciones.activas([_bloqueo("s1", "198.51.100.10", "api-movil")], self.CAT2)
        self.assertEqual(a["regla"], "iptables -A INPUT -s 198.51.100.10 -j DROP")
        self.assertEqual(a["reversion_cmd"], "iptables -D INPUT -s 198.51.100.10 -j DROP")

    def test_sin_comando_o_con_parametro_que_falta_no_rompe(self):
        [a] = contenciones.activas([_accion("s1", "FORZAR_CAMBIO_PASS", {"usuario": "admin"})], CAT)
        self.assertIsNone(a["regla"])                                  # el catálogo de prueba no trae comando
        self.assertEqual(a["reversion_cmd"], "passwd -u admin")
        cat = {**CAT, "CERRAR_SERVICIO": {"reversion": "definida", "reversion_cmd": "service {servicio} {falta} start"}}
        [b] = contenciones.activas([_accion("s2", "CERRAR_SERVICIO", {"servicio": "ftp"})], cat)
        self.assertIsNone(b["reversion_cmd"])


class TestCuarentenaAnterior(unittest.TestCase):
    def test_una_cuarentena_de_antes_del_cambio_muestra_su_reversion_de_entonces(self):
        # La cuarentena de web-banking del 23/11 se creó sin ip_gestion: la plantilla nueva no se puede
        # rellenar y la consola la mostraba sin comando de reversión (aunque revertir sí funciona).
        cat = {"AISLAR_NODO": {"reversion": "definida",
                               "comando": "iptables -A FORWARD -s {ip_nodo} ! -d {ip_gestion} -j DROP",
                               "reversion_cmd": "iptables -D FORWARD -s {ip_nodo} ! -d {ip_gestion} -j DROP",
                               "reversion_cmd_anterior": "iptables -D FORWARD -s {ip_nodo} -j DROP"}}
        [c] = contenciones.activas([_accion("s1", "AISLAR_NODO", {"ip_nodo": "10.10.0.10"}, activo="web-banking")], cat)
        self.assertEqual(c["reversion_cmd"], "iptables -D FORWARD -s 10.10.0.10 -j DROP")
        [n] = contenciones.activas([_accion("s2", "AISLAR_NODO", {"ip_nodo": "10.10.0.10", "ip_gestion": "10.100.0.10"},
                                            activo="web-banking")], cat)
        self.assertEqual(n["reversion_cmd"], "iptables -D FORWARD -s 10.10.0.10 ! -d 10.100.0.10 -j DROP")


if __name__ == "__main__":
    unittest.main()
