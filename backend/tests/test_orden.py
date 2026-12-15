import unittest
from mdr.motor import orden

DECISION_VP = {
    "id_decision": "d1", "activo": "objetivo-vuln", "accion_final": "BLOQUEAR_IP",
    "impacto": "localizado", "justificacion": "...", "requiere_humano": False,
}
ALERTA = {"origen_ip": "192.168.1.10", "servicio": "ssh"}

class TestConstruir(unittest.TestCase):
    def test_orden_de_bloquear_ip(self):
        o = orden.construir(DECISION_VP, ALERTA)
        self.assertEqual(o["accion_id"], "BLOQUEAR_IP")
        self.assertEqual(o["nodo_objetivo"], "objetivo-vuln")
        self.assertEqual(o["nodo_ip"], "192.168.1.30")
        self.assertEqual(o["params"], {"ip": "192.168.1.10"})
        self.assertEqual(o["decision_id"], "d1")

    def test_sin_accion_devuelve_none(self):
        d = dict(DECISION_VP); d["accion_final"] = None
        self.assertIsNone(orden.construir(d, ALERTA))

    def test_la_ip_del_nodo_sale_del_perfil(self):
        d = dict(DECISION_VP, activo="web-banking")
        self.assertEqual(orden.construir(d, ALERTA, {"activos": {"web-banking": {"ip": "10.10.0.10"}}})["nodo_ip"],
                         "10.10.0.10")

    def test_perfil_heredado_sin_ninguna_ip_cae_al_mapa_heredado(self):
        self.assertEqual(orden.construir(DECISION_VP, ALERTA, {"activos": {}})["nodo_ip"], "192.168.1.30")


PERFIL_TOPO = {
    "activos": {"objetivo-vuln": {"ip": "192.168.1.30"}, "borde": {"ip": "192.168.1.1"}},
    "topologia": {"objetivo-vuln": {"rol": "host_victima", "ip": "192.168.1.30", "gateway": "borde"},
                  "borde": {"rol": "firewall_perimetral", "ip": "192.168.1.1"}},
    "ip_gestion": "192.168.1.100",   # la cuarentena deja pasar lo que va al MDR
}

class TestSinIPDelLaboratorioConPerfil(unittest.TestCase):
    """Un cliente con un equipo llamado como uno del laboratorio («borde», «puesto»…) y sin IP en su
    perfil no puede acabar contenido sobre la IP del laboratorio: sin IP, la orden va sin nodo_ip y
    el conector no ejecuta nada."""
    DEC = {"id_decision": "d1", "accion_final": "BLOQUEAR_IP", "activo": "borde"}
    AL = {"origen_ip": "203.0.113.9"}

    def test_perfil_de_cliente_sin_ip_para_ese_equipo_no_usa_la_del_laboratorio(self):
        # un perfil de cliente declara IPs; si a «borde» le falta la suya, no se inventa
        perfil = {"activos": {"web01": {"ip": "10.20.0.10"}, "borde": {"funcion": "router"}}}
        self.assertIsNone(orden.construir(self.DEC, self.AL, perfil=perfil)["nodo_ip"])

    def test_con_perfil_con_ip_se_usa_la_suya(self):
        o = orden.construir(self.DEC, self.AL, perfil={"activos": {"borde": {"ip": "10.9.9.1"}}})
        self.assertEqual(o["nodo_ip"], "10.9.9.1")

    def test_sin_perfil_se_conserva_el_respaldo_heredado(self):
        self.assertEqual(orden.construir(self.DEC, self.AL)["nodo_ip"], "192.168.1.1")


class TestAislarNodo(unittest.TestCase):
    """6ª familia (FIM): AISLAR_NODO es una cuarentena REAL en el borde. Corta el reenvío del host en
    su cortafuegos perimetral (como BLOQUEAR_IP_FIREWALL), NO en el propio host —un host hoja no se
    aísla con una regla FORWARD sobre sí mismo (M3)—."""

    def test_se_ejecuta_en_el_cortafuegos_y_apunta_a_la_ip_del_host(self):
        d = {"id_decision": "d9", "activo": "objetivo-vuln", "accion_final": "AISLAR_NODO"}
        o = orden.construir(d, {"familia": "integridad_fichero"}, PERFIL_TOPO)
        self.assertEqual(o["accion_id"], "AISLAR_NODO")
        self.assertEqual(o["nodo_objetivo"], "objetivo-vuln")       # el host en cuarentena (lo que ve el operador)
        self.assertEqual(o["nodo_ip"], "192.168.1.1")               # dónde se ejecuta: el cortafuegos de borde
        self.assertEqual(o["params"], {"ip_nodo": "192.168.1.30", "ip_gestion": "192.168.1.100"})  # a quién corta el reenvío: la IP del host

    def test_la_ip_del_host_sale_del_inventario_no_de_la_alerta(self):
        # M1: el host se resuelve del inventario (coherente con nodo_ip), nunca de agent.ip de la alerta.
        d = {"id_decision": "d9", "activo": "objetivo-vuln", "accion_final": "AISLAR_NODO"}
        o = orden.construir(d, {"activo_ip": "203.0.113.9"}, PERFIL_TOPO)   # IP hostil en la alerta: se ignora
        self.assertEqual(o["params"], {"ip_nodo": "192.168.1.30", "ip_gestion": "192.168.1.100"})

    def test_sin_ip_de_gestion_no_hay_orden(self):
        # sin ella, la cuarentena cortaría también al MDR (no podría verificarla ni deshacerla)
        d = {"id_decision": "d9", "activo": "objetivo-vuln", "accion_final": "AISLAR_NODO"}
        sin = {k: v for k, v in PERFIL_TOPO.items() if k != "ip_gestion"}
        self.assertIsNone(orden.construir(d, {}, sin))

    def test_sin_cortafuegos_de_borde_no_hay_orden(self):
        # Fail-closed: un host sin ruta a un firewall_perimetral no se puede aislar -> sin orden (el
        # filtro del perfil ya lo veta; esto es el cinturón del constructor).
        d = {"id_decision": "d9", "activo": "puesto", "accion_final": "AISLAR_NODO"}
        self.assertIsNone(orden.construir(d, {}, {"activos": {"puesto": {"ip": "10.0.0.5"}}}))

    def test_sin_perfil_no_hay_orden(self):
        d = {"id_decision": "d9", "activo": "objetivo-vuln", "accion_final": "AISLAR_NODO"}
        self.assertIsNone(orden.construir(d, {"familia": "integridad_fichero"}))

    PERFIL_LATERAL = {
        "ip_gestion": "10.100.0.10",
        "activos": {"taquilla": {"ip": "10.200.0.10"}, "web-banking": {"ip": "10.10.0.10"},
                    "fw-core": {"ip": "10.10.0.1"}},
        "topologia": {
            "taquilla": {"ip": "10.200.0.10", "rol": "host_victima", "gateway": "fw-core"},
            "web-banking": {"ip": "10.10.0.10", "rol": "host_victima", "gateway": "fw-core"},
            "fw-core": {"ip": "10.10.0.1", "rol": "firewall_perimetral"},
        },
    }

    def test_aislar_lateral_aisla_el_origen_no_la_victima(self):
        d = {"id_decision": "X", "activo": "web-banking", "accion_final": "AISLAR_NODO",
             "lateral": {"origen": "taquilla"}}
        o = orden.construir(d, {}, self.PERFIL_LATERAL)
        self.assertEqual(o["nodo_objetivo"], "taquilla")
        self.assertEqual(o["params"]["ip_nodo"], "10.200.0.10")
        self.assertEqual(o["nodo_ip"], "10.10.0.1")

    def test_aislar_sin_lateral_sigue_aislando_el_activo(self):
        d = {"id_decision": "X", "activo": "web-banking", "accion_final": "AISLAR_NODO"}
        o = orden.construir(d, {}, self.PERFIL_LATERAL)
        self.assertEqual(o["nodo_objetivo"], "web-banking")
        self.assertEqual(o["params"]["ip_nodo"], "10.10.0.10")


class TestLimitarBanda(unittest.TestCase):
    """7ª familia (DoS/flood): LIMITAR_BANDA acota la banda del enlace del host víctima (contención
    gradual con `tc`). if = la interfaz declarada del nodo; rate = política del perfil (defecto)."""

    def test_acota_la_banda_del_host_con_su_interfaz_y_el_rate_del_perfil(self):
        d = {"id_decision": "d9", "activo": "web", "accion_final": "LIMITAR_BANDA"}
        p = {"activos": {"web": {"ip": "10.0.0.5", "interfaz": "eth1"}},
             "continuidad": {"limite_banda": "2mbit"}}
        o = orden.construir(d, {"familia": "denegacion_servicio"}, p)
        self.assertEqual(o["accion_id"], "LIMITAR_BANDA")
        self.assertEqual(o["nodo_ip"], "10.0.0.5")                 # corre en el propio host víctima
        self.assertEqual(o["params"], {"if": "eth1", "rate": "2mbit"})

    def test_rate_por_defecto_si_el_perfil_no_lo_fija(self):
        d = {"id_decision": "d9", "activo": "web", "accion_final": "LIMITAR_BANDA"}
        o = orden.construir(d, {}, {"activos": {"web": {"ip": "10.0.0.5", "interfaz": "eth1"}}})
        self.assertEqual(o["params"], {"if": "eth1", "rate": "1mbit"})   # defecto sensato

    def test_sin_interfaz_declarada_no_hay_orden(self):
        # Fail-closed: sin interfaz no se puede acotar la banda (el filtro ya lo veta; cinturón aquí).
        d = {"id_decision": "d9", "activo": "web", "accion_final": "LIMITAR_BANDA"}
        self.assertIsNone(orden.construir(d, {}, {"activos": {"web": {"ip": "10.0.0.5"}}}))


class TestBloquearDestino(unittest.TestCase):
    """9ª familia (exfiltración/C2): BLOQUEAR_DESTINO corta el EGRESO hacia el destino malicioso en el
    cortafuegos de borde del host que baliza (como BLOQUEAR_IP_FIREWALL, pero por destino -d). El
    destino sale de la ALERTA (dstip, fiable), el ejecutor del inventario (igual que AISLAR_NODO)."""

    def test_se_ejecuta_en_el_cortafuegos_y_apunta_al_destino_de_la_alerta(self):
        d = {"id_decision": "d9", "activo": "objetivo-vuln", "accion_final": "BLOQUEAR_DESTINO"}
        o = orden.construir(d, {"familia": "exfiltracion", "destino_ip": "203.0.113.66"}, PERFIL_TOPO)
        self.assertEqual(o["accion_id"], "BLOQUEAR_DESTINO")
        self.assertEqual(o["nodo_objetivo"], "objetivo-vuln")      # el host que baliza (lo que ve el operador)
        self.assertEqual(o["nodo_ip"], "192.168.1.1")              # dónde se ejecuta: el cortafuegos de borde
        self.assertEqual(o["params"], {"ip": "203.0.113.66"})      # a quién se corta el egreso: el destino

    def test_sin_destino_en_la_alerta_no_hay_orden(self):
        # Fail-closed: sin destino no hay egreso que cortar -> sin orden (el filtro ya lo veta).
        d = {"id_decision": "d9", "activo": "objetivo-vuln", "accion_final": "BLOQUEAR_DESTINO"}
        self.assertIsNone(orden.construir(d, {"familia": "exfiltracion"}, PERFIL_TOPO))

    def test_sin_cortafuegos_de_borde_no_hay_orden(self):
        d = {"id_decision": "d9", "activo": "puesto", "accion_final": "BLOQUEAR_DESTINO"}
        self.assertIsNone(orden.construir(d, {"destino_ip": "203.0.113.66"},
                                          {"activos": {"puesto": {"ip": "10.0.0.5"}}}))

    def test_destino_no_ipv4_no_hay_orden(self):
        # Cinturón (revisión Opus, BAJO): el filtro ya veta un destino no-IPv4, pero el constructor
        # independiente también lo rechaza (no construye `iptables ... -d ::1` con un destino IPv6).
        d = {"id_decision": "d9", "activo": "objetivo-vuln", "accion_final": "BLOQUEAR_DESTINO"}
        self.assertIsNone(orden.construir(d, {"familia": "exfiltracion", "destino_ip": "::1"}, PERFIL_TOPO))
