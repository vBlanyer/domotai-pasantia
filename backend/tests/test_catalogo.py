import os, unittest
from mdr.accion import catalogo

RAIZ = os.path.join(os.path.dirname(__file__), "..", "mdr", "catalogo.yml")

class TestCatalogo(unittest.TestCase):
    def setUp(self):
        self.cat = catalogo.cargar_catalogo(RAIZ)

    def test_carga_las_20_acciones(self):
        # 16 previas + BLOQUEAR_IP_PUERTO + BLOQUEAR_PUERTO_UDP + BLOQUEAR_DESTINO_PUERTO + LIMITAR_TASA_IP
        self.assertEqual(len(self.cat), 20)
        for acc in ("BLOQUEAR_IP_PUERTO", "BLOQUEAR_PUERTO_UDP", "BLOQUEAR_DESTINO_PUERTO", "LIMITAR_TASA_IP"):
            self.assertIn(acc, self.cat)
            self.assertIn("reversion_cmd", self.cat[acc])

    def test_bloquear_destino_bloquea_el_egreso_en_el_borde(self):
        # Exfiltración/C2: espejo de BLOQUEAR_IP_FIREWALL pero por DESTINO (-d), ejecutado en el
        # cortafuegos de borde. alcanza_servicio -> humano por defecto; reversible (regla FORWARD).
        d = self.cat["BLOQUEAR_DESTINO"]
        self.assertEqual(catalogo.impacto_de(self.cat, "BLOQUEAR_DESTINO"), "alcanza_servicio")
        self.assertIn("-d {ip}", d["comando"])          # por destino, no por origen (-s)
        self.assertIn("FORWARD", d["comando"])           # en el reenvío del borde
        self.assertIn("reversion_cmd", d)                # reversible
        # Igual que AISLAR_NODO/LIMITAR_BANDA (las otras acciones de borde): nunca_automatica. El destino
        # es influenciable por el atacante (dstip de una alerta) -> jamás se bloquea el egreso en
        # automático, ni con un perfil permisivo (revisión Opus, ALTO).
        self.assertTrue(d.get("nunca_automatica"))

    def test_impacto_de_bloquear_ip_firewall_es_alcanza_servicio(self):
        # el bloqueo perimetral tiene mayor radio de daño que el local (localizado)
        self.assertEqual(catalogo.impacto_de(self.cat, "BLOQUEAR_IP_FIREWALL"), "alcanza_servicio")

    def test_impacto_de_bloquear_ip_es_localizado(self):
        self.assertEqual(catalogo.impacto_de(self.cat, "BLOQUEAR_IP"), "localizado")

    def test_impacto_de_bloquear_puerto_es_alcanza_servicio(self):
        self.assertEqual(catalogo.impacto_de(self.cat, "BLOQUEAR_PUERTO"), "alcanza_servicio")

    def test_observacion_es_impacto_ninguno(self):
        self.assertEqual(catalogo.impacto_de(self.cat, "OBS_CONEXIONES"), "ninguno")


class TestMinimoPrivilegio(unittest.TestCase):
    CAT = {
        "BLOQUEAR_IP": {"comando": "iptables -A INPUT -s {ip} -j DROP", "reversion_cmd": "iptables -D INPUT -s {ip} -j DROP",
                        "verificacion": "iptables -L -n | grep {ip}"},
        "OBS_CONFIG": {"comando": "ip addr; ip route", "verificacion": "salida capturada"},
        "OBS_CAPTURA": {"comando": "timeout 10 tcpdump -c 100 -w -", "verificacion": "pcap devuelto"},
        "CERRAR_SERVICIO": {"comando": "service {servicio} stop", "reversion_cmd": "service {servicio} start",
                            "verificacion": "ss -lntu"},
        "OBS_ESCUCHA": {"comando": "ss -lntu", "verificacion": "salida capturada"},
    }

    def test_los_parametros_son_comodines_y_solo_el_primer_tramo_de_una_tuberia(self):
        cmds = catalogo.comandos_privilegiados(self.CAT)
        self.assertIn(("iptables", "-A INPUT -s * -j DROP"), cmds)
        self.assertIn(("iptables", "-L -n"), cmds)            # sin el '| grep'
        self.assertNotIn(("grep", "*"), cmds)

    def test_una_secuencia_con_punto_y_coma_da_dos_comandos(self):
        cmds = catalogo.comandos_privilegiados(self.CAT)
        self.assertIn(("ip", "addr"), cmds); self.assertIn(("ip", "route"), cmds)

    def test_las_verificaciones_descriptivas_no_son_comandos(self):
        binarios = {b for b, _ in catalogo.comandos_privilegiados(self.CAT)}
        self.assertNotIn("salida", binarios); self.assertNotIn("pcap", binarios)
        self.assertIn("ss", binarios)      # 'ss -lntu' si: es un binario que el catalogo ya usa

    def test_sudoers_usa_rutas_absolutas_y_reporta_lo_que_falta(self):
        texto, faltan = catalogo.sudoers(self.CAT, "triaje", {"iptables": "/sbin/iptables", "ss": "/sbin/ss"})
        self.assertIn("triaje ALL=(root) NOPASSWD: /sbin/iptables -A INPUT -s * -j DROP", texto)
        self.assertNotIn("timeout", texto)
        self.assertEqual(sorted(faltan), ["ip", "service", "timeout"])

    def test_sudoers_allowlist_restringe_los_comodines(self):
        # #9: un allowlist de valores reemplaza el comodín `*` (p. ej. no permitir `service * stop`
        # ni `passwd -u root`, solo los servicios/cuentas declarados).
        rutas = {"service": "/usr/sbin/service", "iptables": "/sbin/iptables"}
        texto, _ = catalogo.sudoers(self.CAT, "triaje", rutas, allowlist={"service": ["nginx", "apache2"]})
        self.assertIn("/usr/sbin/service nginx stop", texto)
        self.assertIn("/usr/sbin/service apache2 start", texto)
        self.assertNotIn("service * stop", texto)                     # el comodín se expandió
        self.assertIn("/sbin/iptables -A INPUT -s * -j DROP", texto)  # {ip} sin allowlist: comodín intacto

    def test_sudoers_allowlist_ignora_valores_inseguros(self):
        # #9 (revisión): un valor con `*`, espacio o metacaracter no debe reabrir el comodín ni
        # colar tokens extra en el sudoers; se descarta (solo pasan nombres limpios).
        rutas = {"service": "/usr/sbin/service"}
        texto, _ = catalogo.sudoers(self.CAT, "triaje", rutas,
                                    allowlist={"service": ["*", "nginx start; rm -rf /", "nginx"]})
        self.assertNotIn("service * stop", texto)            # `*` no reabre el comodín
        self.assertNotIn("rm -rf", texto)                    # valor con metacaracteres descartado
        self.assertIn("/usr/sbin/service nginx stop", texto) # el nombre limpio sí entra

    def test_el_catalogo_real_no_deja_pasar_texto_descriptivo(self):
        import os
        cat = catalogo.cargar_catalogo(os.path.join(os.path.dirname(__file__), "..", "mdr", "catalogo.yml"))
        binarios = {b for b, _ in catalogo.comandos_privilegiados(cat)}
        for descriptivo in ("salida", "pcap", "diff", "config"):
            self.assertNotIn(descriptivo, binarios)
        self.assertTrue({"iptables", "ss", "tc", "service", "passwd"} <= binarios)

