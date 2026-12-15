import contextlib
import io
import subprocess
import unittest
from lab.banco import casos, demo, red


class TestDemo(unittest.TestCase):
    def _fake(self):
        llamadas = []
        def ejecutar(args, **kw):
            llamadas.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")
        return llamadas, ejecutar

    def test_casos_vivos_son_los_atacables(self):
        ids = [c["id"] for c in demo.casos_vivos()]
        self.assertEqual(ids, ["CASCADA", "D1", "A1", "K1", "E1", "RECON", "EXPLOIT", "TELNET"])
        self.assertTrue(all(c.get("ataque") or c.get("preparar") for c in demo.casos_vivos()))

    def test_menu_numera_los_casos(self):
        m = demo.menu(demo.casos_vivos())
        self.assertIn("1. CASCADA", m)
        self.assertIn("5. E1", m)

    def test_ataque_abuso_cuenta_crea_la_cuenta_e_inyecta_el_evento(self):
        llamadas, ejecutar = self._fake()
        demo.ataque_abuso_cuenta(ejecutar=ejecutar)
        cmd = llamadas[0][-1]
        self.assertEqual(llamadas[0][2], "clab-banco-web-banking")
        self.assertIn("adduser -D backdoor", cmd)                     # crea la cuenta (para poder bloquearla)
        self.assertIn("name=backdoor", cmd)                           # evento useradd que Wazuh decodifica
        self.assertIn(">> /var/log/banco/auth.log", cmd)              # lo recoge el reenviador --auth

    def test_la_tanda_automatica_incluye_el_abuso_de_cuenta(self):
        llamadas, ejecutar = self._fake()
        demo.tanda_automatica(ejecutar=ejecutar, dormir=lambda *_: None, escribir=lambda *_: None)
        self.assertTrue(any("adduser -D backdoor" in a[-1] for a in llamadas),
                        "la tanda debe lanzar también el abuso de cuenta")

    def test_ataques_host_cubren_las_familias_que_se_inyectan_como_evento(self):
        # Familias que se inyectan como evento en el host (no un cliente de red rotable): cuenta, FIM,
        # DoS, acceso consumado, exfiltración/C2 y malware. El lanzador debe cubrir las seis.
        familias = {h["familia"] for h in demo.ATAQUES_HOST}
        self.assertEqual(familias,
                         {"abuso_de_cuenta", "integridad_fichero", "denegacion_servicio",
                          "acceso_consumado", "exfiltracion", "malware"})

    def test_ataque_exfiltracion_inyecta_la_linea_c2_con_origen_y_destino(self):
        # 9ª familia (C2/exfiltración): inyecta el evento que un IDS/threat-intel levantaría, con src
        # (el host que baliza) y dst (el destino malicioso que se bloquea). No hace una conexión real
        # saliente (el banco no enruta a Internet). La regla local 100700 (grupo 'c2') lo levanta.
        llamadas, ejecutar = self._fake()
        demo.ataque_exfiltracion(ejecutar=ejecutar)
        cmd = llamadas[0][-1]
        self.assertEqual(llamadas[0][2], "clab-banco-web-banking")
        self.assertIn("ossec-ids", cmd)                               # evento que la regla local 100700 levanta
        self.assertIn("dst=" + demo.IP_C2, cmd)                       # el destino malicioso (BLOQUEAR_DESTINO)
        self.assertIn("src=10.10.0.10", cmd)                          # el host interno que baliza (web-banking)
        self.assertIn(">> /var/log/banco/auth.log", cmd)              # lo recoge el reenviador --auth

    def test_ataque_malware_inyecta_el_veredicto_de_virustotal(self):
        # 10ª familia (malware): inyecta el veredicto de VirusTotal que el agente levantaría. No ejecuta
        # malware real (crea un fichero señuelo). La regla local 100800 (grupo 'virustotal') lo levanta.
        llamadas, ejecutar = self._fake()
        demo.ataque_malware(ejecutar=ejecutar)
        cmd = llamadas[0][-1]
        self.assertEqual(llamadas[0][2], "clab-banco-web-banking")
        self.assertIn("ossec-vt", cmd)                                # evento que la regla local 100800 levanta
        self.assertIn("positives", cmd)                               # veredicto de VirusTotal
        self.assertIn(">> /var/log/banco/auth.log", cmd)

    def test_la_tanda_automatica_incluye_exfil_y_malware(self):
        llamadas, ejecutar = self._fake()
        demo.tanda_automatica(ejecutar=ejecutar, dormir=lambda *_: None, escribir=lambda *_: None)
        txt = " ".join(a[-1] for a in llamadas)
        self.assertIn("ossec-ids", txt, "la tanda debe lanzar el ataque de exfiltración/C2")
        self.assertIn("ossec-vt", txt, "la tanda debe lanzar el ataque de malware")

    def test_ataque_acceso_consumado_inyecta_fuerza_bruta_y_login_exitoso(self):
        llamadas, ejecutar = self._fake()
        demo.ataque_acceso_consumado(ejecutar=ejecutar)
        cmd = llamadas[0][-1]
        self.assertEqual(llamadas[0][2], "clab-banco-web-banking")
        self.assertIn("Failed password", cmd)                         # fuerza bruta (dispara 5763)
        self.assertIn("Accepted password", cmd)                       # login EXITOSO (dispara 5715)
        self.assertIn(demo.IP_EXTERNA, cmd)                           # misma IP atacante -> regla compuesta 100600
        self.assertIn("/var/log/banco/sshd.log", cmd)                 # lo recoge el reenviador --sshd

    def test_ataque_integridad_fichero_modifica_un_fichero_e_inyecta_el_evento(self):
        llamadas, ejecutar = self._fake()
        demo.ataque_integridad_fichero(ejecutar=ejecutar)
        cmd = llamadas[0][-1]
        self.assertEqual(llamadas[0][2], "clab-banco-web-banking")
        self.assertIn("/etc/", cmd)                                   # modifica un fichero crítico (real)
        self.assertIn("ossec-fim", cmd)                               # evento que la regla local 100400 levanta
        self.assertIn(">> /var/log/banco/auth.log", cmd)              # lo recoge el reenviador --auth

    def test_ataque_denegacion_servicio_genera_rafaga_e_inyecta_el_evento(self):
        llamadas, ejecutar = self._fake()
        demo.ataque_denegacion_servicio(ejecutar=ejecutar)
        cmd = llamadas[0][-1]
        self.assertEqual(llamadas[0][2], "clab-banco-web-banking")
        self.assertIn("ossec-flood", cmd)                             # evento que la regla local 100500 levanta
        self.assertIn(">> /var/log/banco/auth.log", cmd)

    def test_la_tanda_automatica_incluye_fim_y_dos(self):
        llamadas, ejecutar = self._fake()
        demo.tanda_automatica(ejecutar=ejecutar, dormir=lambda *_: None, escribir=lambda *_: None)
        txt = " ".join(a[-1] for a in llamadas)
        self.assertIn("ossec-fim", txt, "la tanda debe lanzar el ataque de integridad de ficheros")
        self.assertIn("ossec-flood", txt, "la tanda debe lanzar el ataque de denegación de servicio")
        self.assertIn("Accepted password", txt, "la tanda debe lanzar el ataque de acceso consumado")

    def test_menu_lista_los_ataques_de_host_despues_de_los_de_red(self):
        m = demo.menu(demo.casos_vivos())
        self.assertIn("FIM", m)
        self.assertIn("DOS", m)
        self.assertIn("CUENTA", m)
        self.assertIn("INTRUSION", m)

    def test_lanzar_ejecuta_preparar_y_luego_ataque_en_orden(self):
        llamadas, ejecutar = self._fake()
        caso = {"preparar": [("web-banking", "echo prep")], "ataque": ("internet", "echo atk")}
        demo.lanzar(caso, ejecutar=ejecutar)
        self.assertEqual(llamadas[0], ["docker", "exec", "clab-banco-web-banking", "sh", "-c", "echo prep"])
        self.assertEqual(llamadas[1], ["docker", "exec", "clab-banco-internet", "sh", "-c", "echo atk"])

    def test_deshacer_maneja_rearrancar_y_comandos(self):
        llamadas, ejecutar = self._fake()
        caso = {"deshacer": [("core-db", "REARRANCAR"), ("web-banking", "echo undo")]}
        demo.deshacer(caso, ejecutar=ejecutar)
        self.assertIn("-d", llamadas[0])                       # el rearranque va en segundo plano
        self.assertEqual(llamadas[1][-1], "echo undo")

    def test_ip_rotada_rota_en_la_misma_subred_sin_pisar_gateway_ni_nodo(self):
        self.assertEqual(demo.ip_rotada("198.51.100.10", 0), "198.51.100.11")
        self.assertEqual(demo.ip_rotada("198.51.100.10", 1), "198.51.100.12")
        self.assertEqual(demo.ip_rotada("10.200.0.10", 0), "10.200.0.11")
        # nunca la .1 (gateway) ni la .10 (nodo base), siempre en la /24 de la base
        for n in range(300):
            ip = demo.ip_rotada("198.51.100.10", n)
            self.assertTrue(ip.startswith("198.51.100."))
            ultimo = int(ip.rsplit(".", 1)[1])
            self.assertNotIn(ultimo, (0, 1, 10, 255))

    def test_ataque_rotado_agrega_alias_y_ata_el_ssh(self):
        caso = {"ataque": casos._fuerza_bruta("internet", "10.10.0.10"), "origen": "198.51.100.10",
                "destino_ip": "10.10.0.10"}
        nodo, cmd = demo.ataque_rotado(caso, "198.51.100.11")
        self.assertEqual(nodo, "internet")
        self.assertIn("ip addr add 198.51.100.11/24 dev eth1", cmd)  # alias en la interfaz de datos
        self.assertIn("ssh -b 198.51.100.11", cmd)                   # cliente atado a la IP nueva
        self.assertIn("cliente@10.10.0.10", cmd)                     # mismo destino

    def test_lanzar_con_src_ip_usa_ataque_rotado(self):
        llamadas, ejecutar = self._fake()
        caso = {"ataque": casos._fuerza_bruta("internet", "10.10.0.10"), "origen": "198.51.100.10",
                "destino_ip": "10.10.0.10"}
        demo.lanzar(caso, ejecutar=ejecutar, src_ip="198.51.100.11")
        self.assertIn("ssh -b 198.51.100.11", llamadas[0][-1])
        self.assertNotEqual(llamadas[0][-1], "base")                 # no usó el comando base

    def test_lanzar_sin_src_ip_no_cambia(self):
        llamadas, ejecutar = self._fake()
        caso = {"ataque": ("internet", "base")}
        demo.lanzar(caso, ejecutar=ejecutar)
        self.assertEqual(llamadas[0][-1], "base")                    # comportamiento actual intacto

    def test_deshacer_rotado_sustituye_la_ip_base_por_la_rotada(self):
        llamadas, ejecutar = self._fake()
        caso = {"origen": "198.51.100.10",
                "deshacer": [("web-banking", "iptables -D INPUT -s 198.51.100.10 -j DROP")]}
        demo.deshacer(caso, ejecutar=ejecutar, src_ip="198.51.100.11")
        self.assertEqual(llamadas[0][-1], "iptables -D INPUT -s 198.51.100.11 -j DROP")

    def test_deshacer_rotado_quita_tambien_la_ip_del_atacante(self):
        # 23/11: el alias `ip addr add` del ataque rotado se quedaba para siempre en el nodo atacante.
        llamadas, ejecutar = self._fake()
        caso = {"origen": "198.51.100.10", "ataque": ("internet", "base"),
                "deshacer": [("web-banking", "iptables -D INPUT -s 198.51.100.10 -j DROP")]}
        demo.deshacer(caso, ejecutar=ejecutar, src_ip="198.51.100.11")
        alias = [a for a in llamadas if "ip addr del 198.51.100.11/24" in a[-1]]
        self.assertEqual(len(alias), 1)
        self.assertIn("clab-banco-internet", alias[0])

    def test_main_con_rotacion_lanza_d1_desde_ip_nueva(self):
        # Enciende la rotación (r), lanza D1 (2), no deshace (N), sale (0).
        llamadas, ejecutar = self._fake()
        respuestas = iter(["r", "2", "N", "0"])
        demo.main(leer=lambda _="": next(respuestas), ejecutar=ejecutar, dormir=lambda _: None)
        ataques = [a[-1] for a in llamadas if "sshpass" in a[-1]]
        self.assertTrue(ataques, "D1 debía lanzar un ataque")
        self.assertIn("ssh -b 198.51.100.11", ataques[0])           # primera IP rotada de la /24 externa
        self.assertIn("ip addr add 198.51.100.11/24 dev eth1", ataques[0])


    def _caso(self, id_):
        return next(c for c in demo.casos_vivos() if c["id"] == id_)

    def test_la_rotacion_ata_el_propio_ataque_del_caso(self):
        # Antes solo sabía rotar una fuerza bruta: RECON (nc), EXPLOIT (curl) y TELNET (nc) no rotaban
        # y la tecla r se ignoraba en silencio, atacando desde una IP ya bloqueada.
        esperado = {"D1": "ssh -b 198.51.100.11", "RECON": "nc -s 198.51.100.11",
                    "EXPLOIT": "curl --interface 198.51.100.11", "TELNET": "nc -s 198.51.100.11"}
        for id_, atado in esperado.items():
            caso = self._caso(id_)
            self.assertTrue(demo.rotable(caso), id_)
            nodo, cmd = demo.ataque_rotado(caso, "198.51.100.11")
            self.assertEqual(nodo, caso["ataque"][0])
            self.assertIn("ip addr add 198.51.100.11/24 dev eth1", cmd, id_)
            self.assertIn(atado, cmd, id_)

    def test_todos_los_casos_que_atacan_son_rotables(self):
        self.assertTrue(all(demo.rotable(c) for c in demo.casos_vivos() if c.get("ataque")))

    def _main(self, respuestas):
        llamadas, ejecutar = self._fake()
        salida = io.StringIO()
        r = iter(respuestas)
        with contextlib.redirect_stdout(salida):
            demo.main(leer=lambda _="": next(r), ejecutar=ejecutar, dormir=lambda _: None)
        return salida.getvalue()

    def test_avisa_si_un_caso_reusa_un_origen_que_quedo_sin_deshacer(self):
        # D1 (2) sin deshacer y luego RECON (6) desde la misma IP: el MDR ya la bloqueó.
        out = self._main(["2", "N", "6", "N", "0"])
        self.assertIn("198.51.100.10 ya atacó en D1 sin deshacer", out)

    def test_no_avisa_si_el_caso_anterior_se_deshizo(self):
        out = self._main(["2", "s", "6", "N", "0"])
        self.assertNotIn("ya atacó en", out)

    def test_no_avisa_si_se_rota_la_ip(self):
        out = self._main(["2", "N", "r", "6", "N", "0"])
        self.assertNotIn("ya atacó en", out)

    def test_la_preparacion_de_e1_no_se_acumula(self):
        # Cada lanzamiento insertaba otra regla; si no se deshacía, quedaban varias.
        _, cmd = self._caso("E1")["preparar"][0]
        self.assertIn("iptables -C INPUT -s 10.100.0.10 -p tcp --dport 22 -j DROP", cmd)
        self.assertLess(cmd.index("-C INPUT"), cmd.index("-I INPUT"))

    # --- Ataque a medida: elegir objetivo, servicio y origen ---
    def _resp(self, respuestas):
        r = iter(respuestas)
        return lambda _="": next(r)

    def test_elegir_a_medida_externo(self):
        objetivos = sorted(red.NODOS)
        i_wb = objetivos.index("web-banking") + 1
        # objetivo web-banking -> tipo 1 (fuerza bruta SSH) -> origen 1 (internet)
        caso = demo.elegir_a_medida(self._resp([str(i_wb), "1", "1"]))
        self.assertEqual(caso["ataque"][0], "internet")
        self.assertEqual(caso["origen"], "198.51.100.10")
        self.assertEqual(caso["destino_ip"], "10.10.0.10")
        self.assertIn("cliente@10.10.0.10", caso["ataque"][1])
        self.assertIn("web-banking", caso["titulo"])

    def test_elegir_a_medida_origen_interno(self):
        objetivos = sorted(red.NODOS)
        i_wb = objetivos.index("web-banking") + 1
        origenes = ["internet"] + [n for n in objetivos if n != "web-banking"]
        i_taq = origenes.index("taquilla") + 1
        caso = demo.elegir_a_medida(self._resp([str(i_wb), "1", str(i_taq)]))
        self.assertEqual(caso["ataque"][0], "taquilla")            # el docker exec corre en taquilla
        self.assertEqual(caso["origen"], "10.200.0.10")            # su IP es el origen

    def test_elegir_a_medida_oculta_web_en_un_objetivo_sin_servicio_http(self):
        objetivos = sorted(red.NODOS)
        i_cdb = objetivos.index("core-db") + 1                     # core-db presta sql (1521), no web
        tipos = casos.tipos_para(red.SERVICIOS["core-db"]["puertos"])
        self.assertNotIn("exploit_web", [t["clave"] for t in tipos])
        self.assertIn("sqli", [t["clave"] for t in tipos])          # core-db sí tiene su ataque de servicio
        # hay 4 tipos (ssh, recon, telnet, sqli): la opción 5 no existe y cancela
        self.assertIsNone(demo.elegir_a_medida(self._resp([str(i_cdb), "5"])))

    def test_elegir_a_medida_cancela_con_cero(self):
        self.assertIsNone(demo.elegir_a_medida(self._resp(["0"])))

    def test_main_ataque_a_medida_lanza_el_ataque(self):
        objetivos = sorted(red.NODOS)
        i_wb = objetivos.index("web-banking") + 1
        llamadas, ejecutar = self._fake()
        # a -> objetivo web-banking -> tipo 1 -> origen 1 (internet) -> no deshacer -> salir
        resp = self._resp(["a", str(i_wb), "1", "1", "N", "0"])
        demo.main(leer=resp, ejecutar=ejecutar, dormir=lambda _: None)
        ataques = [a[-1] for a in llamadas if "sshpass" in a[-1]]
        self.assertTrue(ataques, "el ataque a medida debía lanzarse")
        self.assertIn("cliente@10.10.0.10", ataques[0])

    def test_menu_ofrece_el_ataque_a_medida(self):
        self.assertIn("a. Ataque a medida", demo.menu(demo.casos_vivos()) + demo.LINEA_A_MEDIDA)


class TestTandasSinSabotaje(unittest.TestCase):
    """E1 corta a propósito el SSH del MDR hacia web-banking (para probar la escalada). En una tanda
    nadie lo deshacía y TODOS los ataques siguientes a web-banking fallaban en el equipo (23/11)."""

    def _cmds(self, tanda, **kw):
        llamadas = []
        def ejecutar(args, **k):
            llamadas.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")
        tanda(ejecutar=ejecutar, dormir=lambda *_: None, gap=0, escribir=lambda *a: None, **kw)
        return [a[-1] for a in llamadas]

    def test_las_tandas_no_lanzan_casos_que_preparan_un_fallo(self):
        self.assertNotIn("E1", [c["id"] for c in demo.casos_de_tanda()])
        self.assertTrue(all(not c.get("preparar") for c in demo.casos_de_tanda()))
        for cmds in (self._cmds(demo.tanda_automatica, repeticiones=1),
                     self._cmds(demo.tanda_continua, vueltas=2, restaurar_cada=0, semilla=1)):
            self.assertFalse(any("10.100.0.10 -p tcp --dport 22 -j DROP" in c for c in cmds))

    def test_e1_sigue_en_el_menu(self):
        self.assertIn("E1", [c["id"] for c in demo.casos_vivos()])


class TestTandaAutomatica(unittest.TestCase):
    def _fake(self):
        llamadas = []
        def ejecutar(args, **kw):
            llamadas.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")
        return llamadas, ejecutar

    def test_tanda_lanza_la_bateria_rotada_sin_deshacer(self):
        llamadas, ejecutar = self._fake()
        dormidas = []
        demo.tanda_automatica(ejecutar=ejecutar, dormir=dormidas.append, repeticiones=1, gap=6,
                              escribir=lambda *a: None)
        rotables = demo.casos_de_tanda()
        cmds = [a[-1] for a in llamadas]
        rotados = [c for c in cmds if "ip addr add" in c]      # cada ataque rotado lleva el alias
        self.assertEqual(len(rotados), len(rotables))          # un ataque rotado por caso rotable
        self.assertTrue(any("adduser -D backdoor" in c for c in cmds))   # + los ataques de host (no rotan):
        self.assertTrue(any("ossec-fim" in c for c in cmds))             #   cuenta, FIM...
        self.assertTrue(any("ossec-flood" in c for c in cmds))           #   ...y DoS
        # un gap por ataque: los rotables de red + los ataques de host (cuenta/FIM/DoS)
        self.assertEqual(dormidas, [6] * (len(rotables) + len(demo.ATAQUES_HOST)))
        self.assertFalse(any("-D INPUT" in c for c in cmds))   # no deshace (lo hace restaurar)

    def test_repeticiones_repiten_la_bateria(self):
        llamadas, ejecutar = self._fake()
        demo.tanda_automatica(ejecutar=ejecutar, dormir=lambda *_: None, repeticiones=2, gap=0,
                              escribir=lambda *a: None)
        rotables = demo.casos_de_tanda()
        rotados = [a[-1] for a in llamadas if "ip addr add" in a[-1]]
        self.assertEqual(len(rotados), 2 * len(rotables))

    def test_main_auto_corre_la_tanda_no_el_menu(self):
        llamadas, ejecutar = self._fake()
        rc = demo.main(["auto"], leer=lambda *_: "0", ejecutar=ejecutar, dormir=lambda *_: None)
        self.assertEqual(rc, 0)
        self.assertTrue(any("ip addr add" in a[-1] for a in llamadas))


class TestTandaContinua(unittest.TestCase):
    """Soak: lanza ataques VARIADOS sin fin (hasta Ctrl+C o `vueltas`), barajando el orden y rotando
    la IP de origen, para ejercitar el camino detección→triaje→respuesta del MDR de forma continua."""

    def _fake(self):
        llamadas = []
        def ejecutar(args, **kw):
            llamadas.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")
        return llamadas, ejecutar

    def _ids_lanzados(self, lineas):
        """Los ids de ataque en el orden en que la tanda los narró ('  [N] vuelta V · ID — ...')."""
        import re
        return [m.group(1) for l in lineas for m in [re.search(r"[·(]\s*(\S+) —", l)] if m]

    def _pool_por_vuelta(self):
        rotables = demo.casos_de_tanda()
        return len(rotables) + len(demo.ATAQUES_HOST) + 1   # +1: el movimiento lateral (ítem compuesto)

    def test_para_tras_las_vueltas_pedidas_y_cubre_todas_las_familias(self):
        llamadas, ejecutar = self._fake()
        lineas = []
        res = demo.tanda_continua(ejecutar=ejecutar, dormir=lambda *_: None, vueltas=1,
                                  restaurar_cada=0, semilla=7, escribir=lineas.append)
        self.assertEqual(res["vueltas"], 1)
        ids = self._ids_lanzados(lineas)
        self.assertEqual(len(ids), self._pool_por_vuelta())
        # una vuelta cubre TODAS las familias: los seis ataques de host y los casos de red rotables.
        for h in demo.ATAQUES_HOST:
            self.assertIn(h["id"], ids, h["id"])
        for c in demo.casos_de_tanda():       # los rotables, sin los que preparan un fallo (E1)
            self.assertIn(c["id"], ids, c["id"])

    def test_rota_la_ip_sin_repetir_entre_vueltas(self):
        import re
        llamadas, ejecutar = self._fake()
        lineas = []
        demo.tanda_continua(ejecutar=ejecutar, dormir=lambda *_: None, vueltas=3,
                            restaurar_cada=0, semilla=1, escribir=lineas.append)
        ips = [m.group(1) for l in lineas for m in [re.search(r"desde (\d+\.\d+\.\d+\.\d+)", l)] if m]
        self.assertTrue(ips)                                   # hubo ataques de red rotados
        self.assertEqual(len(ips), len(set(ips)))              # ninguna IP de origen se reutilizó

    def test_el_orden_es_reproducible_con_semilla_y_cambia_al_cambiarla(self):
        def corrida(semilla):
            _, ejecutar = self._fake()
            lineas = []
            demo.tanda_continua(ejecutar=ejecutar, dormir=lambda *_: None, vueltas=2,
                                restaurar_cada=0, semilla=semilla, escribir=lineas.append)
            return self._ids_lanzados(lineas)
        self.assertEqual(corrida(42), corrida(42))             # misma semilla -> mismo orden (RNF-03)
        self.assertNotEqual(corrida(1), corrida(2))            # semillas distintas -> orden distinto

    def test_restaura_el_banco_cada_n_ataques(self):
        llamadas, ejecutar = self._fake()
        demo.tanda_continua(ejecutar=ejecutar, dormir=lambda *_: None, vueltas=2,
                            restaurar_cada=3, semilla=5, escribir=lambda *_: None)
        restauraciones = [a for a in llamadas if a[0] == "sh" and a[-1] == "restaurar"]
        self.assertTrue(restauraciones, "debió restaurar el banco al llegar al tope")
        self.assertTrue(restauraciones[0][1].endswith("banco.sh"))

    def test_no_restaura_si_el_tope_es_cero(self):
        llamadas, ejecutar = self._fake()
        demo.tanda_continua(ejecutar=ejecutar, dormir=lambda *_: None, vueltas=3,
                            restaurar_cada=0, semilla=5, escribir=lambda *_: None)
        self.assertFalse([a for a in llamadas if a[-1] == "restaurar"])

    def test_para_limpio_con_ctrlc_y_resume(self):
        llamadas, ejecutar = self._fake()
        lineas = []
        n = {"i": 0}
        def dormir(_):
            n["i"] += 1
            if n["i"] >= 2:
                raise KeyboardInterrupt
        # sin fin (vueltas=None): solo Ctrl+C lo para; debe salir limpio y dejar un resumen.
        res = demo.tanda_continua(ejecutar=ejecutar, dormir=dormir, vueltas=None,
                                  restaurar_cada=0, semilla=5, escribir=lineas.append)
        self.assertEqual(res["lanzados"], 2)                   # paró en el 2º gap
        self.assertTrue(any("parada" in l for l in lineas))

    def test_restaurar_banco_reusa_el_script_del_banco(self):
        llamadas, ejecutar = self._fake()
        demo.restaurar_banco(ejecutar=ejecutar)
        self.assertEqual(len(llamadas), 1)
        self.assertEqual(llamadas[0][0], "sh")
        self.assertTrue(llamadas[0][1].endswith("banco.sh"))
        self.assertEqual(llamadas[0][2], "restaurar")

    def test_main_continuo_corre_la_tanda(self):
        llamadas, ejecutar = self._fake()
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            rc = demo.main(["continuo", "--vueltas", "1", "--restaurar-cada", "0"],
                           ejecutar=ejecutar, dormir=lambda *_: None)
        self.assertEqual(rc, 0)
        self.assertTrue(any("ip addr add" in a[-1] for a in llamadas))
        self.assertIn("parada", salida.getvalue())

    def test_soak_es_alias_de_continuo(self):
        llamadas, ejecutar = self._fake()
        with contextlib.redirect_stdout(io.StringIO()):
            rc = demo.main(["soak", "--vueltas", "1", "--restaurar-cada", "0"],
                           ejecutar=ejecutar, dormir=lambda *_: None)
        self.assertEqual(rc, 0)
        self.assertTrue(any("ip addr add" in a[-1] for a in llamadas))


class TestDetalleDeComandos(unittest.TestCase):
    """Que el script de ataque NO sea una caja negra: un ejecutor que narra el nodo y el comando de
    shell exacto de cada ataque antes de lanzarlo (prep, ataque, deshacer, restauración)."""

    def _fake(self):
        llamadas = []
        def ejecutar(args, **kw):
            llamadas.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")
        return llamadas, ejecutar

    def _main_out(self, respuestas, ejecutar):
        r = iter(respuestas)
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            demo.main(leer=lambda _="": next(r), ejecutar=ejecutar, dormir=lambda *_: None)
        return salida.getvalue()

    def test_describir_comando_muestra_nodo_y_shell(self):
        linea = demo._describir_comando(
            ["docker", "exec", "clab-banco-web-banking", "sh", "-c", "adduser -D backdoor; echo x"])
        self.assertIn("web-banking", linea)
        self.assertIn("adduser -D backdoor; echo x", linea)             # el comando entero, no un resumen

    def test_describir_comando_ignora_el_detached(self):
        linea = demo._describir_comando(
            ["docker", "exec", "-d", "clab-banco-core-db", "sh", "-c", "python3 servicio.py --nombre core-db"])
        self.assertIn("core-db", linea)
        self.assertIn("servicio.py", linea)

    def test_describir_comando_nombra_la_restauracion(self):
        self.assertIn("restaurar", demo._describir_comando(["sh", "/x/lab/banco/banco.sh", "restaurar"]))

    def test_ejecutor_detallado_narra_antes_y_pasa_el_comando_igual(self):
        llamadas, ejecutar = self._fake()
        lineas = []
        ej = demo.ejecutor_detallado(ejecutar, escribir=lineas.append)
        args = ["docker", "exec", "clab-banco-atm", "sh", "-c", "nc -s 1.2.3.4 10.10.0.10 23"]
        ej(args)
        self.assertEqual(llamadas, [args])                              # no cambia QUÉ se ejecuta
        self.assertTrue(any("atm" in l and "nc -s 1.2.3.4" in l for l in lineas), lineas)

    def test_continuo_muestra_los_comandos_por_defecto(self):
        # La consola de ataque NO es caja negra tampoco en la tanda continua: sale por defecto.
        _, ejecutar = self._fake()
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            demo.main(["continuo", "--vueltas", "1", "--restaurar-cada", "0"],
                      ejecutar=ejecutar, dormir=lambda *_: None)
        out = salida.getvalue()
        self.assertIn("↳", out)
        self.assertIn("ip addr add", out)                              # el interno de un ataque rotado, visible

    def test_continuo_sin_detalle_silencia(self):
        _, ejecutar = self._fake()
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            demo.main(["continuo", "--vueltas", "1", "--restaurar-cada", "0", "--sin-detalle"],
                      ejecutar=ejecutar, dormir=lambda *_: None)
        self.assertNotIn("↳", salida.getvalue())

    def test_auto_muestra_los_comandos_por_defecto(self):
        _, ejecutar = self._fake()
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            demo.main(["auto", "1", "0"], ejecutar=ejecutar, dormir=lambda *_: None)
        self.assertIn("↳", salida.getvalue())

    def test_auto_sin_detalle_silencia(self):
        _, ejecutar = self._fake()
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            demo.main(["auto", "1", "0", "-q"], ejecutar=ejecutar, dormir=lambda *_: None)
        self.assertNotIn("↳", salida.getvalue())

    def test_el_menu_detalla_por_defecto(self):
        # Por defecto el menú interactivo YA muestra los comandos (no es caja negra): lanza D1 (2),
        # no deshace (N), sale (0), y el comando real de la fuerza bruta queda a la vista.
        _, ejecutar = self._fake()
        out = self._main_out(["2", "N", "0"], ejecutar)
        self.assertIn("↳", out)
        self.assertIn("sshpass", out)

    def test_la_tecla_v_apaga_el_detalle(self):
        _, ejecutar = self._fake()
        out = self._main_out(["v", "2", "N", "0"], ejecutar)           # v apaga; luego lanza D1
        self.assertIn("Detalle de comandos: OFF", out)
        self.assertNotIn("↳", out)



class TestCampanas(unittest.TestCase):
    def _fake(self):
        llamadas = []
        def ejecutar(args, **kw):
            llamadas.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")
        return llamadas, ejecutar

    def test_campana_lateral_comete_el_origen_y_luego_ataca_desde_el(self):
        pasos = demo.campana_lateral("taquilla", "web-banking")
        self.assertEqual(len(pasos), 2)
        self.assertEqual(pasos[1]["origen"], red.NODOS["taquilla"]["ip"])     # ataca DESDE taquilla
        self.assertNotEqual(pasos[1]["origen"], demo.IP_EXTERNA)
        self.assertEqual(pasos[1]["destino_ip"], red.NODOS["web-banking"]["ip"])

    def test_cada_paso_de_las_campanas_lleva_su_familia(self):
        # la cabecera de la consola la imprime: en vivo (15/12) recon y fuerza bruta de la cadena salían
        # «▶ [1]  · 198.51.100.10 → api-movil», sin familia ni «espera del MDR».
        self.assertEqual([p.get("familia") for p in demo.campana_cadena("web-banking")],
                         ["reconocimiento", "acceso_credenciales", "acceso_consumado"])
        self.assertTrue(all(p.get("familia") for p in demo.campana_lateral()))

    def test_campana_cadena_son_tres_pasos_desde_la_misma_ip_sin_exfil(self):
        pasos = demo.campana_cadena("web-banking")
        self.assertEqual(len(pasos), 3)
        self.assertEqual({p["origen"] for p in pasos}, {demo.IP_EXTERNA})      # misma IP externa en los tres
        titulos = " ".join(p["titulo"].lower() for p in pasos)
        for fase in ("reconocimiento", "fuerza bruta", "acceso"):
            self.assertIn(fase, titulos, fase)
        self.assertNotIn("exfil", titulos)

    def test_lanzar_campana_narra_cada_paso_y_cuenta(self):
        llamadas, ejecutar = self._fake()
        salida = io.StringIO()
        r = demo.lanzar_campana(demo.campana_cadena("web-banking"), ejecutar=ejecutar,
                                dormir=lambda *_: None, escribir=salida.write, gap=0)
        self.assertEqual(r["pasos"], 3)
        self.assertIn("▶", salida.getvalue())                                 # usa la cabecera de la consola

    def test_bloqueo_de_cuenta_se_mapea_a_abuso_de_cuenta(self):
        from mdr.entrada import adaptador_wazuh as ad
        llamadas, ejecutar = self._fake()
        demo.ataque_bloqueo_cuenta(ejecutar=ejecutar)
        cmd = llamadas[0][-1]
        self.assertIn("ossec-lockout", cmd)
        self.assertEqual(ad.familia_de({"groups": ["account_changed"]}), "abuso_de_cuenta")



class TestIntegracion(unittest.TestCase):
    def _resp(self, respuestas):
        r = iter(respuestas)
        return lambda _="": next(r)

    def _fake(self):
        llamadas = []
        def ejecutar(args, **kw):
            llamadas.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")
        return llamadas, ejecutar

    def test_el_menu_a_medida_ofrece_el_ataque_de_servicio_solo_en_su_puerto(self):
        titulos_swift = [t["titulo"] for t in casos.tipos_para([48002])]
        self.assertTrue(any("SWIFT" in t for t in titulos_swift))
        titulos_coredb = [t["titulo"] for t in casos.tipos_para([1521])]
        self.assertFalse(any("SWIFT" in t for t in titulos_coredb))      # Review Focus 1
        self.assertTrue(any("SQL" in t for t in titulos_coredb))

    def test_la_tanda_continua_incluye_el_lateral_en_el_pool(self):
        llamadas, ejecutar = self._fake()
        salida = io.StringIO()
        demo.tanda_continua(ejecutar=ejecutar, dormir=lambda *_: None, restaurar_cada=0,
                            vueltas=1, escribir=salida.write)
        self.assertIn("movimiento lateral", salida.getvalue())           # el lateral aparece en el soak

    def test_auto_y_continuo_usan_la_consola(self):
        _, ejecutar = self._fake()
        salida = io.StringIO()
        demo.tanda_automatica(ejecutar=ejecutar, dormir=lambda *_: None, escribir=salida.write)
        self.assertIn("▶", salida.getvalue())

    def test_elegir_un_ataque_de_servicio_construye_su_caso_sin_estrellarse(self):
        # Crítico: elegir SQLi contra core-db (objetivo 4, tipo 4 = sqli, origen 1 = internet) debe
        # construir el caso de servicio, no lanzar StopIteration.
        objetivos = sorted(red.NODOS)
        i_cdb = objetivos.index("core-db") + 1
        caso = demo.elegir_a_medida(self._resp([str(i_cdb), "4", "1"]))
        self.assertIsNotNone(caso)
        self.assertEqual(caso["id"], "SQLI")
        self.assertEqual(caso["ataque"][0], "core-db")          # el log se inyecta en el destino

    def test_las_tandas_no_pintan_None_como_familia(self):
        _, ejecutar = self._fake()
        salida = io.StringIO()
        demo.tanda_automatica(ejecutar=ejecutar, dormir=lambda *_: None, escribir=salida.write)
        self.assertNotIn("None ·", salida.getvalue())
        self.assertIn("espera del MDR: bloquea la IP del atacante", salida.getvalue())   # un rojo con familia

    def test_la_tanda_imprime_el_resumen_de_tres_cortes(self):
        _, ejecutar = self._fake()
        salida = io.StringIO()
        demo.tanda_continua(ejecutar=ejecutar, dormir=lambda *_: None, restaurar_cada=0,
                            vueltas=1, escribir=salida.write)
        t = salida.getvalue().lower()
        self.assertIn("por familia", t)
        self.assertIn("por servicio", t)
        self.assertIn("por origen", t)


if __name__ == "__main__":
    unittest.main()
