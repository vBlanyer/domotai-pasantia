"""Pruebas de transportes multi-dispositivo, paquetes no-POSIX, simulador y maniobras manuales auditadas."""
import io
import os
import tempfile
import unittest
from unittest import mock

from prototipo.accion import backends, catalogo as catalogom, contenciones, transportes
from prototipo.servicio import conectividad_web as cw, inventario_store as inv, traza

RUTA_CATALOGO = os.path.join(os.path.dirname(os.path.dirname(__file__)), "catalogo.yml")
PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForTransportTestsOnly1234567890 mdr"


class _RespMock:
    def __init__(self, body):
        self._body = body.encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _SrvManiobra:
    def __init__(self, td, cat, ejecutor_fn):
        self._perfil_base = {
            "ip_gestion": "10.100.0.10",
            "redes_internas": ["10.0.0.0/8"],
            "activos": {"web-1": {"ip": "10.10.0.10", "criticidad": "alta"},
                        "mdr": {"ip": "10.100.0.10", "criticidad": "alta"}},
            "red": {"zonas": {"DMZ": ["web-1"], "Gestion": ["mdr"]}, "nodos": {}},
            "continuidad": {"no_cortar_gestion": True, "reversibilidad_obligatoria": True,
                            "impacto_localizado": "automatica_si_confianza",
                            "impacto_alcanza_servicio": "humano_siempre"},
        }
        self.perfil = self._perfil_base
        self.catalogo = cat
        self.operadores = {"tok-ana": "ana"}
        self.ruta_traza = os.path.join(td, "trazas.jsonl")
        cw.instalar(self, os.path.join(td, "conectividad.yml"), os.path.join(td, "cx-aud.jsonl"))
        self.conectividad_modo = lambda: "directo"
        self.conectividad_correr = lambda _m: (lambda _args, _in=None: (0, PUB))
        self.conectividad_ejecutor = lambda _m, **_kw: ejecutor_fn


class TestTransportesYManiobras(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cat = catalogom.cargar_catalogo(RUTA_CATALOGO)

    def test_routeros_rechaza_inyeccion_y_acepta_comandos_cerrados(self):
        self.assertTrue(transportes.validar_comando_routeros("/ip firewall address-list add list=mdr_bloqueados address=1.2.3.4"))
        self.assertFalse(transportes.validar_comando_routeros("/ip firewall address-list add list=x; /system reboot"))
        self.assertFalse(transportes.validar_comando_routeros("/user add name=evil group=full"))

    def test_api_https_fail_closed_sin_env_y_funciona_con_env(self):
        ej = transportes.ejecutor_api_https("opnsense_api", {"url": "https://10.0.0.1", "secreto_env": "MDR_TEST_OPN_MISSING"})
        rc, out = ej("10.0.0.1", "api add_ip 203.0.113.5")
        self.assertEqual(rc, 126)
        self.assertIn("MDR_TEST_OPN_MISSING", out)

        llamadas = []

        def fake_open(req, timeout=15, context=None):
            llamadas.append((req.full_url, req.get_method(), req.get_header("Authorization")))
            return _RespMock('{"result":"ok","rows":["203.0.113.5"]}')

        with mock.patch.dict(os.environ, {"MDR_TEST_OPN": "key1:sec1"}):
            ej2 = transportes.ejecutor_api_https("opnsense_api", {"url": "https://10.0.0.1", "secreto_env": "MDR_TEST_OPN"}, _abrir=fake_open)
            rc1, _ = ej2("10.0.0.1", "api add_ip 203.0.113.5")
            rc2, _ = ej2("10.0.0.1", "api check_ip 203.0.113.5")
        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertEqual(llamadas[0][1], "POST")

    def test_inventario_rechaza_secretos_en_claro_en_conexion_api(self):
        with self.assertRaises(ValueError):
            inv.validar_reglas(self.cat, {
                "papel": "cortafuegos", "backend": "pfsense_api", "transporte": "api_https",
                "conexion_api": {"url": "https://10.0.0.1", "token": "SECRETO_EN_CLARO"},
            })
        ok = inv.validar_reglas(self.cat, {
            "papel": "cortafuegos", "backend": "pfsense_api", "transporte": "api_https",
            "conexion_api": {"url": "https://10.0.0.1", "secreto_env": "MDR_API_PFSENSE", "verificar_tls": True},
        })
        self.assertEqual(ok["conexion_api"]["secreto_env"], "MDR_API_PFSENSE")

    def test_paquetes_no_posix_windows_mikrotik_fortigate_opnsense(self):
        eq = {"nombre": "edge-gw", "ip": "10.0.0.1", "puertos_protegidos": ["22/tcp"], "servicios": ["nginx"]}
        n_win, c_win = backends.paquete_no_posix("windows_firewall", eq, "triaje", PUB, "hoy")
        self.assertTrue(n_win.endswith(".ps1"))
        self.assertIn("New-NetFirewallRule", c_win)

        n_mk, c_mk = backends.paquete_no_posix("mikrotik_routeros", eq, "triaje", PUB, "hoy", ip_gestion="10.100.0.10")
        self.assertTrue(n_mk.endswith(".rsc"))
        self.assertIn("dst-address=!10.100.0.10", c_mk)

        n_fg, c_fg = backends.paquete_no_posix("fortigate_api", eq, "triaje", PUB, "hoy")
        self.assertTrue(n_fg.endswith(".conf"))
        self.assertIn("accprofile", c_fg)

    def test_maniobras_bloquear_liberar_puerto_y_servicio_y_simulador(self):
        estado_fw = {"p80": False, "nginx_parado": False}

        def fake_exec(_ip, cmd):
            if "-A INPUT -s 203.0.113.8 -p tcp --dport 80 -j DROP" in cmd:
                estado_fw["p80"] = True
                return 0, ""
            if "-D INPUT -s 203.0.113.8 -p tcp --dport 80 -j DROP" in cmd:
                estado_fw["p80"] = False
                return 0, ""
            if "-L INPUT" in cmd:
                return (0, "DROP 203.0.113.8 dpt:80") if estado_fw["p80"] else (1, "")
            if "service nginx stop" in cmd:
                estado_fw["nginx_parado"] = True
                return 0, ""
            if "service nginx start" in cmd:
                estado_fw["nginx_parado"] = False
                return 0, ""
            return 0, ""

        with tempfile.TemporaryDirectory() as td:
            srv = _SrvManiobra(td, self.cat, fake_exec)
            # Guardamos política del equipo web-1
            cod, _ = cw.post(srv, "/api/conectividad/inventario", {
                "nombre": "web-1", "papel": "servidor", "backend": "linux_iptables",
                "acciones": ["OBS_CONEXIONES", "BLOQUEAR_IP", "BLOQUEAR_IP_PUERTO", "BLOQUEAR_PUERTO", "CERRAR_SERVICIO"],
                "servicios": ["nginx"], "servicios_protegidos": ["postgresql"],
                "puertos_bloqueables": ["80/tcp"], "puertos_protegidos": ["22/tcp", "443/tcp"],
                "origenes_protegidos": ["10.0.0.5"],
                "reglas_triaje": [
                    {"nombre": "Solo 80", "cuando": {"puertos": [80], "protocolo": "tcp"},
                     "hacer": {"accion": "BLOQUEAR_IP_PUERTO", "postura": "si_hay_certeza", "ttl_min": 20}},
                    {"nombre": "Otros solo observar", "cuando": {"puertos": "*"},
                     "hacer": {"accion": "SOLO_OBSERVAR", "postura": "con_analista"}},
                ],
            }, operador="ana")
            self.assertEqual(cod, 200)

            # Simulador de política
            cod_s, sim = cw.post(srv, "/api/conectividad/simular-politica", {"equipo": "web-1"}, operador="ana")
            self.assertEqual(cod_s, 200, sim)
            self.assertEqual(sim["resultados"][0]["accion_final"], "BLOQUEAR_IP_PUERTO")
            self.assertIn("--dport 80", sim["resultados"][0]["comando_preview"])
            self.assertIsNone(sim["resultados"][1]["accion_final"])  # puerto 443 solo observar

            # Maniobra rechazada sin confirmar ni motivo
            c400, _ = cw.post(srv, "/api/conectividad/maniobra", {"equipo": "web-1", "operacion": "bloquear_ip_puerto"}, operador="ana")
            self.assertEqual(c400, 400)
            # Maniobra rechazada sobre puerto protegido 443
            c409, _ = cw.post(srv, "/api/conectividad/maniobra", {
                "equipo": "web-1", "operacion": "bloquear_puerto", "puerto": 443, "proto": "tcp",
                "confirmar": True, "motivo": "intento sobre puerto protegido",
            }, operador="ana")
            self.assertEqual(c409, 409)
            # Maniobra válida: bloquear IP+puerto 80 con TTL 20 min
            c200, r200 = cw.post(srv, "/api/conectividad/maniobra", {
                "equipo": "web-1", "operacion": "bloquear_ip_puerto", "ip": "203.0.113.8",
                "puerto": 80, "proto": "tcp", "ttl_min": 20, "confirmar": True, "motivo": "mitigación puntual web",
            }, operador="ana")
            self.assertEqual(c200, 200, r200)
            self.assertTrue(estado_fw["p80"])
            self.assertEqual(r200["ttl_min"], 20)
            # Aparece en Contenciones activas y la traza SHA-256 verifica
            regs = traza.leer_registros(srv.ruta_traza)
            self.assertTrue(traza.verificar(regs)["valida"])
            self.assertEqual(len(contenciones.activas(regs, self.cat)), 1)
            # Liberar IP+puerto 80 bajo demanda
            c_lib, r_lib = cw.post(srv, "/api/conectividad/maniobra", {
                "equipo": "web-1", "operacion": "liberar_ip_puerto", "ip": "203.0.113.8",
                "puerto": 80, "proto": "tcp", "confirmar": True, "motivo": "incidente cerrado",
            }, operador="ana")
            self.assertEqual(c_lib, 200, r_lib)
            self.assertFalse(estado_fw["p80"])
            # Parar y arrancar servicio autorizado (nginx)
            c_stop, _ = cw.post(srv, "/api/conectividad/maniobra", {
                "equipo": "web-1", "operacion": "parar_servicio", "servicio": "nginx",
                "confirmar": True, "motivo": "mantenimiento de emergencia",
            }, operador="ana")
            self.assertEqual(c_stop, 200)
            self.assertTrue(estado_fw["nginx_parado"])
            c_start, _ = cw.post(srv, "/api/conectividad/maniobra", {
                "equipo": "web-1", "operacion": "arrancar_servicio", "servicio": "nginx",
                "confirmar": True, "motivo": "restaurar servicio",
            }, operador="ana")
            self.assertEqual(c_start, 200)
            self.assertFalse(estado_fw["nginx_parado"])
            # La liberación manual de 203.0.113.8:80/tcp debe haber retirado la contención de contenciones.activas()
            regs_traza = traza.leer_registros(srv.ruta_traza)
            activas = [a for a in contenciones.activas(regs_traza, self.cat) if a.get("ip") == "203.0.113.8"]
            self.assertEqual(activas, [])
            self.assertTrue(traza.verificar(regs_traza)["valida"])

    def test_orden_propaga_transporte_y_prueba_api_https_sin_ssh(self):
        from prototipo.accion import conector
        from prototipo.motor import orden as ordenm
        # 1. orden.construir propaga transporte + conexion_api y resolver_ejecutor despacha
        perfil_api = inv.fusionar({
            "version": "v1", "ip_gestion": "10.100.0.10", "redes_internas": ["10.0.0.0/8"],
            "activos": {"fw-opn": {"ip": "10.0.0.254", "criticidad": "alta"}},
            "red": {"zonas": {"Borde": ["fw-opn"]}},
        }, {"equipos": {"fw-opn": {
            "papel": "cortafuegos", "backend": "opnsense_api", "transporte": "api_https",
            "conexion_api": {"url": "https://10.0.0.254", "secreto_env": "OPN_TEST_KEY", "verificar_tls": False},
            "acciones": ["OBS_CONEXIONES", "BLOQUEAR_IP"], "nuevo": False, "ip": "10.0.0.254",
        }}})
        ord_api = ordenm.construir(
            {"id_decision": "d1", "activo": "fw-opn", "accion_final": "BLOQUEAR_IP", "impacto": "localizado"},
            {"origen_ip": "203.0.113.44"}, perfil_api,
        )
        self.assertEqual(ord_api["backend"], "opnsense_api")
        self.assertEqual(ord_api["transporte"], "api_https")
        self.assertEqual(ord_api["conexion_api"]["secreto_env"], "OPN_TEST_KEY")
        # Con ejecutor de producción se despacha a api_https; con espía inyectado se conserva el espía
        despachado = conector.resolver_ejecutor(ord_api, conector.ejecutor_ssh_clave)
        self.assertIsNot(despachado, conector.ejecutor_ssh_clave)
        espia = lambda _ip, _cmd: (0, "")
        self.assertIs(conector.resolver_ejecutor(ord_api, espia), espia)

        # 2. _probar y _post_alta funcionan para api_https sin exigir clave SSH en known_hosts
        with tempfile.TemporaryDirectory() as td:
            srv = _SrvManiobra(td, self.cat, lambda _ip, _cmd: (0, ""))
            srv.conectividad_api_abrir = lambda req, timeout=15, context=None: io.BytesIO(b'{"rows": []}')
            c_inv, _ = cw.post(srv, "/api/conectividad/inventario", {
                "nombre": "fw-opn", "ip": "10.10.0.254", "zona": "DMZ", "papel": "cortafuegos",
                "backend": "opnsense_api", "transporte": "api_https",
                "conexion_api": {"url": "https://10.10.0.254", "secreto_env": "OPN_TEST_KEY", "verificar_tls": False},
                "acciones": ["OBS_CONEXIONES", "BLOQUEAR_IP"],
            }, operador="ana")
            self.assertEqual(c_inv, 200)
            with mock.patch.dict(os.environ, {"OPN_TEST_KEY": "k:s"}, clear=False):
                c_alta, r_alta = cw.post(srv, "/api/conectividad/alta", {"equipo": "fw-opn"}, operador="ana")
            self.assertEqual(c_alta, 200, r_alta)
            self.assertEqual(r_alta["alta"], "activo")
            self.assertTrue(r_alta["prueba"]["ok"])


if __name__ == "__main__":
    unittest.main()
