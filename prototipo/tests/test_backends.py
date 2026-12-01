"""Pruebas de los adaptadores multi-backend y envoltorios mdr-accion (RF-15, RF-18, RF-19)."""
import os
import stat
import subprocess
import tempfile
import unittest

from prototipo.accion import backends, catalogo as catalogom, conectividad as cx, conector, contenciones, revertir, verificacion
from prototipo.motor import orden as ordenm

RUTA_CATALOGO = os.path.join(os.path.dirname(os.path.dirname(__file__)), "catalogo.yml")
PUB_PRUEBA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForBackendTestsOnly1234567890 mdr-conector"


class TestBackends(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cat = catalogom.cargar_catalogo(RUTA_CATALOGO)

    def test_todos_los_backends_generan_envoltorio_y_script_sh_valido(self):
        for b in backends.BACKENDS:
            with self.subTest(backend=b):
                acciones = list(catalogom.PAPELES["servidor"]["acciones"])
                if b in ("linux_iptables", "linux_nftables", "openwrt_nft"):
                    acciones = list(set(acciones) | set(catalogom.PAPELES["cortafuegos"]["acciones"]))
                reglas = catalogom.reglas_de_equipo(self.cat, acciones, servicios=["nginx"], cuentas=["appuser"], backend=b)
                env = catalogom.envoltorio_de_equipo(
                    self.cat, acciones, servicios=["nginx"], cuentas=["appuser"], usuario="triaje", backend=b
                )
                init_sh = backends.init_script(b, ip_gestion="10.0.30.3")
                _, script = cx.paquete(
                    "script",
                    {"nombre": "srv-test", "ip": "10.0.10.20", "papel": "servidor", "backend": b, "servicios": ["nginx"]},
                    "triaje",
                    PUB_PRUEBA,
                    reglas,
                    "01/12/2026 12:00 UTC",
                    envoltorio=env,
                    init_sh=init_sh,
                )
                with tempfile.TemporaryDirectory() as td:
                    for fname, contenido in (("mdr-accion", env), ("alta.sh", script)):
                        p = os.path.join(td, fname)
                        with open(p, "w", encoding="utf-8") as f:
                            f.write(contenido)
                        cp = subprocess.run(["sh", "-n", p], capture_output=True, text=True)
                        self.assertEqual(cp.returncode, 0, f"{b}/{fname}: {cp.stderr}")

    def test_init_nftables_protege_plano_de_gestion_rf19(self):
        init_sh = backends.init_script("linux_nftables", ip_gestion="10.0.30.3")
        self.assertIn("nft add table inet mdr", init_sh)
        self.assertIn("ip daddr != 10.0.30.3 drop", init_sh)

    def _correr_envoltorio(self, env_texto, args, binarios_stub=()):
        with tempfile.TemporaryDirectory() as td:
            bindir = os.path.join(td, "bin")
            os.makedirs(bindir)
            # Enlazamos grep/printf/[ de sistema o confiamos en PATH; sobreescribimos PATH del envoltorio
            for b in binarios_stub:
                bp = os.path.join(bindir, b)
                with open(bp, "w", encoding="utf-8") as f:
                    f.write('#!/bin/sh\necho "EXEC:$0:$*"\n')
                os.chmod(bp, 0o755)
            ruta = os.path.join(td, "mdr-accion")
            # Insertamos bindir al principio del PATH interno del envoltorio para interceptar exec sin root
            env_test = env_texto.replace(f"PATH={catalogom.PATH_SEGURO}", f"PATH={bindir}:{catalogom.PATH_SEGURO}")
            with open(ruta, "w", encoding="utf-8") as f:
                f.write(env_test)
            os.chmod(ruta, stat.S_IRWXU)
            return subprocess.run([ruta, *args], capture_output=True, text=True)

    def test_envoltorio_nftables_acepta_valido_y_rechaza_inyeccion(self):
        acciones = ["OBS_CONEXIONES", "BLOQUEAR_IP", "BLOQUEAR_PUERTO", "CERRAR_SERVICIO"]
        env = catalogom.envoltorio_de_equipo(
            self.cat, acciones, servicios=["nginx"], usuario="triaje", backend="linux_nftables"
        )
        ok = self._correr_envoltorio(env, ["nft", "add", "element", "inet", "mdr", "bloqueados_in", "{", "203.0.113.5", "}"], ("nft",))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("bloqueados_in { 203.0.113.5 }", ok.stdout)

        svc_ok = self._correr_envoltorio(env, ["systemctl", "stop", "nginx"], ("systemctl",))
        self.assertEqual(svc_ok.returncode, 0, svc_ok.stderr)

        # Rechaza servicio fuera de allowlist, flush destructivo e inyección en IP
        for malo in (
            ["systemctl", "stop", "sshd"],
            ["nft", "flush", "ruleset"],
            ["nft", "add", "element", "inet", "mdr", "bloqueados_in", "{", "203.0.113.5; id", "}"],
            ["nft", "add", "element", "inet", "mdr", "bloqueados_in", "{", "999.1.1.1", "}"],
        ):
            r = self._correr_envoltorio(env, malo, ("nft", "systemctl"))
            self.assertEqual(r.returncode, 126, f"debió rechazar {malo}: stdout={r.stdout}")

    def test_envoltorio_ufw_valida_puerto_tcp_y_rechaza_abusos(self):
        acciones = ["OBS_CONEXIONES", "BLOQUEAR_IP", "BLOQUEAR_PUERTO", "CERRAR_SERVICIO"]
        env = catalogom.envoltorio_de_equipo(
            self.cat, acciones, servicios=["apache2"], usuario="triaje", backend="linux_ufw"
        )
        ok = self._correr_envoltorio(env, ["ufw", "insert", "1", "deny", "8080/tcp"], ("ufw",))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("deny 8080/tcp", ok.stdout)

        for malo in (
            ["ufw", "insert", "1", "deny", "8080/udp"],
            ["ufw", "insert", "1", "deny", "99999/tcp"],
            ["ufw", "insert", "1", "deny", "0/tcp"],
            ["ufw", "disable"],
            ["ufw", "insert", "1", "deny", "from", "1.2.3.4", "to", "any", "--extra"],
        ):
            r = self._correr_envoltorio(env, malo, ("ufw",))
            self.assertEqual(r.returncode, 126, f"debió rechazar {malo}: stdout={r.stdout}")

    def test_envoltorio_firewalld_acepta_drop_y_puerto_tcp(self):
        acciones = ["BLOQUEAR_IP", "BLOQUEAR_PUERTO", "CERRAR_SERVICIO"]
        env = catalogom.envoltorio_de_equipo(
            self.cat, acciones, servicios=["httpd"], usuario="triaje", backend="linux_firewalld"
        )
        r1 = self._correr_envoltorio(env, ["firewall-cmd", "--zone", "drop", "--add-source", "198.51.100.7"], ("firewall-cmd",))
        self.assertEqual(r1.returncode, 0, r1.stderr)
        r2 = self._correr_envoltorio(env, ["firewall-cmd", "--remove-port", "8443/tcp"], ("firewall-cmd",))
        self.assertEqual(r2.returncode, 0, r2.stderr)
        r_bad = self._correr_envoltorio(env, ["firewall-cmd", "--reload"], ("firewall-cmd",))
        self.assertEqual(r_bad.returncode, 126)

    def test_flujo_completo_orden_conector_verificacion_y_reversion_en_nftables(self):
        perfil = {
            "activos": {"web-deb": {"ip": "10.0.10.50"}},
            "backends_equipo": {"web-deb": "linux_nftables"},
            "ip_gestion": "10.0.30.3",
        }
        decision = {"id_decision": "d1", "accion_final": "BLOQUEAR_IP", "activo": "web-deb", "impacto": "localizado"}
        alerta = {"origen_ip": "198.51.100.42"}
        o = ordenm.construir(decision, alerta, perfil)
        self.assertEqual(o["backend"], "linux_nftables")

        ejecutados = []
        bloqueados = set()

        def fake_exec(ip, cmd):
            ejecutados.append((ip, cmd))
            if cmd.startswith("nft add element inet mdr bloqueados_in"):
                bloqueados.add("198.51.100.42")
                return 0, ""
            if cmd.startswith("nft delete element inet mdr bloqueados_in"):
                bloqueados.discard("198.51.100.42")
                return 0, ""
            if cmd.startswith("nft list set inet mdr bloqueados_in"):
                return (0, "198.51.100.42") if "198.51.100.42" in bloqueados else (1, "")
            return 1, "comando inesperado"

        res = conector.ejecutar_orden(o, self.cat, fake_exec, "2026-12-01T12:00:00Z")
        self.assertTrue(res["exito"])
        self.assertEqual(res["comando_ejecutado"], "nft add element inet mdr bloqueados_in { 198.51.100.42 }")
        ver = verificacion.confirmar(o, self.cat, fake_exec)
        self.assertTrue(ver["verificado"])

        reg = {"id_decision": "d1", "activo": "web-deb", "orden": o, "ejecucion": res, "verificacion": ver}
        act = contenciones.activas([reg], self.cat)
        self.assertEqual(len(act), 1)
        self.assertEqual(act[0]["reversion_cmd"], "nft delete element inet mdr bloqueados_in { 198.51.100.42 }")

        rev = revertir.revertir(reg, self.cat, fake_exec, "2026-12-01T12:05:00Z", motivo="prueba")
        self.assertTrue(rev["exito"])
        self.assertEqual(rev["comando_ejecutado"], "nft delete element inet mdr bloqueados_in { 198.51.100.42 }")
        self.assertNotIn("198.51.100.42", bloqueados)

    def test_envoltorio_puertos_protegidos_permitidos_y_acciones_nuevas(self):
        acciones = ["BLOQUEAR_IP_PUERTO", "BLOQUEAR_PUERTO", "BLOQUEAR_PUERTO_UDP", "LIMITAR_TASA_IP"]
        env = catalogom.envoltorio_de_equipo(
            self.cat, acciones, usuario="triaje", backend="linux_iptables",
            puertos_bloqueables=["80/tcp", "53/udp"], puertos_protegidos=["22/tcp", "443/tcp"],
        )
        # Permite 80/tcp, 53/udp y rate-limit 20/min en puerto 80
        ok1 = self._correr_envoltorio(env, ["iptables", "-A", "INPUT", "-s", "203.0.113.5", "-p", "tcp", "--dport", "80", "-j", "DROP"], ("iptables",))
        self.assertEqual(ok1.returncode, 0, ok1.stderr)
        ok2 = self._correr_envoltorio(env, ["iptables", "-A", "INPUT", "-p", "udp", "--dport", "53", "-j", "DROP"], ("iptables",))
        self.assertEqual(ok2.returncode, 0, ok2.stderr)
        ok3 = self._correr_envoltorio(env, ["iptables", "-A", "INPUT", "-s", "203.0.113.5", "-p", "tcp", "--dport", "80",
                                            "-m", "hashlimit", "--hashlimit-above", "20/min", "--hashlimit-mode", "srcip",
                                            "--hashlimit-name", "mdrlim", "-j", "DROP"], ("iptables",))
        self.assertEqual(ok3.returncode, 0, ok3.stderr)
        # Rechaza puertos protegidos (22, 443), puerto fuera de allowlist (8080), proto inválido (icmp) y tasa maliciosa
        for malo in (
            ["iptables", "-A", "INPUT", "-s", "203.0.113.5", "-p", "tcp", "--dport", "22", "-j", "DROP"],
            ["iptables", "-A", "INPUT", "-p", "tcp", "--dport", "443", "-j", "DROP"],
            ["iptables", "-A", "INPUT", "-p", "tcp", "--dport", "8080", "-j", "DROP"],
            ["iptables", "-A", "INPUT", "-s", "203.0.113.5", "-p", "icmp", "--dport", "80", "-j", "DROP"],
            ["iptables", "-A", "INPUT", "-s", "203.0.113.5", "-p", "tcp", "--dport", "80",
             "-m", "hashlimit", "--hashlimit-above", "../../etc/passwd", "--hashlimit-mode", "srcip",
             "--hashlimit-name", "mdrlim", "-j", "DROP"],
        ):
            r = self._correr_envoltorio(env, malo, ("iptables",))
            self.assertEqual(r.returncode, 126, f"debió rechazar {malo}: stdout={r.stdout}")

    def test_nftables_ip_puerto_y_udp(self):
        acciones = ["BLOQUEAR_IP_PUERTO", "BLOQUEAR_PUERTO_UDP", "BLOQUEAR_DESTINO_PUERTO", "LIMITAR_TASA_IP"]
        env = catalogom.envoltorio_de_equipo(self.cat, acciones, usuario="triaje", backend="linux_nftables")
        r = self._correr_envoltorio(
            env, ["nft", "add", "element", "inet", "mdr", "bloqueados_ip_puerto", "{", "198.51.100.7", ".", "tcp", ".", "80", "}"], ("nft",)
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        r_udp = self._correr_envoltorio(env, ["nft", "add", "element", "inet", "mdr", "puertos_in_udp", "{", "53", "}"], ("nft",))
        self.assertEqual(r_udp.returncode, 0, r_udp.stderr)

    def test_adaptador_wazuh_extrae_puerto_y_protocolo(self):
        from prototipo.entrada import adaptador_wazuh
        a = adaptador_wazuh.normalizar_alerta(
            {"id": "1", "timestamp": "2026-12-01T10:00:00Z", "rule": {"id": "31101", "groups": ["web"], "level": 8},
             "data": {"srcip": "203.0.113.9", "dstport": "80", "protocol": "TCP"}, "agent": {"name": "web-1"}},
            "test",
        )
        self.assertEqual(a["puerto_destino"], 80)
        self.assertEqual(a["protocolo"], "tcp")


if __name__ == "__main__":
    unittest.main()
