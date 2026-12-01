"""Pruebas del motor de reglas declarativas por equipo, simulador y expiración TTL."""
import datetime
import os
import tempfile
import unittest

from prototipo.accion import catalogo as catalogom, contenciones
from prototipo.motor import orden as ordenm, perfil as perfilm, reglas_equipo, triaje
from prototipo.servicio import expiracion, inventario_store as inv, traza

RUTA_CATALOGO = os.path.join(os.path.dirname(os.path.dirname(__file__)), "catalogo.yml")


class TestReglasEquipoYTTL(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cat = catalogom.cargar_catalogo(RUTA_CATALOGO)

    def _perfil_web(self):
        base = {
            "version": "v1",
            "ip_gestion": "10.100.0.10",
            "redes_internas": ["10.0.0.0/8"],
            "activos": {"web-banking": {"ip": "10.10.0.10", "criticidad": "alta"}},
            "red": {"zonas": {"DMZ": ["web-banking"]}},
            "continuidad": {
                "no_cortar_gestion": True,
                "reversibilidad_obligatoria": True,
                "impacto_localizado": "automatica_si_confianza",
                "impacto_alcanza_servicio": "humano_siempre",
            },
        }
        reglas = inv.validar_reglas(self.cat, {
            "papel": "servidor",
            "backend": "linux_nftables",
            "acciones": ["OBS_CONEXIONES", "BLOQUEAR_IP", "BLOQUEAR_IP_PUERTO", "BLOQUEAR_PUERTO", "CERRAR_SERVICIO"],
            "servicios": ["nginx"],
            "servicios_protegidos": ["postgresql", "ssh"],
            "puertos_bloqueables": ["80/tcp", "8080/tcp"],
            "puertos_protegidos": ["22/tcp", "443/tcp", "5432/tcp"],
            "origenes_protegidos": ["10.0.0.5", "198.51.100.0/24"],
            "ttl_defecto_min": 30,
            "reglas_triaje": [
                {
                    "nombre": "Solo puerto 80 con IP+puerto",
                    "cuando": {"puertos": [80], "protocolo": "tcp", "origen": "externo"},
                    "hacer": {"accion": "BLOQUEAR_IP_PUERTO", "postura": "si_hay_certeza", "ttl_min": 15},
                },
                {
                    "nombre": "Resto de puertos solo observar",
                    "cuando": {"puertos": "*"},
                    "hacer": {"accion": "SOLO_OBSERVAR", "postura": "con_analista"},
                },
            ],
        })
        return inv.fusionar(base, {"equipos": {"web-banking": {**reglas, "nuevo": False, "ip": "10.10.0.10"}}})

    def test_solo_bloquea_puerto_80_y_veta_demas_puertos(self):
        p = self._perfil_web()
        # Ataque al puerto 80 -> BLOQUEAR_IP_PUERTO automático con TTL 15 min
        hallazgos = {"nodos": {"web-banking": [{"puerto": 80, "servicio": "http", "estado": "open"},
                                               {"puerto": 443, "servicio": "https", "estado": "open"}]}}
        a80 = {"id_alerta": "a1", "activo": "web-banking", "familia": "acceso_credenciales", "servicio": "http",
               "origen_ip": "203.0.113.50", "puerto_destino": 80, "protocolo": "tcp", "mitre": ["T1110"]}
        d80 = triaje.procesar(a80, hallazgos, p, "banco", self.cat, "d1", "2026-12-01T12:00:00Z")
        self.assertEqual(d80["accion_final"], "BLOQUEAR_IP_PUERTO")
        self.assertFalse(d80["requiere_humano"])
        self.assertEqual(d80["ttl_min"], 15)
        self.assertEqual(d80["regla_equipo"], "Solo puerto 80 con IP+puerto")
        o80 = ordenm.construir(d80, a80, p)
        self.assertEqual(o80["params"], {"ip": "203.0.113.50", "puerto": 80, "proto": "tcp"})
        self.assertEqual(o80["backend"], "linux_nftables")
        self.assertEqual(o80["ttl_min"], 15)
        self.assertTrue(o80.get("expira_en"))

        # Ataque al puerto 443 -> vetado por regla "Resto de puertos solo observar"
        a443 = {**a80, "id_alerta": "a2", "servicio": "https", "puerto_destino": 443}
        d443 = triaje.procesar(a443, {}, p, "banco", self.cat, "d2", "2026-12-01T12:00:00Z")
        self.assertIsNone(d443["accion_final"])
        self.assertEqual(d443["resultado_filtro"], "veta")
        self.assertIn("solo observar", d443["impacto_determinado"]["motivo"].lower())

    def test_origen_protegido_y_servicio_protegido_vetan_en_duro(self):
        p = self._perfil_web()
        # Origen en lista blanca local (198.51.100.20 dentro de 198.51.100.0/24)
        f_orig = perfilm.filtrar(p, "BLOQUEAR_IP", {"ip": "198.51.100.20"}, self.cat, "web-banking",
                                 "http", 0.99, familia="acceso_credenciales", puerto_destino=80, protocolo="tcp")
        self.assertIsNone(f_orig["accion_final"])
        self.assertIn("lista blanca", f_orig["impacto"]["motivo"].lower())

        # Servicio protegido (postgresql) no se detiene
        f_svc = perfilm.filtrar(p, "CERRAR_SERVICIO", {"servicio": "postgresql"}, self.cat, "web-banking",
                                "postgresql", 0.99)
        self.assertIsNone(f_svc["accion_final"])
        self.assertIn("protegido", f_svc["impacto"]["motivo"].lower())

    def test_simulador_muestra_escenarios_en_seco(self):
        p = self._perfil_web()
        res = reglas_equipo.simular(p, self.cat, "web-banking", [
            {"nombre": "HTTP 80", "origen_ip": "203.0.113.9", "puerto_destino": 80, "protocolo": "tcp", "servicio": "http"},
            {"nombre": "HTTPS 443", "origen_ip": "203.0.113.9", "puerto_destino": 443, "protocolo": "tcp", "servicio": "https"},
            {"nombre": "IP protegida", "origen_ip": "198.51.100.8", "puerto_destino": 80, "protocolo": "tcp", "servicio": "http"},
        ])
        self.assertEqual(len(res), 3)
        self.assertEqual(res[0]["accion_final"], "BLOQUEAR_IP_PUERTO")
        self.assertEqual(res[0]["ttl_min"], 15)
        self.assertIsNone(res[1]["accion_final"])
        self.assertIsNone(res[2]["accion_final"])

    def test_expiracion_ttl_revierte_contencion_vencida_y_encadena_traza(self):
        with tempfile.TemporaryDirectory() as td:
            ruta = os.path.join(td, "trazas.jsonl")
            pasado = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)).isoformat(timespec="seconds")
            orden = {
                "decision_id": "s1", "accion_id": "BLOQUEAR_IP_PUERTO", "nodo_objetivo": "web-banking",
                "nodo_ip": "10.10.0.10", "params": {"ip": "203.0.113.5", "puerto": 80, "proto": "tcp"},
                "ttl_min": 15, "expira_en": pasado,
            }
            reg = {
                "tipo": "decision", "id_decision": "s1", "activo": "web-banking",
                "timestamp": pasado, "orden": orden,
                "ejecucion": {"exito": True, "codigo_salida": 0},
                "verificacion": {"verificado": True},
            }
            with traza.abrir_append(ruta) as f:
                traza.Cadena(f, ruta=ruta).escribir(reg)

            llamadas = []
            bloqueado = {"activo": True}

            def fake_exec(_ip, cmd):
                llamadas.append(cmd)
                if "-D INPUT" in cmd:
                    bloqueado["activo"] = False
                    return 0, ""
                if "-L INPUT" in cmd:
                    return (0, "DROP 203.0.113.5 dpt:80") if bloqueado["activo"] else (1, "")
                return 0, ""

            res = expiracion.liberar_vencidas(ruta, self.cat, fake_exec)
            self.assertEqual(res["revertidas"], 1)
            self.assertFalse(bloqueado["activo"])
            # Ya no queda activa y la cadena SHA-256 es íntegra
            regs = traza.leer_registros(ruta)
            self.assertEqual(contenciones.activas(regs, self.cat), [])
            self.assertEqual(regs[-1]["operador"], "mdr-ttl")
            self.assertTrue(traza.verificar(regs)["valida"])

    def test_conflicto_puertos_rechazado_y_proteccion_sobre_bloquear_ip_sin_catchall(self):
        with self.assertRaises(ValueError):
            reglas_equipo.normalizar_politica_equipo({
                "puertos_bloqueables": ["80/tcp"],
                "puertos_protegidos": ["80/tcp"],
            })

        # Política solo con puertos_bloqueables + puertos_protegidos (SIN reglas condicionales manuales)
        base = {
            "version": "v1", "ip_gestion": "10.100.0.10", "redes_internas": ["10.0.0.0/8"],
            "activos": {"web-2": {"ip": "10.10.0.20", "criticidad": "alta"}},
            "red": {"zonas": {"DMZ": ["web-2"]}},
            "continuidad": {"no_cortar_gestion": True, "reversibilidad_obligatoria": True,
                            "impacto_localizado": "automatica_si_confianza"},
        }
        reglas = inv.validar_reglas(self.cat, {
            "papel": "servidor",
            "acciones": ["OBS_CONEXIONES", "BLOQUEAR_IP", "BLOQUEAR_IP_PUERTO"],
            "puertos_bloqueables": ["80/tcp"],
            "puertos_protegidos": ["443/tcp"],
        })
        p = inv.fusionar(base, {"equipos": {"web-2": {**reglas, "nuevo": False, "ip": "10.10.0.20"}}})
        # Ataque al 443/tcp -> vetado aunque el motor proponga BLOQUEAR_IP
        f443 = perfilm.filtrar(p, "BLOQUEAR_IP", {"ip": "203.0.113.7"}, self.cat, "web-2", "https", 0.99,
                               familia="acceso_credenciales", puerto_destino=443, protocolo="tcp")
        self.assertIsNone(f443["accion_final"])
        self.assertIn("protegido", f443["impacto"]["motivo"].lower())
        # Ataque al 8080/tcp (fuera de puertos_bloqueables) -> vetado
        f8080 = perfilm.filtrar(p, "BLOQUEAR_IP", {"ip": "203.0.113.7"}, self.cat, "web-2", "http", 0.99,
                                familia="acceso_credenciales", puerto_destino=8080, protocolo="tcp")
        self.assertIsNone(f8080["accion_final"])
        self.assertIn("fuera de los puertos", f8080["impacto"]["motivo"].lower())
        # Ataque al 80/tcp -> refinado quirúrgicamente a BLOQUEAR_IP_PUERTO
        f80 = perfilm.filtrar(p, "BLOQUEAR_IP", {"ip": "203.0.113.7"}, self.cat, "web-2", "http", 0.99,
                              familia="acceso_credenciales", puerto_destino=80, protocolo="tcp")
        self.assertEqual(f80["accion_final"], "BLOQUEAR_IP_PUERTO")
        self.assertEqual(f80["params_override"], {"puerto": 80, "proto": "tcp"})


if __name__ == "__main__":
    unittest.main()
