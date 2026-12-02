"""Pruebas de la capa de persistencia `mdr.datos` (contrato completo sobre SQLite WAL y, si
`MDR_TEST_PG_URL` está definida, también en vivo contra PostgreSQL 16+)."""
from concurrent.futures import ThreadPoolExecutor
import os
import sqlite3
import tempfile
import unittest

from mdr import datos
from mdr.datos.resiliencia import SpoolResiliente


def _decision_muestra(id_dec="BCO-20261202-0001", activo="web-banking", origen="203.0.113.9",
                      familia="acceso_credenciales", clase="vp_intento_acceso",
                      mitre=("T1110.001", "T1021.004"), requiere_humano=True, ts="2026-12-02T12:00:00Z"):
    return {
        "tipo": "decision",
        "id_decision": id_dec,
        "timestamp": ts,
        "id_alerta": f"w-{id_dec}",
        "activo": activo,
        "clase": clase,
        "prioridad": 4,
        "confianza": 0.92,
        "accion_propuesta": "BLOQUEAR_IP",
        "accion_final": "BLOQUEAR_IP",
        "resultado_filtro": "requiere_humano" if requiere_humano else "permite",
        "requiere_humano": requiere_humano,
        "justificacion": "Fuerza bruta SSH desde origen externo.",
        "version_justificador": "plantilla-0",
        "contexto": {
            "zona": "DMZ",
            "servicio": "ssh",
            "origen_ip": origen,
            "familia": familia,
            "mitre": list(mitre),
            "enriquecimiento_origen": {
                "clasificacion_ip": "documentacion",
                "geo": {"codigo": "DE", "pais": "Alemania"},
                "asn": {"asn": 64512, "org": "DemoNet"},
            },
        },
        "ejecucion": {"exito": True},
        "verificacion": {"verificado": True},
    }


class ContratoDatosMixin:
    """Suite de contrato compartida: corre idéntica contra SQLite y contra PostgreSQL."""

    def test_salud_y_migracion(self):
        s = self.repo.salud()
        self.assertTrue(s["ok"])
        self.assertEqual(s["migracion"], 1)

    def test_cadena_traza_y_decisiones_con_hmac(self):
        d1 = self.repo.registrar_decision(_decision_muestra("BCO-1", activo="web-banking"))
        d2 = self.repo.registrar_decision(
            _decision_muestra("BCO-2", activo="core-db", origen="198.51.100.44",
                              familia="exfiltracion", clase="vp_exfiltracion",
                              mitre=("T1041",), ts="2026-12-02T12:05:00Z")
        )
        self.assertEqual(d2["hash_anterior"], d1["hash"])
        self.assertIsNotNone(d1["firma_hmac"])
        ver = self.repo.verificar_cadena()
        self.assertTrue(ver["valida"], ver)
        self.assertEqual(ver["total"], 2)

        leida = self.repo.obtener_decision(d1["indice"])
        self.assertEqual(leida["activo"], "web-banking")
        self.assertEqual(leida["origen_prefijo"], "203.0.113.0/24")
        self.assertEqual(leida["origen_pais"], "DE")
        self.assertIn("T1110.001", leida["mitre_tecnicas"])

        por_mitre = self.repo.listar_decisiones(mitre="T1041")
        self.assertEqual([x["id_decision"] for x in por_mitre], ["BCO-2"])

        met = self.repo.resumen_metricas()
        self.assertEqual(met["total"], 2)
        self.assertEqual(met["mitre"]["T1041"], 1)

    def test_aprobaciones_anti_doble_resolucion_concurrente(self):
        ev = self.repo.registrar_decision(_decision_muestra("BCO-RACE"))
        self.repo.encolar_aprobacion(
            ev["indice"], "BCO-RACE", "web-banking", severidad=4,
            origen_ip="203.0.113.9", accion_propuesta="BLOQUEAR_IP",
            opciones=[{"n": "1", "etiqueta": "aprobar"}],
        )
        self.assertEqual(len(self.repo.listar_aprobaciones()), 1)

        def resolver(op):
            return self.repo.tomar_y_resolver_aprobacion(ev["indice"], "aprobar", op, paso_esperado=1)

        with ThreadPoolExecutor(max_workers=4) as pool:
            resultados = list(pool.map(resolver, ["ana", "luis", "carla", "diego"]))

        ganadores = [r for r in resultados if r["resuelta"]]
        perdedores = [r for r in resultados if not r["resuelta"]]
        self.assertEqual(len(ganadores), 1)
        self.assertEqual(len(perdedores), 3)
        self.assertEqual(self.repo.listar_aprobaciones("pendiente"), [])
        dec = self.repo.obtener_decision(ev["indice"])
        self.assertEqual(dec["veredicto"], "aprobar")
        self.assertEqual(dec["veredicto_por"], ganadores[0]["aprobacion"]["operador_nombre"])

    def test_contenciones_ttl_y_reversion(self):
        c1 = self.repo.registrar_contencion(
            "BLOQUEAR_IP", "fw-edge", {"ip": "203.0.113.9"},
            nodo_ip="10.0.0.254", backend="iptables",
            aplicada_en="2026-12-02T10:00:00Z", expira_en="2026-12-02T11:00:00Z",
        )
        c2 = self.repo.registrar_contencion(
            "BLOQUEAR_PUERTO", "core-db", {"puerto": 5432, "proto": "tcp"},
            origen_tipo="maniobra", nodo_ip="10.30.0.10", backend="nftables",
            aplicada_en="2026-12-02T10:00:00Z", expira_en="2026-12-02T18:00:00Z",
        )
        self.assertEqual(len(self.repo.listar_contenciones_activas()), 2)

        expiradas = self.repo.expirar_contenciones_vencidas(ahora="2026-12-02T12:00:00Z")
        self.assertEqual([x["id"] for x in expiradas], [c1])
        self.assertEqual([x["id"] for x in self.repo.listar_contenciones_activas()], [c2])

        self.assertTrue(self.repo.marcar_contencion_revertida(c2, operador="ana", motivo="falso positivo"))
        self.assertFalse(self.repo.marcar_contencion_revertida(c2, operador="ana", motivo="repetido"))
        self.assertEqual(self.repo.listar_contenciones_activas(), [])

    def test_casos_notas_y_watchlist_cidr(self):
        caso = self.repo.actualizar_caso(
            "inc:203.0.113", ambito="incidente", estado="en_revision",
            asignado="ana", nota="Campaña SSH desde /24", operador_nombre="ana",
        )
        self.assertEqual(caso["estado"], "en_revision")
        self.assertEqual(caso["asignado"], "ana")
        self.assertEqual(len(caso["notas"]), 1)

        caso2 = self.repo.actualizar_caso(
            "inc:203.0.113", ambito="incidente", estado="resuelto",
            nota="Bloqueada en borde", operador_nombre="luis",
        )
        self.assertEqual(caso2["estado"], "resuelto")
        self.assertEqual(len(caso2["notas"]), 2)
        self.assertTrue(self.repo.verificar_cadena()["valida"])

        self.repo.watchlist_agregar("203.0.113.0/24", nota="Botnet conocida", operador_nombre="ana")
        self.repo.watchlist_agregar("198.51.100.7", nota="Escáner", operador_nombre="ana")
        self.assertEqual(len(self.repo.watchlist_coincide("203.0.113.55")), 1)
        self.assertEqual(len(self.repo.watchlist_coincide("198.51.100.7")), 1)
        self.assertEqual(len(self.repo.watchlist_coincide("10.10.0.10")), 0)
        self.assertTrue(self.repo.watchlist_quitar("198.51.100.7"))
        self.assertEqual(len(self.repo.watchlist_listar()), 1)

    def test_inventario_conectividad_y_politicas(self):
        eq = self.repo.guardar_equipo(
            "core-db",
            {"ip": "10.30.0.10", "zona": "Core", "papel": "servidor_bd", "backend": "iptables",
             "transporte": "ssh", "estado_alta": "verificado",
             "politica_equipo": {"servicios": ["postgresql"], "puertos_protegidos": [22]}},
            operador="ana",
        )
        self.assertEqual(eq["backend"], "iptables")
        self.assertEqual(eq["politica_equipo"]["servicios"], ["postgresql"])
        self.assertEqual(len(self.repo.listar_equipos()), 1)

        self.repo.registrar_prueba_conectividad(
            "core-db", True, latencia_ms=42, detalle={"sudo": "ok"}, operador_nombre="ana"
        )
        pruebas = self.repo.ultimas_pruebas_conectividad("core-db")
        self.assertEqual(len(pruebas), 1)
        self.assertTrue(pruebas[0]["ok"])

        self.repo.guardar_politica_operativa("familia", "reconocimiento", "humano_siempre", operador="ana")
        self.repo.guardar_politica_operativa("activo", "core-db", "humano_siempre", operador="ana")
        ov = self.repo.listar_politica_operativa()
        self.assertEqual(ov["automatizacion_por_familia"]["reconocimiento"]["automatizacion"], "humano_siempre")
        self.repo.guardar_politica_operativa("familia", "reconocimiento", None, operador="ana")
        self.assertNotIn("automatizacion_por_familia", self.repo.listar_politica_operativa())

        self.repo.guardar_politica_version(1, "version: 1\n", "a" * 64, aprobado_por="seguridad", estado="activa")
        self.repo.guardar_politica_version(2, "version: 2\n", "b" * 64, aprobado_por="seguridad", estado="activa")
        self.assertEqual(self.repo.politica_version_activa()["version"], 2)

    def test_operadores_tokens_auditoria_y_estado(self):
        op_id = self.repo.crear_operador("ana", rol="operador")
        tok = self.repo.crear_token_operador(op_id, etiqueta="portatil", expira_en="2099-01-01T00:00:00Z")
        val = self.repo.validar_token(tok["token_plano"], ahora="2026-12-02T12:00:00Z")
        self.assertEqual(val["nombre"], "ana")
        self.assertEqual(val["rol"], "operador")

        # Token expirado se rechaza
        self.assertIsNone(self.repo.validar_token(tok["token_plano"], ahora="2100-01-01T00:00:00Z"))
        # Token revocado se rechaza
        self.assertTrue(self.repo.revocar_token(tok["id"]))
        self.assertIsNone(self.repo.validar_token(tok["token_plano"], ahora="2026-12-02T12:00:00Z"))

        self.repo.registrar_auditoria(
            "politica", dimension="familia", clave="reconocimiento",
            antes="automatica_si_confianza", despues="humano_siempre",
            motivo="endurecer", operador_id=op_id, operador_nombre="ana",
        )
        aud = self.repo.listar_auditoria(categoria="politica")
        self.assertEqual(len(aud), 1)
        self.assertEqual(aud[0]["despues"], "humano_siempre")

        self.repo.guardar_estado("pausa_automatizacion", {"pausada": True}, operador="ana")
        self.assertEqual(self.repo.obtener_estado("pausa_automatizacion"), {"pausada": True})
        self.assertEqual(self.repo.obtener_estado("inexistente", defecto={"ok": False}), {"ok": False})


class TestDatosSQLite(ContratoDatosMixin, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "mdr.db")
        self.repo = datos.abrir(f"sqlite:///{self.db_path}", clave_hmac="clave-prueba-rf13")

    def tearDown(self):
        self.repo.cerrar()
        self.tmp.cleanup()

    def test_triggers_append_only_impiden_update_y_delete(self):
        ev = self.repo.registrar_evento("arranque", {"perfil": "bancario"})
        self.repo.registrar_auditoria("sistema", motivo="inicio")
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo._conn.execute("UPDATE traza_eventos SET tipo = 'alterado' WHERE indice = ?", (ev["indice"],))
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo._conn.execute("DELETE FROM traza_eventos WHERE indice = ?", (ev["indice"],))
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo._conn.execute("DELETE FROM auditoria_cambios")

    def test_spool_resiliente_recupera_tras_caida_bd(self):
        ruta_spool = os.path.join(self.tmp.name, "spool.jsonl")

        class RepoIntermitente:
            def __init__(self, real):
                self.real = real
                self.caido = True

            def registrar_decision(self, decision, creado_en=None):
                if self.caido:
                    raise ConnectionError("PostgreSQL reiniciando")
                return self.real.registrar_decision(decision, creado_en=creado_en)

            def registrar_evento(self, tipo, payload, creado_en=None):
                if self.caido:
                    raise ConnectionError("PostgreSQL reiniciando")
                return self.real.registrar_evento(tipo, payload, creado_en=creado_en)

        inter = RepoIntermitente(self.repo)
        spool = SpoolResiliente(inter, ruta_spool)

        # BD caída -> va al spool en disco sin perder nada
        r1 = spool.registrar_decision(_decision_muestra("BCO-SPOOL-1"))
        r2 = spool.registrar_evento("pausa", {"pausada": True})
        self.assertTrue(r1["en_spool"])
        self.assertTrue(r2["en_spool"])
        self.assertEqual(spool.pendientes(), 2)
        self.assertEqual(self.repo.listar_decisiones(), [])

        # BD vuelve -> drenar() inserta en orden y vacía el spool
        inter.caido = False
        aplicadas = spool.drenar()
        self.assertEqual(aplicadas, 2)
        self.assertEqual(spool.pendientes(), 0)
        self.assertEqual(len(self.repo.listar_decisiones()), 1)
        self.assertTrue(self.repo.verificar_cadena()["valida"])


@unittest.skipUnless(os.environ.get("MDR_TEST_PG_URL"), "Definir MDR_TEST_PG_URL para probar contra PostgreSQL vivo")
class TestDatosPostgreSQL(ContratoDatosMixin, unittest.TestCase):
    def setUp(self):
        self.repo = datos.abrir(os.environ["MDR_TEST_PG_URL"], clave_hmac="clave-prueba-rf13")

    def tearDown(self):
        self.repo.cerrar()


if __name__ == "__main__":
    unittest.main()
