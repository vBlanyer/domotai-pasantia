import os
import tempfile
import unittest

from evaluacion import revisar_interactivo as ri


SAMPLE_ESC = (
    '"Instrucciones de prueba"\n'
    'n;id_alerta;lo_que_ve_el_analista;DECISION;CLASE_NUEVA;PREGUNTAR_BIEN (s/n);INFO_SUFICIENTE (s/n);comentario\n'
    '1;a1;"Alerta 1";;;;;\n'
    '2;a2;"Alerta 2";;;;;\n'
)


class TestRevisarInteractivo(unittest.TestCase):
    def test_guarda_y_retoma_donde_lo_dejo(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, "esc.csv")
            with open(ruta, "w", encoding="utf-8-sig") as f:
                f.write(SAMPLE_ESC)
            # Primera sesión: responde caso 1 y sale en caso 2
            resp1 = iter(["1", "s", "s", "claro", "q"])
            r1 = ri.revisar_escalados(ruta, leer=lambda _: next(resp1), escribir=lambda *_: None)
            self.assertEqual(r1, {"respondidos_sesion": 1, "pendientes": 1})
            # Segunda sesión: salta caso 1 y responde caso 2
            resp2 = iter(["2", "s", "n", "falta contexto"])
            r2 = ri.revisar_escalados(ruta, leer=lambda _: next(resp2), escribir=lambda *_: None)
            self.assertEqual(r2, {"respondidos_sesion": 1, "pendientes": 0})
            _, _, filas = ri.leer_hoja(ruta)
            self.assertEqual(filas[0]["DECISION"], "aprobar")
            self.assertEqual(filas[1]["DECISION"], "rechazar")
            self.assertEqual(filas[1]["INFO_SUFICIENTE (s/n)"], "n")


if __name__ == "__main__":
    unittest.main()
