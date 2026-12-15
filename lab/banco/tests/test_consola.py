"""La capa narradora del lanzador (lab/banco/consola.py): cabecera por ataque, resumen y el mapa
familia -> respuesta del MDR, anclado a backend/mdr/familias.yml para que no derive del motor."""
import os
import unittest

import yaml

from lab.banco import consola

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def _familias():
    with open(os.path.join(RAIZ, "backend", "mdr", "familias.yml"), encoding="utf-8") as f:
        return yaml.safe_load(f)


class TestConsola(unittest.TestCase):
    def test_cabecera_lleva_familia_origen_destino_servicio_y_la_respuesta_del_mdr(self):
        c = consola.cabecera(3, "acceso_credenciales", "198.51.100.10", "web-banking", "ssh:22")
        self.assertIn("[3]", c)
        self.assertIn("198.51.100.10 → web-banking", c)
        self.assertIn("ssh:22", c)
        self.assertIn("espera del MDR:", c)
        self.assertIn(consola.RESPUESTA_FAMILIA["acceso_credenciales"], c)

    def test_respuesta_cubre_las_diez_familias(self):
        self.assertEqual(set(consola.RESPUESTA_FAMILIA), set(_familias()))

    def test_la_respuesta_coincide_con_la_accion_del_motor(self):
        # «enruta» aparece en la frase si y solo si la familia es triar_y_enrutar en familias.yml.
        for fam, info in _familias().items():
            enruta = "enruta" in consola.RESPUESTA_FAMILIA[fam].lower()
            self.assertEqual(enruta, info.get("nivel") == "triar_y_enrutar", fam)

    def test_resumen_tiene_los_tres_cortes_y_el_total(self):
        lineas = consola.resumen({"acceso_credenciales": 2}, {"ssh:22": 2}, {"198.51.100.10": 2}, 2)
        texto = "\n".join(lineas)
        self.assertIn("por familia", texto.lower())
        self.assertIn("por servicio", texto.lower())
        self.assertIn("por origen", texto.lower())
        self.assertIn("2", texto)

    def test_linea_paso(self):
        self.assertEqual(consola.linea_paso("prepara", "crea la cuenta"), "   · prepara: crea la cuenta")
