"""Buena-formación de las reglas locales de Wazuh del banco y presencia de las reglas web (G4).

No corre Wazuh (eso se valida en vivo): solo comprueba que el fragmento XML está bien formado y que
las reglas web de ataque existen con el grupo 'attack' (que el adaptador mapea a explotacion_conocida)
y con técnica MITRE. Los ficheros de local_rules de Wazuh son FRAGMENTOS (varios <group> de primer
nivel), así que se envuelven en una raíz sintética para parsearlos con ElementTree.
"""
import os
import unittest
import xml.etree.ElementTree as ET

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
REGLAS = os.path.join(RAIZ, "lab", "wazuh", "local_rules_banco.xml")


def _arbol():
    with open(REGLAS, encoding="utf-8") as f:
        return ET.fromstring(f"<root>{f.read()}</root>")


class TestReglasWeb(unittest.TestCase):
    def test_fragmento_bien_formado(self):
        _arbol()   # no lanza -> XML bien formado

    def test_reglas_web_presentes_con_grupo_attack_y_mitre(self):
        reglas = {r.get("id"): r for r in _arbol().iter("rule")}
        for rid in ("100300", "100301", "100302"):
            self.assertIn(rid, reglas, f"falta la regla {rid}")
            r = reglas[rid]
            grupos = (r.findtext("group") or "")
            self.assertIn("attack", grupos, f"{rid} sin grupo attack")
            self.assertTrue(r.find("mitre") is not None, f"{rid} sin MITRE")


if __name__ == "__main__":
    unittest.main()


DECODERS = os.path.join(RAIZ, "lab", "wazuh", "local_decoder_banco.xml")


def _decoders():
    with open(DECODERS, encoding="utf-8") as f:
        return ET.fromstring(f"<root>{f.read()}</root>")


class TestReglasDeServicio(unittest.TestCase):
    """Los ataques por servicio (SQLi/SWIFT/HSM) tienen su regla, con el grupo que el adaptador del
    motor mapea a la familia esperada. No se toca el motor: el grupo es lo que decide la familia."""

    def test_reglas_de_servicio_mapean_a_la_familia_esperada(self):
        from mdr.entrada import adaptador_wazuh as ad
        reglas = {r.findtext("program_name"): r for r in _arbol().iter("rule") if r.findtext("program_name")}
        esperado = {"ossec-db": "explotacion_conocida", "ossec-swift": "reconocimiento", "ossec-hsm": "reconocimiento"}
        for prog, familia in esperado.items():
            self.assertIn(prog, reglas, f"falta la regla de {prog}")
            grupos = [g.strip() for g in (reglas[prog].findtext("group") or "").split(",") if g.strip()]
            self.assertEqual(ad.familia_de({"groups": grupos}), familia, f"{prog} → {grupos}")

    def test_decoders_de_swift_y_hsm_declaran_srcip(self):
        por_nombre = {d.get("name"): d for d in _decoders().iter("decoder")}
        for nombre in ("banco-swift", "banco-hsm"):
            self.assertIn(nombre, por_nombre, f"falta el decoder {nombre}")
            self.assertIn("srcip", (por_nombre[nombre].findtext("order") or ""))

    def test_decoders_de_swift_y_hsm_sacan_el_puerto_atacado(self):
        """Sin el puerto, el motor compara la postura por nombre (ossec-swift contra el nimhub de Nmap)
        y el sondeo salía falso positivo. Se traduce la regex de Wazuh a la de Python para probarla."""
        import re
        from lab.banco import casos
        por_nombre = {d.get("name"): d for d in _decoders().iter("decoder")}
        for nombre, puerto in (("banco-swift", 48002), ("banco-hsm", 9000)):
            d = por_nombre[nombre]
            campos = [c.strip() for c in (d.findtext("order") or "").split(",")]
            self.assertIn("dstport", campos, nombre)
            linea = casos.SERVICIOS_ATACABLES[puerto]["fn"]("-", "203.0.113.62", puerto)
            cuerpo = linea.split(": ", 1)[1].split("' >>")[0]
            m = re.search(d.findtext("regex").replace("\\S", "\\S"), cuerpo)
            self.assertIsNotNone(m, f"{nombre}: la regex no casa con {cuerpo!r}")
            valores = dict(zip(campos, m.groups()))
            self.assertEqual(valores["dstport"], str(puerto))
            self.assertEqual(valores["srcip"], "203.0.113.62")
