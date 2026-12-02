import os
import unittest
import yaml
from lab.banco import red

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
TOPO = os.path.join(RAIZ, "lab", "topologias", "banco.clab.yml")


class TestTopologia(unittest.TestCase):
    def setUp(self):
        with open(TOPO, encoding="utf-8") as f:
            self.t = yaml.safe_load(f)
        self.nodos = self.t["topology"]["nodes"]

    def test_nombre_del_laboratorio(self):
        self.assertEqual(self.t["name"], "banco")

    def test_cada_nodo_de_la_red_tiene_su_ip_y_su_puerta(self):
        for nombre, n in red.NODOS.items():
            self.assertIn(nombre, self.nodos, nombre)
            execs = " ".join(self.nodos[nombre].get("exec", []))
            self.assertIn(f"{n['ip']}/24", execs, nombre)
            self.assertIn(f"via {n['gw']}", execs, nombre)

    def test_fw_core_es_la_puerta_de_cada_segmento(self):
        execs = " ".join(self.nodos["fw-core"]["exec"])
        for nombre, n in red.NODOS.items():
            if nombre in ("mdr-siem", "auditor"):
                continue
            self.assertIn(f"{n['gw']}/24", execs, nombre)
        self.assertIn("10.100.0.1/24", execs)
        self.assertIn("10.0.0.1/24", execs)

    def test_el_equipo_por_dar_de_alta_esta_en_la_red_pero_no_en_el_perfil(self):
        import os as _os
        perfil = yaml.safe_load(open(_os.path.join(RAIZ, "backend", "mdr", "perfiles", "bancario.yml"), encoding="utf-8"))
        fw = " ".join(self.nodos["fw-core"]["exec"])
        for nombre, n in red.POR_DAR_DE_ALTA.items():
            self.assertIn(nombre, self.nodos)
            self.assertIn(f"{n['ip']}/24", " ".join(self.nodos[nombre]["exec"]))
            self.assertIn(f"{n['gw']}/24", fw)                               # fw-core es su puerta
            self.assertNotIn(nombre, perfil.get("activos") or {})          # lo da de alta la consola
            self.assertNotIn(nombre, red.NODOS)                            # ni el monitor ni `aprovisionar`

    def test_internet_borra_la_ruta_por_defecto_del_contenedor_y_bloquea_la_salida(self):
        # C1: containerlab conecta 'internet' a la red de gestion de Docker (NAT), que le da
        # una ruta por defecto real (eth0) y por tanto salida a Internet de verdad. 'docker
        # exec' no pasa por esa ruta, asi que hay que borrarla y bloquear el trafico saliente
        # por eth0 con iptables para que el laboratorio quede aislado de verdad (RNF-01).
        execs = " ".join(self.nodos["internet"]["exec"])
        self.assertIn("ip route del default", execs)
        self.assertIn("iptables -A OUTPUT -o eth0 -j DROP", execs)


if __name__ == "__main__":
    unittest.main()


class TestEtiquetasConLaIpDeDatos(unittest.TestCase):
    """24/11: la extensión de Containerlab enseña solo la IP de gestión (eth0). La de datos la pone un `exec`;
    cada nodo la declara también como etiqueta `ip-<interfaz>` (se ve en su pestaña YAML), igual a su exec."""

    def test_cada_ip_de_datos_esta_en_una_etiqueta_igual_a_su_exec(self):
        import re
        with open(TOPO, encoding="utf-8") as f:
            nodos = yaml.safe_load(f)["topology"]["nodes"]
        for nombre, n in nodos.items():
            esperadas = {f"ip-{m.group(2)}": m.group(1) for c in (n or {}).get("exec") or []
                         for m in [re.match(r"ip addr add (\S+) dev (\S+)$", c)] if m}
            etiquetas = {k: v for k, v in ((n or {}).get("labels") or {}).items() if k.startswith("ip-")}
            self.assertEqual(etiquetas, esperadas, nombre)
