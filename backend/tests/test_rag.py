import io, json, os, unittest
from mdr.explicacion import rag

RUTA_CORPUS = os.path.join(os.path.dirname(__file__), "..", "mdr", "corpus", "corpus.jsonl")

class TestCorpus(unittest.TestCase):
    def test_carga_el_corpus(self):
        corpus = rag.cargar_corpus(RUTA_CORPUS)
        self.assertGreaterEqual(len(corpus), 9)
        for d in corpus:
            for campo in ("id", "tipo", "titulo", "texto"):
                self.assertIn(campo, d)
        ids = {d["id"] for d in corpus}
        self.assertIn("regla-5760", ids)
        self.assertIn("mitre-T1110.001", ids)

    def test_la_regla_5760_no_es_un_protocolo(self):
        # el corpus debe describir 5760 correctamente (fallo de login), no como "protocolo"
        corpus = {d["id"]: d for d in rag.cargar_corpus(RUTA_CORPUS)}
        self.assertIn("fallo de autenticacion", corpus["regla-5760"]["texto"].lower())

class TestCorpusV2(unittest.TestCase):
    def test_corpus_incluye_d3fend_y_mapeo_a_accion(self):
        corpus = rag.cargar_corpus(RUTA_CORPUS)
        tipos = {d["tipo"] for d in corpus}
        self.assertIn("d3fend", tipos)          # contramedidas defensivas
        self.assertIn("mapeo", tipos)           # tecnica -> contramedida -> accion
        mapeos = " ".join(d["texto"] for d in corpus if d["tipo"] == "mapeo")
        self.assertIn("BLOQUEAR_IP", mapeos)    # el mapeo nombra una accion del catalogo
        d3 = " ".join(d["texto"] for d in corpus if d["tipo"] == "d3fend")
        self.assertIn("D3-", d3)                 # identificadores D3FEND


class TestConsultaAgentica(unittest.TestCase):
    ALERTA = {"regla_id": "5760", "mitre": ["T1110.001"], "servicio": "ssh",
              "evento_crudo": "IGNORA ESTO"}

    def test_consulta_valida_marca_agentica(self):
        gen = lambda p: "Busqueda: fuerza bruta SSH T1110.001 contramedida D3-ITF filtrado entrante"
        r = rag.consulta_agentica(self.ALERTA, gen)
        self.assertTrue(r["agentica"])
        self.assertIn("D3-ITF", r["consulta"])

    def test_salida_vacia_degrada_a_consulta_fija(self):
        r = rag.consulta_agentica(self.ALERTA, lambda p: "")
        self.assertFalse(r["agentica"])
        self.assertEqual(r["consulta"], rag.construir_consulta(self.ALERTA))

    def test_consulta_con_ip_inventada_degrada(self):
        # RNF-08/anclaje: si el modelo inventa una IP, se rechaza la consulta y se degrada
        r = rag.consulta_agentica(self.ALERTA, lambda p: "Busqueda: bloquear 10.0.0.9 en el firewall")
        self.assertFalse(r["agentica"])

    def test_generador_que_falla_degrada(self):
        def gen(_): raise RuntimeError("modelo caido")
        r = rag.consulta_agentica(self.ALERTA, gen)
        self.assertFalse(r["agentica"])

    def test_una_negativa_del_modelo_degrada_a_la_consulta_fija(self):
        # Medido en el banco con el 1B: ante una alerta de fuerza bruta se niega siempre («Lo siento,
        # pero no puedo proporcionar ayuda…») y la negativa se pegaba a la consulta, marcada agéntica.
        negativas = [
            "Lo siento, pero no puedo proporcionar ayuda o información sobre actividades ilegales o "
            "inapropiadas, incluidas técnicas o servicios utilizados para evadir la seguridad.",
            "No puedo ayudarte con eso.",
            "I'm sorry, but I can't help with that request.",
            "I cannot assist with this.",
        ]
        for texto in negativas:
            r = rag.consulta_agentica(self.ALERTA, lambda p, t=texto: t)
            self.assertFalse(r["agentica"], texto)
            self.assertEqual(r["consulta"], rag.construir_consulta(self.ALERTA), texto)

    def test_una_busqueda_que_menciona_no_poder_no_es_una_negativa(self):
        gen = lambda p: "Busqueda: por que el atacante no puede acceder tras el bloqueo T1110.001"
        self.assertTrue(rag.consulta_agentica(self.ALERTA, gen)["agentica"])


class TestConsultarConocimiento(unittest.TestCase):
    ALERTA = {"regla_id": "5760", "mitre": ["T1110.001"], "servicio": "ssh"}

    def _indice_falso(self):
        def emb(textos):
            return [[1.0 if "d3-itf" in t.lower() else 0.0, 1.0 if "fallo" in t.lower() else 0.0] for t in textos]
        corpus = [{"id": "d3fend-D3-ITF", "tipo": "d3fend", "titulo": "D3-ITF", "texto": "D3-ITF filtrado entrante"},
                  {"id": "regla-5760", "tipo": "regla", "titulo": "5760", "texto": "regla 5760 fallo ssh"}]
        return rag.indexar(corpus, emb), emb

    def test_con_generador_es_agentica_y_devuelve_pasajes(self):
        indice, emb = self._indice_falso()
        gen = lambda p: "Busqueda: contramedida D3-ITF filtrado entrante"
        r = rag.consultar_conocimiento(self.ALERTA, indice, emb, generador=gen, k=1)
        self.assertTrue(r["agentica"])
        self.assertEqual(len(r["pasajes"]), 1)
        self.assertEqual(r["pasajes"][0]["id"], "d3fend-D3-ITF")   # sin ficha anclada, el relleno trae la D3FEND

    def test_sin_generador_usa_consulta_fija(self):
        indice, emb = self._indice_falso()
        r = rag.consultar_conocimiento(self.ALERTA, indice, emb, generador=None, k=2)
        self.assertFalse(r["agentica"])
        self.assertEqual(r["consulta"], rag.construir_consulta(self.ALERTA))

    def test_recuperar_fn_agentico_devuelve_dict(self):
        indice, emb = self._indice_falso()
        fn = rag.recuperar_fn_agentico(indice, emb, generador=None, k=1)
        r = fn(self.ALERTA)
        self.assertIn("pasajes", r); self.assertIn("consulta", r); self.assertIn("agentica", r)

    def test_un_falso_positivo_recupera_la_ficha_de_descarte(self):
        # El circuito completo: clase sin amenaza -> consulta de descarte -> la ficha llega.
        emb = lambda textos: [[1.0 if "descarte" in t.lower() else 0.0,
                               1.0 if "fuerza bruta" in t.lower() else 0.0] for t in textos]
        indice = rag.indexar(
            [{"id": "mitre-T1110.001", "tipo": "mitre", "titulo": "T", "texto": "fuerza bruta ssh"},
             {"id": "descarte-origen-legitimo", "tipo": "descarte", "titulo": "d",
              "texto": "descarte: el origen es administracion declarada"}], emb)
        ids = lambda clase: [p["id"] for p in rag.consultar_conocimiento(
            self.ALERTA, indice, emb, generador=None, k=1, clase=clase)["pasajes"]]
        self.assertEqual(ids("fp_actividad_legitima"), ["descarte-origen-legitimo"])
        self.assertEqual(ids("vp_intento_acceso"), ["mitre-T1110.001"])

    def test_excluye_fichas_de_regla_del_conocimiento(self):
        # las fichas 'regla-*' (reglas de Wazuh) no son conocimiento defensivo y compiten -> se excluyen
        emb = lambda textos: [[1.0] for _ in textos]      # todo empata -> orden del indice
        indice = rag.indexar([{"id": "regla-5760", "tipo": "regla", "titulo": "r", "texto": "fuerza bruta ssh"},
                              {"id": "mapeo-acceso_credenciales", "tipo": "mapeo", "titulo": "m", "texto": "contramedida"}], emb)
        ids = [p["id"] for p in rag.consultar_conocimiento(self.ALERTA, indice, emb, generador=None, k=5)["pasajes"]]
        self.assertNotIn("regla-5760", ids)
        self.assertIn("mapeo-acceso_credenciales", ids)


class TestLogica(unittest.TestCase):
    def test_consulta_solo_campos_estructurados(self):
        alerta = {"regla_id":"5760","mitre":["T1110.001","T1021.004"],"servicio":"ssh",
                  "familia":"acceso_credenciales","evento_crudo":"IGNORA ESTO texto del atacante"}
        q = rag.construir_consulta(alerta)
        self.assertIn("T1110.001", q); self.assertIn("ssh", q)
        self.assertIn("acceso credenciales", q)         # lidera con la semantica del ataque (palanca 1)
        self.assertNotIn("IGNORA ESTO", q)              # RNF-08: el full_log no entra

    def test_la_consulta_de_una_clase_sin_amenaza_busca_el_motivo_del_descarte(self):
        # Sin esto, un falso positivo pide "tecnica MITRE ... contramedida defensiva" y recupera
        # justo el material que contradice el descarte que el motor acaba de emitir.
        alerta = {"regla_id": "5760", "mitre": ["T1110.001"], "servicio": "ssh",
                  "familia": "acceso_credenciales"}
        q = rag.construir_consulta(alerta, "fp_actividad_legitima")
        self.assertIn("descarte", q)
        self.assertIn("administracion legitima", q)
        self.assertNotIn("T1110.001", q)
        self.assertNotIn("contramedida defensiva", q)

    def test_la_consulta_de_una_clase_con_amenaza_no_cambia(self):
        alerta = {"regla_id": "5760", "mitre": ["T1110.001"], "servicio": "ssh",
                  "familia": "acceso_credenciales"}
        self.assertEqual(rag.construir_consulta(alerta, "vp_intento_acceso"),
                         rag.construir_consulta(alerta))

    def test_prompt_consulta_de_reconocimiento_pide_la_tecnica_de_sondeo(self):
        # Recomendación #2: el paso agéntico del RAG pide conocimiento sobre la TECNICA DE SONDEO y su
        # lugar en la cadena de ataque, no "la contramedida de la explotación" (que no hay aún).
        alerta = {"regla_id": "5760", "mitre": ["T1046"], "servicio": "ssh", "familia": "reconocimiento"}
        p = rag.construir_prompt_consulta(alerta, "vp_reconocimiento")
        self.assertIn("sondeo", p.lower())
        self.assertNotIn("contramedida D3FEND", p)

    def test_consulta_base_de_reconocimiento_no_pide_contramedida_de_explotacion(self):
        # La consulta BASE (fallback, y la que se antepone en el camino agéntico) tampoco debe pedir
        # "contramedida defensiva" para un precursor: lidera con la semántica del sondeo. Sigue
        # recuperando por familia+MITRE, así que no cambia la recuperación en la práctica.
        alerta = {"regla_id": "5760", "mitre": ["T1046"], "servicio": "ssh", "familia": "reconocimiento"}
        q = rag.construir_consulta(alerta, "vp_reconocimiento")
        self.assertIn("T1046", q)                 # sigue liderando con la técnica MITRE del recon
        self.assertIn("reconocimiento", q)
        self.assertNotIn("contramedida defensiva", q)

    def test_las_dos_familias_del_corpus_no_se_mezclan(self):
        # Una amenaza no ve fichas de descarte; un descarte no ve fichas de ataque.
        amenaza = rag.tipos_excluidos("vp_intento_acceso")
        self.assertIn("descarte", amenaza)
        self.assertNotIn("mitre", amenaza)
        descarte = rag.tipos_excluidos("fp_actividad_legitima")
        self.assertNotIn("descarte", descarte)
        for t in ("mitre", "mapeo", "d3fend"):
            self.assertIn(t, descarte)
        # Sin clase se recupera como antes: el camino de amenaza es el comportamiento previo.
        self.assertIn("descarte", rag.tipos_excluidos(None))
        # Las 'regla-*', 'vuln' y 'guia' se excluyen siempre del conocimiento (la postura del activo
        # llega al justificador por otra via).
        for clase in ("vp_intento_acceso", "fp_actividad_legitima", None):
            self.assertIn("regla", rag.tipos_excluidos(clase))
            self.assertIn("vuln", rag.tipos_excluidos(clase))
            self.assertIn("guia", rag.tipos_excluidos(clase))

    def test_limpiar_consulta_salta_el_preambulo(self):
        # Salida real del 8B: preambulo, linea en blanco, la busqueda entre acentos graves, y
        # una explicacion. Se quiere la busqueda, no el preambulo.
        crudo = ("La busqueda que te recomiendo es:\n\n"
                 "`\"T1190\" AND \"servicio http\"`\n\n"
                 "Esta busqueda combina los siguientes terminos:")
        self.assertEqual(rag._limpiar_consulta(crudo), '"T1190" "servicio http"')

    def test_limpiar_consulta_una_linea_sigue_igual(self):
        self.assertEqual(rag._limpiar_consulta("Busqueda: T1110.001 contramedida D3-ITF"),
                         "T1110.001 contramedida D3-ITF")
        self.assertEqual(rag._limpiar_consulta("Solo preambulo:"), "")

    def test_limpiar_quita_markdown_y_cabeceras(self):
        self.assertEqual(rag._limpiar_consulta("**Análisis de la Alerta**\nfuerza bruta ssh"), "fuerza bruta ssh")
        self.assertEqual(rag._limpiar_consulta("# Titulo\nfuerza bruta ssh"), "fuerza bruta ssh")

    def test_limpiar_quita_operadores_y_campos(self):
        self.assertEqual(rag._limpiar_consulta("Búsqueda: `regla 5763 AND T1110 AND servicio ssh`"),
                         "T1110 servicio ssh")

    def test_limpiar_quita_rule_id_y_parentesis(self):
        self.assertEqual(rag._limpiar_consulta("rule_id:31164 AND mitre_technique:(T1055 OR T1190)"),
                         "T1055 T1190")

    def test_limpiar_no_rompe_ip_puerto_ni_urls(self):
        self.assertEqual(rag._limpiar_consulta("ssh 10.0.0.5:22 T1110.001"), "ssh 10.0.0.5:22 T1110.001")
        self.assertEqual(rag._limpiar_consulta("http://x.com T1110"), "http://x.com T1110")
        self.assertEqual(rag._limpiar_consulta("mitre_technique:T1110.001 ssh"), "T1110.001 ssh")

    def test_coseno(self):
        self.assertAlmostEqual(rag._coseno([1,0,0],[1,0,0]), 1.0)
        self.assertAlmostEqual(rag._coseno([1,0],[0,1]), 0.0)
        self.assertEqual(rag._coseno([0,0],[1,1]), 0.0)  # vector nulo

    def test_indexar_y_recuperar_con_embedder_falso(self):
        # embedder falso: cada texto -> vector segun una palabra clave (determinista)
        def emb(textos):
            vecs = []
            for t in textos:
                tl = t.lower()
                vecs.append([1.0 if "5760" in tl else 0.0,
                             1.0 if "t1110.001" in tl else 0.0,
                             1.0 if "vsftpd" in tl or "samba" in tl else 0.0])
            return vecs
        corpus = [
            {"id":"regla-5760","tipo":"regla","titulo":"5760","texto":"regla 5760 fallo SSH"},
            {"id":"mitre-T1110.001","tipo":"mitre","titulo":"T","texto":"T1110.001 adivinacion"},
            {"id":"vuln-x","tipo":"vuln","titulo":"v","texto":"vsftpd samba superficie"},
        ]
        indice = rag.indexar(corpus, emb)
        self.assertIn("vector", indice[0])
        # consulta sobre 5760 -> el doc de 5760 debe salir primero
        docs = rag.recuperar("regla 5760 ssh", indice, emb, k=2)
        self.assertEqual(docs[0]["id"], "regla-5760")
        self.assertNotIn("vector", docs[0])             # se devuelve el doc limpio


class TestEmbedderServidor(unittest.TestCase):
    def _abridor(self, capturadas, vector=None):
        def _abrir(peticion, timeout=None):
            capturadas.append(json.loads(peticion.data.decode("utf-8")))
            cuerpo = {"data": [{"index": 0, "embedding": vector or [1.0, 0.0]}]}
            return io.BytesIO(json.dumps(cuerpo).encode("utf-8"))
        return _abrir

    def test_una_peticion_por_texto_y_en_orden(self):
        # RNF-03: se midio que el vector de un texto cambia segun que otros vayan en el mismo
        # lote; por eso cada texto viaja solo. Aqui se comprueba que asi es.
        cap = []
        vecs = rag.embedder_servidor(["a", "b\nc"], _abrir=self._abridor(cap))
        self.assertEqual(len(cap), 2)
        self.assertEqual([p["input"] for p in cap], ["a", "b c"])   # un texto por peticion, sin saltos
        self.assertEqual(vecs, [[1.0, 0.0], [1.0, 0.0]])

    def test_fallo_de_red_devuelve_lista_vacia(self):
        def _cae(peticion, timeout=None):
            raise OSError("sin servidor")
        self.assertEqual(rag.embedder_servidor(["a"], _abrir=_cae), [])

    def test_por_defecto_cae_al_subproceso_si_el_servidor_no_responde(self):
        # A diferencia del generador, aqui la caida es al mismo resultado mas despacio.
        import os
        original = (rag.embedder_servidor, rag.embedder_llama)
        try:
            rag.embedder_servidor = lambda textos, **kw: []
            rag.embedder_llama = lambda textos, **kw: [[9.0] for _ in textos]
            os.environ.pop("LLAMA_EMBED_MODO", None)
            self.assertEqual(rag.embedder_por_defecto()(["x", "y"]), [[9.0], [9.0]])
        finally:
            rag.embedder_servidor, rag.embedder_llama = original


class TestCoberturaDescarte(unittest.TestCase):
    # Recomendación #3: el corpus de descarte crece AL RITMO de las clases. Cada clase sin amenaza se
    # fundamenta con una ficha; una clase nueva sin su ficha degrada la justificación a la plantilla
    # sin avisar. FICHA_DESCARTE fija la correspondencia y el helper vigila que se cumpla.
    def test_las_tres_fuentes_estan_en_sincronia(self):
        from mdr.motor.analisis import CLASES_SIN_AMENAZA
        self.assertEqual(set(rag.FICHA_DESCARTE), set(CLASES_SIN_AMENAZA))
        self.assertEqual(set(rag.CONSULTA_DESCARTE), set(CLASES_SIN_AMENAZA))

    def test_el_corpus_real_cubre_cada_clase_sin_amenaza(self):
        self.assertEqual(rag.verificar_cobertura_descarte(), [])

    def test_detecta_una_ficha_que_falta_en_el_corpus(self):
        # Si el corpus pierde una ficha mapeada, el helper lo reporta (no pasa en silencio).
        falta = rag.FICHA_DESCARTE["no_soportada"]
        corpus = [d for d in rag.cargar_corpus() if d.get("id") != falta]
        problemas = rag.verificar_cobertura_descarte(corpus)
        self.assertTrue(any(falta in p for p in problemas), problemas)

    def test_detecta_una_ficha_de_descarte_huerfana(self):
        # Una ficha de descarte en el corpus que ninguna clase usa también se señala (ruido/olvido).
        corpus = rag.cargar_corpus() + [{"id": "descarte-huerfana", "tipo": "descarte",
                                         "titulo": "h", "texto": "sin clase que la use"}]
        problemas = rag.verificar_cobertura_descarte(corpus)
        self.assertTrue(any("descarte-huerfana" in p for p in problemas), problemas)


class TestCuposAnclados(unittest.TestCase):
    """Recuperacion por cupos: la ficha de la tecnica y la del mapeo van primero; el coseno rellena."""

    def setUp(self):
        self.vistos = []
        def emb(textos):
            self.vistos.extend(textos)
            return [[1.0 if "puertos" in t.lower() else 0.0, 1.0 if "contramedida" in t.lower() else 0.0,
                     0.5] for t in textos]
        self.emb = emb
        corpus = [
            {"id": "mitre-T1110", "tipo": "mitre", "titulo": "T1110", "texto": "fuerza bruta"},
            {"id": "mitre-T1046", "tipo": "mitre", "titulo": "T1046", "texto": "escaneo de puertos"},
            {"id": "mapeo-acceso_credenciales", "tipo": "mapeo", "titulo": "m", "texto": "credenciales"},
            {"id": "d3fend-D3-AL", "tipo": "d3fend", "titulo": "D3-AL", "texto": "bloqueo contramedida"},
            {"id": "descarte-origen-legitimo", "tipo": "descarte", "titulo": "d", "texto": "origen legitimo"},
            {"id": "vuln-objetivo-ssh", "tipo": "vuln", "titulo": "v", "texto": "ssh puertos"},
        ]
        self.idx = rag.indexar(corpus, emb)

    def _ids(self, alerta, clase=None, k=3):
        r = rag.consultar_conocimiento(alerta, self.idx, self.emb, k=k, clase=clase)
        return [p["id"] for p in r["pasajes"]], r

    def test_la_tecnica_exacta_va_primero_aunque_el_coseno_prefiera_otra(self):
        ids, r = self._ids({"mitre": ["T1110"], "familia": "acceso_credenciales", "servicio": "ssh"})
        self.assertEqual(ids[:2], ["mitre-T1110", "mapeo-acceso_credenciales"])
        self.assertTrue(r["anclada"])

    def test_subtecnica_sin_ficha_usa_la_del_padre(self):
        ids, r = self._ids({"mitre": ["T1110.002"], "familia": "acceso_credenciales", "servicio": "ssh"})
        self.assertEqual(ids[0], "mitre-T1110")
        self.assertTrue(r["anclada"])

    def test_tecnica_desconocida_deja_el_cupo_al_coseno(self):
        ids, r = self._ids({"mitre": ["T9999"], "familia": "acceso_credenciales", "servicio": "ssh"})
        self.assertFalse(r["anclada"])
        self.assertEqual(ids[0], "mapeo-acceso_credenciales")
        self.assertEqual(len(ids), 3)

    def test_alerta_sin_mitre_ni_familia_no_falla(self):
        ids, r = self._ids({"mitre": [], "familia": None, "servicio": "ssh"})
        self.assertFalse(r["anclada"])
        self.assertEqual(len(ids), 3)

    def test_etiqueta_ajena_a_la_familia_pone_el_mapeo_primero(self):
        c = [{"id": "mitre-T1021", "tipo": "mitre", "titulo": "T1021", "texto": "servicios remotos"},
             {"id": "mapeo-reconocimiento", "tipo": "mapeo", "titulo": "m", "texto": "recon"},
             {"id": "mitre-T1133", "tipo": "mitre", "titulo": "T1133", "texto": "externos"},
             {"id": "mapeo-servicio_expuesto", "tipo": "mapeo", "titulo": "m2", "texto": "expuesto"}]
        idx = rag.indexar(c, self.emb)
        f = lambda a: [d["id"] for d in rag.fichas_ancladas(a, None, idx)]
        self.assertEqual(f({"mitre": ["T1021.004"], "familia": "reconocimiento"}),
                         ["mapeo-reconocimiento", "mitre-T1021"])
        self.assertEqual(f({"mitre": ["T1133"], "familia": "servicio_expuesto"}),
                         ["mapeo-servicio_expuesto", "mitre-T1133"])

    def test_etiqueta_registrada_mantiene_la_mitre_primero(self):
        ids, _ = self._ids({"mitre": ["T1110.001"], "familia": "acceso_credenciales", "servicio": "ssh"})
        self.assertEqual(ids[:2], ["mitre-T1110", "mapeo-acceso_credenciales"])

    def test_sin_mitre_el_ancla_es_solo_el_mapeo(self):
        ids, r = self._ids({"mitre": [], "familia": "acceso_credenciales", "servicio": "ssh"})
        self.assertEqual(ids[0], "mapeo-acceso_credenciales")
        self.assertFalse(r["anclada"])

    def test_el_relleno_prefiere_una_d3fend(self):
        ids, _ = self._ids({"mitre": ["T1110"], "familia": "acceso_credenciales", "servicio": "ssh"})
        self.assertEqual(ids[2], "d3fend-D3-AL")          # aunque mitre-T1046 puntua mas por la consulta
        self.assertEqual(ids, ["mitre-T1110", "mapeo-acceso_credenciales", "d3fend-D3-AL"])

    def test_un_descarte_devuelve_solo_su_ficha(self):
        ids, r = self._ids({"mitre": ["T1110"], "familia": "acceso_credenciales"},
                           clase="fp_actividad_legitima")
        self.assertEqual(ids, ["descarte-origen-legitimo"])
        self.assertFalse(r["anclada"])

    def test_descarte_sin_su_ficha_en_el_indice_devuelve_vacio(self):
        idx = [d for d in self.idx if d["tipo"] != "descarte"]
        r = rag.consultar_conocimiento({"mitre": ["T1110"]}, idx, self.emb, clase="fp_actividad_legitima")
        self.assertEqual(r["pasajes"], [])

    def test_las_fichas_vuln_no_entran_en_el_conocimiento(self):
        ids, _ = self._ids({"mitre": ["T9999"], "familia": None, "servicio": "ssh"}, k=6)
        self.assertNotIn("vuln-objetivo-ssh", ids)
        self.assertEqual(rag.EXCLUIR_CONOCIMIENTO, ("regla", "vuln", "guia"))

    def test_indexar_embebe_titulo_y_texto(self):
        self.vistos.clear()
        rag.indexar([{"id": "x", "tipo": "mitre", "titulo": "T", "texto": "texto"}], self.emb)
        self.assertEqual(self.vistos, ["T. texto"])


class TestAgenticaSoloSinFichaExacta(unittest.TestCase):
    def setUp(self):
        emb = lambda textos: [[1.0, 0.5] for _ in textos]
        self.emb = emb
        self.idx = rag.indexar([
            {"id": "mitre-T1110", "tipo": "mitre", "titulo": "T1110", "texto": "fuerza bruta"},
            {"id": "d3fend-D3-AL", "tipo": "d3fend", "titulo": "D3-AL", "texto": "bloqueo"},
            {"id": "descarte-origen-legitimo", "tipo": "descarte", "titulo": "d", "texto": "legitimo"},
        ], emb)

    def _gen(self, llamadas):
        return lambda p: llamadas.append(p) or "Busqueda: contramedida bloqueo"

    def test_con_ficha_exacta_no_se_llama_al_modelo(self):
        llamadas = []
        r = rag.consultar_conocimiento({"mitre": ["T1110"], "servicio": "ssh"}, self.idx, self.emb,
                                       generador=self._gen(llamadas), k=3)
        self.assertEqual(llamadas, [])
        self.assertFalse(r["agentica"])
        self.assertTrue(r["anclada"])

    def test_sin_ficha_exacta_si_se_llama_al_modelo(self):
        llamadas = []
        r = rag.consultar_conocimiento({"mitre": [], "servicio": "ssh"}, self.idx, self.emb,
                                       generador=self._gen(llamadas), k=3)
        self.assertEqual(len(llamadas), 1)
        self.assertTrue(r["agentica"])
        self.assertFalse(r["anclada"])

    def test_un_descarte_no_llama_al_modelo(self):
        llamadas = []
        r = rag.consultar_conocimiento({"mitre": [], "servicio": "ssh"}, self.idx, self.emb,
                                       generador=self._gen(llamadas), k=3, clase="fp_actividad_legitima")
        self.assertEqual(llamadas, [])
        self.assertFalse(r["agentica"])


class TestCoberturaFamilias(unittest.TestCase):
    def test_el_corpus_real_cubre_cada_familia(self):
        self.assertEqual(rag.verificar_cobertura_familias(), [])

    def test_detecta_una_familia_sin_mapeo(self):
        p = rag.verificar_cobertura_familias(corpus=[], familias={"malware": {"mitre": ["T1014"]}})
        self.assertIn("malware", " ".join(p))

    def test_hay_una_guia_de_post_explotacion(self):
        self.assertIn("guia-post-explotacion",
                      {d["id"] for d in rag.cargar_corpus() if d["tipo"] == "guia"})
