# Lanzador de ataques del banco v2 — plan de implementación

> **Para agentes:** SUB-SKILL OBLIGATORIA: superpowers:subagent-driven-development (recomendada) o
> superpowers:executing-plans para ejecutarlo tarea a tarea. Los pasos usan casillas (`- [ ]`).

**Objetivo:** mejorar la consola del lanzador, ampliar el catálogo de ataques (lateral, cadena de 3
familias, bloqueo de cuenta) y dar a cada servicio un ataque que el MDR detecte, con su regla de Wazuh.

**Arquitectura:** solo el laboratorio. Una capa narradora pura (`lab/banco/consola.py`), ataques nuevos en
`lab/banco/casos.py`/`demo.py`, subcomandos en `banco.sh`, y reglas/decoders en `lab/wazuh/`. No se toca el
motor ni el visor.

**Tecnología:** Python 3 (unittest), XML de reglas/decoders de Wazuh.

**Spec:** [diseno-banco-ataques.md](diseno-banco-ataques.md).

## Global Constraints

- Rama `feat/banco-ataques` desde `main`. Commits terminados en
  `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`. Push solo con permiso del usuario.
- **No tocar el motor ni el visor** (`prototipo/`, `visor/`): solo `lab/banco/` y `lab/wazuh/`.
- Biblioteca estándar de Python (lo que se copia a la imagen `banco-nodo` es autónomo).
- No inventar familias del MDR: cada ataque se mapea a una de las 10 vía el grupo de su regla
  (`adaptador_wazuh.familia_de`). `servicio_expuesto` NO es alcanzable sin tocar el motor → los servicios
  contenidos (SWIFT, HSM) van a `reconocimiento`.
- No romper lo que hay: `menu`, `tanda_automatica`, `tanda_continua` y `lab/banco/tests` siguen pasando;
  los casos `vivo` de la regresión mantienen `deshacer` y `CLAVES_VIVO`.
- Las reglas nuevas van en `lab/wazuh/local_rules_banco.xml`; sus decoders en `local_decoder_banco.xml`.
- Textos en español.

## Review Focus

1. Un ataque de servicio contra un nodo que **no** presta ese servicio (p. ej. SWIFT contra core-db) no se
   ofrece / no se lanza (Task 2 y Task 4).
2. El mapa familia→respuesta de la consola **no deriva** del motor: una prueba lo ancla (Task 1).
3. La campaña **cadena** usa la **misma IP externa** en los tres pasos y NO incluye exfiltración (Task 3).
4. `tanda_continua` con los ataques nuevos en el pool no deja alias ni reglas colgando tras Ctrl+C (Task 4).
5. Los decoders nuevos extraen el `srcip` del atacante; sin él, el MDR no sabría a quién bloquear (Task 2).

---

### Task 1: la consola (`consola.py`), anclada al motor

**Ficheros:**
- Crear: `lab/banco/consola.py`
- Prueba: `lab/banco/tests/test_consola.py`

**Interfaces producidas:**
- `RESPUESTA_FAMILIA: dict[str, str]` — familia → una frase de qué hace el MDR (las 10 familias), p. ej.
  `"acceso_credenciales": "bloquea la IP del atacante (automática)"`,
  `"explotacion_conocida": "enruta a appsec (no se bloquea)"`,
  `"abuso_de_cuenta": "bloquea la cuenta (espera a un analista)"`.
- `cabecera(n: int, familia: str, origen: str, destino: str, servicio: str|None) -> str`:
  `"▶ [n] FAMILIA · origen → destino · servicio"` + segunda línea `"   espera del MDR: <RESPUESTA_FAMILIA>"`.
- `linea_paso(clase: str, texto: str) -> str`: `clase` ∈ {"prepara","deshace"} → `"   · {clase}: {texto}"`.
- `resumen(tally_familia: dict, tally_servicio: dict, tally_origen: dict, total: int) -> list[str]`:
  líneas de «Resumen» con tres cortes (por familia, por servicio, por origen) y el total.

- [ ] **Paso 1: pruebas (rojo)** en `test_consola.py`:
  - `test_cabecera_lleva_familia_origen_destino_servicio_y_la_respuesta_del_mdr`.
  - `test_respuesta_cubre_las_diez_familias`: `set(RESPUESTA_FAMILIA) == set(familias)` donde `familias`
    sale de `prototipo/familias.yml` (las claves del YAML). **Ancla:** si el motor añade/quita una familia,
    falla.
  - `test_la_respuesta_coincide_con_la_accion_del_motor`: para cada familia soportada
    (`nivel: actuar|triar_y_enrutar` en `familias.yml`), la frase de `RESPUESTA_FAMILIA` menciona
    «enruta» si y solo si `familias.yml` marca `nivel: triar_y_enrutar`. (Lee el YAML; no importa el motor.)
  - `test_resumen_tiene_los_tres_cortes_y_el_total`.
- [ ] **Paso 2:** `python3 -m unittest lab.banco.tests.test_consola` → falla.
- [ ] **Paso 3:** implementar `consola.py`. `RESPUESTA_FAMILIA` es una tabla fija del lab; la prueba la ata
  a `familias.yml` para que no derive.
- [ ] **Paso 4:** la misma orden → OK.
- [ ] **Paso 5:** commit `feat(banco): consola del lanzador anclada al motor`.

### Task 2: ataques por servicio + reglas y decoders de Wazuh

**Ficheros:**
- Modificar: `lab/banco/casos.py` (funciones de ataque por servicio + entradas de catálogo),
  `lab/wazuh/local_rules_banco.xml` (reglas `ossec-db`, `ossec-swift`, `ossec-hsm`),
  `lab/wazuh/local_decoder_banco.xml` (decoders `ossec-swift`, `ossec-hsm` con `srcip`)
- Prueba: `lab/banco/tests/test_casos.py` (ampliar), `lab/banco/tests/test_reglas_wazuh.py` (ampliar)

**Interfaces producidas (en `casos.py`):**
- `_ataque_db(origen, destino_ip, puerto=1521)`, `_ataque_swift(origen, destino_ip, puerto=48002)`,
  `_ataque_hsm(origen, destino_ip, puerto=9000)`: cada uno devuelve `(origen_nodo, cmd)` donde `cmd`
  escribe en `/var/log/banco/auth.log` del destino una línea con su `program_name` y, para SWIFT/HSM, el
  `src=<ip>` del atacante (el reenviador `--auth` la manda tal cual, como `ossec-ids`/`ossec-vt`).
- `SERVICIOS_ATACABLES: dict[int, dict]` — puerto → `{clave, titulo, fn, bloquea, familia}` para 1521
  (explotacion_conocida, no bloquea), 48002 y 9000 (reconocimiento, bloquea).
- Las líneas inyectadas:
  - `ossec-db[PID]: sql injection attempt on 1521: "' OR '1'='1"` (grupo `attack` → explotacion_conocida).
  - `ossec-swift[PID]: unauthorized gateway probe on 48002: src=<ip>` (grupo `recon` → reconocimiento).
  - `ossec-hsm[PID]: unauthorized key access on 9000: src=<ip>` (grupo `recon` → reconocimiento).

**Interfaces producidas (Wazuh):**
- Reglas 100310 (`ossec-db`, grupo `attack`), 100210-bis o 100220 (`ossec-swift`, grupo `recon`), 100221
  (`ossec-hsm`, grupo `recon`). Decoders `banco-db`, `banco-swift`, `banco-hsm` (los dos últimos sacan
  `srcip` con `order`).

- [ ] **Paso 1: pruebas (rojo):**
  - En `test_casos.py`:
    - `test_ataque_db_escribe_la_firma_sql_en_el_auth_log_del_destino`.
    - `test_ataque_swift_y_hsm_llevan_el_srcip_del_atacante`.
    - `test_servicios_atacables_cubre_los_puertos_1521_48002_9000`.
  - En `test_reglas_wazuh.py`:
    - `test_fragmento_bien_formado` ya existe (sigue pasando con lo nuevo).
    - `test_reglas_de_servicio_mapean_a_la_familia_esperada`: construye una alerta sintética
      `{"rule": {"groups": [...]}}` por cada regla nueva y comprueba que
      `adaptador_wazuh.familia_de` da `explotacion_conocida` (db) y `reconocimiento` (swift, hsm).
    - `test_decoders_de_swift_y_hsm_declaran_srcip`.
- [ ] **Paso 2:** `python3 -m unittest lab.banco.tests.test_casos lab.banco.tests.test_reglas_wazuh` → falla.
- [ ] **Paso 3:** implementar las funciones, las reglas y los decoders.
- [ ] **Paso 4:** las mismas → OK.
- [ ] **Paso 5:** commit `feat(banco): ataques por servicio (SQLi, SWIFT, HSM) con sus reglas`.

### Task 3: campañas lateral, cadena y bloqueo de cuenta

**Ficheros:**
- Modificar: `lab/banco/casos.py` (`campana_lateral`, `campana_cadena`, `ataque_bloqueo_cuenta`),
  `lab/banco/demo.py` (runner de campañas), `lab/banco/banco.sh` (`atacar lateral|cadena`)
- Prueba: `lab/banco/tests/test_demo.py` (ampliar)

**Interfaces producidas:**
- `casos.campana_lateral(origen_nodo, destino_nodo) -> list[dict]`: dos casos — (1) comprometer el origen
  (acceso consumado en él), (2) `caso_a_medida("fuerza_bruta", origen_nodo, <ip origen>, destino_nodo,
  <ip destino>)`. El `origen` del 2.º es la IP del equipo comprometido, no una IP externa.
- `casos.campana_cadena(destino_nodo, src_ip=IP_EXTERNA) -> list[dict]`: tres casos desde la **misma**
  `src_ip` — recon, fuerza bruta, acceso consumado contra `destino_nodo`. **No** incluye exfiltración.
- `casos.ataque_bloqueo_cuenta(destino, usuario, ejecutar)`: inyecta una línea `ossec-lockout[PID]:
  account locked: user=<usuario> after N failures` → regla con grupo `account_changed` (de los que
  `familia_de` mapea a `abuso_de_cuenta`), respuesta FORZAR_CAMBIO_PASS con analista. La regla y su decoder
  van con las de la Task 2 (mismo patrón).
- `demo.lanzar_campana(casos_lista, ejecutar, dormir, escribir, gap) -> dict`: ejecuta los pasos en orden
  con la consola (Task 1), devuelve `{pasos, tally}`.

- [ ] **Paso 1: pruebas (rojo)** con `ejecutar`/`escribir`/`dormir` falsos:
  - `test_campana_lateral_comete_el_origen_y_luego_ataca_desde_el`: el 2.º caso tiene `origen` = IP del
    nodo origen (no `IP_EXTERNA`) y `destino_ip` = IP del destino.
  - `test_campana_cadena_son_tres_pasos_desde_la_misma_ip_sin_exfil`: 3 casos, todos con el mismo
    `origen`, familias recon/fuerza_bruta/acceso; ninguno es exfiltración.
  - `test_lanzar_campana_narra_cada_paso_y_cuenta`: usa `consola.cabecera` (aparece en lo escrito) y el
    tally tiene 3 entradas.
  - `test_bloqueo_de_cuenta_se_mapea_a_abuso_de_cuenta` (vía `familia_de` sobre su grupo).
- [ ] **Paso 2:** `python3 -m unittest lab.banco.tests.test_demo` → falla.
- [ ] **Paso 3:** implementar las campañas, el runner y los subcomandos de `banco.sh`
  (`atacar lateral [origen] [destino]`, `atacar cadena [destino]`).
- [ ] **Paso 4:** la misma → OK.
- [ ] **Paso 5:** commit `feat(banco): campañas lateral y cadena, y bloqueo de cuenta`.

### Task 4: integrar la consola y los ataques nuevos en menú, auto y soak

**Ficheros:**
- Modificar: `lab/banco/demo.py` (`lanzar`/`tanda_automatica`/`tanda_continua`/`elegir_a_medida` usan la
  consola; los ataques de servicio entran en `tipos_para`/`a medida` y el lateral en el pool del soak)
- Prueba: `lab/banco/tests/test_demo.py` (ampliar), `lab/banco/tests/test_casos.py` (regresión)

**Interfaces consumidas:** `consola.*` (Task 1), `SERVICIOS_ATACABLES`, `campana_lateral` (Tasks 2-3).

- [ ] **Paso 1: pruebas (rojo):**
  - `test_el_menu_a_medida_ofrece_el_ataque_de_servicio_solo_en_su_puerto`: contra swift-alliance aparece
    el ataque SWIFT; contra core-db no aparece SWIFT (Review Focus 1).
  - `test_la_tanda_continua_incluye_el_lateral_en_el_pool_y_restaura` (con `vueltas=1`, `ejecutar` falso):
    el lateral aparece y al terminar no quedan pasos sin su restauración.
  - `test_auto_y_continuo_usan_la_consola`: la cabecera `▶` aparece en lo escrito.
  - Regresión: `test_casos.py` y `test_demo.py` existentes siguen en verde (menú/auto no cambian de
    contrato; los casos `vivo` conservan `deshacer`).
- [ ] **Paso 2:** `python3 -m unittest lab.banco.tests.test_demo lab.banco.tests.test_casos` → falla en las nuevas.
- [ ] **Paso 3:** integrar.
- [ ] **Paso 4:** `python3 -m unittest discover -s lab/banco/tests -t .` → OK.
- [ ] **Paso 5:** commit `feat(banco): consola y ataques nuevos en menú, auto y soak`.

### Task 5: comprobación en vivo, documentación y cierre

**Ficheros:**
- Modificar: `lab/banco/README.md`, `RUNBOOK.md`, `CHANGELOG.md`

- [ ] **Paso 1: en vivo, solo con permiso del usuario** (exige su banco y Wazuh; recargar reglas):
  - `banco.sh atacar cadena web-banking`: la consola del MDR muestra la cadena (necesita la rama
    `feat/correlacion-cadena` para la etiqueta; sin ella, tres incidentes del mismo origen).
  - `banco.sh atacar lateral taquilla web-banking`: el ataque sale de taquilla.
  - Un ataque de servicio de cada tipo (SQLi a core-db → enrutada; SWIFT/HSM → BLOQUEAR_IP): disparan su
    regla en Wazuh y el MDR los clasifica.
- [ ] **Paso 2:** documentación: `lab/banco/README.md` (nuevos subcomandos y ataques), `RUNBOOK.md`
  (recargar reglas tras tocar Wazuh), `CHANGELOG.md` (sección «Añadido» de «Sin publicar»).
- [ ] **Paso 3:** suite completa `python3 -m unittest discover -s lab/banco/tests -t .` → OK.
- [ ] **Paso 4:** commit `docs(banco): ataques v2 en README, RUNBOOK y CHANGELOG`.
