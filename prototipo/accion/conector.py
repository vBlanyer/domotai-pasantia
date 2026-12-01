"""El conector: traduce la orden a un comando del catálogo y lo ejecuta por el ejecutor inyectado."""
import ipaddress, json, os, re, sys

from prototipo.accion import backends, fallos

_SEGURO = re.compile(r'^[A-Za-z0-9._:-]+\Z')   # IPs, puertos, nombres de servicio: sin metacaracteres de shell
_TASA_SEGURA = re.compile(r'^[0-9]{1,5}/(second|minute|hour|sec|min)\Z')

# Secretos del propio MDR que el subproceso (docker/ssh) NO necesita: se filtran de su entorno para no
# exponerlos vía /proc/<pid>/environ a un usuario local del nodo de gestión (endurecimiento V1.1 #3).
# Ni ssh ni docker exec leen ninguna variable del MDR: no se les pasa ninguna `TRIAJE_*`. Antes era una
# lista negra de cuatro secretos (clave de la traza, ancla, token y operadores de la consola), que dejaba
# pasar cualquier secreto nuevo; la prueba `test_ejecuta_con_entorno_filtrado_y_plazo` ya exigía esto.
_PREFIJO_PROPIO = "TRIAJE_"


def _env_filtrado():
    return {k: v for k, v in os.environ.items() if not k.startswith(_PREFIJO_PROPIO)}
# \Z (no $) para que un \n final no cuele -> separador de comandos en el shell remoto.


def ip_valida(ip):
    """`nodo_ip` debe ser una IP (v4/v6) real: se interpola SIN comillas en la línea SSH que corre por
    `sh -c` en el nodo de gestión (`comando_ssh_clave`/`ejecutor_ssh_lab`), así que un valor con
    metacaracteres (`;`, espacio, `#`, `$`…) sería inyección de comandos en el auditor. Una IP válida
    no puede contenerlos. A diferencia de `_params_seguros`, exige que SEA una IP, no solo el charset."""
    if not isinstance(ip, str):
        return False
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def render_comando(catalogo, accion_id, params, backend=None):
    cat = backends.catalogo_para_backend(catalogo, backend) if backend else catalogo
    return cat[accion_id]["comando"].format(**params)


def objetivo_presente(salida, params):
    """¿Sigue el objetivo (la IP de la conexión) en la SALIDA del listado de verificación de una acción
    transitoria (MATAR_CONEXION: `ss -tunap`)? Match de palabra completa y literal (como `grep -wF`),
    para que 192.168.1.10 NO case con 192.168.1.100. El match va sobre la salida —no sobre el rc de un
    pipe a grep— para que un fallo del listado (rc!=0) falle CERRADO en vez de leerse como «cortada»."""
    ip = (params or {}).get("ip")
    if not ip:
        return False
    return re.search(r'(?<![0-9A-Za-z_])' + re.escape(ip) + r'(?![0-9A-Za-z_])', salida or "") is not None

def _params_seguros(params):
    # además del charset: nada que empiece por "-" (evita que un valor se interprete como flag, p.ej. de iptables).
    # None se renderizaria como el texto "None" (y lo acepta _SEGURO): un parametro ausente no es seguro.
    for k, v in params.items():
        if v is None or str(v) == "None" or str(v).startswith("-"):
            return False
        s = str(v)
        if k == "tasa":
            if not _TASA_SEGURA.match(s):
                return False
        elif not _SEGURO.match(s):
            return False
    return True

def _resultado(orden, comando, rc, salida, exito, idempotente, timestamp):
    return {
        "decision_id": orden.get("decision_id"), "accion_id": orden.get("accion_id"),
        "nodo": orden.get("nodo_objetivo"), "comando_ejecutado": comando,
        "codigo_salida": rc, "salida": salida, "exito": exito,
        "idempotente": idempotente, "timestamp": timestamp,
        # `timestamp` es el de la alerta (compatibilidad); la hora real de la contención es esta.
        "ejecutado_en": ahora_iso(),
    }


def resultado_omitido(orden, motivo, timestamp, omitido="sin_aprovisionar", **extra):
    """Registro de ejecución de una orden que NO se intentó (fases 4 y 5 del plan de fallos): ninguna
    conexión salió; `omitido` dice por qué (sin_aprovisionar | sin_acceso | no_ejecutable | fuera_de_perfil)."""
    return {**_resultado(orden, None, None, f"no se intentó: {motivo}", False, False, timestamp),
            "omitido": omitido, **extra}


def ahora_iso():
    """Hora de pared en ISO 8601 UTC (con zona), para los campos «…_en» de la traza."""
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")

def resolver_ejecutor(orden, ejecutor):
    """Despacha el transporte específico del equipo (`api_https`, `docker_exec`, `ssh_windows`,
    `ssh_routeros`) cuando la orden lo declara y `ejecutor` es uno de los ejecutores SSH de
    producción (preservando ejecutores inyectados por pruebas unitarias)."""
    tr = (orden or {}).get("transporte")
    if tr not in ("api_https", "docker_exec", "ssh_windows", "ssh_routeros"):
        return ejecutor
    if ejecutor not in (ejecutor_ssh_clave, ejecutor_ssh_directo, _ejecutor_rearmable):
        return ejecutor
    from prototipo.accion import transportes
    modo = "directo" if ejecutor is ejecutor_ssh_directo else modo_actual()
    eq = {
        "nombre": orden.get("nodo_objetivo"),
        "backend": orden.get("backend") or backends.BACKEND_DEFECTO,
        "transporte": tr,
        "conexion_api": orden.get("conexion_api"),
    }
    return transportes.ejecutor_para_equipo(eq, modo)


def ejecutar_orden(orden, catalogo, ejecutor, timestamp):
    ejecutor = resolver_ejecutor(orden, ejecutor)
    cat = backends.catalogo_para_backend(catalogo, orden.get("backend")) if orden.get("backend") else catalogo
    acc = cat[orden["accion_id"]]
    if not ip_valida(orden.get("nodo_ip")):
        return _resultado(orden, None, -1, "nodo_ip rechazado: no es una IP valida", False, False, timestamp)
    if not _params_seguros(orden.get("params", {})):
        return _resultado(orden, None, -1, "params rechazados: caracteres no permitidos", False, False, timestamp)
    cmd_verif = acc["verificacion"].format(**orden["params"])
    # 1. Verificar-antes-de-actuar: si ya está en el estado deseado, no reejecutar (idempotencia).
    #    Solo aplica cuando la verificación representa un estado final persistente (p.ej. una regla
    #    de iptables). Para acciones con reversion:transitoria (MATAR_CONEXION), rc0 en la
    #    verificación significa "el estado indeseado aún existe" (la conexión sigue viva), no
    #    "ya se aplicó la acción" -> nunca se salta la ejecución por idempotencia.
    transitoria = acc.get("reversion") == "transitoria"
    # TRIAJE_FALLO_RAPIDO (fase 4 del plan de fallos): si la conexión ni entró en el equipo, las demás
    # llamadas a ESE equipo no pueden cambiar nada; se corta aquí (la escalada sigue igual).
    rapido = fallos.interruptor("TRIAJE_FALLO_RAPIDO")
    if not transitoria:
        rc_v, out_v = ejecutor(orden["nodo_ip"], cmd_verif)
        if rc_v == 0:
            return _resultado(orden, None, rc_v, out_v, True, True, timestamp)
        if rapido and fallos.no_entro(rc_v, out_v):
            return {**_resultado(orden, None, rc_v, out_v, False, False, timestamp), "sin_entrar": True}
    # 2. Ejecutar y volver a verificar para confirmar el efecto.
    cmd = render_comando(cat, orden["accion_id"], orden["params"])
    rc, out = ejecutor(orden["nodo_ip"], cmd)
    if rapido and fallos.no_entro(rc, out):
        return {**_resultado(orden, cmd, rc, out, False, False, timestamp), "sin_entrar": True}
    rc_v2, out_v2 = ejecutor(orden["nodo_ip"], cmd_verif)
    # El sentido de la verificación depende del tipo de acción. Persistente (regla de iptables): rc0 =
    # el estado DESEADO está presente = aplicada. Transitoria (MATAR_CONEXION): el listado (`ss -tunap`)
    # debe CORRER (rc0) y la conexión objetivo NO debe aparecer en la salida. Se mira la SALIDA, no el
    # rc de un pipe a grep: un fallo del listado (ss ausente rc127, SSH caído rc255, timeout rc124) da
    # rc!=0 y falla CERRADO —no se reporta contenido un corte que ni se pudo verificar (FAIL-OPEN)—.
    verif_ok = (rc_v2 == 0 and not objetivo_presente(out_v2, orden["params"])) if transitoria else (rc_v2 == 0)
    return _resultado(orden, cmd, rc, out, rc == 0 and verif_ok, False, timestamp)

def _main(argv):  # lee una orden de stdin y la ejecuta (frontera de proceso; futuro conector en Go)
    import os
    from prototipo.accion import catalogo as catm
    try:
        orden = json.loads(sys.stdin.read())
        cat = catm.cargar_catalogo(os.path.join(os.path.dirname(os.path.dirname(__file__)), "catalogo.yml"))
        r = ejecutar_orden(orden, cat, ejecutor_por_defecto(), argv[1] if len(argv) > 1 else "")
    except Exception as e:
        # Frontera FAIL-CLOSED (V1.1 #5 / pentest #19): una orden que NO SE PUEDE siquiera procesar
        # (JSON inválido, sin accion_id, acción fuera del catálogo) se reporta y sale != 0, en vez de
        # reventar con un traceback que delataría internals. OJO al contrato: un nodo_ip inválido o
        # unos params inseguros NO lanzan excepción — `ejecutar_orden` los rechaza EN BANDA (sin
        # ejecutar el comando) y devuelve {exito: False}, así que salen con 0; el llamador mira
        # `exito`, no solo el código de salida. El detalle va a stderr; stdout queda JSON limpio.
        print(f"[conector] orden no ejecutable: {e!r}", file=sys.stderr)
        print(json.dumps({"error": f"orden no ejecutable: {type(e).__name__}"}, ensure_ascii=False))
        return 1
    print(json.dumps(r, ensure_ascii=False))
    return 0

# ------------------------------------------------------------------ ejecutores SSH --
# Los dos ejecutan desde el auditor (el nodo de gestion) hacia el nodo objetivo. El primero es el
# del laboratorio tal como nacio: usuario y contrasena por defecto de Metasploitable, contrasena
# en el codigo y por la tuberia de sudo, y sin verificar la clave del host. Sirve para el
# laboratorio y para nada mas. El segundo es el diseno de produccion: usuario dedicado, clave en
# vez de contrasena, host conocido, y sudo restringido al sudoers que genera el catalogo
# (catalogo.sudoers), de modo que la frontera de privilegio en el nodo es exactamente el catalogo
# cerrado de acciones. Se aprovisiona con lab/scripts/aprovisionar-minimo-privilegio.sh.

_AUDITOR = "clab-red-cliente-auditor"   # valor por defecto: la red pequena

def nodo_gestion():
    """Contenedor desde el que el conector lanza el SSH (el nodo de gestion del cliente). Por defecto
    el auditor de la red pequena; el banco usa TRIAJE_NODO_GESTION=clab-banco-mdr-siem (H3)."""
    return os.environ.get("TRIAJE_NODO_GESTION", _AUDITOR)

PLAZO_SSH_S = 30     # ssh ya corta la conexión (plazo_conexion()); esto acota un comando remoto colgado
PLAZO_CONEXION_S = 5


def plazo_conexion():
    """ConnectTimeout de ssh en segundos: TRIAJE_SSH_PLAZO_CONEXION (entero de 1 a 20) o 5. El banco lo
    sube a 15: bajo una fuerza bruta contra el sshd del equipo, el SYN del MDR se perdía y a los 5 s el
    equipo se daba por inalcanzable. Por encima de 20 se comería el plazo total (PLAZO_SSH_S)."""
    v = (os.environ.get("TRIAJE_SSH_PLAZO_CONEXION") or "").strip()
    return int(v) if v.isdigit() and 1 <= int(v) <= 20 else PLAZO_CONEXION_S

def _ssh_en_auditor(linea):
    import subprocess
    try:
        cp = subprocess.run(["docker", "exec", nodo_gestion(), "sh", "-c", linea], capture_output=True,
                            text=True, timeout=PLAZO_SSH_S, env=_env_filtrado())
    except subprocess.TimeoutExpired:
        return (124, f"sin respuesta en {PLAZO_SSH_S} s")          # 124: el código de timeout(1)
    except OSError as e:                                            # docker ausente o no ejecutable
        return (127, f"no se pudo lanzar docker: {e}")
    return (cp.returncode, cp.stdout + cp.stderr)

def ejecutor_ssh_lab(nodo_ip, comando):  # el ejecutor del laboratorio (se valida en vivo, no en unittest)
    ssh = (f"ssh -o StrictHostKeyChecking=no -o ConnectTimeout={plazo_conexion()} "
           "-o HostKeyAlgorithms=+ssh-rsa -o PubkeyAuthentication=no "
           "-o PreferredAuthentications=password")
    remoto = f"echo msfadmin | sudo -S {comando}"
    return _ssh_en_auditor(f"sshpass -p msfadmin {ssh} msfadmin@{nodo_ip} \"{remoto}\"")

SSH_USUARIO = os.environ.get("TRIAJE_SSH_USUARIO", "triaje")
SSH_CLAVE = os.environ.get("TRIAJE_SSH_CLAVE", "/root/.ssh/triaje")
SSH_KNOWN_HOSTS = os.environ.get("TRIAJE_SSH_KNOWN_HOSTS", "/root/.ssh/known_hosts_triaje")

def _opt_puerto(puerto):
    """`-p N` solo si hay un puerto distinto de 22 (validado como entero: va en la línea de ssh)."""
    return [] if puerto is None or int(puerto) == 22 else ["-p", str(int(puerto))]


def _claves(claves=None, clave=SSH_CLAVE):
    """Claves que ofrece el conector: las dadas, o la actual más la nueva si hay una rotación en curso
    (así ningún equipo pierde el acceso a medias: unos ya tienen la nueva, otros aún la vieja)."""
    if claves:
        return list(claves)
    from prototipo.accion import conectividad
    return [clave, clave + ".nueva"] if clave == SSH_CLAVE and conectividad.cargar_rotacion() else [clave]


# #13 de la revisión del 15/11: con clave (modos clave y directo) el sudoers solo permite el envoltorio
# mdr-accion, que valida cada argumento contra el catálogo; el modo contraseña del laboratorio no cambia.
from prototipo.accion.catalogo import ENVOLTORIO_RUTA as _ENVOLTORIO
_PREFIJO_SUDO = f"LC_ALL=C sudo -S {_ENVOLTORIO}"


def comando_ssh_clave(nodo_ip, comando, usuario=SSH_USUARIO, clave=SSH_CLAVE, known_hosts=SSH_KNOWN_HOSTS, puerto=None,
                      sudo=True, claves=None):
    """La linea que ejecuta el auditor. Separada del ejecutor para poder probar lo que importa sin
    laboratorio: que no viaje ninguna contrasena, que la clave del host se verifique contra un
    fichero conocido, que ssh no pueda quedarse preguntando (BatchMode) y que sudo falle en vez
    de esperar una contrasena (ssh -n cierra la entrada; el sudo 1.6 del objetivo no tiene -n)."""
    # ssh -n cierra la entrada de TODA la sesion: asi sudo -S encuentra EOF y falla en vez de
    # esperar, sin pegar un '</dev/null' al comando, que en una verificacion con tuberia
    # ('iptables -L -n | grep ip') se lo llevaria el grep y dejaria la verificacion siempre falsa.
    ids = " ".join(f"-i {c}" for c in _claves(claves, clave))
    ssh = (f"ssh -n {ids} -o IdentitiesOnly=yes -o BatchMode=yes -o PasswordAuthentication=no "
           f"-o StrictHostKeyChecking=yes -o UserKnownHostsFile={known_hosts} -o ConnectTimeout={plazo_conexion()} "
           "-o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa"
           + "".join(f" {x}" for x in _opt_puerto(puerto)))
    # sin sudo: lo que el usuario del conector hace con su propia cuenta (listar sus permisos con
    # `sudo -l`, o mantener su authorized_keys al rotar la clave). Nunca un comando del catálogo.
    # LC_ALL=C: sudo y el comando responden en inglés, sea cual sea el idioma del equipo, para que la
    # clasificación del fallo (accion/fallos) no dependa de él. No cambia lo que el sudoers permite.
    remoto = f"{_PREFIJO_SUDO} {comando}" if sudo else comando
    return f"{ssh} {usuario}@{nodo_ip} \"{remoto}\""

def _ajustes(nodo_ip, usuario=None, puerto=None):
    """Usuario y puerto para `nodo_ip`: los dados (prueba de unos ajustes candidatos), si no los de la
    consola (accion/conectividad, TRIAJE_CONECTIVIDAD), si no los del entorno."""
    from prototipo.accion import conectividad
    u, p = conectividad.ajustes_de(nodo_ip)
    return usuario or u or SSH_USUARIO, puerto if puerto is not None else p


def ejecutor_ssh_clave(nodo_ip, comando, usuario=None, puerto=None, sudo=True, claves=None):
    u, p = _ajustes(nodo_ip, usuario, puerto)
    return _ssh_en_auditor(comando_ssh_clave(nodo_ip, comando, usuario=u, puerto=p, sudo=sudo, claves=claves))


def _args_ssh_directo(nodo_ip, comando, usuario=SSH_USUARIO, clave=SSH_CLAVE, known_hosts=SSH_KNOWN_HOSTS, puerto=None,
                      sudo=True, claves=None):
    """argv del SSH directo desde el HOST del daemon (modo `directo`): mismas opciones endurecidas
    que comando_ssh_clave, pero como lista (sin `sh -c`: nada que inyectar en un shell local).
    Aquí `clave` y `known_hosts` son rutas del HOST (TRIAJE_SSH_CLAVE/TRIAJE_SSH_KNOWN_HOSTS)."""
    ids = [x for c in _claves(claves, clave) for x in ("-i", c)]
    return ["ssh", "-n", *ids, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "PasswordAuthentication=no", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts}", "-o", f"ConnectTimeout={plazo_conexion()}",
            "-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
            *_opt_puerto(puerto), f"{usuario}@{nodo_ip}", f"{_PREFIJO_SUDO} {comando}" if sudo else comando]


def ejecutor_ssh_directo(nodo_ip, comando, usuario=None, puerto=None, sudo=True, claves=None):
    """SSH directo desde el host del daemon, SIN `docker exec` a un nodo de gestión: para desplegar
    en una VM/bare-metal sin Docker (v2 adelantado; la demo portátil demostró que esta era la única
    dependencia de plataforma del camino de contención)."""
    import subprocess
    try:
        u, p = _ajustes(nodo_ip, usuario, puerto)
        cp = subprocess.run(_args_ssh_directo(nodo_ip, comando, usuario=u, puerto=p, sudo=sudo, claves=claves),
                            capture_output=True, text=True,
                            timeout=PLAZO_SSH_S, env=_env_filtrado())
    except subprocess.TimeoutExpired:
        return (124, f"sin respuesta en {PLAZO_SSH_S} s")          # 124: el código de timeout(1)
    except OSError as e:                                            # ssh ausente o no ejecutable
        return (127, f"no se pudo lanzar ssh: {e}")
    return (cp.returncode, cp.stdout + cp.stderr)

def _clave_aprovisionada():
    import subprocess
    try:
        return subprocess.run(["docker", "exec", nodo_gestion(), "test", "-f", SSH_CLAVE],
                              capture_output=True, env=_env_filtrado()).returncode == 0
    except OSError:
        return False

def _ejecutor_sin_configurar(nodo_ip, comando):
    """Ejecutor FAIL-CLOSED: no ejecuta nada y devuelve un error. Es el que se usa cuando no hay ni
    clave aprovisionada ni modo explícito, para NO contener con la credencial de laboratorio."""
    return (126, "conector sin configurar: genera la clave del conector en la vista Conectividad "
                 "(con TRIAJE_SSH_MODO=directo)")

def _ejecutor_rearmable(nodo_ip, comando):
    """Ejecutor FAIL-CLOSED que se REARMA: mientras no haya clave rechaza como `_ejecutor_sin_configurar`;
    en cuanto la clave del conector existe (p. ej. generada desde la vista Conectividad, sin reiniciar el
    daemon), delega en el ejecutor con clave. Nunca cae a la contraseña del laboratorio."""
    modo = modo_actual()
    if modo == "clave":
        return ejecutor_ssh_clave(nodo_ip, comando)
    if modo == "directo":
        return ejecutor_ssh_directo(nodo_ip, comando)
    return _ejecutor_sin_configurar(nodo_ip, comando)


def ejecutor_por_defecto(escribir=print):
    """TRIAJE_SSH_MODO=clave|password decide; si no, la clave SI está aprovisionada en el auditor.
    FAIL-CLOSED: sin clave y sin modo explícito NO se cae a la contraseña del laboratorio (msfadmin)
    —eso escondería una produccion mal configurada tras una credencial que no deberia existir—; se
    devuelve un ejecutor que rechaza. El laboratorio opta a la contraseña con TRIAJE_SSH_MODO=password."""
    modo = os.environ.get("TRIAJE_SSH_MODO")
    if modo == "password":
        return ejecutor_ssh_lab
    if modo == "directo":
        # SSH desde el PROPIO host (sin Docker). Fail-closed: sin la clave en el host no se
        # degrada a otro modo — se rechaza, igual que el resto de configuraciones a medias.
        if not os.path.isfile(SSH_CLAVE):
            escribir(f"[ERROR] TRIAJE_SSH_MODO=directo sin clave en {SSH_CLAVE} (ruta del HOST): "
                     "no se ejecutara ninguna contencion hasta que exista (genérala desde la vista "
                     "Conectividad o fija TRIAJE_SSH_CLAVE/TRIAJE_SSH_KNOWN_HOSTS).")
            return _ejecutor_rearmable
        return ejecutor_ssh_directo
    if modo == "clave" or _clave_aprovisionada():
        return ejecutor_ssh_clave
    escribir("[ERROR] conector sin clave y sin TRIAJE_SSH_MODO: no se ejecutara ninguna contencion hasta "
             "que exista. Fija TRIAJE_SSH_MODO=directo (sudo mdr configurar) y genera la clave en la vista "
             "Conectividad.")
    return _ejecutor_rearmable

# ---------------------------------------------------------- consola de conectividad (visor) --
def modo_actual():
    """El modo que usará el conector, sin efectos ni avisos: «password» (laboratorio), «directo»
    (desde el host), «clave» (vía nodo de gestión) o «sin_configurar» (fail-closed)."""
    modo = os.environ.get("TRIAJE_SSH_MODO")
    if modo == "password":
        return "password"
    if modo == "directo":
        return "directo" if os.path.isfile(SSH_CLAVE) else "sin_configurar"
    if modo == "clave" or _clave_aprovisionada():
        return "clave"
    return "sin_configurar"


def ejecutor_con(modo, usuario=None, puerto=None, sudo=True, claves=None):
    """Ejecutor para PROBAR unos ajustes candidatos (antes de guardarlos). Solo en los modos con clave:
    el de laboratorio no admite ajustes y sin configurar no ejecuta nada. `sudo=False` para lo que el
    usuario del conector hace con su propia cuenta; `claves` para entrar con una clave concreta (rotación)."""
    if modo == "clave":
        return lambda ip, cmd: ejecutor_ssh_clave(ip, cmd, usuario=usuario, puerto=puerto, sudo=sudo, claves=claves)
    if modo == "directo":
        return lambda ip, cmd: ejecutor_ssh_directo(ip, cmd, usuario=usuario, puerto=puerto, sudo=sudo, claves=claves)
    return _ejecutor_sin_configurar


def correr_donde_las_claves(modo):
    """`correr(args, entrada=None) -> (rc, salida)` donde viven la clave y el known_hosts del conector:
    en el nodo de gestión (modo clave, `docker exec -i`) o en el propio host (modo directo). Sin
    shell: la lista de argumentos va tal cual."""
    import subprocess

    def correr(args, entrada=None):
        argv = list(args) if modo == "directo" else ["docker", "exec", "-i", nodo_gestion(), *args]
        try:
            cp = subprocess.run(argv, input=entrada, capture_output=True, text=True, timeout=PLAZO_SSH_S,
                                env=_env_filtrado())
        except subprocess.TimeoutExpired:
            return 124, f"sin respuesta en {PLAZO_SSH_S} s"
        except OSError as e:
            return 127, f"no se pudo lanzar: {e}"
        return cp.returncode, cp.stdout + cp.stderr
    return correr


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
