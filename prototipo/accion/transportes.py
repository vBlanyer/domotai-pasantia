"""Transportes multi-dispositivo del conector MDR (SSH POSIX, Windows OpenSSH, MikroTik RouterOS, API HTTPS, Docker).

Mantiene intactos los modos SSH endurecidos (`ssh_clave` y `ssh_directo`) y añade soporte modular para
equipos heterogéneos de la red sin guardar nunca secretos en claro en disco ni en el navegador:
- `api_https` lee tokens únicamente desde la variable de entorno referenciada por `secreto_env`
  (fail-closed si la variable no existe en el proceso del daemon).
- `ssh_windows` invoca exclusivamente `C:\\ProgramData\\MDR\\mdr-accion.ps1` (envoltorio tipado).
- `ssh_routeros` solo permite prefijos cerrados de RouterOS sin metacaracteres de encadenamiento.
- `docker_exec` ejecuta sin shell intermedio sobre contenedores gestionados localmente.
"""
import json
import os
import re
import shlex
import ssl
import subprocess
import urllib.error
import urllib.request

from prototipo.accion import conector

TRANSPORTES = {
    "ssh_clave": {
        "id": "ssh_clave",
        "nombre": "SSH · vía nodo de gestión",
        "descripcion": "SSH por clave pública desde el nodo de gestión hacia /usr/local/sbin/mdr-accion.",
        "requiere_api": False,
    },
    "ssh_directo": {
        "id": "ssh_directo",
        "nombre": "SSH · directo desde el host",
        "descripcion": "SSH por clave pública directo desde el servidor del MDR hacia mdr-accion.",
        "requiere_api": False,
    },
    "ssh_windows": {
        "id": "ssh_windows",
        "nombre": "Windows · OpenSSH + mdr-accion.ps1",
        "descripcion": "OpenSSH Server en Windows ejecutando el envoltorio PowerShell C:\\ProgramData\\MDR\\mdr-accion.ps1.",
        "requiere_api": False,
    },
    "ssh_routeros": {
        "id": "ssh_routeros",
        "nombre": "MikroTik · SSH RouterOS (usuario acotado)",
        "descripcion": "SSH por clave hacia RouterOS sin sudo, con grupo restringido a address-list y filter.",
        "requiere_api": False,
    },
    "api_https": {
        "id": "api_https",
        "nombre": "API REST HTTPS (pfSense / OPNsense / FortiGate)",
        "descripcion": "Integración por API HTTPS con TLS verificado y token leído desde variable de entorno (sin secretos en disco).",
        "requiere_api": True,
    },
    "docker_exec": {
        "id": "docker_exec",
        "nombre": "Contenedor local (docker exec)",
        "descripcion": "Ejecución directa en un contenedor local sin servidor SSH (laboratorio o nodos efímeros).",
        "requiere_api": False,
    },
}

_ROUTEROS_PERMITIDOS = (
    "/ip firewall address-list add ",
    "/ip firewall address-list remove ",
    "/ip firewall address-list print ",
    "/ip firewall filter add ",
    "/ip firewall filter remove ",
    "/ip firewall filter print ",
    "/system resource print",
)
_ROUTEROS_PELIGRO = re.compile(r"[;|&`$<>]|\r|\n")
_CONTENEDOR_SEGURO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
ENVOLTORIO_WIN = r"C:\ProgramData\MDR\mdr-accion.ps1"


def listar_transportes():
    return list(TRANSPORTES.values())


def validar_comando_routeros(cmd):
    c = (cmd or "").strip()
    if not c or _ROUTEROS_PELIGRO.search(c):
        return False
    return any(c.startswith(p) for p in _ROUTEROS_PERMITIDOS)


def ejecutor_docker(contenedor):
    """Ejecuta comandos del catálogo dentro de un contenedor local usando mdr-accion sin shell."""
    if not _CONTENEDOR_SEGURO.match(str(contenedor or "")):
        return lambda _ip, _cmd: (126, "nombre de contenedor no válido")

    def _run(_ip, comando):
        try:
            partes = shlex.split(comando)
        except ValueError:
            return (126, "comando malformado")
        try:
            cp = subprocess.run(
                ["docker", "exec", contenedor, conector._ENVOLTORIO, *partes],
                capture_output=True, text=True, timeout=conector.PLAZO_SSH_S,
                env=conector._env_filtrado(),
            )
            return (cp.returncode, cp.stdout + cp.stderr)
        except subprocess.TimeoutExpired:
            return (124, f"sin respuesta en {conector.PLAZO_SSH_S} s")
        except OSError as e:
            return (127, f"no se pudo lanzar docker: {e}")

    return _run


def ejecutor_ssh_windows(modo, usuario=None, puerto=None):
    """Invoca C:\\ProgramData\\MDR\\mdr-accion.ps1 sobre OpenSSH endurecido (sin sudo)."""
    base = conector.ejecutor_con(modo, usuario=usuario, puerto=puerto, sudo=False)

    def _run(ip, comando):
        if any(ch in comando for ch in (";", "|", "&", "`", "$", "\n", "\r")):
            return (126, "comando rechazado por caracteres no permitidos en Windows")
        remoto = f"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {ENVOLTORIO_WIN} {comando}"
        return base(ip, remoto)

    return _run


def ejecutor_ssh_routeros(modo, usuario=None, puerto=None):
    """Ejecuta comandos cerrados de MikroTik RouterOS por SSH por clave (sin sudo)."""
    base = conector.ejecutor_con(modo, usuario=usuario, puerto=puerto, sudo=False)

    def _run(ip, comando):
        if not validar_comando_routeros(comando):
            return (126, "comando fuera de la lista blanca de RouterOS")
        return base(ip, comando)

    return _run


def _ssl_ctx(verificar_tls):
    if verificar_tls:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def ejecutor_api_https(backend, conexion_api, _abrir=urllib.request.urlopen):
    """Ejecutor API REST para OPNsense, pfSense y FortiGate. Fail-closed si falta `secreto_env`."""
    cfg = conexion_api or {}
    url_base = str(cfg.get("url") or "").rstrip("/")
    env_var = str(cfg.get("secreto_env") or "").strip()
    verificar_tls = cfg.get("verificar_tls", True) is not False

    def _run(_ip, comando):
        if not url_base:
            return (126, "conexion_api.url no configurada para este equipo")
        secreto = os.environ.get(env_var) if env_var else None
        if not secreto:
            return (126, f"credencial API ausente: define la variable de entorno {env_var or '(sin secreto_env)'} en el daemon")
        partes = comando.strip().split()
        if len(partes) < 2 or partes[0] != "api":
            return (126, "orden no reconocida para transporte api_https")
        op = partes[1]
        arg = partes[2] if len(partes) > 2 else ""
        ctx = _ssl_ctx(verificar_tls)
        try:
            if backend == "opnsense_api":
                return _opnsense(url_base, secreto, op, arg, ctx, _abrir)
            if backend == "pfsense_api":
                return _pfsense(url_base, secreto, op, arg, ctx, _abrir)
            if backend == "fortigate_api":
                return _fortigate(url_base, secreto, op, arg, ctx, _abrir)
            return (126, f"backend API no soportado: {backend}")
        except urllib.error.HTTPError as e:
            return (1, f"HTTP {e.code}")
        except Exception as e:
            return (124, f"error de conexión API: {type(e).__name__}")

    return _run


def _opnsense(url_base, secreto, op, arg, ctx, _abrir):
    import base64
    # secreto en formato "key:secret"
    auth = base64.b64encode(secreto.encode("utf-8")).decode("ascii")
    headers = {"Authorization": f"Basic {auth}", "Content-Type": "application/json"}
    if op == "add_ip":
        req = urllib.request.Request(f"{url_base}/api/firewall/alias_util/add/mdr_bloqueados",
                                     json.dumps({"address": arg}).encode(), headers, method="POST")
    elif op == "del_ip":
        req = urllib.request.Request(f"{url_base}/api/firewall/alias_util/delete/mdr_bloqueados",
                                     json.dumps({"address": arg}).encode(), headers, method="POST")
    elif op == "check_ip":
        req = urllib.request.Request(f"{url_base}/api/firewall/alias_util/list/mdr_bloqueados", headers=headers)
    else:
        return (126, f"operación OPNsense no soportada: {op}")
    with _abrir(req, timeout=15, context=ctx) as resp:
        texto = resp.read().decode("utf-8", "replace")
    if op == "check_ip":
        return (0, texto) if (arg and arg in texto) else (1, texto)
    return (0, texto)


def _pfsense(url_base, secreto, op, arg, ctx, _abrir):
    headers = {"X-API-Key": secreto, "Content-Type": "application/json"}
    if op == "add_ip":
        req = urllib.request.Request(f"{url_base}/api/v2/firewall/alias/mdr_bloqueados/entry",
                                     json.dumps({"address": arg}).encode(), headers, method="POST")
    elif op == "del_ip":
        req = urllib.request.Request(f"{url_base}/api/v2/firewall/alias/mdr_bloqueados/entry?address={arg}",
                                     headers=headers, method="DELETE")
    elif op == "check_ip":
        req = urllib.request.Request(f"{url_base}/api/v2/firewall/alias?name=mdr_bloqueados", headers=headers)
    else:
        return (126, f"operación pfSense no soportada: {op}")
    with _abrir(req, timeout=15, context=ctx) as resp:
        texto = resp.read().decode("utf-8", "replace")
    if op == "check_ip":
        return (0, texto) if (arg and arg in texto) else (1, texto)
    return (0, texto)


def _fortigate(url_base, secreto, op, arg, ctx, _abrir):
    headers = {"Authorization": f"Bearer {secreto}", "Content-Type": "application/json"}
    nombre = f"mdr-{arg}"
    if op == "add_ip":
        req = urllib.request.Request(f"{url_base}/api/v2/cmdb/firewall/address",
                                     json.dumps({"name": nombre, "subnet": f"{arg}/32"}).encode(), headers, method="POST")
    elif op == "del_ip":
        req = urllib.request.Request(f"{url_base}/api/v2/cmdb/firewall/address/{nombre}", headers=headers, method="DELETE")
    elif op == "check_ip":
        req = urllib.request.Request(f"{url_base}/api/v2/cmdb/firewall/address/{nombre}", headers=headers)
    else:
        return (126, f"operación FortiGate no soportada: {op}")
    with _abrir(req, timeout=15, context=ctx) as resp:
        texto = resp.read().decode("utf-8", "replace")
    return (0, texto)


def ejecutor_para_equipo(equipo, modo_global, usuario=None, puerto=None, _abrir=urllib.request.urlopen):
    """Devuelve el ejecutor apropiado para `equipo` según su `transporte` y `backend`."""
    eq = equipo or {}
    transporte = eq.get("transporte")
    backend = eq.get("backend") or "linux_iptables"
    if not transporte:
        if backend == "windows_firewall":
            transporte = "ssh_windows"
        elif backend == "mikrotik_routeros":
            transporte = "ssh_routeros"
        elif backend in ("opnsense_api", "pfsense_api", "fortigate_api"):
            transporte = "api_https"
        else:
            transporte = modo_global
    if transporte == "api_https":
        return ejecutor_api_https(backend, eq.get("conexion_api"), _abrir=_abrir)
    if transporte == "docker_exec":
        return ejecutor_docker(eq.get("contenedor") or eq.get("nombre"))
    if transporte == "ssh_windows":
        return ejecutor_ssh_windows(modo_global, usuario=usuario, puerto=puerto)
    if transporte == "ssh_routeros":
        return ejecutor_ssh_routeros(modo_global, usuario=usuario, puerto=puerto)
    return conector.ejecutor_con(modo_global, usuario=usuario, puerto=puerto)
