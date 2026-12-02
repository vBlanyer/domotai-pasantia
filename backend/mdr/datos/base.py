"""Contrato base, primitivas criptográficas y utilidades de la capa `mdr.datos`.

Esta capa es fundacional y no importa ningún otro subpaquete de `mdr` (contrato en
`backend/tests/test_arquitectura.py`), garantizando cero ciclos y máxima portabilidad.
"""
from abc import ABC, abstractmethod
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import os
import secrets

GENESIS = "0" * 64
ROLES_VALIDOS = ("analista", "operador", "admin")
DIR_MIGRACIONES = os.path.join(os.path.dirname(__file__), "migraciones")


def ahora_iso():
    """Marca temporal UTC en formato ISO-8601 con precisión de microsegundos."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def json_canonico(obj):
    """Serialización JSON determinista (claves ordenadas, sin espacios extra)."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def calcular_hash(hash_anterior, tipo, payload):
    """Calcula el SHA-256 encadenado de un evento de traza."""
    material = f"{hash_anterior}|{tipo}|{json_canonico(payload)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def calcular_hmac(hash_hex, clave):
    """Firma HMAC-SHA256 opcional sobre el hash del registro (RF-13)."""
    if not clave:
        return None
    clave_b = clave.encode("utf-8") if isinstance(clave, str) else bytes(clave)
    return hmac.new(clave_b, hash_hex.encode("ascii"), hashlib.sha256).hexdigest()


def hash_token(token_plano):
    """Hash SHA-256 de un token de operador (nunca se almacena el token en claro)."""
    if not token_plano or not isinstance(token_plano, str):
        raise ValueError("token vacío o inválido")
    return hashlib.sha256(token_plano.encode("utf-8")).hexdigest()


def generar_token():
    """Genera un token criptográficamente seguro de 256 bits con prefijo reconocible `mdr_`."""
    return "mdr_" + secrets.token_urlsafe(32)


def estado_token(revocado_en, expira_en, ahora=None):
    """Clasifica el ciclo de vida de un token de operador: 'revocado', 'expirado' o 'activo'."""
    if revocado_en is not None:
        return "revocado"
    if expira_en is not None and str(expira_en) <= (ahora or ahora_iso()):
        return "expirado"
    return "activo"


def normalizar_indicador(indicador):
    """Normaliza una IP o CIDR a formato CIDR canónico (ej. '203.0.113.9' -> '203.0.113.9/32')."""
    texto = str(indicador or "").strip()
    if not texto:
        raise ValueError("indicador vacío")
    if "/" in texto:
        red = ipaddress.ip_network(texto, strict=False)
    else:
        ip = ipaddress.ip_address(texto)
        red = ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}", strict=False)
    return str(red)


def prefijo_origen(ip):
    """Deriva el prefijo de agrupación de incidentes (/24 para IPv4, /64 para IPv6)."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    pref = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{addr}/{pref}", strict=False))


def ip_en_red(ip, indicador_cidr):
    """Comprueba si una dirección IP pertenece a un indicador CIDR."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
        red = ipaddress.ip_network(str(indicador_cidr).strip(), strict=False)
        return addr in red
    except ValueError:
        return False


def extraer_campos_decision(decision, creado_en=None):
    """Extrae las columnas indexadas de un registro de decisión del motor."""
    d = dict(decision or {})
    ctx = d.get("contexto") or {}
    enr = d.get("enriquecimiento_origen") or ctx.get("enriquecimiento_origen") or {}
    geo = enr.get("geo") or {}
    asn = enr.get("asn") or {}
    ejec = d.get("ejecucion") or {}
    verif = d.get("verificacion") or {}
    origen_ip = d.get("origen_ip") or ctx.get("origen_ip") or ctx.get("srcip")
    mitre = d.get("mitre_tecnicas") or ctx.get("mitre") or ctx.get("mitre_tecnicas") or []
    if isinstance(mitre, str):
        mitre = [mitre]
    mitre_limpio = sorted({str(t).strip() for t in mitre if str(t).strip()})
    ts = creado_en or d.get("timestamp") or ahora_iso()
    return {
        "timestamp": ts,
        "id_decision": str(d.get("id_decision") or ""),
        "id_alerta": d.get("id_alerta"),
        "activo": str(d.get("activo") or "desconocido"),
        "zona": d.get("zona") or ctx.get("zona"),
        "servicio": d.get("servicio") or ctx.get("servicio"),
        "origen_ip": str(origen_ip).strip() if origen_ip else None,
        "origen_prefijo": prefijo_origen(origen_ip),
        "origen_pais": (geo.get("codigo") or "")[:2].upper() or None,
        "origen_asn": asn.get("asn") if isinstance(asn.get("asn"), int) else None,
        "origen_clasificacion": enr.get("clasificacion_ip"),
        "familia": d.get("familia") or ctx.get("familia"),
        "clase": str(d.get("clase") or "desconocida"),
        "prioridad": int(d.get("prioridad") if d.get("prioridad") is not None else 3),
        "confianza": float(d["confianza"]) if d.get("confianza") is not None else None,
        "mitre_tecnicas": mitre_limpio,
        "accion_propuesta": d.get("accion_propuesta"),
        "accion_final": d.get("accion_final"),
        "resultado_filtro": d.get("resultado_filtro"),
        "requiere_humano": bool(d.get("requiere_humano", False)),
        "veredicto": d.get("veredicto"),
        "veredicto_por": d.get("veredicto_por"),
        "decidido_en": d.get("decidido_en"),
        "espera_humana_s": float(d["espera_humana_s"]) if d.get("espera_humana_s") is not None else None,
        "ejecucion_exito": ejec.get("exito") if "exito" in ejec else None,
        "verificado": verif.get("verificado") if "verificado" in verif else None,
        "fallo_clase": ejec.get("fallo_clase") or d.get("fallo_clase"),
        "justificacion": d.get("justificacion"),
        "version_justificador": d.get("version_justificador"),
        "correlacion": d.get("correlacion"),
        "detalle": d,
    }


class RepositorioDatos(ABC):
    """Interfaz única de persistencia del MDR (implementada por PostgreSQL y SQLite)."""

    motor = "desconocido"

    @abstractmethod
    def cerrar(self):
        """Libera conexiones y recursos."""

    @abstractmethod
    def salud(self):
        """Devuelve {ok: bool, motor: str, migracion: int, detalle?: str}."""

    # --- Dominio 1: Traza forense, decisiones, aprobaciones y contenciones ---

    @abstractmethod
    def registrar_evento(self, tipo, payload, creado_en=None):
        """Añade un evento a la cadena SHA-256/HMAC y devuelve {indice, hash, hash_anterior, firma_hmac, creado_en}."""

    @abstractmethod
    def verificar_cadena(self):
        """Verifica la cadena SHA-256 (y HMAC si hay clave). Devuelve {valida, total, roto_en?, motivo?}."""

    @abstractmethod
    def listar_eventos(self, limite=100, tipo=None):
        """Devuelve los últimos eventos de traza ordenados del más reciente al más antiguo."""

    @abstractmethod
    def registrar_decision(self, decision, creado_en=None):
        """Registra una decisión en traza_eventos + proyección decisiones en una única transacción."""

    @abstractmethod
    def obtener_decision(self, indice):
        """Obtiene una decisión por su índice de traza o None."""

    @abstractmethod
    def listar_decisiones(self, limite=50, activo=None, origen_ip=None, familia=None,
                          clase=None, desde=None, hasta=None, mitre=None):
        """Lista decisiones filtradas, ordenadas de más reciente a más antigua."""

    @abstractmethod
    def resumen_metricas(self, desde=None, hasta=None):
        """Agrega métricas clave (total, por_clase, por_familia, top_activos, mitre, veredictos)."""

    @abstractmethod
    def encolar_aprobacion(self, decision_indice, id_decision, activo, severidad=3,
                           origen_ip=None, accion_propuesta=None, opciones=None,
                           sla_seg=900, encolado_en=None):
        """Inserta una aprobación pendiente (idempotente por decision_indice)."""

    @abstractmethod
    def listar_aprobaciones(self, estado="pendiente"):
        """Lista aprobaciones pendientes ordenadas por severidad DESC, encolado_en ASC."""

    @abstractmethod
    def tomar_y_resolver_aprobacion(self, decision_indice, veredicto, operador_nombre,
                                    paso_esperado=None, decidido_en=None):
        """Resuelve atómicamente una aprobación pendiente (anti doble-aprobación).
        Devuelve {resuelta: bool, motivo?: str, aprobacion?: dict}."""

    @abstractmethod
    def registrar_contencion(self, accion_id, nodo_objetivo, params, decision_indice=None,
                             origen_tipo="decision", nodo_ip=None, backend=None,
                             escalada=False, aplicada_en=None, expira_en=None):
        """Registra una contención activa y devuelve su id."""

    @abstractmethod
    def listar_contenciones_activas(self):
        """Lista todas las contenciones en estado 'activa'."""

    @abstractmethod
    def marcar_contencion_revertida(self, contencion_id, operador=None, motivo=None,
                                    estado="revertida", reversion_indice=None, revertida_en=None):
        """Marca una contención activa como revertida, expirada o perdida. Devuelve True si cambió."""

    @abstractmethod
    def expirar_contenciones_vencidas(self, ahora=None):
        """Marca como 'expirada' las contenciones activas cuyo expira_en <= ahora y devuelve la lista."""

    # --- Dominio 2: Casos, notas y watchlist ---

    @abstractmethod
    def actualizar_caso(self, clave, ambito="decision", estado=None, asignado=None,
                        nota=None, operador_id=None, operador_nombre=None, ts=None):
        """Actualiza estado/asignado y/o añade una nota; registra el evento en traza_eventos."""

    @abstractmethod
    def obtener_caso(self, clave):
        """Devuelve {clave, ambito, estado, asignado, notas: [...], actualizado_en}."""

    @abstractmethod
    def watchlist_agregar(self, indicador, nota="", operador_id=None, operador_nombre=None, ts=None):
        """Añade o actualiza un indicador IP/CIDR en la watchlist y devuelve la entrada normalizada."""

    @abstractmethod
    def watchlist_quitar(self, indicador):
        """Elimina un indicador de la watchlist. Devuelve True si existía."""

    @abstractmethod
    def watchlist_listar(self):
        """Lista todas las entradas de la watchlist."""

    @abstractmethod
    def watchlist_coincide(self, ip):
        """Devuelve las entradas de la watchlist que cubren la IP dada."""

    # --- Dominio 3: Configuración operativa y conectividad ---

    @abstractmethod
    def guardar_equipo(self, nombre, datos, operador=None, ts=None):
        """Inserta o actualiza un equipo en equipos_inventario."""

    @abstractmethod
    def obtener_equipo(self, nombre):
        """Devuelve el equipo del inventario o None."""

    @abstractmethod
    def listar_equipos(self, solo_activos=True):
        """Lista los equipos del inventario operativo."""

    @abstractmethod
    def registrar_prueba_conectividad(self, equipo_nombre, ok, fallo_clase=None,
                                      latencia_ms=None, detalle=None, operador_nombre=None, ts=None):
        """Guarda el resultado de una prueba de conectividad."""

    @abstractmethod
    def ultimas_pruebas_conectividad(self, equipo_nombre=None, limite=20):
        """Devuelve las últimas pruebas de conectividad (globales o de un equipo)."""

    @abstractmethod
    def guardar_politica_operativa(self, dimension, clave, automatizacion, operador=None, ts=None):
        """Guarda (o borra si automatizacion is None) un ajuste de politica_operativa."""

    @abstractmethod
    def listar_politica_operativa(self):
        """Devuelve el overlay operativo estructurado por dimensión."""

    @abstractmethod
    def guardar_politica_version(self, version, yaml_contenido, sha256,
                                 aprobado_por=None, estado="borrador", ts=None):
        """Registra una versión de politica.yml."""

    @abstractmethod
    def politica_version_activa(self):
        """Devuelve la última versión en estado 'activa' o None."""

    # --- Dominio 4: Operadores, tokens, auditoría y estado del sistema ---

    @abstractmethod
    def crear_operador(self, nombre, rol="analista", ts=None):
        """Crea un operador y devuelve su id."""

    @abstractmethod
    def crear_token_operador(self, operador_id, token_plano=None, etiqueta="principal",
                             expira_en=None, ts=None):
        """Crea un token rotable para un operador y devuelve {id, token_plano, token_hash, expira_en}."""

    @abstractmethod
    def validar_token(self, token_plano, ahora=None):
        """Valida un token contra operador_tokens activos y no expirados.
        Devuelve {operador_id, nombre, rol, token_id} o None."""

    @abstractmethod
    def revocar_token(self, token_id, ts=None):
        """Revoca un token por id. Devuelve True si estaba activo."""

    @abstractmethod
    def listar_operadores(self, incluir_inactivos=True):
        """Lista operadores y sus tokens (sin hashes ni secretos)."""

    @abstractmethod
    def obtener_operador(self, operador_id=None, nombre=None):
        """Devuelve un operador por id o nombre, o None."""

    @abstractmethod
    def actualizar_operador(self, operador_id, rol=None, activo=None, ts=None):
        """Actualiza rol y/o estado activo de un operador (protege al último admin activo)."""

    @abstractmethod
    def revocar_tokens_operador(self, operador_id, ts=None):
        """Revoca todos los tokens activos de un operador y devuelve cuántos revocó."""

    @abstractmethod
    def tiene_operadores_activos(self):
        """Devuelve True si existe al menos un operador activo en la BD."""

    @abstractmethod
    def registrar_auditoria(self, categoria, dimension=None, clave=None, antes=None,
                            despues=None, motivo=None, operador_id=None,
                            operador_nombre=None, evento_indice=None, ts=None):
        """Inserta un registro inmutable en auditoria_cambios."""

    @abstractmethod
    def listar_auditoria(self, categoria=None, limite=50):
        """Lista los últimos registros de auditoría."""

    @abstractmethod
    def guardar_estado(self, clave, valor, operador=None, ts=None):
        """Guarda un valor JSON en estado_sistema (pausa, borrador, etc.)."""

    @abstractmethod
    def obtener_estado(self, clave, defecto=None):
        """Lee un valor JSON de estado_sistema."""
