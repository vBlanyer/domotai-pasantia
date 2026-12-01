"""Adaptadores multi-backend del catálogo cerrado de acciones (RF-15, RF-18, RF-19).

El catálogo (`prototipo/catalogo.yml`) declara la semántica canónica de cada acción (categoría,
impacto, reversión obligatoria, frenos duros `nunca_automatica`). Este módulo traduce únicamente
las plantillas de comando (`comando`, `reversion_cmd`, `verificacion`) al cortafuegos/SO real del
equipo destino, de modo que:
- el motor de triaje y el filtro del perfil no cambian;
- el envoltorio `/usr/local/sbin/mdr-accion` se genera exactamente para los binarios del equipo;
- el LLM nunca redacta comandos crudos: solo elige un backend cerrado de este registro.
"""
import copy

BACKEND_DEFECTO = "linux_iptables"

# Nota sobre nftables: borrar una regla por texto exige conocer su `handle` numérico; en cambio,
# añadir/borrar IPs en un `set` (`nft add/delete element`) es 100% idempotente, reversible por IP
# y verificable sin estado adicional. El paquete de alta crea la tabla y los sets una sola vez.
_NFT_INIT_LINUX = """# Inicialización idempotente de la tabla inet mdr (sets reversibles por IP/puerto)
if command -v nft >/dev/null 2>&1; then
  nft add table inet mdr
  nft add set inet mdr bloqueados_in '{ type ipv4_addr; }'
  nft add set inet mdr bloqueados_fwd '{ type ipv4_addr; }'
  nft add set inet mdr destinos_fwd '{ type ipv4_addr; }'
  nft add set inet mdr aislados_fwd '{ type ipv4_addr; }'
  nft add set inet mdr puertos_in '{ type inet_service; }'
  nft add chain inet mdr input '{ type filter hook input priority 0; policy accept; }'
  nft add chain inet mdr forward '{ type filter hook forward priority 0; policy accept; }'
  nft list chain inet mdr input | grep -q '@bloqueados_in' || nft add rule inet mdr input ip saddr @bloqueados_in drop
  nft list chain inet mdr input | grep -q '@puertos_in' || nft add rule inet mdr input tcp dport @puertos_in drop
  nft list chain inet mdr forward | grep -q '@bloqueados_fwd' || nft add rule inet mdr forward ip saddr @bloqueados_fwd drop
  nft list chain inet mdr forward | grep -q '@destinos_fwd' || nft add rule inet mdr forward ip daddr @destinos_fwd drop
  __ISOLATE_RULE__
fi
"""

_NFT_INIT_OPENWRT = """# Inicialización idempotente de sets MDR en OpenWrt (fw4 / nftables)
if command -v nft >/dev/null 2>&1; then
  nft add table inet mdr
  nft add set inet mdr bloqueados_in '{ type ipv4_addr; }'
  nft add set inet mdr bloqueados_fwd '{ type ipv4_addr; }'
  nft add set inet mdr destinos_fwd '{ type ipv4_addr; }'
  nft add set inet mdr aislados_fwd '{ type ipv4_addr; }'
  nft add set inet mdr puertos_in '{ type inet_service; }'
  nft add chain inet mdr input '{ type filter hook input priority -10; policy accept; }'
  nft add chain inet mdr forward '{ type filter hook forward priority -10; policy accept; }'
  nft list chain inet mdr input | grep -q '@bloqueados_in' || nft add rule inet mdr input ip saddr @bloqueados_in drop
  nft list chain inet mdr input | grep -q '@puertos_in' || nft add rule inet mdr input tcp dport @puertos_in drop
  nft list chain inet mdr forward | grep -q '@bloqueados_fwd' || nft add rule inet mdr forward ip saddr @bloqueados_fwd drop
  nft list chain inet mdr forward | grep -q '@destinos_fwd' || nft add rule inet mdr forward ip daddr @destinos_fwd drop
  __ISOLATE_RULE__
fi
"""

_NFT_OVERRIDES = {
    "BLOQUEAR_IP": {
        "comando": "nft add element inet mdr bloqueados_in {{ {ip} }}",
        "reversion_cmd": "nft delete element inet mdr bloqueados_in {{ {ip} }}",
        "verificacion": "nft list set inet mdr bloqueados_in | grep -wF -- {ip}",
    },
    "BLOQUEAR_IP_FIREWALL": {
        "comando": "nft add element inet mdr bloqueados_fwd {{ {ip} }}",
        "reversion_cmd": "nft delete element inet mdr bloqueados_fwd {{ {ip} }}",
        "verificacion": "nft list set inet mdr bloqueados_fwd | grep -wF -- {ip}",
    },
    "BLOQUEAR_DESTINO": {
        "comando": "nft add element inet mdr destinos_fwd {{ {ip} }}",
        "reversion_cmd": "nft delete element inet mdr destinos_fwd {{ {ip} }}",
        "verificacion": "nft list set inet mdr destinos_fwd | grep -wF -- {ip}",
    },
    "BLOQUEAR_PUERTO": {
        "comando": "nft add element inet mdr puertos_in {{ {puerto} }}",
        "reversion_cmd": "nft delete element inet mdr puertos_in {{ {puerto} }}",
        "verificacion": "nft list set inet mdr puertos_in | grep -wF -- {puerto}",
    },
    "AISLAR_NODO": {
        "comando": "nft add element inet mdr aislados_fwd {{ {ip_nodo} }}",
        "reversion_cmd": "nft delete element inet mdr aislados_fwd {{ {ip_nodo} }}",
        "verificacion": "nft list set inet mdr aislados_fwd | grep -wF -- {ip_nodo}",
    },
}

BACKENDS = {
    "linux_iptables": {
        "id": "linux_iptables",
        "nombre": "Linux · iptables",
        "descripcion": "Cortafuegos clásico con iptables y service (Alpine, Debian/Ubuntu clásico, contenedores del banco).",
        "servicio_bin": "service",
        "overrides": {},
        "init_sh": "",
    },
    "linux_nftables": {
        "id": "linux_nftables",
        "nombre": "Linux · nftables",
        "descripcion": "Cortafuegos moderno con nftables (sets idempotentes en tabla inet mdr) y systemctl (Debian 12+, Ubuntu 22/24+, RHEL/Rocky 9).",
        "servicio_bin": "systemctl",
        "overrides": {
            **_NFT_OVERRIDES,
            "CERRAR_SERVICIO": {
                "comando": "systemctl stop {servicio}",
                "reversion_cmd": "systemctl start {servicio}",
                "verificacion": "ss -lntu",
            },
        },
        "init_sh": _NFT_INIT_LINUX,
    },
    "linux_ufw": {
        "id": "linux_ufw",
        "nombre": "Linux · UFW (Ubuntu)",
        "descripcion": "Servidores Ubuntu/Debian administrados con UFW y systemctl.",
        "servicio_bin": "systemctl",
        "overrides": {
            "BLOQUEAR_IP": {
                "comando": "ufw insert 1 deny from {ip} to any",
                "reversion_cmd": "ufw delete deny from {ip} to any",
                "verificacion": "ufw status | grep -wF -- {ip}",
            },
            "BLOQUEAR_IP_FIREWALL": {
                "comando": "ufw route insert 1 deny from {ip} to any",
                "reversion_cmd": "ufw route delete deny from {ip} to any",
                "verificacion": "ufw status | grep -wF -- {ip}",
            },
            "BLOQUEAR_DESTINO": {
                "comando": "ufw route insert 1 deny to {ip}",
                "reversion_cmd": "ufw route delete deny to {ip}",
                "verificacion": "ufw status | grep -wF -- {ip}",
            },
            "BLOQUEAR_PUERTO": {
                "comando": "ufw insert 1 deny {puerto}/tcp",
                "reversion_cmd": "ufw delete deny {puerto}/tcp",
                "verificacion": "ufw status | grep -wF -- {puerto}/tcp",
            },
            "CERRAR_SERVICIO": {
                "comando": "systemctl stop {servicio}",
                "reversion_cmd": "systemctl start {servicio}",
                "verificacion": "ss -lntu",
            },
        },
        "init_sh": "",
    },
    "linux_firewalld": {
        "id": "linux_firewalld",
        "nombre": "Linux · firewalld (RHEL/Rocky)",
        "descripcion": "Servidores RHEL, Rocky, AlmaLinux y Fedora con firewall-cmd (zona drop) y systemctl.",
        "servicio_bin": "systemctl",
        "overrides": {
            "BLOQUEAR_IP": {
                "comando": "firewall-cmd --zone drop --add-source {ip}",
                "reversion_cmd": "firewall-cmd --zone drop --remove-source {ip}",
                "verificacion": "firewall-cmd --zone drop --list-sources | grep -wF -- {ip}",
            },
            "BLOQUEAR_PUERTO": {
                "comando": "firewall-cmd --remove-port {puerto}/tcp",
                "reversion_cmd": "firewall-cmd --add-port {puerto}/tcp",
                "verificacion": "firewall-cmd --list-ports",
            },
            "CERRAR_SERVICIO": {
                "comando": "systemctl stop {servicio}",
                "reversion_cmd": "systemctl start {servicio}",
                "verificacion": "ss -lntu",
            },
        },
        "init_sh": "",
    },
    "openwrt_nft": {
        "id": "openwrt_nft",
        "nombre": "OpenWrt · nftables (fw4)",
        "descripcion": "Routers y gateways OpenWrt 22/23/24 basados en nftables y servicios init.d.",
        "servicio_bin": "service",
        "overrides": dict(_NFT_OVERRIDES),
        "init_sh": _NFT_INIT_OPENWRT,
    },
}


def normalizar_backend(backend):
    """Devuelve un id de backend válido (defecto: linux_iptables). Lanza ValueError si es desconocido."""
    if not backend:
        return BACKEND_DEFECTO
    b = str(backend).strip()
    if b not in BACKENDS:
        raise ValueError(f"backend desconocido: {b!r} (válidos: {', '.join(BACKENDS)})")
    return b


def catalogo_para_backend(catalogo, backend=BACKEND_DEFECTO):
    """Copia del catálogo con las plantillas de comando adaptadas a `backend`, sin alterar la
    semántica ni los frenos duros (categoria, impacto, reversion, nunca_automatica)."""
    b = normalizar_backend(backend)
    ov = BACKENDS[b]["overrides"]
    if not ov:
        return catalogo
    out = copy.deepcopy(catalogo)
    for accion_id, campos in ov.items():
        if accion_id in out:
            out[accion_id].update(campos)
            # Limpia comandos legacy de iptables si la acción fue adaptada a otro cortafuegos.
            if accion_id == "AISLAR_NODO":
                out[accion_id].pop("comando_anterior", None)
                out[accion_id].pop("reversion_cmd_anterior", None)
    return out


def servicio_bin_de(backend=BACKEND_DEFECTO):
    """Binario que gestiona servicios en `backend` ('service' o 'systemctl') para la allowlist."""
    return BACKENDS[normalizar_backend(backend)]["servicio_bin"]


def init_script(backend=BACKEND_DEFECTO, ip_gestion=None):
    """Bloque sh idempotente para inicializar tablas/sets en el equipo (vacío si no hace falta)."""
    tpl = BACKENDS[normalizar_backend(backend)].get("init_sh") or ""
    if not tpl:
        return ""
    if ip_gestion:
        regla = (f"nft list chain inet mdr forward | grep -q '@aislados_fwd' || "
                 f"nft add rule inet mdr forward ip saddr @aislados_fwd ip daddr != {ip_gestion} drop")
    else:
        regla = ("nft list chain inet mdr forward | grep -q '@aislados_fwd' || "
                 "nft add rule inet mdr forward ip saddr @aislados_fwd drop")
    return tpl.replace("__ISOLATE_RULE__", regla)


def backend_de(perfil, nodo):
    """Backend efectivo de `nodo` según el perfil (defecto: linux_iptables)."""
    if not perfil or not nodo:
        return BACKEND_DEFECTO
    b = ((perfil.get("backends_equipo") or {}).get(nodo)
         or ((perfil.get("papeles_equipo") or {}).get(nodo) or {}).get("backend"))
    try:
        return normalizar_backend(b)
    except ValueError:
        return BACKEND_DEFECTO


def listar_backends():
    """Vista serializable para GET /api/conectividad."""
    return [
        {
            "id": b["id"],
            "nombre": b["nombre"],
            "descripcion": b["descripcion"],
            "init_requerido": bool(b.get("init_sh")),
        }
        for b in BACKENDS.values()
    ]
