"""Adaptadores multi-backend del catálogo cerrado de acciones (RF-15, RF-18, RF-19).

El catálogo (`backend/mdr/catalogo.yml`) declara la semántica canónica de cada acción (categoría,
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
_NFT_INIT_LINUX = """# Inicialización idempotente de la tabla inet mdr (sets reversibles por IP/puerto/proto)
if command -v nft >/dev/null 2>&1; then
  nft add table inet mdr
  nft add set inet mdr bloqueados_in '{ type ipv4_addr; }'
  nft add set inet mdr bloqueados_ip_puerto '{ type ipv4_addr . inet_proto . inet_service; }'
  nft add set inet mdr bloqueados_fwd '{ type ipv4_addr; }'
  nft add set inet mdr destinos_fwd '{ type ipv4_addr; }'
  nft add set inet mdr destinos_puerto_fwd '{ type ipv4_addr . inet_proto . inet_service; }'
  nft add set inet mdr aislados_fwd '{ type ipv4_addr; }'
  nft add set inet mdr puertos_in '{ type inet_service; }'
  nft add set inet mdr puertos_in_udp '{ type inet_service; }'
  nft add set inet mdr tasa_in '{ type ipv4_addr . inet_proto . inet_service; }'
  nft add chain inet mdr input '{ type filter hook input priority 0; policy accept; }'
  nft add chain inet mdr forward '{ type filter hook forward priority 0; policy accept; }'
  nft list chain inet mdr input | grep -q '@bloqueados_in' || nft add rule inet mdr input ip saddr @bloqueados_in drop
  nft list chain inet mdr input | grep -q '@bloqueados_ip_puerto' || nft add rule inet mdr input ip saddr . meta l4proto . th dport @bloqueados_ip_puerto drop
  nft list chain inet mdr input | grep -q '@puertos_in ' || nft add rule inet mdr input tcp dport @puertos_in drop
  nft list chain inet mdr input | grep -q '@puertos_in_udp' || nft add rule inet mdr input udp dport @puertos_in_udp drop
  nft list chain inet mdr input | grep -q '@tasa_in' || nft add rule inet mdr input ip saddr . meta l4proto . th dport @tasa_in limit rate over 30/minute drop
  nft list chain inet mdr forward | grep -q '@bloqueados_fwd' || nft add rule inet mdr forward ip saddr @bloqueados_fwd drop
  nft list chain inet mdr forward | grep -q '@destinos_fwd' || nft add rule inet mdr forward ip daddr @destinos_fwd drop
  nft list chain inet mdr forward | grep -q '@destinos_puerto_fwd' || nft add rule inet mdr forward ip daddr . meta l4proto . th dport @destinos_puerto_fwd drop
  __ISOLATE_RULE__
fi
"""

_NFT_INIT_OPENWRT = """# Inicialización idempotente de sets MDR en OpenWrt (fw4 / nftables)
if command -v nft >/dev/null 2>&1; then
  nft add table inet mdr
  nft add set inet mdr bloqueados_in '{ type ipv4_addr; }'
  nft add set inet mdr bloqueados_ip_puerto '{ type ipv4_addr . inet_proto . inet_service; }'
  nft add set inet mdr bloqueados_fwd '{ type ipv4_addr; }'
  nft add set inet mdr destinos_fwd '{ type ipv4_addr; }'
  nft add set inet mdr destinos_puerto_fwd '{ type ipv4_addr . inet_proto . inet_service; }'
  nft add set inet mdr aislados_fwd '{ type ipv4_addr; }'
  nft add set inet mdr puertos_in '{ type inet_service; }'
  nft add set inet mdr puertos_in_udp '{ type inet_service; }'
  nft add set inet mdr tasa_in '{ type ipv4_addr . inet_proto . inet_service; }'
  nft add chain inet mdr input '{ type filter hook input priority -10; policy accept; }'
  nft add chain inet mdr forward '{ type filter hook forward priority -10; policy accept; }'
  nft list chain inet mdr input | grep -q '@bloqueados_in' || nft add rule inet mdr input ip saddr @bloqueados_in drop
  nft list chain inet mdr input | grep -q '@bloqueados_ip_puerto' || nft add rule inet mdr input ip saddr . meta l4proto . th dport @bloqueados_ip_puerto drop
  nft list chain inet mdr input | grep -q '@puertos_in ' || nft add rule inet mdr input tcp dport @puertos_in drop
  nft list chain inet mdr input | grep -q '@puertos_in_udp' || nft add rule inet mdr input udp dport @puertos_in_udp drop
  nft list chain inet mdr input | grep -q '@tasa_in' || nft add rule inet mdr input ip saddr . meta l4proto . th dport @tasa_in limit rate over 30/minute drop
  nft list chain inet mdr forward | grep -q '@bloqueados_fwd' || nft add rule inet mdr forward ip saddr @bloqueados_fwd drop
  nft list chain inet mdr forward | grep -q '@destinos_fwd' || nft add rule inet mdr forward ip daddr @destinos_fwd drop
  nft list chain inet mdr forward | grep -q '@destinos_puerto_fwd' || nft add rule inet mdr forward ip daddr . meta l4proto . th dport @destinos_puerto_fwd drop
  __ISOLATE_RULE__
fi
"""

_NFT_OVERRIDES = {
    "BLOQUEAR_IP": {
        "comando": "nft add element inet mdr bloqueados_in {{ {ip} }}",
        "reversion_cmd": "nft delete element inet mdr bloqueados_in {{ {ip} }}",
        "verificacion": "nft list set inet mdr bloqueados_in | grep -wF -- {ip}",
    },
    "BLOQUEAR_IP_PUERTO": {
        "comando": "nft add element inet mdr bloqueados_ip_puerto {{ {ip} . {proto} . {puerto} }}",
        "reversion_cmd": "nft delete element inet mdr bloqueados_ip_puerto {{ {ip} . {proto} . {puerto} }}",
        "verificacion": "nft list set inet mdr bloqueados_ip_puerto | grep -wF -- {ip} | grep -wF -- {puerto}",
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
    "BLOQUEAR_DESTINO_PUERTO": {
        "comando": "nft add element inet mdr destinos_puerto_fwd {{ {ip} . {proto} . {puerto} }}",
        "reversion_cmd": "nft delete element inet mdr destinos_puerto_fwd {{ {ip} . {proto} . {puerto} }}",
        "verificacion": "nft list set inet mdr destinos_puerto_fwd | grep -wF -- {ip} | grep -wF -- {puerto}",
    },
    "BLOQUEAR_PUERTO": {
        "comando": "nft add element inet mdr puertos_in {{ {puerto} }}",
        "reversion_cmd": "nft delete element inet mdr puertos_in {{ {puerto} }}",
        "verificacion": "nft list set inet mdr puertos_in | grep -wF -- {puerto}",
    },
    "BLOQUEAR_PUERTO_UDP": {
        "comando": "nft add element inet mdr puertos_in_udp {{ {puerto} }}",
        "reversion_cmd": "nft delete element inet mdr puertos_in_udp {{ {puerto} }}",
        "verificacion": "nft list set inet mdr puertos_in_udp | grep -wF -- {puerto}",
    },
    "LIMITAR_TASA_IP": {
        "comando": "nft add element inet mdr tasa_in {{ {ip} . {proto} . {puerto} }}",
        "reversion_cmd": "nft delete element inet mdr tasa_in {{ {ip} . {proto} . {puerto} }}",
        "verificacion": "nft list set inet mdr tasa_in | grep -wF -- {ip} | grep -wF -- {puerto}",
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
            "BLOQUEAR_IP_PUERTO": {
                "comando": "ufw insert 1 deny proto {proto} from {ip} to any port {puerto}",
                "reversion_cmd": "ufw delete deny proto {proto} from {ip} to any port {puerto}",
                "verificacion": "ufw status | grep -wF -- {ip} | grep -wF -- {puerto}/{proto}",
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
            "BLOQUEAR_DESTINO_PUERTO": {
                "comando": "ufw route insert 1 deny proto {proto} to {ip} port {puerto}",
                "reversion_cmd": "ufw route delete deny proto {proto} to {ip} port {puerto}",
                "verificacion": "ufw status | grep -wF -- {ip}",
            },
            "BLOQUEAR_PUERTO": {
                "comando": "ufw insert 1 deny {puerto}/tcp",
                "reversion_cmd": "ufw delete deny {puerto}/tcp",
                "verificacion": "ufw status | grep -wF -- {puerto}/tcp",
            },
            "BLOQUEAR_PUERTO_UDP": {
                "comando": "ufw insert 1 deny {puerto}/udp",
                "reversion_cmd": "ufw delete deny {puerto}/udp",
                "verificacion": "ufw status | grep -wF -- {puerto}/udp",
            },
            "LIMITAR_TASA_IP": {
                "comando": "ufw insert 1 limit proto {proto} from {ip} to any port {puerto}",
                "reversion_cmd": "ufw delete limit proto {proto} from {ip} to any port {puerto}",
                "verificacion": "ufw status | grep -wF -- {ip}",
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
            "BLOQUEAR_IP_PUERTO": {
                "comando": "firewall-cmd --direct --add-rule ipv4 filter INPUT 0 -s {ip} -p {proto} --dport {puerto} -j DROP",
                "reversion_cmd": "firewall-cmd --direct --remove-rule ipv4 filter INPUT 0 -s {ip} -p {proto} --dport {puerto} -j DROP",
                "verificacion": "firewall-cmd --direct --get-rules ipv4 filter INPUT | grep -wF -- {ip} | grep -wF -- {puerto}",
            },
            "BLOQUEAR_DESTINO_PUERTO": {
                "comando": "firewall-cmd --direct --add-rule ipv4 filter FORWARD 0 -d {ip} -p {proto} --dport {puerto} -j DROP",
                "reversion_cmd": "firewall-cmd --direct --remove-rule ipv4 filter FORWARD 0 -d {ip} -p {proto} --dport {puerto} -j DROP",
                "verificacion": "firewall-cmd --direct --get-rules ipv4 filter FORWARD | grep -wF -- {ip} | grep -wF -- {puerto}",
            },
            "BLOQUEAR_PUERTO": {
                "comando": "firewall-cmd --remove-port {puerto}/tcp",
                "reversion_cmd": "firewall-cmd --add-port {puerto}/tcp",
                "verificacion": "firewall-cmd --list-ports",
            },
            "BLOQUEAR_PUERTO_UDP": {
                "comando": "firewall-cmd --remove-port {puerto}/udp",
                "reversion_cmd": "firewall-cmd --add-port {puerto}/udp",
                "verificacion": "firewall-cmd --list-ports",
            },
            "LIMITAR_TASA_IP": {
                "comando": "firewall-cmd --direct --add-rule ipv4 filter INPUT 0 -s {ip} -p {proto} --dport {puerto} -m hashlimit --hashlimit-above {tasa} --hashlimit-mode srcip --hashlimit-name mdrlim -j DROP",
                "reversion_cmd": "firewall-cmd --direct --remove-rule ipv4 filter INPUT 0 -s {ip} -p {proto} --dport {puerto} -m hashlimit --hashlimit-above {tasa} --hashlimit-mode srcip --hashlimit-name mdrlim -j DROP",
                "verificacion": "firewall-cmd --direct --get-rules ipv4 filter INPUT | grep -wF -- {ip} | grep -wF -- mdrlim",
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
        "transporte_defecto": "ssh_clave",
        "familia": "linux",
        "overrides": dict(_NFT_OVERRIDES),
        "init_sh": _NFT_INIT_OPENWRT,
    },
    "windows_firewall": {
        "id": "windows_firewall",
        "nombre": "Windows · Firewall (PowerShell/OpenSSH)",
        "descripcion": "Servidores y puestos Windows con OpenSSH y envoltorio C:\\ProgramData\\MDR\\mdr-accion.ps1.",
        "servicio_bin": "Stop-Service",
        "transporte_defecto": "ssh_windows",
        "familia": "windows",
        "overrides": {
            "BLOQUEAR_IP": {
                "comando": "bloquear_ip {ip}",
                "reversion_cmd": "liberar_ip {ip}",
                "verificacion": "verificar_ip {ip}",
            },
            "BLOQUEAR_IP_PUERTO": {
                "comando": "bloquear_ip_puerto {ip} {puerto} {proto}",
                "reversion_cmd": "liberar_ip_puerto {ip} {puerto} {proto}",
                "verificacion": "verificar_ip_puerto {ip} {puerto} {proto}",
            },
            "BLOQUEAR_PUERTO": {
                "comando": "bloquear_puerto {puerto} tcp",
                "reversion_cmd": "liberar_puerto {puerto} tcp",
                "verificacion": "verificar_puerto {puerto} tcp",
            },
            "BLOQUEAR_PUERTO_UDP": {
                "comando": "bloquear_puerto {puerto} udp",
                "reversion_cmd": "liberar_puerto {puerto} udp",
                "verificacion": "verificar_puerto {puerto} udp",
            },
            "CERRAR_SERVICIO": {
                "comando": "parar_servicio {servicio}",
                "reversion_cmd": "arrancar_servicio {servicio}",
                "verificacion": "verificar_servicio {servicio}",
            },
            "FORZAR_CAMBIO_PASS": {
                "comando": "bloquear_cuenta {usuario}",
                "reversion_cmd": "liberar_cuenta {usuario}",
                "verificacion": "verificar_cuenta {usuario}",
            },
        },
        "init_sh": "",
    },
    "mikrotik_routeros": {
        "id": "mikrotik_routeros",
        "nombre": "MikroTik · RouterOS (SSH)",
        "descripcion": "Routers y cortafuegos MikroTik RouterOS v6/v7 gestionados por SSH con address-list mdr_bloqueados.",
        "servicio_bin": "service",
        "transporte_defecto": "ssh_routeros",
        "familia": "red",
        "overrides": {
            "BLOQUEAR_IP": {
                "comando": "/ip firewall address-list add list=mdr_bloqueados address={ip}",
                "reversion_cmd": "/ip firewall address-list remove [find list=mdr_bloqueados address={ip}]",
                "verificacion": "/ip firewall address-list print where list=mdr_bloqueados address={ip}",
            },
            "BLOQUEAR_IP_FIREWALL": {
                "comando": "/ip firewall address-list add list=mdr_bloqueados address={ip}",
                "reversion_cmd": "/ip firewall address-list remove [find list=mdr_bloqueados address={ip}]",
                "verificacion": "/ip firewall address-list print where list=mdr_bloqueados address={ip}",
            },
            "BLOQUEAR_IP_PUERTO": {
                "comando": "/ip firewall filter add chain=input action=drop src-address={ip} protocol={proto} dst-port={puerto} comment=mdr-{ip}-{puerto}",
                "reversion_cmd": "/ip firewall filter remove [find comment=mdr-{ip}-{puerto}]",
                "verificacion": "/ip firewall filter print where comment=mdr-{ip}-{puerto}",
            },
            "BLOQUEAR_PUERTO": {
                "comando": "/ip firewall filter add chain=input action=drop protocol=tcp dst-port={puerto} comment=mdr-port-{puerto}-tcp",
                "reversion_cmd": "/ip firewall filter remove [find comment=mdr-port-{puerto}-tcp]",
                "verificacion": "/ip firewall filter print where comment=mdr-port-{puerto}-tcp",
            },
            "BLOQUEAR_PUERTO_UDP": {
                "comando": "/ip firewall filter add chain=input action=drop protocol=udp dst-port={puerto} comment=mdr-port-{puerto}-udp",
                "reversion_cmd": "/ip firewall filter remove [find comment=mdr-port-{puerto}-udp]",
                "verificacion": "/ip firewall filter print where comment=mdr-port-{puerto}-udp",
            },
            "BLOQUEAR_DESTINO": {
                "comando": "/ip firewall address-list add list=mdr_destinos address={ip}",
                "reversion_cmd": "/ip firewall address-list remove [find list=mdr_destinos address={ip}]",
                "verificacion": "/ip firewall address-list print where list=mdr_destinos address={ip}",
            },
            "AISLAR_NODO": {
                "comando": "/ip firewall address-list add list=mdr_aislados address={ip_nodo}",
                "reversion_cmd": "/ip firewall address-list remove [find list=mdr_aislados address={ip_nodo}]",
                "verificacion": "/ip firewall address-list print where list=mdr_aislados address={ip_nodo}",
            },
        },
        "init_sh": "",
    },
    "opnsense_api": {
        "id": "opnsense_api",
        "nombre": "OPNsense · API REST HTTPS",
        "descripcion": "Cortafuegos OPNsense gestionado por API HTTPS sobre el alias mdr_bloqueados (sin SSH root).",
        "servicio_bin": "service",
        "transporte_defecto": "api_https",
        "familia": "api",
        "overrides": {
            "BLOQUEAR_IP": {"comando": "api add_ip {ip}", "reversion_cmd": "api del_ip {ip}", "verificacion": "api check_ip {ip}"},
            "BLOQUEAR_IP_FIREWALL": {"comando": "api add_ip {ip}", "reversion_cmd": "api del_ip {ip}", "verificacion": "api check_ip {ip}"},
            "BLOQUEAR_DESTINO": {"comando": "api add_ip {ip}", "reversion_cmd": "api del_ip {ip}", "verificacion": "api check_ip {ip}"},
            "AISLAR_NODO": {"comando": "api add_ip {ip_nodo}", "reversion_cmd": "api del_ip {ip_nodo}", "verificacion": "api check_ip {ip_nodo}"},
        },
        "init_sh": "",
    },
    "pfsense_api": {
        "id": "pfsense_api",
        "nombre": "pfSense · API REST HTTPS",
        "descripcion": "Cortafuegos pfSense gestionado por API HTTPS sobre el alias mdr_bloqueados (sin SSH root).",
        "servicio_bin": "service",
        "transporte_defecto": "api_https",
        "familia": "api",
        "overrides": {
            "BLOQUEAR_IP": {"comando": "api add_ip {ip}", "reversion_cmd": "api del_ip {ip}", "verificacion": "api check_ip {ip}"},
            "BLOQUEAR_IP_FIREWALL": {"comando": "api add_ip {ip}", "reversion_cmd": "api del_ip {ip}", "verificacion": "api check_ip {ip}"},
            "BLOQUEAR_DESTINO": {"comando": "api add_ip {ip}", "reversion_cmd": "api del_ip {ip}", "verificacion": "api check_ip {ip}"},
            "AISLAR_NODO": {"comando": "api add_ip {ip_nodo}", "reversion_cmd": "api del_ip {ip_nodo}", "verificacion": "api check_ip {ip_nodo}"},
        },
        "init_sh": "",
    },
    "fortigate_api": {
        "id": "fortigate_api",
        "nombre": "FortiGate · API REST FortiOS",
        "descripcion": "Cortafuegos FortiGate con API REST v2 y perfil accprofile acotado al grupo mdr-bloqueados.",
        "servicio_bin": "service",
        "transporte_defecto": "api_https",
        "familia": "api",
        "overrides": {
            "BLOQUEAR_IP": {"comando": "api add_ip {ip}", "reversion_cmd": "api del_ip {ip}", "verificacion": "api check_ip {ip}"},
            "BLOQUEAR_IP_FIREWALL": {"comando": "api add_ip {ip}", "reversion_cmd": "api del_ip {ip}", "verificacion": "api check_ip {ip}"},
            "BLOQUEAR_DESTINO": {"comando": "api add_ip {ip}", "reversion_cmd": "api del_ip {ip}", "verificacion": "api check_ip {ip}"},
            "AISLAR_NODO": {"comando": "api add_ip {ip_nodo}", "reversion_cmd": "api del_ip {ip_nodo}", "verificacion": "api check_ip {ip_nodo}"},
        },
        "init_sh": "",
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
            "transporte_defecto": b.get("transporte_defecto") or "ssh_clave",
            "familia": b.get("familia") or "linux",
        }
        for b in BACKENDS.values()
    ]


def paquete_no_posix(backend, equipo, usuario, publica, generado, ip_gestion=None):
    """Genera el script/guía de alta de mínimo privilegio para dispositivos fuera de Linux POSIX:
    Windows PowerShell (.ps1), MikroTik RouterOS (.rsc) y cortafuegos API (OPNsense/pfSense/FortiGate)."""
    nombre = equipo["nombre"]
    ip = equipo.get("ip") or ""
    p_prot = ", ".join(str(x) for x in (equipo.get("puertos_protegidos") or ["22/tcp", "3389/tcp"]))
    svcs = ", ".join(str(x) for x in (equipo.get("servicios") or []))
    if backend == "windows_firewall":
        svcs_ps = ", ".join(f'"{s}"' for s in (equipo.get("servicios") or []))
        pprot_ps = ", ".join(str(str(x).split("/", 1)[0]) for x in (equipo.get("puertos_protegidos") or ["22", "3389"]))
        return f"alta-{nombre}.ps1", f"""# Alta de {nombre} ({ip}) en el MDR · generado el {generado}
# Backend: windows_firewall · Transporte: OpenSSH Server + C:\\ProgramData\\MDR\\mdr-accion.ps1
# Ejecutar UNA vez como Administrador en PowerShell. Solo instala la clave PÚBLICA del conector.
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path "C:\\ProgramData\\MDR" | Out-Null
$Wrapper = @'
param([Parameter(Mandatory)][string]$Op, [string]$A1="", [string]$A2="", [string]$A3="tcp")
$PuertosProtegidos = @({pprot_ps})
$ServiciosPermitidos = @({svcs_ps})
function Test-IPv4($v) {{ $v -match '^((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){{3}}(25[0-5]|2[0-4]\\d|1?\\d?\\d)$' }}
function Test-Puerto($v) {{ ($v -match '^\\d{{1,5}}$') -and ([int]$v -ge 1) -and ([int]$v -le 65535) -and ($PuertosProtegidos -notcontains [int]$v) }}
switch ($Op) {{
  "bloquear_ip"        {{ if (!(Test-IPv4 $A1)) {{ exit 126 }}; New-NetFirewallRule -DisplayName "MDR-IP-$A1" -Direction Inbound -RemoteAddress $A1 -Action Block | Out-Null }}
  "liberar_ip"         {{ if (!(Test-IPv4 $A1)) {{ exit 126 }}; Remove-NetFirewallRule -DisplayName "MDR-IP-$A1" -ErrorAction SilentlyContinue }}
  "verificar_ip"       {{ if (!(Test-IPv4 $A1)) {{ exit 126 }}; if (Get-NetFirewallRule -DisplayName "MDR-IP-$A1" -ErrorAction SilentlyContinue) {{ exit 0 }} else {{ exit 1 }} }}
  "bloquear_ip_puerto" {{ if (!(Test-IPv4 $A1) -or !(Test-Puerto $A2) -or ($A3 -notin @("tcp","udp"))) {{ exit 126 }}; New-NetFirewallRule -DisplayName "MDR-IPP-$A1-$A2-$A3" -Direction Inbound -RemoteAddress $A1 -Protocol $A3.ToUpper() -LocalPort $A2 -Action Block | Out-Null }}
  "liberar_ip_puerto"  {{ if (!(Test-IPv4 $A1) -or !(Test-Puerto $A2)) {{ exit 126 }}; Remove-NetFirewallRule -DisplayName "MDR-IPP-$A1-$A2-$A3" -ErrorAction SilentlyContinue }}
  "verificar_ip_puerto"{{ if (Get-NetFirewallRule -DisplayName "MDR-IPP-$A1-$A2-$A3" -ErrorAction SilentlyContinue) {{ exit 0 }} else {{ exit 1 }} }}
  "bloquear_puerto"    {{ if (!(Test-Puerto $A1) -or ($A2 -notin @("tcp","udp"))) {{ exit 126 }}; New-NetFirewallRule -DisplayName "MDR-PORT-$A1-$A2" -Direction Inbound -Protocol $A2.ToUpper() -LocalPort $A1 -Action Block | Out-Null }}
  "liberar_puerto"     {{ if (!(Test-Puerto $A1)) {{ exit 126 }}; Remove-NetFirewallRule -DisplayName "MDR-PORT-$A1-$A2" -ErrorAction SilentlyContinue }}
  "verificar_puerto"   {{ if (Get-NetFirewallRule -DisplayName "MDR-PORT-$A1-$A2" -ErrorAction SilentlyContinue) {{ exit 0 }} else {{ exit 1 }} }}
  "parar_servicio"     {{ if ($ServiciosPermitidos -notcontains $A1) {{ exit 126 }}; Stop-Service -Name $A1 -Force }}
  "arrancar_servicio"  {{ if ($ServiciosPermitidos -notcontains $A1) {{ exit 126 }}; Start-Service -Name $A1 }}
  default              {{ Write-Error "mdr-accion: orden fuera del catalogo"; exit 126 }}
}}
'@
Set-Content -Path "C:\\ProgramData\\MDR\\mdr-accion.ps1" -Value $Wrapper -Encoding UTF8
Write-Host "Envoltorio instalado en C:\\ProgramData\\MDR\\mdr-accion.ps1. Añade esta clave pública al authorized_keys de {usuario}:"
Write-Host "{publica}"
"""
    if backend == "mikrotik_routeros":
        ex_gest = f" dst-address=!{ip_gestion}" if ip_gestion else ""
        return f"alta-{nombre}.rsc", f"""# Alta de {nombre} ({ip}) en el MDR · generado el {generado}
# Backend: mikrotik_routeros · Usuario de mínimo privilegio + address-lists reversibles
# Puertos protegidos declarados: {p_prot}
/user group add name=mdr policy=ssh,read,write,!ftp,!reboot,!policy,!test,!winbox,!password,!web,!sniff,!sensitive,!api,!romon,!rest-api
/user add name={usuario} group=mdr disabled=no comment="Conector MDR (solo clave SSH)"
# Sube la clave pública del conector a flash/mdr.pub e impórtala:
#   /user ssh-keys import public-key-file=mdr.pub user={usuario}
# Reglas idempotentes sobre address-lists (RF-19: excluye plano de gestión):
/ip firewall filter add chain=input src-address-list=mdr_bloqueados action=drop place-before=0 comment="mdr-drop-input"
/ip firewall filter add chain=forward src-address-list=mdr_bloqueados action=drop place-before=0 comment="mdr-drop-forward"
/ip firewall filter add chain=forward dst-address-list=mdr_destinos action=drop place-before=0 comment="mdr-drop-egreso"
/ip firewall filter add chain=forward src-address-list=mdr_aislados{ex_gest} action=drop place-before=0 comment="mdr-aislar-rf19"
"""
    if backend == "fortigate_api":
        env_var = ((equipo.get("conexion_api") or {}).get("secreto_env")) or "MDR_API_FORTIGATE"
        return f"alta-{nombre}-fortios.conf", f"""# Alta de {nombre} ({ip}) en el MDR · generado el {generado}
# Backend: fortigate_api · Perfil accprofile de mínimo privilegio + grupo mdr-bloqueados
# El token generado se exporta únicamente en la variable de entorno {env_var} del daemon MDR.
config system accprofile
    edit "mdr-minimo"
        set fwgrp read-write
        set sysgrp read
    next
end
config firewall addrgrp
    edit "mdr-bloqueados"
        set comment "Gestionado por MDR (reversible)"
    next
end
config system api-user
    edit "{usuario}"
        set accprofile "mdr-minimo"
        set vdom "root"
    next
end
# Genera el token en FortiOS: execute api-user generate-key {usuario}
# Luego configúralo en el servidor MDR: export {env_var}="<token>"
"""
    # opnsense_api / pfsense_api
    env_var = ((equipo.get("conexion_api") or {}).get("secreto_env")) or f"MDR_API_{backend.upper()}"
    return f"alta-{nombre}-{backend}.txt", f"""# Alta de {nombre} ({ip}) en el MDR · generado el {generado}
# Backend: {backend} · Sin SSH root · Sin secretos en disco
# 1. Crea el alias de red «mdr_bloqueados» (tipo Host(s)) y una regla Block arriba en WAN/LAN que referencie ese alias.
# 2. Crea un usuario API dedicado ({usuario}) con permisos únicamente sobre Firewall: Aliases (alias_util).
# 3. Exporta la credencial únicamente en el entorno del daemon MDR (nunca en el YAML del inventario):
#      export {env_var}="<api_key:api_secret>"   # OPNsense
#      export {env_var}="<api_key>"              # pfSense
# 4. Puertos protegidos: {p_prot} · Servicios declarados: {svcs or 'ninguno'}
"""
