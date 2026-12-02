# Diseño: Conectividad Integral, Política Declarativa por Equipo y Contención Multi-Dispositivo (v2)

> Rama de desarrollo: `feat/conectividad-prompt-politica` (aislada de `main`).

## 1. Objetivo

Modernizar y completar la vista **Conectividad** y el pipeline de contención del MDR para ofrecer control granular, auditable y seguro sobre cualquier equipo de la red:

1. **Describir en lenguaje natural (prompt v2)** qué es un equipo, qué cortafuegos/SO utiliza, qué transporte emplea para conectar con el MDR, qué puertos/servicios/orígenes se bloquean o se protegen, qué reglas condicionales de triaje aplican y cuál es el TTL de auto-liberación.
2. **Soportar 10 backends de contención y 6 transportes heterogéneos**: Linux (`iptables`, `nftables`, `ufw`, `firewalld`), OpenWrt (`fw4/nft`), Windows Server (`netsh advfirewall` vía OpenSSH/PowerShell), MikroTik RouterOS (CLI vía SSH) y firewalls perimetrales por API HTTPS (OPNsense, pfSense y FortiGate) además de `docker exec`.
3. **Evaluar reglas declarativas por equipo en el motor puro (`motor/reglas_equipo.py`)** sin romper el aislamiento de capas: permite políticas como *«solo bloquear ataques al puerto 80 durante 30 minutos; proteger puerto 443 y la IP 10.0.0.5»*, con simulador interactivo antes de guardar y **auto-liberación por TTL** (`servicio/expiracion.py`).
4. **Ejecutar maniobras rápidas auditadas** (bloquear/liberar IP, IP+puerto TCP/UDP, puerto TCP/UDP, destino saliente y parar/iniciar servicios autorizados) directamente desde el inspector del equipo con motivo obligatorio, confirmación explícita y cadena SHA-256.
5. **Previsualizar y auditar todo antes de aplicar**: diff de acciones permitidas frente a vetadas, advertencias de seguridad (RF-15, RF-18, RF-19, cuentas del sistema, precedencia de `politica.yml`), simulación dry-run en vivo y comandos exactos o paquetes de aprovisionamiento (`.sh`, `.ps1`, `.rsc`, `.conf`, guía API HTTPS).

## 2. Arquitectura y fronteras de seguridad

Principio rector inviolable: **el LLM nunca redacta comandos de shell, scripts ni reglas de cortafuegos**, y **ningún secreto/token de API se persiste en disco**.

```
Prompt del operador (español)
  └─► POST /api/conectividad/interpretar-prompt (fail-closed: token de operador + rate limit + cola prioritaria LLM)
        ├─► LLM local (llama-server, json_schema GBNF, temperature=0, prioridad sobre alertas de fondo)
        │     o respaldo determinista inmediato (RNF-09)
        └─► traductor_politica.validar_y_compilar()
              ├─► Frenos duros: RF-15 (catálogo cerrado de 20 acciones), RF-19 (plano de gestión / ssh),
              │                 CUENTAS_DEL_SISTEMA + usuario conector, precedencia politica.yml,
              │                 protección de puertos/servicios/orígenes
              ├─► Simulación dry-run (motor/reglas_equipo.simular) sobre escenarios sintéticos
              └─► Compilación determinista: backends.catalogo_para_backend() + catalogo.reglas_de_equipo()
                    └─► Vista previa editable + editor visual de reglas y simulador en el Visor
                          ├─► POST /api/conectividad/simular-politica (dry-run bajo demanda)
                          ├─► POST /api/conectividad/inventario (persiste equipo + politica_equipo + conexion_api sin secretos)
                          └─► POST /api/conectividad/maniobra (ejecución directa auditada con motivo + TTL)
```

### Catálogo cerrado ampliado (20 acciones, `prototipo/catalogo.yml`)

Además de las 16 acciones originales, se incorporan 4 acciones granulares con validación estricta en `mdr-accion` (`es_proto`, `es_puerto_udp`, `es_puerto_proto`, `es_tasa`, `PUERTOS_PROTEGIDOS`, `PUERTOS_PERMITIDOS`):

- `BLOQUEAR_IP_PUERTO`: bloquea una IP atacante únicamente hacia un puerto y protocolo específicos (`tcp`/`udp`), con soporte nativo para `puerto_destino` y `protocolo` extraídos desde alertas Wazuh (`adaptador_wazuh.py`).
- `BLOQUEAR_PUERTO_UDP`: cierra un puerto UDP entrante en el equipo.
- `BLOQUEAR_DESTINO_PUERTO`: bloquea tráfico saliente hacia una IP y puerto destino específicos.
- `LIMITAR_TASA_IP`: aplica limitación de tasa (`<n>/(second|minute|hour|sec|min)`) por IP origen sin corte total.

### Reglas declarativas por equipo y TTL (`motor/reglas_equipo.py` + `servicio/expiracion.py`)

- `politica_equipo` soporta `puertos_bloqueables`, `puertos_protegidos`, `servicios_protegidos`, `origenes_protegidos`, `ttl_defecto_min` y una lista ordenada de `reglas_triaje` (`si: {puerto_destino, protocolo, categoria, severidad_min, ip_origen}` → `entonces: {accion, ttl_min, no_bloquear}`).
- **Precedencia estricta**: el motor solo restringe o refina; nunca permite aflojar `politica.yml` ni tocar puertos/servicios/orígenes protegidos o el plano de gestión (RF-19).
- `servicio/expiracion.py` inspecciona la traza SHA-256 firmada, detecta contenciones activas con `ttl_min` vencido y ejecuta su reversión automática auditada al expirar.

### Backends (10) y Transportes (6) (`prototipo/accion/backends.py` + `transportes.py`)

| Backend | Dispositivo / SO | Transporte típico | Paquete de alta |
|---|---|---|---|
| `linux_iptables` (defecto) | Linux (`iptables` + `service`) | `ssh_clave` / `ssh_directo` / `docker_exec` | `alta-<eq>.sh` + `mdr-accion` |
| `linux_nftables` | Linux (`nft` tabla `inet mdr` + `systemctl`) | `ssh_clave` / `ssh_directo` | `alta-<eq>.sh` + sets idempotentes + RF-19 |
| `linux_ufw` | Ubuntu/Debian (`ufw` + `systemctl`) | `ssh_clave` / `ssh_directo` | `alta-<eq>.sh` + `mdr-accion` |
| `linux_firewalld` | RHEL/Rocky/Alma (`firewall-cmd` + `systemctl`) | `ssh_clave` / `ssh_directo` | `alta-<eq>.sh` + `mdr-accion` |
| `openwrt_nft` | Router OpenWrt (`fw4`/`nft` + `service`) | `ssh_clave` / `ssh_directo` | `alta-<eq>.sh` (prioridad `-10`, RF-19) |
| `windows_firewall` | Windows Server (`netsh advfirewall` + `sc`) | `ssh_windows` | `alta-<eq>.ps1` (OpenSSH + cuenta dedicada) |
| `mikrotik_routeros` | Router MikroTik (`/ip/firewall/address-list`) | `ssh_routeros` | `alta-<eq>.rsc` (grupo mínimo privilegio) |
| `opnsense_api` | Firewall OPNsense (API REST aliases) | `api_https` (`secreto_env`) | Guía API + verificación TLS |
| `pfsense_api` | Firewall pfSense (API REST aliases) | `api_https` (`secreto_env`) | Guía API + verificación TLS |
| `fortigate_api` | Firewall FortiGate (REST `addrgrp`) | `api_https` (`secreto_env`) | Guía API + perfil REST mínimo |

> **Cero secretos en disco**: `inventario_store._validar_conexion_api()` rechaza claves literales (`token`, `password`, `clave`, `secret`, `api_key`, `api_secret`) y solo almacena el nombre de variable de entorno `secreto_env`. `transportes.ejecutor_api_https()` falla cerrado (`rc=126`) si la variable no está presente en el entorno del proceso.

### Propagación y prioridad LLM

- `justificador_llm._PuertaPrioridadLLM` prioriza peticiones interactivas del operador (prompt de Conectividad) frente a la cola de explicaciones de alertas en segundo plano en `llama-server` con `-np 1`.
- `motor/orden.py` propaga `backend`, `transporte`, `conexion_api` y `ttl_min` sin introducir dependencias hacia `accion`, `explicacion` ni `servicio` (verificado por `test_arquitectura.py`).

## 3. Verificación realizada

- **Pruebas unitarias nuevas y ampliadas**:
  - `prototipo/tests/test_catalogo.py`: catálogo cerrado de 20 acciones y nuevos parámetros validados.
  - `prototipo/tests/test_backends.py`: validación `sh -n` y ejecución real en `sh` de `mdr-accion` (inyección `exit 126`, `PUERTOS_PROTEGIDOS`, `PUERTOS_PERMITIDOS`, `es_tasa`, `es_puerto_proto`), los 10 backends y generación de paquetes `.sh`, `.ps1`, `.rsc` y guías API.
  - `prototipo/tests/test_reglas_equipo.py`: evaluación condicional, precedencia de protecciones, simulación dry-run y monitor de expiración automática por TTL.
  - `prototipo/tests/test_transportes_maniobras.py`: 6 transportes, rechazo de secretos en disco, `POST /api/conectividad/maniobra` (bloqueo, liberación, parar/iniciar servicio con traza SHA-256) y `POST /api/conectividad/simular-politica`.
  - `prototipo/tests/test_traductor_politica.py`: intérprete v2 determinista + LLM mock con reglas condicionales, puertos/servicios/orígenes protegidos, TTL, backends no-POSIX, frenos hostiles y simulación automática.
  - `visor/src/components/Conectividad.test.tsx`: asistente con prompt v2, editor visual de reglas condicionales, simulador interactivo, selector de backend/transporte/API y panel de **Maniobras rápidas** con diálogo de confirmación.
- **Regresión completa**:
  - `prototipo/tests`: **1764 pruebas OK** (`skipped=1`, incluyendo `test_arquitectura.py`).
  - `evaluacion/tests`: **70 pruebas OK**.
  - `visor`: **46 ficheros / 580 pruebas Vitest OK** y `npm run build` (`tsc -b && vite build`) OK sin errores.
- **Prueba E2E en vivo** con tablero web en puerto aislado (`:8788`) y Chrome DevTools MCP: verificación de prompt v2 sobre `web-banking`, simulación condicional por puerto/IP/TTL, generación de `alta-web-banking.sh` con `PUERTOS_PERMITIDOS`, paquetes no-POSIX (`.ps1` / `.rsc`) y panel de **Maniobras rápidas** sin errores de consola.
