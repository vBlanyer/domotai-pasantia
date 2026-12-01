# Diseño: Configuración por prompt y soporte multi-backend en Conectividad

> Rama de desarrollo: `feat/conectividad-prompt-politica` (aislada de `main`).

## 1. Objetivo

Modernizar la vista **Conectividad** para que el operador pueda:

1. **Describir en lenguaje natural (prompt)** qué es un equipo, qué cortafuegos/SO utiliza y qué acciones de contención se permiten o prohíben.
2. **Elegir o detectar automáticamente el backend de cortafuegos** del equipo (`linux_iptables`, `linux_nftables`, `linux_ufw`, `linux_firewalld`, `openwrt_nft`) y generar su envoltorio de mínimo privilegio `/usr/local/sbin/mdr-accion` y su paquete de alta (`script`, `ansible`, `sudoers`) adaptados al dispositivo.
3. **Previsualizar y auditar** antes de aplicar: diff de acciones permitidas frente a vetadas, advertencias de seguridad (RF-15, RF-18, RF-19, cuentas del sistema, precedencia de `politica.yml`) y comandos exactos que autorizará `mdr-accion`.

## 2. Arquitectura y fronteras de seguridad

El principio rector se mantiene intacto: **el LLM nunca redacta comandos de shell ni reglas de cortafuegos**.

```
Prompt del operador (español)
  └─► POST /api/conectividad/interpretar-prompt (fail-closed: exige token de operador + rate limit)
        ├─► LLM local (llama-server, json_schema GBNF, temperature=0)
        │     o respaldo determinista inmediato (RNF-09)
        └─► traductor_politica.validar_y_compilar()
              ├─► Frenos duros: RF-15 (catálogo cerrado), RF-19 (plano de gestión / ssh),
              │                 CUENTAS_DEL_SISTEMA + usuario conector,
              │                 precedencia politica.yml (solo endurece, nunca afloja)
              └─► Compilación determinista: backends.catalogo_para_backend() + catalogo.reglas_de_equipo()
                    └─► Vista previa editable en el Visor (sin efectos hasta confirmar)
                          └─► POST /api/conectividad/inventario (+ opcional override en Políticas)
                                └─► inventario-operativo.yml + auditoria_conectividad encadenada SHA-256
```

### Backends soportados (`prototipo/accion/backends.py`)

| Backend | Cortafuegos / Servicios | Inicialización idempotente |
|---|---|---|
| `linux_iptables` (defecto) | `iptables` + `service` | No requerida |
| `linux_nftables` | `nft` (sets en tabla `inet mdr`) + `systemctl` | Sí: crea tabla/sets y regla `ip daddr != <ip_gestion> drop` (RF-19) |
| `linux_ufw` | `ufw` + `systemctl` | No requerida (valida `<puerto>/tcp` con `es_puerto_tcp`) |
| `linux_firewalld` | `firewall-cmd` (zona `drop`) + `systemctl` | No requerida (valida `<puerto>/tcp` con `es_puerto_tcp`) |
| `openwrt_nft` | `nft` (`fw4`, tabla `inet mdr`) + `service` | Sí: crea tabla/sets con prioridad `-10` y excepción RF-19 |

### Propagación en el ciclo completo de contención

- `inventario_store.fusionar()` expone `backends_equipo` en el perfil vivo sin romper compatibilidad con perfiles existentes.
- `motor/orden.py` adjunta `"backend"` en la orden solo cuando difiere de `linux_iptables` (manteniendo la independencia de capas `motor` sin importar `accion`).
- `conector.py`, `verificacion.py`, `contenciones.py`, `revertir.py` y `agente_mitigacion.py` traducen el catálogo al backend del nodo ejecutor para aplicar, verificar, listar y revertir contenciones de forma homogénea.

## 3. Verificación realizada

- **Pruebas unitarias nuevas**:
  - `prototipo/tests/test_backends.py`: validación `sh -n` de `mdr-accion` y `alta-*.sh` para los 5 backends, ejecución real en `sh` probando resistencia a inyección (`exit 126`), protección RF-19 en `nftables` y flujo completo `orden -> conector -> verificacion -> contenciones -> revertir`.
  - `prototipo/tests/test_traductor_politica.py`: intérprete determinista, LLM mock + fallback automático, prompts hostiles (`root`, `ssh`, inyección, intento de aflojar `politica.yml`), permisos HTTP `403`/`400`/`429`/`200` y persistencia en overlay de Políticas.
  - `visor/src/components/Conectividad.test.tsx`: flujo completo del botón **Con prompt**, vista previa de comandos `mdr-accion`, aplicación al formulario y envío de `backend`, `prompt_hash` y postura de política.
- **Regresión completa**:
  - `prototipo/tests`: 1749 pruebas OK (incluyendo `test_arquitectura.py`).
  - `evaluacion/tests`: 70 pruebas OK.
  - `visor`: 46 ficheros / 579 pruebas Vitest OK y `npm run build` (`tsc -b && vite build`) OK.
- **Prueba E2E en vivo** con tablero web en puerto aislado y Chrome DevTools MCP: flujo completo sobre `web-banking` generando `alta-web-banking.sh` con `Backend: linux_nftables`, envoltorio `mdr-accion` tipado, inicialización `inet mdr` con exclusión RF-19 y registro auditado (`prompt_interpretado`, `papel e inventario`, `política del equipo`).
