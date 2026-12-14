# Mejoras Futuras y Hallazgos de Diseño — Domotai MDR

Registro cronológico de ideas, dudas de arquitectura y mejoras surgidas durante pruebas y sesiones de análisis.

---

## 2026-12-08 14:12 (-06:00)

### 1. Gestión de equipos posiblemente comprometidos (post-explotación) — **[INTEGRADO en `main`, 2026-12-14]**
- **Cómo quedó:** ver [`plan-compromisos-post-explotacion.md`](docs/05-fase5-implementacion-del-prototipo/plan-compromisos-post-explotacion.md) (decisiones D1–D9) y el manual de usuario §13b. Diferencias con la propuesta de abajo:
  - El aviso **no retiene** la contención (D1): avisa y sube prioridad; la acción la decide el perfil.
  - Reclasificar como falso positivo la decisión que lo marcó lo desmarca (D2); el lateral solo cuenta desde un `activo_interno` (D3).
  - `erradicado` exige al menos una verificación declarada (D5); `TRIAJE_CORRELACION_LATERAL=0` lo apaga (D6).
  - Sin etiquetas en la lista de Aprobaciones ni en «Equipos más atacados» (D7); sin bloque en Incidentes (D9).
  - **Pendiente:** la respuesta lateral del diseño del 25/11 (AISLAR_NODO del origen, D8) y ejecutar de verdad las verificaciones (hoy se declaran). El estado se guarda en `estado_sistema` de la base de datos cuando está activa; el Informe PDF y el Asistente IA ya lo incluyen.
- **Origen de la duda:** Al analizar un caso de exfiltración / C2 (`web-banking → 203.0.113.66`), bloquear la IP maliciosa externa (`BLOQUEAR_DESTINO`) detiene la fuga inmediata sin tumbar el servicio, pero **no remedia el equipo** (el atacante podría cambiar la IP C2 o mantener persistencia).
- **Qué falta hoy:** El MDR rastrea IPs vigiladas (*Watchlist*) y reglas aplicadas (*Contenciones activas*), pero **no** mantiene un estado persistente por activo de *«Posiblemente comprometido»*.
- **Propuesta inicial:**
  - Marcar automáticamente un activo en estado `posiblemente_comprometido` ante señales de post-explotación (`acceso_consumado`, `abuso_de_cuenta`, `integridad_fichero`, `exfiltracion`, `malware`) o ataque lateral interno (`K1`).
  - Persistir el estado en PostgreSQL (visible en **Panel**, **Red** e **Incidentes**) sin limpiarlo al revertir o caducar una regla de firewall.
  - **Ciclo de vida explícito:** `normal` → `posiblemente_comprometido` → `en_investigacion` → `vigilancia (24–72 h)` → `normal`. El MDR **nunca** da por limpio un equipo automáticamente (silencio ≠ limpieza).
  - **Criterios válidos de cierre manual (firmados en traza SHA-256):**
    1. `falso_positivo`: confirmado tras investigación (ej. cambio autorizado que disparó FIM).
    2. `erradicado`: causa raíz eliminada + revisión de solo lectura (`OBS_PROCESOS`, `OBS_CONEXIONES`, `OBS_PUERTOS`) + paso por ventana de `vigilancia` (24–72 h).
    3. `reconstruido`: servidor redesplegado desde imagen limpia (*re-imaging*, estándar bancario) con credenciales rotadas.
  - **Medidas lógicas (no solo visuales) mientras el activo esté comprometido (`2026-12-08 14:15 -06:00`):**
    1. **Suspensión temporal de confianza:** cualquier alerta originada *desde* ese equipo hacia otros activos sube de prioridad (`+1`) y, si estaba en `origenes_legitimos`, deja de descartarse como legítimo hasta ser remediado.
    2. **Sin supresión silenciosa + aviso de escalado:** las nuevas alertas sobre ese activo no se silencian y muestran contexto en **Aprobaciones** (*«ya comprometido desde [hora] — valorar `AISLAR_NODO`»*).
    3. **Control RBAC + auto-reapertura:** solo roles `operador` o `admin` pueden cerrar el compromiso (motivo obligatorio firmado en SHA-256); si vuelve a disparar post-explotación o movimiento lateral durante `vigilancia`, se reabre automáticamente a `posiblemente_comprometido`.
    4. **Integración con Informe PDF y Asistente IA:** listar compromisos abiertos en el reporte de turno y pasar ese estado al contexto del Asistente IA.

### 2. Asistente de red robusto para entornos de producción
- **Origen:** Pruebas en vivo del Asistente de red con detección automática (`2026-12-07`).
- **Pendiente:**
  - Filtrar interfaces virtuales locales (`docker*`, `br-*`, `virbr*`, `veth*`, `cni*`).
  - Mover interfaces secundarias no pertenecientes al plano de gestión (p. ej. `eth0` de Containerlab o NIC OOB en nube) a un desplegable secundario para evitar añadirlas por accidente.
  - Detectar *split-routing* en la ruta `default` y avisar antes de sugerir `1.1.1.1` como destino de traceroute externo.

### 3. Señal conductual para ataques lentos desde `origenes_legitimos`
- **Origen:** Análisis de `rafaga_600s` y punto ciego *low-and-slow* (`2026-12-08`).
- **Pendiente:** Evaluar combinar la ventana larga (`10–60 min`) con fallos consecutivos sin ningún acceso exitoso y prueba de múltiples usuarios inexistentes, manteniendo siempre carácter asesor / escalado humano (nunca bloqueo automático sobre gestión).

### 4. Pilotos en vivo de adaptabilidad (backends no-Linux y segundo SIEM)
- **Origen:** Revisión de adaptabilidad (`2026-12-08`).
- **Pendiente:**
  - Validar en equipos reales los conectores ya implementados con tests unitarios: **FortiGate (`fortigate_api`)**, **MikroTik (`mikrotik_routeros`)** y **Windows Firewall (`windows_firewall`)**.
  - Añadir un segundo adaptador de entrada en `backend/mdr/entrada/ingesta.py` (p. ej. Syslog/CEF genérico o Elastic/Splunk).
