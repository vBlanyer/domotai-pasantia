# Referencia de la API HTTP del daemon (MDR v2.0.0)

La API que sirve el daemon en vivo (`backend/mdr/servicio/tablero.py`, lanzado por `mdr.servicio.stream --web`). La
consume el **frontend** (`frontend/`, consola web) y puede consumirla cualquier cliente local. **No** es la interfaz
de salida canónica hacia el cliente (esa es la **traza JSONL** + **PostgreSQL `traza_eventos`**, RF-13); es la interfaz de
lectura/aprobación y administración de la consola.

- **Dirección:** `http://127.0.0.1:<puerto>` (por defecto `8787`). **Liga solo a loopback**: no es
  accesible desde la red. En producción los operadores llegan por **túnel SSH con el mismo puerto** y un
  token personal en base de datos (ver el manual de producción, §9). Un proxy inverso que reescriba `Host` recibe
  `403` (la validación anti DNS-rebinding solo admite nombres de loopback).
- **Formato:** JSON en cuerpo y respuesta. Los errores son `{"error": "<texto>"}` con el código HTTP.
- Los esquemas autoritativos de respuesta viven, validados con Zod, en `frontend/src/api.ts`; los
  construye `backend/mdr/servicio/tablero.py`.

## Modelo de seguridad y RBAC (v2.0.0)

| Control | Qué hace | Si falla |
|---------|----------|----------|
| **Host** | La cabecera `Host` debe ser localhost (anti DNS-rebinding) | `403 host no permitido` |
| **Token unificado en BD** (fail-closed) | Con `MDR_DB_URL` activa, `/api/*` exige **siempre** `Authorization: Bearer <token>` validado contra `operador_tokens` (hash SHA-256, activo y no expirado). Incluso con 0 operadores bloquea el acceso | `401 no autorizado` |
| **RBAC** (`analista` / `operador` / `admin`) | Comprueba el rol verificado en BD por `(método, ruta)`. `analista`: solo lectura + `/api/asistente-ia/preguntar`; `operador`: operación SOC (aprobar, revertir, pausa, watchlist, casos, pruebas); `admin`: políticas, conectividad, asistente de red y `/api/operadores*` | `403 {"error": "permiso insuficiente ...", "rol_requerido", "tu_rol"}` |
| **Límite de intentos** | Tras 5 tokens **distintos** fallidos en 60 s desde el mismo origen, 30 s sin evaluar ningún token suyo (ni el bueno). Repetir el mismo token caducado (el sondeo del visor) no cuenta; una petición sin cabecera tampoco | `429` con `Retry-After` y `{error, reintentar_en}` |
| **Origin** (solo POST, anti-CSRF) | Un POST con `Origin` de un sitio ajeno se rechaza; sin `Origin` (curl) se permite | `403` |
| **CORS** | Se refleja el `Origin` solo si es localhost (nunca `*`): una web de terceros no puede leer la API | — |
| **Tope de cuerpo** (POST) | `Content-Length` acotado; uno negativo se rechaza | `413` |

Los **estáticos** (el frontend) no exigen token, para que la SPA cargue y pida el token al operador en
su **pantalla de acceso** (no pinta ningún dato del cliente antes de autenticar). El **operador** y su **rol** salen
siempre del token verificado en BD (el campo `operador` del cuerpo **se ignora**, garantizando no repudio real).

## Endpoints de lectura (GET)

| Ruta | Parámetros | Devuelve |
|------|-----------|----------|
| `GET /healthz` | — | Salud del **propio MDR**: `{ok, desde, alertas, lazo_quietud_s, ingesta_silencio_s, bd?}`. `ok=false` si el lazo lleva demasiado tiempo sin iterar (colgado). Con `MDR_DB_URL`, incluye el bloque `bd`. |
| `GET /api/bd/estado` | — | Estado de la capa de base de datos (`mdr.datos`): `{activa, motor (postgresql/sqlite/null), ok, migracion, spool_pendientes}`. |
| `GET /api/sesion` | — | Pantalla de acceso: `{requiere_token, operador, rol, operador_id, gestion_operadores}`. `rol` ∈ `{analista, operador, admin}` y `gestion_operadores=true` solo para `admin` con BD activa. Sin token válido, `401`. |
| `GET /api/operadores` | — | Lista operadores, roles, estado (`activo`) y sus tokens (`id`, `etiqueta`, `estado`, `ultimo_uso`, `expira_en`; nunca hashes ni secretos). **Solo `admin`** (`403` para otros roles). |
| `GET /api/salud` | — | Salud de los **servicios del cliente** (por servicio + dependencias). |
| `GET /api/red` | — | Mapa de la red con la actividad por equipo (`{nodos, zonas, enlaces}`). |
| `GET /api/decisiones` | — | Las últimas 50 decisiones (resumen por fila). Cada fila incluye `enriquecimiento_origen` de la IP atacante: `{alcance (interno/externo/…), inventariado, clasificacion_ip (publica/privada/documentacion/loopback), tercero_confiable, legitimo, geolocalizable, geo, geo_base, asn}`. Reusa el actor del motor + `ipaddress`; `geo` y `asn` son **offline**: `geo = {pais, codigo, lat, lon, fuente}` sale de la base de `TRIAJE_GEOIP` (`fuente`: `dbip` o `csv`), y `geo_base` dice si hay base cargada (sin ella, `geo` es siempre `null`); `asn = {asn, org, fuente}` sale de la base de `TRIAJE_ASN`, solo para IP pública que esté en ella; si no, `null`. |
| `GET /api/pendientes` | — | La **cola de aprobación** (array), ordenada por severidad. Cada ítem: `{id, tipo, prompt, lineas, severidad, suprimidas, paso, accion_final, activo, origen_ip, enriquecimiento_origen, encolado_en, sla_seg, lateral?}`. `lateral` solo está en las tarjetas de ataque desde un equipo interno (no en modo `--agente`, que apaga la respuesta lateral): `{origen, atacado, aislable, accion_original, ...}`; con `aislable: true` la acción es AISLAR_NODO del origen y las `lineas` ofrecen la opción «4) solo bloquear su IP — en <atacado>» (o «solo cortar su conexión — en <atacado>»). `sla_seg` es el SLA del daemon (`TRIAJE_SLA_SEG`, 900 por defecto), el mismo de `/api/metricas`: la consola cuenta con él. `enriquecimiento_origen` (mismo shape que en `/api/decisiones`) permite mostrar la ubicación y filtrar la cola por país en el visor. |
| `GET /api/trazas` | `limite` (opc.) | La cola de la traza encadenada (últimos N registros, decisiones + reversiones + actualizaciones de caso + auditoría de Conectividad `auditoria_conectividad` `{operador, dimension, clave, antes, despues}`…). Cada decisión con veredicto humano lleva `veredicto_por` (quién decidió; `null` = sin nombre registrado), `decidido_en` y `espera_humana_s` (segundos en cola hasta el veredicto). Los mismos campos van en `/api/decisiones`. |
| `GET /api/traza/<id>` | `indice` (opc.) | El **detalle completo** de una decisión (justificación, ejecución, verificación, escalada, pasajes del RAG, impacto determinado). `404` si no existe. |
| `GET /api/caso/<id>` | — | El **ciclo de caso** de una decisión, plegado sobre el fichero completo: `{estado, asignado, notas[], actualizado_en?}`. Sin actualizaciones: `{estado:"nuevo", asignado:null, notas:[]}` (el caso no «rejuvenece» al salir de la ventana de `/api/trazas`). El `<id>` es `id_decision` (`sN`/`dN`) para un caso por decisión, o la clave de incidente **`inc:<prefijo/24>`** (p. ej. `inc:203.0.113`) para un caso a **nivel incidente** (misma API; el prefijo `inc:` lo separa). |
| `GET /api/rdns` | `ip` | **DNS inverso (PTR)** de una IP pública, bajo demanda: `{ip, rdns: str|null}`. **OPT-IN y apagado por defecto**: sin `TRIAJE_RDNS` activo devuelve siempre `rdns:null` sin tocar la red (una consulta DNS es egreso, contra RNF-01); solo IP pública (si no, `rdns:null`); `ip` no válida → `400`. Se pide desde el perfil del atacante, nunca en el sondeo. |
| `GET /api/watchlist` | — | La **watchlist/IoC local**: `[{indicador, nota, operador, agregado_en}]` (IP o CIDR marcados por el analista). `[]` si no hay fichero. Anotación: NO toca el motor. |
| `GET /api/compromisos` | `solo_activos` (`1` opc.) | Los **equipos posiblemente comprometidos**: `[{activo, ip, estado, desde, ultimo_evento, motivo_inicial, descripcion_inicial, vigilancia_hasta, ultimo_criterio, cerrado_en, reaperturas, disparadores[], historial[]}]`, primero `posiblemente_comprometido`, luego `en_investigacion`, `vigilancia` y `normal`. Con `solo_activos=1`, sin los cerrados. Se lee aunque `TRIAJE_CORRELACION_LATERAL=0`. |
| `GET /api/consola` | `desde` (opc.) | El **feed vivo** del daemon (vista «Consola»): `{hasta, lineas: [{n, t, linea}]}` con las líneas de secuencia `n > desde` (incremental). Buffer circular acotado (últimas 1.000); las líneas van saneadas de caracteres de control. Incluye el **diario del operador**: `✓/✋/↻` veredictos humanos con su nombre, `⏻` kill switch (solo el cambio), `☰` ciclo de caso y `[inicio]` el contexto del arranque (perfil, ejecutor, ancla/firma de la traza). |
| `GET /api/verificar` | — | Integridad de la cadena de hashes (fichero y BD): `{ok, roto_en?, motivo?, n, bd_cadena?: {valida, total}}`. |
| `GET /api/contenciones` | — | Las contenciones **activas** ahora mismo (array). |
| `GET /api/pausa` | — | Estado del *kill switch*: `{pausada: bool}`. La pausa persiste en `pausa.json`, junto a la traza: sobrevive al reinicio. |
| `GET /api/conectividad` | — | La vista Conectividad: modo del conector, clave **pública** del conector y su huella (la privada nunca se lee), equipos con su papel, puerto, usuario, huella del host fijada, última prueba y aviso operativo, permisos de la sesión (`permisos: {probar, editar, motivo, generar_clave}`), cambios recientes, zonas y estado de la rotación. Con `TRIAJE_CONECTIVIDAD_DESACTIVADA=1`, todo en solo lectura y sin leer claves del host. |
| `GET /api/conectividad/paquete` | `equipo`, `formato` (`script` · `ansible` · `sudoers`) | El **paquete de alta o de corrección** de un equipo (solo lleva la clave pública). `403` sin operador identificado o con la vista desactivada; `409` si el conector aún no tiene clave. |
| `GET /api/politica` | — | **Playbook por familia** (con lo editado en la vista Políticas ya aplicado): `[{familia, clase_tipica, accion, impacto, automatizacion (automatica/automatica_si_confianza/requiere_humano/nunca_automatica), mitre[], nivel, ruta, vetos[], recomendacion}]`, derivado de `catalogo`+`perfil` reutilizando el clasificador y la regla de continuidad del motor. Los matices por actor/IP se refinan en runtime (frontera honesta). |
| `GET /api/politica/explicar` | — | Explicación en lenguaje llano de la política efectiva (`{frases: string[]}`, equivalente a `mdr explicar-politica`). |
| `GET /api/politica/propuesta` | — | Versión siguiente de `politica.yml` con los cambios de consola (`{version, yaml}`). Solo lectura: no escribe nada. |
| `GET /api/asistente` | — | Estado del **Asistente de red**: `{escaneando, error_escaneo, descubrimiento, borrador, aviso_lectura, nombres_siem, instalacion, por_defecto}`. |
| `GET /api/asistente/propuesta` | — | Propuesta de ficheros generados por el Asistente de red (`{perfil_yaml, postura_json, politica_yaml, validacion, red}`). Solo lectura. |
| `GET /api/asistente-ia/estado` | `comprobar` (`1` opc.) | Estado de conexión del **Asistente IA de consulta** (solo lectura, sin plantilla): `{disponible, modelo, modo (local/remoto/desactivado), motivo, resumen_datos}`. Con `comprobar=1` fuerza una sonda fresca al modelo LLM (sin caché de 15 s). |
| `GET /api/metricas` | `desde`, `hasta` (YYYY-MM-DD, opc.) | Métricas: `{total, fp, tasa_fp, auto, escalado_humano, tasa_override, mttr_seg, por_clase, veredictos, por_dia, top_activos, mitre, desde, hasta}` + **tiempos de respuesta / SLA**: `{mttr_mediano_seg, sla_umbral_seg (def. 900, env TRIAJE_SLA_SEG), sla_resueltos, sla_dentro, sla_incumplidos, sla_pct}` + **ranking por amenaza y ubicación** (resumen ejecutivo): `{por_familia:[{familia,n}], por_pais:[{pais,n}]}` (`por_pais` vía geolocalización **offline**; sin IP/geo → "Sin geolocalizar"). Con periodo agrega **todo** el histórico (para el informe); sin él, la ejecución actual. Incluye `por_analista`: `[{analista, aprobar, rechazar, reclasificar, total, mediana_seg, fuera_sla}]`, las sin nombre (`analista: null`) al final. |

## Endpoints de acción (POST)

Requieren `Origin` localhost (si viene de navegador) y token si está configurado. Cuerpo JSON.

| Ruta | Cuerpo | Devuelve |
|------|--------|----------|
| `POST /api/aprobar` | `{id, respuesta, paso?, operador?}` | `{ok:true}` · `409` si la decisión ya no está vigente (la resolvió otro o cambió el menú). `respuesta` = la opción del menú (`"s"`/`""` en escaladas; nº de opción / clase al reclasificar). En una tarjeta lateral aislable, aprobar aísla el equipo interno de origen y la respuesta `"4"` ejecuta solo la acción original (bloquear su IP o cortar su conexión) en el equipo atacado; un `"4"` en una tarjeta que no la ofrece da `409`. |
| `POST /api/compromisos` | `{activo, accion, nota, criterio?, horas_vigilancia?, verificaciones?}` | Cambia a mano el estado de un equipo. **`operador` o `admin`** (`403` para `analista`). `accion`: `marcar` (→ `posiblemente_comprometido`), `investigar` (→ `en_investigacion`) o `remediar` con `criterio` `falso_positivo` / `reconstruido` (→ `normal`) o `erradicado` (→ `vigilancia` durante `horas_vigilancia`, 24–72, 48 por defecto). `nota` es obligatoria. `erradicado` exige al menos una de `OBS_PROCESOS`, `OBS_CONEXIONES`, `OBS_PUERTOS` en `verificaciones` (las declara el operador). Devuelve `{ok, registro, compromisos}` y deja un `compromiso_activo` en la traza. `400` con el motivo si algo no vale; `409` si el seguimiento está apagado (`TRIAJE_CORRELACION_LATERAL=0`) o no hay dónde guardarlo. |
| `POST /api/watchlist` | `{indicador, nota?}` para dar de alta, o `{quitar: indicador}` para baja | Devuelve la lista resultante. `400` si el indicador no es IP/CIDR válido; `409` si la watchlist no está habilitada. Persistida en `watchlist.json` junto a `--salida`. |
| `POST /api/caso` | `{id, estado?, asignado?, nota?, operador?}` | `{ok:true}` · `400` si `estado` no es válido o la actualización está vacía · `409` en modo bloqueante. `estado` ∈ `{nuevo, en_revision, resuelto}`. Añade un registro `actualizacion_caso` **encadenado** (no muta la decisión). |
| `POST /api/pausa` | `{pausar: bool}` | `{pausada: bool}`. *Kill switch*: con `true`, toda contención automática pasa a esperar humano. Narra el **cambio** en la Consola (`⏻ … por <operador>`); un reenvío idempotente no deja línea. |
| `POST /api/revertir-todo` | `{confirmar: true, operador?}` | Resultado del **des-bloqueo en masa** (revierte todas las contenciones activas). Sin `confirmar: true` → `400` (gesto explícito: levanta todos los bloqueos del atacante); si ya hay uno en curso → `409` (exclusión mutua). |
| `POST /api/politica` | `{dimension, clave, automatizacion}` | Edita la postura de automatización (vista «Políticas de respuesta»). `dimension` ∈ `{familia, zona, activo}`; solo puede **quitar** automatización respecto al perfil. Se guarda en `politica-operativa.yml` y se audita en `politica-auditoria.jsonl`. Exige operador identificado (`403`); `400` si la política resultante no valida; `503` si el daemon no tiene la edición configurada. |
| `POST /api/politica/interpretar-prompt` | `{prompt, usar_llm?}` | Traduce lenguaje natural a cambios validados sobre `politica-operativa.yml` (`cambios_en_vivo`) y cambios de gobernanza para propuesta descargable `politica-vN.yml` (`ajustes_politica_base`, `propuesta_politica_yaml`). No escribe nada. |
| `POST /api/politica/aplicar-lote` | `{cambios: [{dimension, clave, automatizacion}]}` | Aplica atómicamente un lote de cambios validados sobre `politica-operativa.yml` con los mismos frenos duros que `POST /api/politica` y auditoría por entrada. |
| `POST /api/asistente/escanear` | `{rangos, externo, ritmo, puertos, autorizado: true}` | Lanza un escaneo de red en segundo plano (`202`). Exige operador identificado y `autorizado: true`; `409` si ya hay un escaneo en marcha. |
| `POST /api/asistente/borrador` | `{cambios: {<ip>: {campo: valor}}}` | Guarda ediciones parciales en `asistente-borrador.json` devolviendo `{borrador, rechazados}`. |
| `POST /api/asistente/interpretar-prompt` | `{prompt, usar_llm?}` | Traduce lenguaje natural a cambios validados de zonas, criticidades, dependencias, papeles o marcas «no tocar» sobre el borrador actual o, si aún no hubo escaneo, directamente sobre `perfil.yml` activo (`desde_perfil_activo: true`). No escribe el perfil vivo. |
| `POST /api/asistente/borrador-desde-perfil` | `{cambios}` | Inicializa `asistente-borrador.json` desde el `perfil.yml` activo si no existe escaneo previo, aplica `cambios` validados y devuelve `{borrador, rechazados}`. |
| `POST /api/asistente-ia/preguntar` | `{pregunta, historial?}` | Consulta de **solo lectura** en lenguaje natural sobre la telemetría viva del MDR (ataques, equipos más atacados, posibles equipos vulnerados, contenciones, aprobaciones, MITRE, salud y SLA). **Exclusivo con modelo LLM conectado** (`503` si el daemon está en modo plantilla o el LLM no responde; nunca usa plantilla). |
| `POST /api/conectividad` | `{usuario_defecto}` o `{equipo, puerto?, usuario?}` | Usuario por defecto del conector, o puerto/usuario de un equipo. Lo de un equipo solo se guarda si la prueba con esos valores pasa. |
| `POST /api/conectividad/probar` | `{equipo, puerto?, usuario?}` | Prueba completa de un equipo (clave del host, entrada con la clave del conector, sudo del catálogo, deriva del sudoers). Con freno por equipo (`429` con `reintentar_en`). |
| `POST /api/conectividad/leer-clave-host` | `{equipo}` | La huella que presenta el equipo y la fijada: `{presentada, fijada, coincide}`. |
| `POST /api/conectividad/clave-host` | `{equipo, huella, reemplazar?}` | Fija la clave del host, solo si `huella` está entre las que presenta el equipo (`409` si no). **Sustituir una ya fijada exige `reemplazar: true`** (`409` sin él): es el caso de una posible suplantación. |
| `POST /api/conectividad/clave-conector` | `{tipo?}` (`ed25519` o `rsa`) | Genera el par del conector donde vive (la privada no sale). `409` si ya hay clave (se cambia con la rotación). |
| `POST /api/conectividad/inventario` | `{nombre, ip?, zona?, papel?, backend?, transporte?, puertos_bloqueables?, puertos_protegidos?, servicios?, servicios_protegidos?, origenes_protegidos?, ttl_defecto_min?, reglas_triaje?, …}` | Alta pendiente o papel y reglas (política declarativa v2) de un equipo en `inventario-operativo.yml`. |
| `POST /api/conectividad/interpretar-prompt` | `{equipo?, prompt, usar_llm?}` | Traduce lenguaje natural a política declarativa cerrada de conectividad (backend, transporte, papel, acciones del catálogo de 20, puertos/servicios/IPs protegidos, TTL, reglas condicionales y simulación en seco). No escribe nada hasta confirmar. |
| `POST /api/conectividad/simular-politica` | `{equipo, candidata, escenarios?}` | Ejecuta simulación en seco (sin SSH ni cambios) de escenarios de ataque contra una política candidata de equipo. |
| `POST /api/conectividad/maniobra` | `{equipo, operacion, confirmar: true, motivo, ip?, puerto?, proto?, servicio?, ttl_min?}` | Ejecuta una **maniobra rápida auditada** (bloquear/liberar IP, IP+puerto, puerto TCP/UDP o servicio) con confirmación explícita, motivo obligatorio, TTL opcional y registro en la cadena SHA-256. |
| `POST /api/conectividad/inventario/quitar` | `{nombre}` | Quita un alta pendiente o un papel (un equipo ya dado de alta no se borra desde aquí). |
| `POST /api/conectividad/alta` | `{equipo, huella}` | Completa el alta: fija la clave del host confirmada y hace la prueba completa. |
| `POST /api/conectividad/rotacion` | `{accion}` (`iniciar` · `preparar` · `retirar` · `finalizar` · `cancelar`) | Rotación de la clave del conector sin dejar a ningún equipo sin acceso. |
| `POST /api/revertir` | `{indice, confirmar: true, operador?}` | **Revierte UNA sola contención** por su `indice` de traza (el botón por fila del panel). `{revertida: bool, detalle}`. Sin `confirmar: true` → `400`; `indice` no numérico → `400`; si el índice no es una contención activa (inexistente o ya revertida) → `409`. Serializado con el des-bloqueo en masa (mismo lock). |
| `POST /api/operadores` | `{nombre, rol, etiqueta?, dias?, expira_en?}` | **Solo `admin`.** Crea un operador en BD y emite su primer token `mdr_…` (`201`, mostrado una sola vez). Audita en `auditoria_cambios`. |
| `POST /api/operadores/token` | `{operador_id, etiqueta?, dias?, expira_en?}` | **Solo `admin`.** Emite un token adicional/rotado para un operador activo (`201`, sin corte). |
| `POST /api/operadores/revocar` | `{token_id}` | **Solo `admin`.** Revoca un token al instante (`200`, siguiente petición del token recibe `401`). |
| `POST /api/operadores/actualizar` | `{operador_id, rol?, activo?}` | **Solo `admin`.** Cambia el rol (`analista`/`operador`/`admin`) o activa/desactiva el operador (desactivar revoca todos sus tokens). Protegido contra degradar o desactivar al último `admin` activo (`400`). |

## Códigos de estado

`200` OK · `400` cuerpo/parámetro inválido · `401` falta token · `403` Host/Origin no permitido, o
acción que exige operador identificado, o vista Conectividad desactivada · `404` ruta o recurso no
encontrado · `409` acción no vigente / no disponible en este modo · `413` cuerpo demasiado grande ·
`429` demasiados intentos (token o prueba de un equipo) · `500` error del handler (nunca tumba el
servidor) · `503` función no configurada en este daemon.

## Ejemplos

```sh
# Salud del propio daemon (monitor local)
curl -fsS http://127.0.0.1:8787/healthz
# {"ok": true, "desde": "2026-11-10T10:00:00Z", "alertas": 142, "lazo_quietud_s": 0.3, "ingesta_silencio_s": 12.0}

# Cola de aprobación (con token, si la consola lo exige)
curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/pendientes

# Aprobar una decisión pendiente (el operador sale del token: «operador» en el cuerpo no cuenta)
curl -fsS -X POST -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" \
  -d '{"id":"7","respuesta":"1"}' http://127.0.0.1:8787/api/aprobar

# Anotar el caso de una decisión (estado + nota)
curl -fsS -X POST -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" \
  -d '{"id":"s12","estado":"resuelto","nota":"C2 confirmado y bloqueado"}' http://127.0.0.1:8787/api/caso

# Informe del mes (métricas agregadas del periodo)
curl -fsS "http://127.0.0.1:8787/api/metricas?desde=2026-10-01&hasta=2026-10-31"
```

> Nota: las acciones (`/api/aprobar`, `/api/caso`, `/api/revertir-todo`, `/api/revertir`, `/api/pausa`,
> `/api/politica` y `/api/conectividad/*`) ejecutan o
> cambian estado real y quedan en la traza con el operador (no repudio). Trátalas con el mismo cuidado
> que una contención manual.
