# Manual de usuario del MDR de triaje asistido

**Edición 2.0 · diciembre de 2026 · para el MDR v2.0.0.** Sustituye a [`docs/material-superado/manual-del-analista.md`](../material-superado/manual-del-analista.md) e incorpora la persistencia en **PostgreSQL 16+** (`backend/mdr/datos/`), la **autenticación unificada por token en base de datos con control de acceso por roles (RBAC)** y la vista **Operadores**, además de Conectividad v2 (política declarativa, 10 backends, 6 transportes, TTL y maniobras rápidas), los tres asistentes por prompt (Conectividad, Políticas y Asistente de red), el **Asistente IA de consulta** (solo lectura, exclusivo con LLM), el soporte para servidores LLM remotos compatibles con OpenAI (como Pepo) y la navegación interactiva desde Panel e Informe. La versión en PDF es [`manual-de-usuario.pdf`](manual-de-usuario.pdf).

## Índice

- **Introducción**: [1. Cómo usar este manual](#1-cómo-usar-este-manual) ·
  [2. Conceptos clave](#2-conceptos-clave) · [3. Roles y permisos](#3-roles-y-permisos)
- **Primeros pasos**: [4. Poner en marcha el laboratorio](#4-poner-en-marcha-el-laboratorio) ·
  [5. Entrar y salir de la consola](#5-entrar-y-salir-de-la-consola) ·
  [6. Moverse por la consola](#6-moverse-por-la-consola)
- **Operar**: [7. El Panel](#7-el-panel) ·
  [8. Cómo resolver las aprobaciones](#8-cómo-resolver-las-aprobaciones) ·
  [9. Cómo seguir la Consola](#9-cómo-seguir-la-consola) ·
  [10. Cómo pausar la automatización y revertir contenciones](#10-cómo-pausar-la-automatización-y-revertir-contenciones)
- **Investigar**: [11. Cómo leer una decisión](#11-cómo-leer-una-decisión) ·
  [12. Cómo llevar un incidente](#12-cómo-llevar-un-incidente) ·
  [13. Cómo leer el mapa de la red](#13-cómo-leer-el-mapa-de-la-red) ·
  [13b. Equipos posiblemente comprometidos](#13b-equipos-posiblemente-comprometidos) ·
  [14. Ubicaciones y Watchlist](#14-ubicaciones-y-watchlist) ·
  [15. Cómo comprobar la integridad de la traza](#15-cómo-comprobar-la-integridad-de-la-traza) ·
  [15b. Asistente IA de consulta (solo lectura)](#15b-asistente-ia-de-consulta-solo-lectura)
- **Informar**: [16. Cómo sacar el informe en PDF](#16-cómo-sacar-el-informe-en-pdf)
- **Configurar**: [17. Políticas de respuesta](#17-políticas-de-respuesta) ·
  [18. Conectividad: cómo entra el MDR en cada equipo](#18-conectividad-cómo-entra-el-mdr-en-cada-equipo) ·
  [19. Estado de servicios](#19-estado-de-servicios) ·
  [20. El perfil de la red del cliente](#20-el-perfil-de-la-red-del-cliente) ·
  [21. Recortes ante fallos de contención](#21-recortes-ante-fallos-de-contención) ·
  [22. Asistente de red: instalar una red nueva](#22-asistente-de-red-instalar-una-red-nueva)
- **Anexos**: [A. Familias de ataque](#anexo-a-familias-de-ataque-y-su-respuesta) ·
  [B. Causas de fallo](#anexo-b-por-qué-falló-una-contención) ·
  [C. Variables](#anexo-c-variables-de-entorno) · [D. Ficheros](#anexo-d-ficheros-que-escribe-el-sistema) ·
  [E. Preguntas frecuentes](#anexo-e-preguntas-frecuentes) · [F. Glosario](#anexo-f-glosario)

# Introducción

## 1. Cómo usar este manual

El MDR de triaje asistido recibe las alertas que ya generó el SIEM del cliente (en el laboratorio,
Wazuh), separa las amenazas reales del ruido, propone una respuesta y, si la política del cliente lo
permite, la ejecuta en el equipo afectado. Todo lo que decide queda en una traza que no se puede
alterar sin que se note. La consola web es donde un analista ve todo eso, decide lo que le toca y
lo audita después.

Este manual explica cómo hacer cada tarea de punta a punta. Está organizado como el menú de la
consola, en el orden en que suele vivirse:

| Bloque | Para quién | Qué cubre |
|---|---|---|
| Introducción | Todos | Conceptos que conviene tener claros y qué puede hacer cada uno |
| Primeros pasos | Todos | Poner en marcha el laboratorio, entrar, moverse por la consola |
| Operar | Analistas | El Panel, las aprobaciones, la Consola, pausar y revertir |
| Investigar | Analistas | Decisiones, incidentes, el mapa de la red, ubicaciones y la traza |
| Informar | Analistas y responsables | El informe del periodo en PDF |
| Configurar | Administración del MDR | Políticas, el asistente de red, Conectividad, el perfil de la red y los recortes ante fallos |

Cada tarea sigue, cuando aplica, la misma estructura:

- un párrafo con para qué sirve y cuándo se usa;
- una caja **«Quién puede»**;
- **Antes de empezar**, con lo que tiene que estar listo;
- **Pasos** numerados;
- **Qué ocurre después**, con el resultado y las reglas que conviene conocer.

Los textos entre comillas latinas, como «Aprobar», son los rótulos tal como aparecen en la pantalla.
Los comandos se ejecutan desde la raíz del repositorio.

A lo largo del manual se usa un caso de ejemplo: **un ataque de fuerza bruta por SSH desde la IP
203.0.113.9 contra el servidor web-banking**. Llega como alerta, espera aprobación, se contiene, se
revisa y sale en el informe del mes. La IP es de documentación: no es de nadie.

> **Nota:** instalar el MDR en la red de un cliente, sin laboratorio, se explica en el
> **manual de producción** (`manual-de-produccion.md`). Todo lo que este manual cuenta de la consola
> vale igual allí. El detalle técnico del laboratorio y de los flags está en el RUNBOOK
> (`docs/RUNBOOK.md`), y la API, en la referencia de API.

## 2. Conceptos clave

### Del SIEM a la contención

Cada alerta recorre siempre el mismo camino:

1. **Agrupación.** Las alertas repetidas del mismo origen se juntan en un incidente, y lo que ya se
   decidió se suprime para no repetir trabajo.
2. **Clasificación.** El incidente cae en una de diez familias de ataque, o se marca como falso
   positivo o «no soportada».
3. **Propuesta.** Una política determinista elige una acción de un catálogo cerrado: bloquear una IP,
   cortar una conexión, aislar un equipo… El modelo de lenguaje solo redacta la explicación.
4. **Filtro del cliente.** El perfil del cliente permite la acción en automático, la retiene para un
   analista, la sustituye por otra más suave o la veta.
5. **Ejecución y verificación.** El MDR entra por SSH en el equipo con un usuario de mínimo
   privilegio, ejecuta la acción y comprueba que quedó puesta.
6. **Escalada.** Si no puede contener en el equipo, sube por la cadena de cortafuegos hasta el
   perímetro.
7. **Traza.** Todo queda anotado y encadenado por hash.

### Tres ideas que conviene tener presentes

- **El MDR no detecta: refina.** Lo que el SIEM no ve, el MDR tampoco.
- **Lo que roza un servicio lo decide una persona.** Para eso existe la cola de aprobaciones.
- **Ante la duda, lo más grave.** Si algo no cuadra, el sistema retiene o avisa; nunca da algo por
  contenido sin haberlo verificado.

### Decisión, incidente y campaña

| Concepto | Qué es |
|---|---|
| Decisión | Lo que el MDR resolvió sobre un incidente: su clase, la acción y en qué acabó |
| Incidente | Un ataque concreto, con sus alertas agrupadas |
| Campaña | Los incidentes de un mismo bloque de IPs (/24). En la consola se gestiona como un caso |

### Cómo acaba una decisión

| Desenlace | Qué significa |
|---|---|
| Contenida | La acción se ejecutó y se verificó, en el equipo o tras escalar |
| Pendiente | Espera a un analista en Aprobaciones |
| Rechazada / reclasificada | Un analista no la ejecutó, o corrigió su clase |
| Degradada / vetada | La política del cliente la sustituyó por otra más suave, o la prohibió |
| Fallida | No se pudo contener: la consola dice por qué |
| Enrutada | No se contiene por diseño: se deriva a otro equipo (por ejemplo, appsec) |
| Falso positivo / no soportada | No era una amenaza, o cae fuera de las familias que el MDR trata |

## 3. Roles y permisos

A partir de **MDR v2.0.0**, la autenticación es unificada y **fail-closed**: con la base de datos activa (`MDR_DB_URL`), toda la API exige un **token personal de operador** (prefijo `mdr_`, almacenado únicamente como huella `SHA-256`) y aplica control de acceso basado en roles (**RBAC**) en tres niveles:

| Rol | Quién es | Pensado para |
|---|---|---|
| `analista` (solo lectura) | Analista de investigación o auditoría | Consultar el tablero, investigar alertas, verificar trazas y preguntar al Asistente IA sin capacidad de alterar la red ni la configuración |
| `operador` (SOC) | Analista operativo del turno SOC | Operar el día a día: aprobar/rechazar/reclasificar, revertir contenciones, pausar la automatización, llevar casos/Watchlist y ejecutar diagnósticos de conectividad |
| `admin` (Administrador) | Responsable técnico del servicio MDR | Todo lo anterior, más editar Políticas de respuesta, gestionar Conectividad y Asistente de red, y administrar **Operadores y tokens** |

### Qué puede hacer cada rol

| Tarea | `analista` | `operador` | `admin` |
|---|---|---|---|
| Ver todas las vistas de monitoreo e investigación y verificar trazas | Sí | Sí | Sí |
| Consultar el **Asistente IA** (solo lectura) | Sí | Sí | Sí |
| Aprobar, rechazar y reclasificar incidentes | - (`403`) | Sí | Sí |
| Pausar la automatización y revertir contenciones | - (`403`) | Sí | Sí |
| Llevar casos/notas y la Watchlist | - (`403`) | Sí | Sí |
| Probar conectividad y simular políticas de equipo | - (`403`) | Sí | Sí |
| Editar Políticas de respuesta (y aplicar lotes) | - (`403`) | - (`403`) | Sí |
| Cambiar ajustes de Conectividad, alta de equipos, rotación de claves y Asistente de red | - (`403`) | - (`403`) | Sí |
| Gestionar **Operadores y tokens** (`Configurar → Operadores` y `bin/mdr operador-db`) | - (`403`) | - (`403`) | Sí |

Cada acción queda firmada con el **nombre verificado en base de datos** (no repudio real): en la traza encadenada, en las reversiones, en los casos y en la tabla inmutable `auditoria_cambios`. Cuando se entra con rol `analista`, la consola muestra una barra informativa de modo solo lectura; cualquier intento de escritura fuera del rol devuelve `403` sin cerrar la sesión.

# Primeros pasos

## 4. Poner en marcha el laboratorio

Esta sección es para quien administra el MDR. En el laboratorio, el sistema son tres piezas: la red
del banco (con el SIEM), el MDR y la consola web.

> **Nota:** todo lo de esta sección es **solo del laboratorio**: Containerlab, `banco.sh` y
> `reiniciar.sh` no se usan en un cliente. Allí el MDR se instala como servicio, y sus pasos están en
> el manual de producción.

> **Quién puede:** administración del MDR, con acceso al equipo donde se ejecuta.

### Antes de empezar

| Qué | Para qué |
|---|---|
| Python 3 (probado en 3.14) con PyYAML | El MDR. No hace falta entorno virtual. |
| Docker y Containerlab | La red del banco del laboratorio |
| Node.js y npm | Construir la consola web (`frontend/`) |
| Opcional: llama.cpp y el modelo en `modelos/` | Solo para `--con-llm` |

La consola web hay que construirla una vez, y de nuevo cada vez que cambie su código:

```
cd frontend && npm install && npm run build && cd ..
```

### Pasos

1. **Levanta la red del banco.** Tarda unos minutos:

   ```
   sh lab/lab.sh up banco
   ```

2. **Da acceso al MDR a los equipos.** Elige una de dos formas cada vez que levantas la red:
   - con el script, de una vez: `sh lab/banco/banco.sh aprovisionar`;
   - desde la consola, equipo a equipo, como en un cliente real (sección 18).
3. **Arranca el MDR con la consola web:**

   ```
   sh lab/banco/reiniciar.sh
   ```

   Detiene el MDR anterior si lo había, lee las alertas de Wazuh con el perfil del banco y **retoma la
   traza más reciente** de `run/` (si no hay ninguna, crea `run/trazas-AAAA-MM-DD-HHMM.jsonl`). Así la
   numeración sigue y las aprobaciones pendientes vuelven a la cola.
4. **Abre la consola** en el navegador del mismo equipo: **http://127.0.0.1:8787**.

| Variante | Cuándo |
|---|---|
| `TRIAJE_CONECTIVIDAD_ABIERTA=1 sh lab/banco/reiniciar.sh` | Laboratorio sin tokens: deja probar y editar Conectividad |
| `TRIAJE_CONSOLA_OPERADORES='{"tok-ana":"ana"}' sh lab/banco/reiniciar.sh` | Con un token por analista (sección 5) |
| `sh lab/banco/reiniciar.sh --con-llm` | Justificación redactada por el modelo de lenguaje local y Asistente IA habilitado |
| `sh lab/banco/banco.sh mdr-nuevo --pepo --con-llm --agente` | Banco nuevo conectado al servidor LLM remoto Pepo (requiere `.env.pepo`) |
| `sh lab/banco/reiniciar.sh --traza-nueva` | Empezar de cero con otra traza (la cola anterior no vuelve) |

### Lanzar ataques de prueba

En otra terminal, `sh lab/banco/banco.sh atacar` abre un menú con trece ataques que cubren las diez
familias. `atacar auto` los lanza todos una vez y `atacar continuo` sin fin.
`sh lab/banco/banco.sh vigilar` muestra en la terminal la salud de los servicios del banco.

> **Ejemplo:** para el caso de este manual, en el menú de `atacar` pulsa «a» (ataque a medida) y
> elige una fuerza bruta SSH contra web-banking con origen 203.0.113.9. En unos segundos aparece en
> la Consola y, si el perfil lo retiene, en Aprobaciones.

### Detener el sistema

| Qué | Cómo |
|---|---|
| El MDR | Ctrl+C en su terminal. Al salir imprime un resumen de la sesión. |
| Los bloqueos del laboratorio, sin apagarlo | `sh lab/banco/banco.sh restaurar`. Quita también las IP que añaden los ataques con origen rotado |
| Toda la red del laboratorio | `sh lab/lab.sh down banco` |

**Si se reinicia el equipo**, los contenedores del banco vuelven a arrancar, pero **sin sus IP 10.x ni
sshd**: el MDR no podría escanear ni contener. `sh lab/banco/banco.sh comprobar-red` lo comprueba;
`status`, `reiniciar.sh` y `mdr-nuevo` lo comprueban solos y, si la red se perdió, se paran y dicen
cómo recrearla:

```
sh lab/banco/banco.sh down
sh lab/lab.sh up banco
sh lab/banco/banco.sh aprovisionar
```

Cada equipo del banco tiene **su propia clave SSH de host**, generada la primera vez que arranca su
contenedor, así que la huella de cada uno es distinta. La extensión de Containerlab enseña en «Info»
solo la IP de gestión (172.20.20.x); la de datos (10.x) está en la etiqueta `ip-eth1` del nodo, en su
pestaña YAML.

**El banco como un cliente nuevo.** Para ensayar la instalación desde cero sobre la red del banco:
`sh lab/banco/banco.sh desaprovisionar` (deja los equipos sin acceso del MDR y sin clave del conector) y
`sh lab/banco/banco.sh mdr-nuevo` (arranca el MDR con un perfil mínimo y traza propia en
`run/banco-nuevo/`). Después, el recorrido de la sección 22.

### Qué ocurre después

Al reiniciar el MDR **se pierden** el estado operativo de Conectividad y la memoria de fallos: viven
en memoria. La traza, las políticas, el inventario, las contenciones activas y la pausa de la
automatización se conservan. Las **aprobaciones pendientes vuelven a la cola** con su hora original,
siempre que la traza esté íntegra; si no lo está, quedan anotadas en Trazas como «pendiente perdida».

## 5. Entrar y salir de la consola

> **Quién puede:** cualquier operador con un token personal activo en la base de datos (`operadores` / `operador_tokens`).

### Modelo unificado de acceso

- **Autenticación obligatoria (fail-closed):** con `MDR_DB_URL` configurada, la consola **nunca** arranca abierta; sin token válido toda la API responde `401`.
- **Identidad y rol verificados:** al validar el token en `GET /api/sesion`, la cabecera muestra tu nombre verificado junto a tu insignia de rol (`ADMIN`, `OPERADOR` o `ANALISTA`).
- **Rotación y revocación en caliente:** los administradores pueden emitir un segundo token para rotar sin cortes, cambiar roles o revocar tokens al instante sin reiniciar el daemon desde **Configurar → Operadores** (solo visible para `admin`) o por CLI (`bin/mdr operador-db`). El sistema protege contra auto-bloqueo impidiendo degradar o desactivar al último `admin` activo.

### Pasos

1. Abre **http://127.0.0.1:8787**. Aparece «Entrar a la consola».
2. Escribe o pega tu token personal (`mdr_…`) en «Token de operador».
3. Deja marcada «Mantener la sesión en esta pestaña» si no quieres volver a introducirlo al recargar. El token vive únicamente en `sessionStorage` de esa pestaña, nunca en disco.
4. Pulsa «Entrar». Mientras se comprueba, el botón dice «Comprobando…».

### Si algo falla

| Mensaje | Qué hacer |
|---|---|
| «El daemon no reconoce ese token.» | Revisa que esté completo o pide a un administrador que revise su estado en **Operadores** (puede haber caducado o sido revocado) |
| «Demasiados intentos.» | Cinco tokens distintos fallidos en un minuto bloquean 30 s. Espera la cuenta atrás |
| «No hay respuesta del servicio MDR…» | El MDR no está en marcha. La pantalla reintenta sola cada 5 s |
| «Volver a entrar» (sobre la vista) | Tu token fue revocado o expiró mientras trabajabas. Al entrar con uno nuevo sigues en la misma vista |

### Salir

En la cabecera, pulsa tu nombre + insignia de rol y elige «Cerrar sesión».

### Gestión de operadores y tokens (`Configurar → Operadores`)

Visible exclusivamente para el rol **`admin`**:

- **Alta de operador:** define nombre, rol (`analista`, `operador` o `admin`), etiqueta y vigencia (30, 90, 365 días o sin caducidad). El token en claro se muestra **una sola vez** con botón «Copiar token».
- **Rotación sin corte:** «+ Nuevo token» emite un token adicional para que el operador migre antes de revocar el anterior.
- **Revocación y baja inmediata:** «Revocar» invalida un token al instante; «Desactivar» deshabilita al operador y revoca automáticamente todos sus tokens activos. Cada cambio queda auditado en `auditoria_cambios`.

## 6. Moverse por la consola

### El menú lateral

| Grupo | Entradas |
|---|---|
| — | «Panel» |
| Operar | «Consola», «Aprobaciones», «Contenciones activas», «Decisiones» |
| Investigar | «Incidentes», «Red», «Ubicaciones», «Watchlist», «Trazas», «Asistente IA» |
| Informar | «Informe» |
| Configurar | «Políticas de respuesta», «Asistente de red», «Conectividad», «Estado de servicios» |

Las señales del menú dicen dónde hay algo:

| Señal | Qué significa |
|---|---|
| Número ámbar en «Aprobaciones» | Decisiones que esperan a un analista. Es lo que pide acción |
| Números en «Contenciones activas» e «Incidentes» | Bloqueos vigentes y campañas sin resolver |
| Punto verde en «Consola» | El registro vivo está llegando |
| Icono rojo en «Estado de servicios» | Un servicio caído, el conector sin configurar o un equipo con problemas de conexión o configuración. Al pasar el ratón se ve el motivo |

El botón del pie pliega el menú a iconos; la consola lo recuerda.

La vista activa va en la dirección de la página (`http://127.0.0.1:8787/#/decisiones`): recargar te deja
donde estabas y los botones atrás y adelante del navegador recorren las vistas. «← Volver» del perfil de
un atacante te devuelve a la vista desde la que lo abriste (Red, Decisiones o Incidentes) y, en
Incidentes, con el mismo incidente abierto.

### La cabecera

- **«en vivo · cada 2 s»** o **«sin conexión con el daemon»** (lo mismo arriba y en el pie del menú). Sin conexión, cada vista sigue mostrando
  lo último que recibió, con la hora.
- **La campana** activa los avisos del navegador. Cuando llega una decisión **nueva** que espera
  aprobación, el navegador lo notifica aunque estés en otra pestaña, con un pitido corto. La pestaña
  muestra siempre el número de pendientes: «(3) MDR — consola de triaje».
- **Sol o luna:** tema claro u oscuro.
- **Tu nombre:** cómo firmas, desde cuándo, «Cambiar nombre» y «Cerrar sesión».

### La banda de pausa

Con la automatización en pausa, una banda roja arriba avisa de que «toda contención automática espera
aprobación humana». Su botón «Gestionar» lleva a Contenciones activas (sección 10).

# Operar

## 7. El Panel

El Panel responde a dos preguntas al llegar: «¿funciona todo?» y «¿qué me toca?».

> **Quién puede:** cualquier analista.

### La línea de salud

Una frase y cuatro indicadores:

| Indicador | Qué mide | Cuándo preocupa |
|---|---|---|
| Servicios | Cuántos servicios del cliente están en pie | Si alguno cae |
| Ingesta | Cuándo llegó la última alerta del SIEM | Ámbar a los 2 min, rojo a los 15 |
| Traza | Si la cadena está «íntegra» o «rota» | Si está rota |
| Conector | Cuántos equipos están verificados o con problemas | Si hay problemas |

### Las cifras del día

Decisiones de hoy (comparadas con ayer a la misma hora), contenidas en automático, las que esperan a
un humano (con cuántas fuera del SLA), incidentes abiertos y ruido evitado. Las que piden acción se
pueden pulsar.

### «Te toca»

Lo que necesita a un analista, por orden de urgencia:

- **Las aprobaciones más cercanas a vencer el SLA**, con su barra de tiempo y el botón «Revisar».
- **Equipos sin acceso:** «El MDR no tiene acceso a X desde las HH:MM».
- **Campañas sin responsable**, con «Asignarme».
- **Contenciones fallidas**, con su causa en lenguaje claro. Lo que **puede ser un ataque** va
  primero y en rojo, como «Posible ataque en X», aunque la escalada lo haya contenido en otro equipo.
- **Equipos posiblemente comprometidos**, con desde cuándo y «Revisar en Red» (sección 13b).

Debajo están la actividad de las últimas 24 horas, **«Qué se está atacando»**, **«Equipos más atacados»** y **«Últimas decisiones»**: cada elemento individual es pulsable y abre la vista correspondiente ya filtrada (clase en Decisiones, equipo seleccionado en Red o decisión exacta por identificador).

## 8. Cómo resolver las aprobaciones

Aquí esperan las decisiones que el perfil del cliente no deja ejecutar solas: tocan un servicio, un
activo crítico o son acciones que nunca se automatizan. Es el trabajo principal del analista.

> **Quién puede:** cualquier analista. La decisión queda firmada con su nombre.

### Antes de empezar

- **El SLA es de 15 minutos** desde que la decisión entra en la cola, medidos con la hora del MDR.
- Activa la campana si quieres que el navegador te avise de cada decisión nueva.

### Leer la lista

Cada fila muestra la gravedad (de P1 a P4), «equipo · familia → ACCIÓN», las marcas «cascada» (la
acción tumbaría otros servicios) y «escalada» (es un salto al cortafuegos), la IP de origen y su país,
«sigue atacando +N» si llegaron repeticiones mientras esperaba, y la edad con su barra de SLA.

| Para… | Usa |
|---|---|
| Filtrar | «Todas», «Fuera de SLA», «Críticas», «Con cascada», «Sigue atacando» |
| Ordenar | Más recientes, más antiguas, urgencia o gravedad |
| Agrupar | Por país, por campaña /24, por equipo, por familia o por gravedad |

### Pasos

1. **Elige una decisión** de la lista. A la derecha se abre el inspector.
2. **Lee «Si apruebas».** Qué se ejecuta, contra quién y con qué consecuencia. Si hay cascada, la
   lista de equipos que caerían.
3. **Lee «Por qué lo propone el motor».** La clase, la confianza, por qué necesita a un humano y la
   técnica ATT&CK, y debajo lo que ya pasó con ese origen. Debajo, el **análisis ampliado** reúne, por
   reglas y sin modelo de lenguaje, lo que ayuda a decidir: qué hizo este origen en la última hora, qué
   ofrece el equipo atacado, qué dice el playbook de esa familia y qué conviene comprobar. Un origen que
   está en la Watchlist sale marcado ⚑, con la nota que dejó quien lo revirtió. Si la decisión continúa
   una fase anterior del mismo origen, «Cadena de este origen» enseña las fases con su desenlace y cuánto
   subió la prioridad (Anexo A).
4. **Si quieres, escribe una observación** en «Observación para la traza». Se guarda en el caso, firmada con tu nombre, y se ve en Decisiones (paso «Analista») y en Trazas.
5. **Decide:**

| Botón | Tecla | Qué hace |
|---|---|---|
| «Aprobar» | A | Ejecuta la acción. Con cascada, pide confirmar «Aprobar igualmente» |
| «Rechazar» | R | No ejecuta nada. La amenaza queda registrada |
| «Reclasificar» | C | La clase estaba mal: eliges la correcta. No ejecuta nada y queda como corrección del motor. «Volver» deshace el paso sin decidir nada |

Tras decidir, el inspector salta a la siguiente pendiente.

**Cuando el ataque viene de un equipo interno.** Si un equipo de tu red ataca a otro (basta
el primer ataque entre dos equipos con nombre en el perfil, con la alerta clasificada como amenaza
verdadera y la acción original, bloquear la IP o cortar la conexión, esperando a un analista), la fila
y la cabecera dicen «→ AISLAR_NODO (taquilla)», con el nombre del equipo de origen, y un bloque explica el
ataque lateral. El botón principal dice «Aprobar: aislar taquilla» (tecla A): aísla ese equipo en su
cortafuegos de borde, en vez de bloquear su IP en la víctima. Aparece además la opción **4**, «solo
bloquear su IP — en <atacado>» (o «solo cortar su conexión»), que ejecuta únicamente la acción menor en
el equipo atacado.
Si el equipo de origen no tiene cortafuegos de borde que lo aísle, la tarjeta no cambia: sigue
proponiendo bloquear la IP con el «Aprobar» de siempre y no ofrece la opción 4; el bloque dice por qué
no se puede aislar.
Mientras el origen siga aislado, sus nuevas alertas **contra el mismo equipo atacado** no abren
tarjetas: se suprimen con «origen <x> ya aislado» (si la regla de aislamiento desapareció del
cortafuegos, se anota la pérdida y la alerta vuelve a abrir su tarjeta). Si el origen aislado ataca a
**otro** equipo, la cuarentena no está cubriendo ese camino (por ejemplo, los dos están en el mismo
segmento y el tráfico no pasa por su cortafuegos de borde): esa alerta abre su tarjeta como siempre.
`TRIAJE_CORRELACION_LATERAL=0` apaga esta respuesta, y el modo `--agente` también: el agente de
mitigación solo sabe bloquear la IP, así que con él la tarjeta es la de siempre.

> **Ejemplo:** llega «web-banking · acceso_credenciales → BLOQUEAR_IP», de 203.0.113.9. «Si
> apruebas» dice que se bloquea esa IP en web-banking, sin servicios afectados. La pulsas «Aprobar»
> (o la tecla A); en la Consola aparece el comando `iptables` y, segundos después, «verificada».

### Decidir en bloque y con el teclado

- **Atajos:** J y K (o las flechas) para moverte, X para marcar. No actúan mientras escribes ni con
  un diálogo abierto.
- **En bloque:** marca varias y usa «Aprobar las N» o «Rechazar las N». **Aprobar** en bloque pide
  confirmación; **rechazar** en bloque, no.

### Qué ocurre después

- La decisión desaparece de la cola y queda en Decisiones con tu nombre.
- **Escaladas.** Si apruebas y el equipo atacado no responde, el MDR intenta contener en su
  cortafuegos. Si ese salto también necesita a un humano, aparece como una aprobación nueva con la
  marca «escalada», que solo tiene Aprobar y Rechazar.
- **«No se aplicó el veredicto»** significa que otro analista la resolvió antes o que la decisión
  cambió. Mira la cola de nuevo.

## 9. Cómo seguir la Consola

La Consola es el registro vivo del MDR, lo mismo que imprime su terminal: incidentes, decisiones,
cada comando que se ejecuta por SSH, verificaciones, escaladas, reversiones y avisos. Guarda las
últimas 1000 líneas.

> **Quién puede:** cualquier analista.

- **Filtros:** «Todo», «Decisiones», «Incidentes», «Ejecución», «Reversiones», «Avisos», y un campo
  para filtrar por texto.
- **Desplazamiento automático:** se pausa si subes a leer y se reanuda al bajar al final.

### Qué significa cada símbolo

| Símbolo | Significado |
|---|---|
| ⚠ | Incidente nuevo |
| ▶ | Orden ejecutada en un equipo, con su comando exacto |
| ✔ | Verificada: la contención está puesta |
| ✗ … NO verificada / ✗ … no se ejecutó | La contención no quedó: dice dónde, por qué y qué hacer |
| · … evidencia: | La salida real de SSH o sudo que lo prueba |
| ⇪ | Escalada: dónde contuvo o en qué equipos falló, y «POSIBLE ATAQUE» si lo es |
| ↶ | Reversión, o **contención perdida**: la regla ya no estaba en el equipo y el ataque se decide de nuevo (sección 10) |
| ✓ ✋ ↻ | Veredicto de un analista |
| ☰ | Cambio en un caso |
| ↩ | Repetición suprimida (ruido): el ataque ya estaba decidido o su tarjeta espera a un analista |
| ↺ | Actividad propia del MDR, su propio SSH visto por el SIEM (al contener o al probar en Conectividad) |
| ⚑ | El origen está en la Watchlist («Revertir y vigilar»), con su nota |
| ⏻ | Pausa de la automatización |
| [aviso] | Aviso del sistema, por ejemplo «el MDR no tiene acceso a X» |

> **Ejemplo:** tras aprobar el caso de web-banking verás, en este orden, «▶ … BLOQUEAR_IP en
> web-banking (10.10.0.10): iptables -A INPUT -s 203.0.113.9 -j DROP» y «✔ … verificada — contenida
> en web-banking».

## 10. Cómo pausar la automatización y revertir contenciones

«Contenciones activas» lista lo que está bloqueado **ahora**: qué se bloqueó, a quién protege,
quién lo decidió («automática», «vía escalada» o «aprobó Fulano»), su antigüedad y **cuántos intentos
paró**. Una contención con intentos parados está sirviendo. El inspector muestra la gráfica de
intentos antes y después del bloqueo, la regla exacta y el comando que la quita.

> **Quién puede:** cualquier analista. Cada reversión queda en la traza con su nombre.

### Pausar la automatización (el «kill switch»)

1. Pulsa el interruptor «Automatización». **No pide confirmación.**
2. Desde ese momento, **toda** contención nueva espera a un analista. Arriba aparece la banda roja.
3. Para reanudar, vuelve a pulsarlo.

> **Nota:** pausar **no** retira las contenciones que ya están puestas. La pausa **se mantiene** aunque
> se reinicie el MDR (se guarda junto a la traza, en `pausa.json`): solo la quita un analista.

### Revertir

| Botón | Qué hace |
|---|---|
| «Revertir…» | Quita una contención. Pide confirmación |
| «Revertir y vigilar…» | La quita y añade la IP a la Watchlist: lo que vuelva de ella sale marcado ⚑ y, si la política lo pide, espera a un analista |
| «Revertir las N…» | Las seleccionadas |
| «Revertir todas (N)…» / «Revertir las de más de 7 días (N)…» | En masa. **Hay que escribir el número de contenciones** para habilitar el botón |

### Qué ocurre después

Revertir es real: el MDR quita la regla en el equipo y lo anota. Si el origen sigue intentándolo,
volverá a llegar. Si dos decisiones pusieron la misma regla en el mismo equipo (por ejemplo, dos
tarjetas que aíslan al mismo equipo de origen), la lista enseña solo la última, y revertirla retira
las dos: la regla es una sola.

**Si una regla desaparece del equipo sin pasar por aquí** (el equipo se reinició, alguien vació su
cortafuegos), el MDR lo detecta cuando el ataque se repite: vuelve a comprobar la regla en el equipo,
como mucho una vez cada 5 minutos por contención, y si ya no está la anota como **contención perdida**
(en la Consola, «↶ … contención perdida») y decide el ataque de nuevo. Si no puede comprobarlo (sin
conexión), sigue tratándolo como contenido.

> **Ejemplo:** el bloqueo de 203.0.113.9 en web-banking muestra «12 intentos parados» en el día.
> Si fuera un falso positivo (una IP de un socio, por ejemplo), «Revertir y vigilar…» lo quita y deja
> la IP marcada en la Watchlist.

# Investigar

## 11. Cómo leer una decisión

«Decisiones» es el historial de lo que decidió el motor y en qué acabó.

> **Quién puede:** cualquier analista.

### Encontrarla

- **La franja de arriba** filtra al pulsarla: decisiones, contenidas en automático, pasaron por un
  analista, corregidas por el analista, frenadas por la política, contención fallida.
- **El buscador** encuentra por equipo, IP, identificador o país; el selector, por clase. El
  identificador dice de qué cliente y de qué día es cada decisión: `BCO-20261124-0042` es la 42.ª del
  24/11/2026 en el cliente «BCO» (el prefijo lo pone el perfil).
- **Filtros:** «Contenidas», «Revertidas», «Pendientes», «Falsos positivos», «Decididas por mí»… y la
  casilla «Incluir registros del sistema» para ver reversiones y supresiones.
- **Orden:** lo más reciente arriba, como en Trazas.

| Color del desenlace | Desenlaces |
|---|---|
| Verde | contenida |
| Rojo | fallida, vetada |
| Ámbar | rechazada, pendiente, degradada, perdida (la regla desapareció del equipo) |
| Violeta | reclasificada, revertida |
| Gris | enrutada, falso positivo, no soportada, sin acción |

### Leer el detalle

El detalle se lee como una historia de seis pasos: la alerta del SIEM, la clasificación, la propuesta
del motor, la política del cliente («automática», «retenida — espera tu aprobación», «degradada»,
«vetada»), el analista y la ejecución, con dónde quedó contenida y el comando exacto. Si después se
revirtió, un **séptimo paso** cuenta quién, cuándo, por qué y el comando que la quitó (o que la regla se
perdió fuera del MDR), y si el mismo origen volvió y se contuvo de nuevo.

Si la decisión continuaba una fase anterior del mismo origen, el paso de la clasificación lo dice («forma
parte de una cadena del mismo origen: reconocimiento → fuerza bruta → acceso consumado») y el bloque
«Origen» lleva una línea «Cadena:» con la hora de cada fase (Anexo A).

**Si la contención falló**, cada intento lleva su causa en lenguaje claro y la evidencia debajo, por
ejemplo «intento en atm: equipo sin aprovisionar — dalo de alta o fija su clave del host en
Conectividad». El anexo B tiene todas las causas.

> **Nota:** las causas marcadas **POSIBLE ATAQUE** (la clave del equipo cambió, alguien deshizo la
> contención, un equipo que funcionaba dejó de hacerlo) no son un problema de configuración.
> Compruébalo por otro canal antes de tocar nada.

«Salto de respaldo» significa que el perfil tenía la cadena de cortafuegos rota y la escalada siguió
hasta el perímetro: hay que corregir el perfil (sección 20).

El detalle incluye también la justificación (por plantilla o redactada por el modelo, con lo que
consultó), el origen y «Qué hacer después»: la recomendación y los pasos del runbook. Desde aquí se
abren el grafo del incidente, el perfil del atacante, la contención y la prueba en Trazas.

## 12. Cómo llevar un incidente

Un incidente agrupa los ataques de un mismo bloque de IPs (/24), la campaña. Cada uno muestra su
estado («Nuevo», «En revisión», «Resuelto»), si está activo ahora (punto rojo: atacó en la última
hora) y su responsable. El panel del caso cuenta la historia del ataque: contra qué equipos,
cuántas decisiones y bloqueos, y la cronología.

> **Quién puede:** cualquier analista. Cada cambio queda en la traza con su nombre y la hora.

### Pasos

1. En «Incidentes», elige la campaña. Por defecto se ven las abiertas.
2. Pulsa «asignarme» para hacerte responsable.
3. Pasa el estado a «En revisión» y escribe lo que vas viendo en «Nota»; «Guardar en el caso».
4. Para cerrarlo, escribe por qué y pulsa «Resolver con esta nota».

> **Ejemplo:** la campaña 203.0.113.0/24 tiene una decisión contenida contra web-banking. Te la
> asignas, compruebas en «Contra qué equipos» que no tocó a nadie más y la resuelves con la nota
> «Fuerza bruta contenida en el host; sin más actividad del bloque».

El historial de un caso no se puede borrar.

Si la campaña tiene que ver con un equipo posiblemente comprometido, el detalle lo dice en
«Equipos comprometidos». Ese bloque solo aparece cuando hay algo que contar:

- **«comprometido por este ataque»**: un equipo atacado por este bloque quedó marcado por una
  señal del propio bloque. Se ve la clase y la decisión que lo marcó.
- **«el origen de este bloque es un equipo interno comprometido»**: el bloque es el de un equipo
  de tu red que ya figura como comprometido; el ataque sale de dentro (movimiento lateral).

Los equipos cerrados («normal») no salen. Para revisarlo o cerrarlo, ve a su ficha en «Red».

## 13. Cómo leer el mapa de la red

«Red» dibuja la red del cliente con la actividad de cada equipo. Se lee de arriba abajo: el carril
de internet y los orígenes que más atacan, el tronco de cortafuegos y las zonas, cada una colgada del
cortafuegos que la protege. Una red detrás de su propio cortafuegos sale en su propia rama.

> **Quién puede:** cualquier analista.

| Símbolo | Estado del equipo |
|---|---|
| ⚠ | atacado |
| ⏸ | espera tu decisión |
| ✓ | contenido |
| ⚠ (ámbar) | caería en cascada |
| ↗ | origen de ataques |
| ✕ | caído |
| ○ | sin actividad |

### Capas y acciones

- **«ataques»:** flechas rojas desde el origen; el grosor es el volumen.
- **«cascada»:** en ámbar, de un equipo caído a los que dependen de él.
- **«dependencias»:** en violeta, quién depende de quién. Dentro de una zona se dibuja como un arco
  por la derecha de la columna.
- **«solo con actividad»** pliega las zonas tranquilas; una zona también se pliega pulsando su
  píldora.
- **El buscador** encuentra un equipo por nombre o IP. Al elegirlo, se atenúa lo que no tiene relación
  y se abre su ficha: riesgo, ataques recibidos y contenidos, atacantes, eventos y enlaces.

> **Nota:** los equipos y las dependencias del mapa salen del **perfil del cliente**, no de
> Conectividad. Si el perfil tiene algo roto, una franja ámbar encima del mapa lo lista (sección 20).

**Perfil del atacante.** Se abre pulsando una IP: su riesgo, los equipos que atacó, su actividad y
su línea de tiempo. «DNS inverso: Resolver» solo consulta si lo pides y solo para IPs públicas.

## 13b. Equipos posiblemente comprometidos

Un ataque que **ya entró** (acceso consumado, abuso de cuenta, un fichero crítico cambiado, una conexión a
un C2, malware) no se arregla con bloquear una IP. El MDR marca el equipo como **posiblemente
comprometido** y lo sigue hasta que alguien lo cierre. También marca a un equipo interno que ataca a otro
(movimiento lateral); un cortafuegos o un router no, porque reenvían tráfico ajeno.

**Dónde se ve:**

- **Red:** el equipo lleva un anillo rojo (comprometido o en investigación) o amarillo discontinuo (en
  vigilancia), sale en «Lo que exige atención» y su ficha abre con el bloque de compromiso: estado, desde
  cuándo, por qué, historial y medidas activas. El riesgo del equipo lo suma.
- **Panel:** un grupo en «Te toca».
- **Aprobaciones:** en el detalle de una tarjeta que lo toca, la banda «Contexto de post-explotación
  activo». La fila de la lista no cambia.
- **Decisiones:** el paso «Clasificación» añade el aviso, p. ej. «El activo web-banking ya figura como
  posiblemente comprometido desde 09:57 — valorar AISLAR_NODO» (en una tarjeta de ataque lateral con aislamiento posible no sale, porque la acción ya es AISLAR_NODO; si no es posible, la acción sigue siendo bloquear la IP y el aviso puede salir).
- **Trazas:** cada cambio de estado es un registro de sistema «Compromiso de equipo» (no cuenta como
  decisión).

**Qué cambia mientras está marcado:** lo que sale de ese equipo sube un punto de prioridad y deja de
contar como origen legítimo (así que su actividad habitual puede llegarte a Aprobaciones); lo que le llega
no se suprime como repetición. **No retiene la contención de un ataque contra él**: si la política bloquea
sola, sigue bloqueando sola; el aviso te invita a valorar aislarlo. Nada se vuelve más permisivo.

**Cerrarlo** (solo `operador` o `admin`): en la ficha, «Registrar remediación», elige el criterio y
escribe el motivo, que queda firmado en la traza.

| Criterio | Cuándo | Qué pasa |
|---|---|---|
| Erradicado | Quitaste la causa y lo comprobaste | Pide marcar al menos una verificación (procesos, conexiones, puertos) y abre una **vigilancia** de 24, 48 o 72 h. Si en ese tiempo vuelve a haber señal, se **reabre** solo |
| Reconstruido | Lo reinstalaste desde una imagen limpia y rotaste credenciales | Vuelve a normal |
| Falso positivo | No había compromiso (p. ej. un cambio autorizado que disparó la integridad de fichero) | Vuelve a normal |

Las tarjetas de ese equipo que sigan en Aprobaciones se quedan en la cola, pero ya no recogen las alertas
nuevas: si después del cierre vuelve a haber señal, sale en una **tarjeta nueva** y el equipo se vuelve a
marcar.

«Marcar como posiblemente comprometido» deja marcar a mano un equipo que el MDR no vio, con motivo.
Si en Aprobaciones **reclasificas como falso positivo** la decisión que lo marcó, se desmarca (si era su
única señal y nadie lo marcó a mano); **rechazarla no lo desmarca**: no aislar no significa que esté limpio.

> **Nota:** el MDR nunca da un equipo por limpio porque deje de haber alertas. Las verificaciones se
> **declaran**: el MDR todavía no las ejecuta él.

## 14. Ubicaciones y Watchlist

**Ubicaciones** muestra en un mapamundi de dónde vienen los ataques, por país. La geolocalización no
consulta servicios externos: usa la base de `TRIAJE_GEOIP`, que en el laboratorio es una muestra de 14
bloques (`lab/geo_demo/geoip-muestra.csv`; en un cliente, DB-IP Lite). Tres métricas: «En curso» (aún no contenidos), «Total»
y «Mitigados». Al pulsar un país, «En curso» lleva a Aprobaciones de ese país; las otras dos, a
Decisiones. Las IPs internas, de documentación o sin geolocalizar solo salen en la tabla.

**Watchlist** es tu lista de indicadores sospechosos: una IP o un bloque /24, con una nota. Las IPs
vigiladas salen marcadas con ⚑ en Aprobaciones, Decisiones (con la nota, en el bloque de origen), la
Red y el perfil del atacante, y la Consola avisa con una línea «⚑ origen en vigilancia» cada vez que una
de ellas vuelve. **Por defecto no cambia ninguna decisión**; si la política de la empresa incluye
`origenes_vigilados: con_analista`, todo lo que venga de una IP vigilada espera a un analista.
«Quitar» no pide confirmación.

> **Quién puede:** cualquier analista.

## 15. Cómo comprobar la integridad de la traza

«Trazas» es el registro auditable: cada decisión, veredicto, reversión y cambio de caso, encadenado
por hash. Si alguien altera un registro, la cadena se rompe en ese punto y la consola lo dice.

> **Quién puede:** cualquier analista.

1. Mira la franja de arriba: «Cadena íntegra» o «Cadena rota en el registro #N». Se comprueba cada 30
   segundos; «Verificar ahora» la comprueba en el momento.
2. Lee la marca de cada fila: ✓ verificado, ✗ alterado, ⚠ posterior a una rotura.
3. Pulsa una fila para ver el registro, su «Causa del fallo» si la tiene, y la prueba de la cadena
   (el hash anterior y el suyo). «Copiar el registro (JSON)» lo copia para auditarlo fuera.

Lo más reciente va arriba. El filtro «Reversiones» deja solo las reversiones; cada una dice quién, por qué,
el comando exacto y su resultado, y enlaza con la decisión que deshizo. Una **contención perdida** sale como
reversión hecha por el propio MDR («la regla ya no estaba en el equipo»).

Si la cadena se rompe, el inspector abre directamente el registro alterado. Fuera de la consola, se
comprueba con `python3 -m prototipo.servicio.traza --verificar run/trazas-….jsonl`.

## 15b. Asistente IA de consulta (solo lectura)

«Asistente IA» (`#/asistente-ia`) permite hacer preguntas en lenguaje natural sobre la telemetría viva del MDR sin modificar configuraciones ni ejecutar ninguna acción sobre la red.

> **Quién puede:** cualquier analista. **Solo lectura.**

> **Requisito estricto (sin plantilla):** esta vista **solo funciona cuando el daemon está conectado a un modelo de lenguaje activo** (`--con-llm`, local o remoto como Pepo). Si el MDR corre en modo plantilla o el modelo no responde, el asistente deshabilita el envío y avisa claramente; nunca responde con una plantilla estática.

### Qué puedes preguntar

- **Ataques recibidos y tendencias:** resumen de incidentes, familias de amenazas y técnicas MITRE ATT&CK observadas.
- **Equipos más atacados:** volumen por activo, clases recibidas y estado actual de servicios.
- **Posibles equipos vulnerados o comprometidos:** el asistente distingue explícitamente entre señales de compromiso real (`vp_acceso_consumado`, `vp_integridad`, `vp_malware`, `vp_exfiltracion`, `vp_abuso_cuenta`), contenciones fallidas, servicios caídos e intentos simplemente bloqueados.
- **Atacantes, contenciones activas y aprobaciones:** principales IPs/países, Watchlist, bloqueos vigentes, cola pendiente con riesgo de cascada, MTTR y SLA.

La vista incluye **8 preguntas rápidas** en un clic, conversación multi-turno (con historial reciente), botón «Comprobar IA» y envío directo con la tecla **Enter** (`Shift+Enter` para salto de línea). Si se solicita ejecutar una contención o editar una política desde aquí, el asistente recuerda que es de solo lectura y remite a la pestaña adecuada.

# Informar

## 16. Cómo sacar el informe en PDF

«Informe» resume un periodo: indicadores (tasa de falsos positivos, resuelto sin humano, escalado a
humano, tiempo medio de respuesta, dentro del SLA, ruido evitado), rankings de activos, familias,
orígenes y analistas, la cobertura MITRE ATT&CK y un resumen redactado.

En pantalla, **casi todos los elementos del informe son pulsables** y redirigen con el filtro aplicado (sin afectar a la impresión en PDF): los 9 KPI (Decisiones, Aprobaciones o Trazas), los sectores y leyendas de los donuts (Decisiones por clase o veredicto), los días de la gráfica de tendencia, las barras de **Activos más atacados** (Red), **Amenazas por familia** (Decisiones), **Orígenes por ubicación** (Decisiones / Ubicaciones), las filas de **Decisiones por analista**, las celdas activas de la matriz **MITRE ATT&CK** y el pie de la cadena SHA-256 (Trazas).

> **Quién puede:** cualquier analista.

### Antes de empezar

El modo «En vivo» no se exporta: elige un periodo cerrado («Este mes», «Este año» o «Rango…»).

### Pasos

1. Elige el periodo.
2. En «Qué incluir», marca las secciones. Por defecto van todas salvo el anexo con el detalle de
   cada decisión.
3. Rellena «Para» con el cliente y el área destinataria. Debajo verás el nombre del archivo, por
   ejemplo `Informe-MDR-2026-11`.
4. Pulsa «Vista previa del PDF». Se abre el documento en hojas A4: portada, comparación con el
   periodo anterior, recomendaciones, integridad de la traza y el pie «Confidencial · uso interno del
   cliente».
5. Pulsa «Guardar PDF» y, en el diálogo de impresión del navegador, elige guardar como PDF.

> **Ejemplo:** el informe de noviembre incluye la campaña 203.0.113.0/24 entre los orígenes, el caso
> de web-banking entre los activos atacados y su contención dentro del SLA.

# Configurar

## 17. Políticas de respuesta

Decide qué respuestas se ejecutan solas y cuáles esperan a un analista.

> **Quién puede:** operador identificado (o `TRIAJE_POLITICA_ABIERTA=1` en el laboratorio). Cada clic
> se guarda al momento, **sin confirmación**, y queda en la auditoría con su nombre.

- **«Resumen».** La vista abre aquí. Una frase con el recuento («de 10 tipos de ataque, el MDR contiene
  4 solo…») y tres columnas: **lo contiene solo** (con su acción y la certeza mínima), **espera a un
  analista** (incluidos los servicios intocables, con el equipo y su puerto, y las zonas o equipos en HUMANO) y **nunca lo hace solo**
  (los frenos del código y su propia conexión con los equipos). Debajo, en quién confía y, en «Ver la
  política en texto», lo mismo que `mdr explicar-politica`.
- **«Por tipo de ataque».** Cada familia muestra su acción y un selector AUTO / HUMANO. Las que llevan
  candado («freno duro / nunca automática») no se pueden poner en automático; las que «se trían y
  enrutan» no tienen acción. «detalle» muestra el impacto, los vetos y el runbook.
- **«Por zona y dispositivo».** Postura por zona (AUTO o HUMANO; el plano de gestión no se edita) y
  por equipo (HEREDA, AUTO o HUMANO), con su criticidad y cuántos equipos caerían en cascada. Un
  equipo con un servicio intocable lleva un candado: «puerto 1521: no se cierra en automático» (bloquear al atacante puede seguir siendo automático).
- **Origen de cada valor.** Un distintivo dice de dónde sale cada fila: del código (freno duro), de
  la política de la empresa (`politica.yml`), de la consola o del perfil. Si hay `politica.yml`, la
  cabecera muestra su versión y quién la aprobó.
- **Cambios pendientes.** Lo que se ha endurecido en la consola respecto a `politica.yml` sale en una
  lista con quién lo cambió y cuándo. «Volver a la política» lo deshace; «Exportar propuesta vN»
  descarga la versión siguiente del fichero con esos cambios, para que la apruebe Seguridad. La
  consola nunca reescribe `politica.yml`.
- **«Confianza».** Los administradores y socios críticos, la ráfaga que los anula y la certeza mínima.
- **Asistente por prompt («Con prompt»).** Permite describir en español cambios por zona, tipo de ataque o equipo (por ejemplo, *«en la zona Core todo con analista y sube la certeza mínima a 0,95»*, enviando con **Enter**). Usa el LLM prioritariamente y degrada a intérprete determinista si no responde. Antes de aplicar muestra la vista previa separando los **cambios aplicables en vivo** (`politica-operativa.yml`, botón «Aplicar cambios en vivo») de los **ajustes de gobernanza** que solo pertenecen a `politica.yml` (descargables como `politica-vN.yml` para aprobación de Seguridad), respetando siempre los frenos duros y la regla de no aflojar.

> **Nota:** si la familia **o** la zona está en HUMANO, prevalece HUMANO. Lo que se edita en la
> consola solo puede **quitar** automatización respecto a la política; nunca añadirla.

> **Nota:** los perfiles del laboratorio llevan las reglas dentro y no usan `politica.yml`. Para
> probarla, `python3 -m prototipo.herramientas.politica migrar --perfil <copia del perfil> --salida
> <politica.yml>` y arranca con `TRIAJE_POLITICA=<politica.yml>`.

## 18. Conectividad: cómo entra el MDR en cada equipo

El MDR contiene entrando por SSH en cada equipo con un usuario propio (`triaje`). Ese usuario solo
puede ejecutar, por sudo, los comandos del catálogo que permite el **papel** del equipo: servidor,
cortafuegos o puesto. Esta vista lo gestiona todo sin tocar scripts.

> **Quién puede:** ver, cualquier analista. Probar, dar de alta, cambiar o rotar: operador
> identificado (o `TRIAJE_CONECTIVIDAD_ABIERTA=1` en el laboratorio).

> **Nota:** es una vista delicada. La **clave privada del conector nunca llega al navegador**: solo se
> ven la pública y las huellas. **Ninguna clave del host se acepta sola**: siempre hay que confirmar
> que la huella coincide con la que imprimió el equipo.

Cada prueba, alta, cambio de clave del host o rotación queda además en la traza firmada, con el nombre
de quien lo hizo (en Trazas sale como «Conectividad»). Sustituir una clave del host ya fijada solo se
puede hacer desde el diálogo de confirmación: el servidor rechaza la sustitución si no se pide
explícitamente.

### Lo que se ve

- **La franja de permisos**, con lo que puede hacer tu sesión. Un candado en un botón dice por qué no
  está disponible: sin clave del conector, «falta la clave del conector: genérala arriba»; sin token,
  «exige tu token de operador».
- **La clave del conector**, con su huella y «Copiar clave pública». Si no existe, «Generar la clave
  del conector» (recomendada en ed25519).
- **Las cifras:** equipos contenibles, conexión verificada, clave del host cambiada, sin aprovisionar.
- **La tabla de equipos**, con su papel, el estado de la conexión, si lo que permite su envoltorio coincide con su papel
  y su clave del host.

| Estado | Significado |
|---|---|
| verificada | La última prueba pasó. Con más de 24 h, «conviene volver a probar» |
| bloqueada | **La clave del host cambió.** Puede ser una suplantación |
| privilegio de más | sudo permite más de lo que su papel necesita |
| sin aprovisionar | No acepta la clave del conector o falta su clave del host |
| sin acceso / fallo | No se pudo conectar, o el comando falló |
| sin probar / alta pendiente | Aún no se ha probado / se está dando de alta |

**El aviso rojo encima del estado** aparece cuando una **contención real** falló en ese equipo: «la
última contención falló», «posible ataque» o «sin acceso». Solo resta confianza: una prueba verde
anterior no lo tapa. Se quita con una contención correcta o con una prueba nueva que pase.

Cada prueba entra por SSH en el equipo y el SIEM registra ese login: el MDR lo reconoce como suyo (en la
Consola, «↺ actividad propia del MDR») y no lo trata como un ataque.

### Dar de alta un equipo

#### Antes de empezar

- La zona del equipo tiene que existir en el perfil (sección 20).
- Necesitas a alguien que administre el equipo para ejecutar en él el paquete de alta.

#### Pasos

1. Pulsa «+ Añadir equipo».
2. **Inventario:** nombre, IP, zona, función, criticidad, interfaz y de qué equipos depende.
3. **Papel y reglas:** elige servidor, cortafuegos o puesto. El papel marca las acciones que se pueden
   ejecutar en ese equipo. Añade los servicios que se pueden parar y las cuentas que se pueden
   bloquear; las cuentas del sistema nunca se bloquean.
4. **Paquete de alta:** un script, un playbook de Ansible o solo el sudoers. El administrador del
   equipo lo ejecuta en él. Lleva solo la clave pública, no pide contraseñas de administrador, crea el
   usuario `triaje`, instala el **envoltorio** `/usr/local/sbin/mdr-accion` y un sudoers de una sola
   línea que solo permite ese envoltorio, y aparta los sudoers antiguos del conector. El envoltorio
   comprueba cada argumento contra las acciones del papel del equipo y rechaza todo lo demás (código
   126), así que el conector no puede ejecutar como root nada que no sea exactamente una acción del
   catálogo.
5. **Verificar y dar de alta:** «Leer la clave del equipo», marca «Coincide con la que imprimió el
   equipo» y pulsa «Dar de alta». Hace la prueba completa.

#### Qué ocurre después

Si la prueba pasa, el equipo entra en el motor y en el mapa. Hasta entonces está «pendiente» y el MDR
no actúa en él.

### Un equipo que ya existe

- **«Alta pendiente»**, para un equipo del perfil al que el MDR aún no tiene acceso (por ejemplo, uno
  exportado por el asistente de red): «Dar de alta» abre los pasos en orden, papel y reglas → paquete de
  alta → verificar. En el último, compara la huella que enseña la consola, que dice su tipo (ED25519), con
  la que imprimió el paquete; marca «Coincide…» y pulsa «Dar de alta»: fija la huella y prueba la conexión.
- **«Clave del host cambiada»:** muestra la fijada frente a la que presenta ahora. **Compruébalo por
  otro canal** antes de «Aceptar la nueva clave…».
- **«Papel y reglas»:** cambia el papel, el **cortafuegos/backend** (10 soportados: Linux `iptables`/`nftables`/`UFW`/`firewalld`, OpenWrt `fw4`, Windows Firewall, MikroTik RouterOS, OPNsense, pfSense y FortiGate) y el **método de conexión** (6 transportes: SSH vía nodo de gestión, SSH directo, Windows OpenSSH, MikroTik SSH, API REST HTTPS sin secretos en disco y `docker exec`). Incluye el catálogo cerrado de **20 acciones** (incluidos `BLOQUEAR_IP_PUERTO`, `BLOQUEAR_PUERTO_UDP`, `LIMITAR_TASA_IP` y `BLOQUEAR_DESTINO_PUERTO`), **puertos bloqueables y protegidos**, **servicios protegidos**, **IPs protegidas**, **TTL de expiración automática** y **reglas condicionales de triaje** con **simulador en seco** antes de guardar.
  - **Asistente por prompt («Con prompt»):** describe en español qué equipo es y qué se puede o no bloquear (enviando con **Enter**). El LLM (o el respaldo determinista) selecciona solo identificadores cerrados, muestra la simulación en seco y los comandos exactos que autorizará `mdr-accion`, y aplica al formulario solo al confirmar. Los frenos duros (RF-15/18/19, cuentas del sistema y continuidad) siempre prevalecen sobre el prompt.
  - La prueba pide al envoltorio la lista de lo que admite y la compara con el papel: verás lo que **sobra** (rojo) y lo que **falta** (ámbar), y podrás «Generar paquete de corrección». En el laboratorio, `sh lab/banco/banco.sh aprovisionar` genera automáticamente el envoltorio ajustado al papel de `run/banco-nuevo/inventario-operativo.yml` (incluidas las dos IPs de `fw-core`).
- **«Maniobras rápidas»:** permite ejecutar de forma puntual, con motivo obligatorio y diálogo de confirmación, bloqueos o liberaciones auditadas en la traza SHA-256 (IP, IP+puerto, puerto TCP/UDP o servicio, con TTL opcional) y sincronizadas con «Contenciones activas».
- **«Cómo entra el conector»:** puerto y usuario. Sin cambios, «Probar la conexión». Al cambiar el
  puerto o el usuario, «Probar y guardar» (solo guarda si la prueba pasa) o «Probar sin guardar».

> **Nota:** la consola solo quita altas pendientes y papeles. Un equipo ya dado de alta se quita de
> `run/inventario-operativo.yml` y reiniciando el MDR.

### Rotar la clave del conector

Ningún equipo se queda sin acceso por el camino:

1. «Iniciar: generar el par nuevo».
2. «Añadir y probar en todos»: la clave nueva entra en cada equipo junto a la vieja y se prueba.
3. «Retirar la clave vieja…» (pide confirmación; desde ahí ya no se puede cancelar) y «Finalizar».

> **Ejemplo:** si la contención en web-banking hubiera fallado con «equipo inalcanzable», su fila
> mostraría encima «la última contención falló · equipo inalcanzable · hace 1 min». Si el equipo
> estaba verificado, diría «posible ataque»: alguien pudo cortar el acceso del SOC.

## 19. Estado de servicios

Solo es de consulta.

> **Quién puede:** cualquier analista.

- **«MDR propio»:** si el lazo de decisión está vivo, cuándo llegó la última alerta del SIEM y
  cuántas se procesaron.
- **«Conector»:** cuántos equipos están verificados o con problemas, con el enlace a Conectividad.
- **Los servicios del cliente**, con los caídos primero. Un servicio caído dice «afecta a …» los que
  dependen de él; uno que depende de un caído, «responde, pero X está caído».
- Si la muestra del monitor tiene más de un minuto, la vista avisa de que es lo último que se supo.

El icono de esta vista en el menú se pone **rojo** con cualquiera de los problemas de la sección 6.

## 20. El perfil de la red del cliente

Todo lo que el MDR sabe del cliente vive en su **perfil**, por ejemplo
`prototipo/perfiles/bancario.yml`.

> **Quién puede:** administración del MDR. **Los cambios en el perfil exigen reiniciar el MDR.**

| Sección | Qué define |
|---|---|
| `activos` | Los equipos: IP, función, criticidad, servicios y **de quién dependen** (`depende_de`) |
| `topologia` | La cadena de contención: qué equipos se contienen y cuál es su cortafuegos (`gateway`) |
| `red` | Para el mapa: nodos extra (internet, switches), enlaces y zonas |
| `ip_gestion`, `redes_internas` | El plano de gestión, que nunca se corta, y las redes propias |
| `origenes_legitimos`, `terceros_confiables` | Quién no es atacante, y a quién no se bloquea sin humano |
| `continuidad`, `excepciones` | Qué se automatiza según el impacto, y los servicios que nunca se tocan solos |
| `rutas` | Adónde se enruta lo que no se contiene (por ejemplo, appsec) |
| `prefijo_id` | El prefijo de los identificadores de decisión (por ejemplo, `BCO`: `BCO-20261124-0042`) |

En producción, las reglas de la empresa (quién no es atacante, qué se automatiza y qué no se toca
nunca) se sacan del perfil a `politica.yml`, en términos de negocio, para que las apruebe Seguridad.
Los perfiles del laboratorio las siguen llevando dentro.

**Las dependencias** deciden la cascada: si `middleware` depende de `core-db` y cae `core-db`,
middleware cae con él. El motor usa este dato para no aislar algo que tumbe servicios sin aprobación,
y el mapa lo dibuja en la capa «dependencias».

### Añadir una red nueva

Hay que completar cuatro sitios: sus equipos en `activos`; su cortafuegos y sus equipos en
`topologia`, con su `gateway`; sus enlaces en `red.enlaces`, y la zona en `red.zonas`. Si solo se
añaden los `activos`, los equipos salen en «Sin ubicar» y la escalada usa los cortafuegos
perimetrales en vez del suyo. Una vez creada la zona, Conectividad ya puede dar de alta equipos en
ella, y heredan el cortafuegos de sus vecinos.

### Borrar un equipo

Hay que quitarlo de **todas** las secciones. Si se borra a medias, el MDR lo avisa al arrancar (en la
Consola) y en la franja ámbar del mapa:

| Si queda… | Qué pasa |
|---|---|
| en `topologia`, pero no en `activos` | Se sigue pintando y **se sigue conteniendo** en él |
| otros equipos que dependían de él | Su cascada desaparece |
| un `gateway` apuntando a un cortafuegos borrado | La escalada salta a los cortafuegos perimetrales («salto de respaldo»), pero **la cuarentena (AISLAR_NODO) de esos equipos deja de poder ejecutarse** hasta que se corrija |

El historial del equipo borrado se conserva en Decisiones y en Trazas.

### Renombrar un equipo

El nombre de cada equipo tiene que ser **el mismo con el que llega en las alertas del SIEM**; si no, el
MDR no reconoce sus alertas como de ese equipo. Para corregirlo, cámbialo en el perfil (o en el
asistente de red, sección 22) y reinicia el MDR. Conectividad sigue a cada equipo por su **IP**: su
huella, su puerto y sus pruebas se conservan y su papel pasa solo al nombre nuevo, así que **no hace
falta repetir el alta**.

## 21. Recortes ante fallos de contención

No cambian qué se contiene: solo ahorran conexiones que no podían servir. Están validados contra una
red completa y van **encendidos por defecto**; cada uno se apaga con `=0` al arrancar el MDR.

> **Quién puede:** administración del MDR.

| Variable | Efecto |
|---|---|
| `TRIAJE_FALLO_RAPIDO` | Si la primera conexión ni siquiera entra en el equipo, no se repite contra él. La escalada sigue igual |
| `TRIAJE_PRECHECK_APROVISIONADO` | No intenta en un equipo que la consola sabe sin clave del host. Escala, o queda fallida con su motivo |
| `TRIAJE_ESCALADA_SOLO_APROVISIONADOS` | Salta los cortafuegos de escalada sin aprovisionar y lo anota («salto omitido») |
| `TRIAJE_MEMORIA_FALLOS` | Tras 3 fallos de acceso seguidos a un equipo en 5 minutos, deja de intentar en él y escala directo. Avisa una vez («el MDR no tiene acceso a X») y lo reprueba cada 60 s sin sudo |
| `TRIAJE_ACCION_NO_EJECUTABLE` | Si la prueba de Conectividad de las últimas 24 h dice que falta la regla de esa acción en su envoltorio, no la intenta |

> **Nota:** ninguno se activa ante una clave del host cambiada ni ante una contención deshecha: pueden
> ser un ataque y se quieren ver en cada intento.

# Anexos

## 22. Asistente de red: instalar una red nueva

El asistente describe al MDR una red que no conoce a partir de un escaneo con Nmap: quién hay, qué ofrece
cada equipo y por qué cortafuegos se llega. **Propone** el perfil, la postura y la política; **no los
aplica**. Los descargas, los revisas y los instalas tú, como haría el técnico en un cliente.

> **Quién puede:** operador identificado (o `TRIAJE_ASISTENTE_ABIERTO=1` en el laboratorio). Escanear exige
> marcar que tienes la autorización por escrito del cliente; cada escaneo y cada cambio quedan en la traza.

### El laboratorio «oficina»

Una red pequeña que el MDR no conoce (detalle en [`lab/oficina/README.md`](../../lab/oficina/README.md)):
`fw-borde` hacia internet, una DMZ (`srv-web01`, `srv-correo01`), `fw-interno` delante de la red interna
(`srv-app01`, `srv-db01`, `nas01`, una impresora y un puesto) y el nodo `mdr`, desde el que salen el escaneo
y el conector. **Nada está preparado para el MDR**: el acceso a cada equipo se da con su paquete de alta.

### Pasos

1. **Levanta la oficina** (no convive con el banco ni con la red pequeña):

   ```
   sh lab/oficina/oficina.sh up
   sh lab/oficina/oficina.sh test
   ```

2. **Arranca el MDR como en un cliente nuevo:** `sh lab/oficina/oficina.sh mdr` (detiene antes cualquier
   otro daemon del MDR). Arranca con un **perfil mínimo**, solo el MDR y los rangos de la oficina, en
   `run/oficina/perfil.yml`. Abre http://127.0.0.1:8787.
3. **Conectividad → «Generar la clave del conector».** Se crea en el nodo `mdr`; la privada no sale de ahí.
4. **Asistente de red → Escanear.** Los rangos y la IP del MDR ya vienen del perfil mínimo. Escribe la
   dirección de fuera (`198.51.100.10`), marca la autorización y pulsa «Escanear». **Tarda unos 5 minutos**
   a ritmo suave; la página se actualiza sola. Límites: hasta 8 rangos, cada uno de las redes del cliente y
   de /22 como mucho; la dirección de fuera tiene que ser de internet (una interna invertiría la cadena de
   cortafuegos); «Lista propia» admite números de puerto separados por comas, sin intervalos.
5. **Revisar lo encontrado.** El asistente propone **una fila por equipo**: los cortafuegos con sus otras
   interfaces agrupadas por la huella SSH («también 10.20.0.1…», incluso si el MDR los ve por una IP fuera de
   los rangos), un camino para cada equipo y una zona por subred; la impresora sale como equipo frágil y el
   puesto, que no ofrece nada, descartado. Completa lo que el escaneo no sabe:
   - **El nombre de cada equipo en el SIEM.** Es el que el MDR usa para reconocerlo. En la oficina es el nombre
     del nodo (`fw-borde`, `srv-web01`…). El campo sugiere los nombres que las alertas ya han traído; el
     escaneo en sí **no** genera alertas, así que las sugerencias aparecen a medida que hay actividad.
   - **Las zonas** (por ejemplo, `DMZ` e `Interna`), la **criticidad** y qué equipo **no se toca
     directamente** (la base de datos).
   - **La interfaz** de datos de cada equipo (`eth0`, `ens18`…; en la oficina y en el banco, `eth1`). Sin
     ella, una denegación de servicio contra ese equipo no se puede contener: la respuesta acota la banda de
     esa interfaz. Mientras falte en alguno, «Falta para exportar» lo avisa con la lista de equipos.
   - **De qué depende** cada uno (`srv-web01` de `srv-app01`, y este de `srv-db01`): se elige en el
     desplegable «+ añadir…» entre los equipos escaneados, y sale con su nombre (o su IP si aún no lo tiene).
     Si renombras el equipo después, la dependencia lo sigue.
   - **«Llega por»**: el cortafuegos por el que se sale desde cada equipo. Si el traceroute no lo vio («sin
     camino») o lo dedujo, elígelo aquí. Si al descartar un cortafuegos (o cambiarle el papel) quedan equipos
     que salían por él, se enganchan a su siguiente salto. Un router del proveedor que aparezca en el camino
     de salida se **descarta**, y su red sale de las redes internas.

   Cada cambio se guarda solo. Si uno no vale (por ejemplo, un nombre con espacios), se queda escrito y
   marcado en rojo con el motivo, y los demás sí se guardan. Volver a escanear conserva lo que hayas escrito
   para los equipos que sigan en la red.

   El mapa de abajo se dibuja con lo que vas aceptando, y «Falta para exportar» dice qué queda. En cuanto
   hay alertas, también avisa de un nombre que el SIEM aún no ha enviado nunca, con el parecido («¿quizá
   «web-banking»?»): suele ser una errata, y con ella el MDR no reconocería las alertas de ese equipo.
6. **Validar y exportar.** Sin errores, descarga `perfil.yml`, `postura.json` y `politica.yml`. Los avisos
   que verás son esperables: la base de datos y la impresora quedan fuera de la cadena de contención (su
   contención va a los cortafuegos perimetrales) y el paso de `fw-interno` al borde está deducido. Un equipo
   del que **solo se ve el SSH** se avisa: si presta un servicio en un puerto poco común, vuelve a escanear con
   «Lista propia» incluyéndolo. «Siguientes pasos» dice **dónde lee este MDR** cada fichero.
7. **Instala** los tres ficheros en `run/oficina/` (sustituyen al perfil mínimo; compruébalos antes con
   `sh bin/mdr validar-perfil run/oficina/perfil.yml`) y vuelve a ejecutar `sh lab/oficina/oficina.sh mdr`.
   La Consola muestra la política cargada.
8. **Conectividad, equipo por equipo** (los cortafuegos y los servidores con SSH): en su ficha, «Alta
   pendiente» → **«Dar de alta»**: elige su papel, descarga su paquete de alta y ejecútalo como su
   administrador, en el laboratorio con `docker exec -i clab-oficina-<equipo> sh < alta-<equipo>.sh`. El
   paquete **se para sin tocar nada si no está en su equipo** (comprueba su IP) e imprime una huella marcada
   (ED25519). En «Verificar», compárala con la que enseña la consola, marca «Coincide…» y pulsa «Dar de
   alta»: fija la huella y prueba. Cada uno debe quedar **verificado**.
9. **El ataque:** `sh lab/oficina/oficina.sh atacar` (fuerza bruta SSH desde internet contra `srv-web01`).
   Como la política lo deja todo en manos de un analista, la contención espera en **Aprobaciones**;
   apruébala y comprueba en la Consola que queda verificada, y en **Red** las tres zonas y los dos
   cortafuegos.

> **Nota:** para repetir desde cero, `sh lab/oficina/oficina.sh down && sh lab/oficina/oficina.sh up` y borra
> `run/oficina/`: el laboratorio recreado ya no tiene usuarios, claves ni reglas del ensayo anterior.

### Asistente por prompt del perfil de red («Con prompt»)

En la cabecera de «Asistente de red», el botón **«Con prompt»** permite describir en español zonas, criticidades, dependencias en cascada, papeles (`fragil`/`servidor`/`cortafuegos`) o marcas «no tocar» (enviando con **Enter**), tanto sobre un borrador de escaneo existente como **directamente sobre el `perfil.yml` activo** aunque aún no se haya lanzado un escaneo Nmap. Valida los cambios contra ciclos de dependencias y reserva el plano de gestión (`mdr` / zona `Gestión`), muestra el diff campo a campo y permite aplicar al borrador o descargar el `perfil.yml` propuesto sin sobrescribir nunca el perfil vivo.

**El mismo recorrido sobre el banco.** `sh lab/banco/banco.sh desaprovisionar` deja los equipos sin acceso del
MDR y `sh lab/banco/banco.sh mdr-nuevo` lo arranca con un perfil mínimo (las 8 redes del banco ya cargadas como
rangos) y su traza en `run/banco-nuevo/`. Los ficheros exportados se instalan ahí y se vuelve a lanzar
`mdr-nuevo`; los paquetes se ejecutan con `docker exec -i clab-banco-<equipo> sh < alta-<equipo>.sh`. Para
volver al banco de siempre: `sh lab/banco/banco.sh aprovisionar` y `sh reiniciar.sh`.

## Anexo A. Familias de ataque y su respuesta

| Familia | Respuesta | ¿Puede ser automática? |
|---|---|---|
| acceso_credenciales (fuerza bruta) | BLOQUEAR_IP en el equipo; si falla, en el cortafuegos | Sí, si el perfil lo permite y la confianza llega al umbral |
| reconocimiento (escaneos) | BLOQUEAR_IP | Igual que la anterior |
| servicio_expuesto | BLOQUEAR_IP si el servicio está expuesto; si no, falso positivo | Igual que la anterior |
| explotacion_conocida | Se tría y se **enruta** al equipo de appsec; no se contiene | — |
| abuso_de_cuenta | FORZAR_CAMBIO_PASS (bloquea la cuenta) | **Nunca** |
| integridad_fichero | AISLAR_NODO (cuarentena en el cortafuegos de borde) | **Nunca** |
| denegacion_servicio | LIMITAR_BANDA en la víctima | **Nunca** |
| acceso_consumado | MATAR_CONEXION (corta la sesión viva) | Según el perfil |
| exfiltracion | BLOQUEAR_DESTINO en el borde | **Nunca** |
| malware | AISLAR_NODO | **Nunca** |

**Lo que necesita cada respuesta para poder ejecutarse.** LIMITAR_BANDA, la **interfaz** del equipo en el perfil
(la pide el asistente). FORZAR_CAMBIO_PASS, **cuentas autorizadas** en el papel del equipo (Conectividad:
«cualquier cuenta» o una lista) y su paquete de alta ejecutado después; sin ellas, la decisión lo dice
(«no tiene cuentas autorizadas para bloquear»).

**Acceso consumado que el SIEM no marca.** La regla de fuerza bruta de Wazuh calla 60 s para todos los
orígenes después de dispararse, así que un segundo ataque dentro de ese minuto no deja la alerta de
intrusión y su login llega suelto. El MDR lo correlaciona él: un login correcto con al menos 5 fallos de
autenticación del mismo origen contra el mismo equipo en los 240 s anteriores pasa a acceso_consumado. La
justificación termina con «…lo correlacionó el MDR». No toca los logins del propio MDR.
`TRIAJE_CORRELACION_LOGIN=0` la apaga.

**Equipos comprometidos.** El seguimiento de equipos posiblemente comprometidos (sección 13b) se apaga con
`TRIAJE_CORRELACION_LATERAL=0`.

**Cadena del origen.** El MDR recuerda 24 h las fases que ya decidió de cada origen. Si una fuerza bruta
llega después de un reconocimiento del mismo origen, la prioridad sube un nivel; si un acceso consumado
llega después de una fuerza bruta, sube a P4 y la decisión dice «fase avanzada: el atacante ya entró». No
retiene nada: la acción y si espera o no a un analista son las mismas que sin la cadena. No encadena la IP
de gestión, y una fase que el analista reclasificó como falso positivo no cuenta.
`TRIAJE_CORRELACION_CADENA=0` la apaga.

Lo que no encaja en ninguna familia se marca «no soportada» y no se actúa. Si es grave y el perfil lo
activa (`continuidad.revisar_no_soportada_nivel`, como `bancario.yml`), pasa a un analista.

## Anexo B. Por qué falló una contención

Cuando una contención no queda, el MDR dice por qué en la Consola, en Decisiones, en Trazas y en «Te
toca».

| Clase | Qué pasó | Qué hacer |
|---|---|---|
| F1 | Orden rechazada antes de salir | Revisa la alerta: un parámetro no era válido |
| F1 | Equipo fuera del perfil (el SIEM lo nombra, el perfil no lo tiene: no se sabe su IP) | Añádelo al perfil o corrige su nombre; el aviso propone el más parecido |
| F2 | Equipo sin aprovisionar | Dalo de alta o fija su clave del host en Conectividad |
| **F3** | **La clave del host cambió** | **Posible suplantación.** Compruébalo por otro canal antes de aceptar la clave |
| F4 | El equipo no acepta la clave del conector | Ejecuta su paquete de alta |
| F5 | Equipo inalcanzable | Comprueba que el equipo y sshd están en marcha y que la red llega |
| F6 | sudo o el envoltorio deniegan la acción | Revisa el papel y vuelve a ejecutar el paquete de alta. Si falta la regla, es una «acción no ejecutable en este equipo» |
| F7 | La acción falló dentro del equipo | Revisa la salida del comando |
| **F8** | **Se aplicó, pero ya no está** | **Posible contramedida:** alguien pudo deshacerla |
| F9 | El conector no tiene clave | Genera la clave del conector en Conectividad |
| F10 | Causa no identificada | Revisa la salida en bruto |

> **Nota:** si el equipo **estaba verificado** y ahora da F4, F5 o F6, es una **regresión** y se marca
> como posible ataque: alguien pudo cortar el acceso del SOC. Compruébalo antes de reaprovisionar.

## Anexo C. Variables de entorno

| Variable | Efecto |
|---|---|
| `TRIAJE_CONSOLA_TOKEN` | Token compartido. Con él, la consola pide token |
| `TRIAJE_CONSOLA_OPERADORES` | `{"token":"nombre", …}`: un token por persona, que firma sus acciones |
| `TRIAJE_CONECTIVIDAD_ABIERTA=1` | Laboratorio: deja probar y editar Conectividad sin operador identificado |
| `TRIAJE_POLITICA` | La política de la empresa (`politica.yml`). Sin ella, las reglas se leen del perfil. Si no es válida, el MDR no arranca |
| `TRIAJE_POLITICA_ABIERTA=1` | Laboratorio: deja editar Políticas sin operador identificado |
| `TRIAJE_ASISTENTE_ABIERTO=1` | Laboratorio: deja escanear y editar el borrador del asistente de red sin operador identificado |
| `TRIAJE_SLA_SEG` | SLA de la respuesta humana en segundos (900 por defecto) |
| `TRIAJE_RDNS=1` | Permite el DNS inverso de IPs públicas |
| `TRIAJE_CONECTIVIDAD_DESACTIVADA=1` | Apaga la vista Conectividad: solo muestra la configuración, sin probar ni cambiar nada |
| `TRIAJE_NODO_GESTION` | Contenedor desde el que sale el SSH del conector. `reiniciar.sh` la fija en el banco |
| `TRIAJE_SSH_MODO` | `clave` (vía el nodo de gestión), `directo` (desde este equipo) o `password` (laboratorio). Sin clave ni modo, no ejecuta nada |
| `TRIAJE_SSH_PLAZO_CONEXION` | Segundos que espera el SSH a que el equipo acepte la conexión (1 a 20; por defecto 5). El banco lo sube a 15: bajo una fuerza bruta contra el sshd del equipo, 5 s no bastaban |
| `TRIAJE_SSH_USUARIO`, `TRIAJE_SSH_CLAVE`, `TRIAJE_SSH_KNOWN_HOSTS` | Usuario, clave privada y huellas del conector |
| `TRIAJE_TRAZA_CLAVE` | Firma la cadena de la traza con HMAC. Sin ella, el arranque avisa «SIN firma HMAC» |
| `TRIAJE_ANCLA` | Ancla la traza en el syslog del SIEM |
| `TRIAJE_GEOIP`, `TRIAJE_ASN` | Bases de países (CSV `inicio,fin,país`) y de organizaciones (`inicio,fin,AS,organización`), p. ej. DB-IP Lite. `reiniciar.sh` usa las de muestra del laboratorio; sin base, ni país ni organización |
| `TRIAJE_SALUD`, `TRIAJE_SALUD_CONTENEDOR` | De dónde lee Estado de servicios: un fichero local, o `contenedor:ruta`. `reiniciar.sh` fija el monitor del banco |
| `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODELO` | Endpoint compatible OpenAI (p. ej. Pepo `https://10.8.0.8/v1`), credencial Bearer y nombre del modelo (en el laboratorio se cargan desde `.env.pepo` ignorado por git) |
| `LLM_TLS_INSEGURO`, `LLM_TLS_CA`, `LLAMA_ROL`, `LLM_SLOTS` | Opciones TLS para endpoints HTTPS internos, rol del mensaje (`system`/`user`) y concurrencia de peticiones al LLM |
| Recortes ante fallos | Los cinco de la sección 21 |

## Anexo D. Ficheros que escribe el sistema

Todos viven en `run/`, junto a la traza.

| Fichero | Contenido |
|---|---|
| `trazas-*.jsonl` | La traza encadenada. Al reiniciar, el MDR recupera de aquí las contenciones activas |
| `politica-operativa.yml` | Lo editado en Políticas |
| `politica-auditoria.jsonl` | Quién cambió qué en Políticas |
| `asistente-descubrimiento.json` | El último escaneo del asistente de red |
| `asistente-borrador.json` | Lo revisado en el asistente (sobrevive a reiniciar) |
| `conectividad-operativa.yml` | Usuario y puerto por equipo |
| `conectividad-auditoria.jsonl` | Cada prueba y cambio en Conectividad |
| `conectividad-pruebas.json` | La última prueba de cada equipo |
| `conectividad-rotacion.json` | La rotación de clave en curso |
| `inventario-operativo.yml` | Los equipos dados de alta desde la consola y sus papeles (con su IP: siguen al equipo si se renombra) |
| `pausa.json` | La pausa de la automatización |
| `watchlist.json` | La Watchlist |
| `compromisos.json` | Los equipos posiblemente comprometidos y su historial (sección 13b) |

## Anexo E. Preguntas frecuentes

### Operar

**¿Por qué una contención no se ejecutó sola?** Porque el perfil del cliente la retiene: toca un
servicio, un activo crítico, un equipo interno, o es de las acciones que nunca se automatizan. O
porque la automatización está en pausa. La decisión espera en Aprobaciones y su detalle dice por qué
necesita a un humano.

**¿Cómo deshago un bloqueo?** En «Contenciones activas», «Revertir…» en su fila. El MDR quita la regla
en el equipo y lo anota con tu nombre. Para un bloqueo en masa hay que escribir el número de
contenciones.

**¿Qué hago si sale «posible ataque»?** No lo trates como un problema de configuración. Comprueba por
otro canal qué pasa con ese equipo (la clave de su host, si alguien deshizo la regla, si alguien
cortó el acceso del SOC) antes de reaprovisionarlo o aceptar una clave nueva.

**¿Por qué no me llegan avisos?** Activa la campana y acepta el permiso del navegador. Solo avisa de
decisiones **nuevas**, no de las que ya estaban en la cola al abrir la consola.

### Red y configuración

**¿Por qué un equipo sale en el mapa si no lo di de alta?** Porque el mapa sale del perfil del
cliente, no de Conectividad. Conectividad solo gestiona cómo entra el MDR en cada equipo; las altas
nuevas entran en el mapa cuando se completan.

**¿Por qué no puedo editar Políticas o Conectividad?** Esas vistas exigen un operador identificado por
token. Pide un token personal a quien administra el MDR.

**¿Se pierde algo al reiniciar el MDR?** El estado operativo de Conectividad y la memoria de fallos.
La traza, las políticas, el inventario, las contenciones activas y la pausa se conservan.

### El sistema

**¿El modelo de lenguaje decide qué hacer?** No. La acción la propone una política determinista y la
filtra el perfil del cliente. El modelo solo explica, y su explicación se descarta si no se apoya en
los datos.

**¿Qué significa «no soportada»?** Que la alerta cae fuera de las diez familias que el MDR trata. El
sistema prefiere decirlo a inventar una respuesta. Si es grave y el perfil lo activa, pasa a un
analista.

**¿El MDR sustituye al SIEM o a un antivirus?** No. Refina lo que el SIEM ya detecta; lo que el SIEM
no ve, el MDR tampoco.

**¿Encuentra vulnerabilidades en los servicios (versiones de Apache, SSH…)?** No: no es un escáner de
vulnerabilidades ni parchea. Contiene el **ataque** cuando el SIEM lo ve: el escaneo previo, la fuerza
bruta y, sobre todo, lo que el atacante hace después de entrar (cuenta nueva, ficheros, malware, salida a un
destino malicioso). Un intento de explotación detectado (`explotacion_conocida`) se **enruta** a AppSec, porque
el arreglo es parchear.

**¿Por qué no se ven las IP 10.x en la extensión de Containerlab?** Porque las pone un comando al desplegar,
no Containerlab: en «Info» sale la IP de gestión. La de datos está en la etiqueta `ip-eth1` de la pestaña YAML
del nodo (sección 4).

**Tras reiniciar el PC el MDR no contiene.** El banco perdió su red: `sh lab/banco/banco.sh comprobar-red` lo
confirma, y se recrea con `down` y `up` (sección 4).

## Anexo F. Glosario

| Término | Significado |
|---|---|
| Alerta | Lo que envía el SIEM cuando detecta algo. Es la entrada del MDR |
| Aprobación | Decisión que el perfil retiene para que la resuelva un analista |
| Campaña | Los incidentes de un mismo bloque de IPs (/24). Se gestiona como un caso |
| Cascada | Equipos que caen si cae otro del que dependen |
| Causa del fallo | Por qué no quedó una contención: de F1 a F10 |
| Clase | Lo que el motor concluye de un incidente: un tipo de amenaza, un falso positivo o «no soportada» |
| Conector | La parte del MDR que entra por SSH en los equipos para contener |
| Contención | La acción que corta el ataque: bloquear una IP, cortar una conexión, aislar un equipo… |
| Decisión | Lo que el MDR resolvió sobre un incidente, con su desenlace |
| Deriva del sudoers | Diferencia entre lo que el envoltorio y sudo permiten en un equipo y lo que su papel necesita |
| Envoltorio `mdr-accion` | Script de root que recibe cada orden del conector, comprueba cada argumento contra el catálogo y la ejecuta o la rechaza (126). Es lo único que el sudoers del conector permite |
| Escalada | Contener en el cortafuegos cuando no se puede en el equipo atacado |
| Familia | El tipo de ataque: fuerza bruta, reconocimiento, malware… Hay diez |
| Huella | La identidad de la clave del host de un equipo, que se fija una vez |
| Incidente | Un ataque concreto, con sus alertas agrupadas |
| Kill switch | La pausa de la automatización: todo pasa a esperar a un analista |
| Operador identificado | Analista que entra con su token personal y firma con su nombre |
| Papel | Servidor, cortafuegos o puesto: decide qué acciones se pueden ejecutar en un equipo |
| Perfil | Todo lo que el MDR sabe del cliente: equipos, red, dependencias y política |
| Posible ataque | Fallo que no puede tratarse como configuración: clave cambiada, contención deshecha o regresión |
| Regresión | Un equipo que estaba verificado y dejó de funcionar |
| Reversión | Quitar una contención y devolver el equipo a como estaba |
| SIEM | El sistema de detección del cliente. En el laboratorio, Wazuh |
| SLA | Plazo para que un analista resuelva una aprobación: 15 minutos |
| Supresión | Repeticiones de algo ya decidido que no se vuelven a procesar |
| Traza | El registro de todo lo que decide el MDR, encadenado por hash |
| Watchlist | Lista de IPs o bloques que el analista marca como sospechosos. No cambia decisiones |
| Zona | Grupo de equipos de la red del cliente, colgado de un cortafuegos |
