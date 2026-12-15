# Manual de producción del MDR de triaje asistido

**Edición 2.0 · diciembre de 2026 · para el MDR v2.0.0.** Cómo instalar el MDR en un equipo de la red del cliente, desplegar la base de datos **PostgreSQL 16+** (`backend/mdr/datos/`), gestionar operadores con **autenticación unificada por token y RBAC**, usar su consola (incluidos Conectividad v2, los tres asistentes por prompt, el **Asistente IA** de solo lectura con LLM local o remoto y la vista **Operadores**) y mantenerlo. La versión en PDF es [`manual-de-produccion.pdf`](manual-de-produccion.pdf).

## Índice

- **Introducción**: [1. Para quién es este manual](#1-para-quién-es-este-manual) ·
  [2. Cómo funciona el MDR](#2-cómo-funciona-el-mdr) ·
  [3. Cómo queda instalado](#3-cómo-queda-instalado) ·
  [4. Lo que el cliente decide antes de instalar](#4-lo-que-el-cliente-decide-antes-de-instalar)
- **Instalar**: [5. Requisitos del equipo MDR](#5-requisitos-del-equipo-mdr) ·
  [6. Instalar el servicio](#6-instalar-el-servicio) ·
  [7. Escribir el perfil del cliente](#7-escribir-el-perfil-del-cliente) ·
  [8. Conectar el SIEM](#8-conectar-el-siem) ·
  [9. Dar acceso a los analistas](#9-dar-acceso-a-los-analistas) ·
  [10. Dar al MDR acceso a los equipos](#10-dar-al-mdr-acceso-a-los-equipos) ·
  [11. Comprobar la instalación](#11-comprobar-la-instalación) ·
  [12. La política de la empresa](#12-la-política-de-la-empresa)
- **Usar la consola**: [13. Entrar y moverse por la consola](#13-entrar-y-moverse-por-la-consola) ·
  [14. El Panel](#14-el-panel) ·
  [15. Cómo resolver las aprobaciones](#15-cómo-resolver-las-aprobaciones) ·
  [16. Cómo seguir la Consola](#16-cómo-seguir-la-consola) ·
  [17. Cómo pausar la automatización y revertir contenciones](#17-cómo-pausar-la-automatización-y-revertir-contenciones) ·
  [18. Cómo leer una decisión](#18-cómo-leer-una-decisión) ·
  [19. Cómo llevar un incidente](#19-cómo-llevar-un-incidente) ·
  [20. Cómo leer el mapa de la red](#20-cómo-leer-el-mapa-de-la-red) ·
  [21. Ubicaciones y Watchlist](#21-ubicaciones-y-watchlist) ·
  [22. Cómo comprobar la integridad de la traza](#22-cómo-comprobar-la-integridad-de-la-traza) ·
  [22b. Asistente IA de consulta (solo lectura)](#22b-asistente-ia-de-consulta-solo-lectura) ·
  [23. Cómo sacar el informe en PDF](#23-cómo-sacar-el-informe-en-pdf)
- **Configurar**: [24. Políticas de respuesta](#24-políticas-de-respuesta) ·
  [25. Conectividad](#25-conectividad) ·
  [26. Estado de servicios](#26-estado-de-servicios) ·
  [27. Recortes ante fallos de contención](#27-recortes-ante-fallos-de-contención)
- **Mantener**: [28. Arrancar, parar y ver el registro](#28-arrancar-parar-y-ver-el-registro) ·
  [29. Vigilar el MDR y los servicios](#29-vigilar-el-mdr-y-los-servicios) ·
  [30. Copias de seguridad y retención](#30-copias-de-seguridad-y-retención) ·
  [31. Actualizar el MDR](#31-actualizar-el-mdr) ·
  [32. Cambiar el perfil](#32-cambiar-el-perfil) ·
  [33. Rotar claves y tokens](#33-rotar-claves-y-tokens) ·
  [34. Desinstalar](#34-desinstalar)
- **Anexos**: [A. El fichero triaje.env](#anexo-a-el-fichero-triajeenv) ·
  [B. La herramienta mdr](#anexo-b-la-herramienta-mdr) ·
  [C. Puertos y flujos de red](#anexo-c-puertos-y-flujos-de-red) ·
  [D. Familias de ataque](#anexo-d-familias-de-ataque-y-su-respuesta) ·
  [E. Causas de fallo](#anexo-e-por-qué-falló-una-contención) ·
  [F. Problemas en la instalación](#anexo-f-problemas-frecuentes-en-la-instalación) ·
  [G. Preguntas frecuentes](#anexo-g-preguntas-frecuentes) · [H. Glosario](#anexo-h-glosario) ·
  [I. Límites conocidos](#anexo-i-límites-conocidos)

# Introducción

## 1. Para quién es este manual

El MDR recibe las alertas que ya genera el SIEM del cliente, separa las amenazas reales del ruido,
propone una respuesta y, si la política del cliente lo permite, la ejecuta en el equipo afectado.
Todo lo que decide queda en una traza que no se puede alterar sin que se note. La consola web es
donde un analista ve todo eso, decide lo que le toca y lo audita después.

Este manual tiene tres lectores:

| Bloque | Para quién | Qué cubre |
|---|---|---|
| Introducción | Todos | Cómo funciona el MDR y qué hay que decidir antes |
| Instalar | Administración de sistemas, o el técnico que instala | Del paquete al servicio en marcha, conectado al SIEM y a los equipos |
| Usar la consola | Analistas | El Panel, las aprobaciones, las contenciones, la investigación y el informe |
| Configurar | Analistas con experiencia | Políticas, Conectividad, Estado de servicios y recortes |
| Mantener | Administración de sistemas | Registro, vigilancia, copias, actualizaciones, claves y desinstalación |

El MDR se entrega como un paquete, `mdr-<versión>.tar.gz`, con el software y la consola listos para
usar, el instalador (`instalar.sh`), la herramienta de administración `mdr` (anexo B) y un perfil de
ejemplo. La instalación se reduce a tres órdenes: `instalar.sh`, `mdr configurar` y `mdr analista`.
Lo único que hay que escribir es el perfil de la red del cliente.

Cada tarea sigue, cuando aplica, la misma estructura: para qué sirve, una caja **«Quién puede»**,
**Antes de empezar**, **Pasos** y **Qué ocurre después**. Los textos entre comillas latinas, como
«Aprobar», son los rótulos tal como aparecen en la pantalla.

A lo largo del manual se usa un caso de ejemplo: **un ataque de fuerza bruta por SSH desde la IP
203.0.113.9 contra el servidor web01** del perfil de ejemplo. Llega como alerta, espera aprobación,
se contiene, se revisa y sale en el informe del mes. La IP es de documentación: no es de nadie.

## 2. Cómo funciona el MDR

### Del SIEM a la contención

Cada alerta recorre siempre el mismo camino:

1. **Agrupación.** Las alertas repetidas del mismo origen se juntan en un incidente, y lo que ya se
   decidió se suprime para no repetir trabajo.
2. **Clasificación.** El incidente cae en una de diez familias de ataque (anexo D), o se marca como
   falso positivo o «no soportada».
3. **Propuesta.** Una política determinista elige una acción de un catálogo cerrado: bloquear una IP,
   cortar una conexión, aislar un equipo…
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
| Fallida | No se pudo contener: la consola dice por qué (anexo E) |
| Enrutada | No se contiene por diseño: se deriva a otro equipo (por ejemplo, appsec) |
| Falso positivo / no soportada | No era una amenaza, o cae fuera de las familias que el MDR trata |

## 3. Cómo queda instalado

Todo el MDR corre en **un equipo**, el equipo MDR, situado en el plano de gestión del cliente: alcanza
el SIEM y la interfaz de gestión de los equipos que debe contener. Las alertas llegan del SIEM; el MDR
sigue su `alerts.json` o las recibe por la red. Las contenciones salen por SSH con un usuario propio,
`triaje`, que en cada equipo solo puede ejecutar los comandos que permite su papel. La consola solo
escucha en `127.0.0.1`: los analistas entran por un túnel SSH (sección 9).

```
                   SIEM del cliente
                          │ alertas: su alerts.json, o por TCP/TLS
                          ▼
   ┌───────────────── equipo MDR ─────────────────┐
   │ servicio mdr-triaje: motor, conector, traza  │ ◀── analistas,
   │ y consola en 127.0.0.1:8787                  │     por túnel SSH
   └──────────────────────────────────────────────┘
                          │ SSH, con el usuario triaje
                          ▼
                  equipos del cliente
```

Una instalación atiende a **un cliente**: carga un solo perfil. Dos clientes son dos instalaciones.

| Ruta | Qué contiene | Dueño |
|---|---|---|
| `/opt/mdr` | El software, la consola y la herramienta `mdr` | root, solo lectura para el servicio |
| `/etc/mdr/triaje.env` | La configuración del servicio, con sus secretos | root, `0600` |
| `/etc/mdr/perfil.yml` | El perfil del cliente | root, legible por `triaje` |
| `/etc/mdr/politica.yml` | La política de la empresa (sección 12) | root, legible por `triaje` |
| `/var/lib/mdr` | El estado: la traza, lo editado en la consola, los hallazgos y la clave del conector | `triaje`, `0700` |

### Las carpetas, en detalle

**En el equipo MDR:**

```
/opt/mdr/                          el programa: se sustituye entero al actualizar
├── VERSION
├── bin/mdr                        la herramienta mdr (también en /usr/bin/mdr)
├── backend/mdr/                   el motor, datos/ (PostgreSQL 16 / SQLite), servicio/, accion/, explicacion/
├── deploy/                        instalar.sh, docker-compose.postgres.yml, unidad systemd y plantillas
│                                  (perfil.ejemplo.yml, politica.ejemplo.yml, triaje.env.ejemplo)
└── frontend/dist/                 la consola web (mdr-frontend), ya construida
/opt/mdr.anterior/                 la versión previa, tras actualizar: sirve para volver atrás

/etc/mdr/                          lo que decide el cliente (root:triaje, 0750)
├── triaje.env                     configuración y secretos (0600)
├── perfil.yml                     la red: equipos, zonas, topología, papeles
├── politica.yml                   la política de la empresa
└── tls/                           solo si el SIEM envía por TLS: mdr.crt, mdr.key, ca-siem.crt

/etc/systemd/system/mdr-triaje.service

/var/lib/mdr/                      lo que el MDR recuerda y la evidencia (triaje, 0700)
├── trazas-cliente.jsonl           la traza firmada y encadenada (segmento activo)
├── trazas-cliente.1.jsonl …       segmentos archivados
├── postura.json                   los hallazgos de cada equipo
├── conector/                      clave y clave.pub del conector, y known_hosts con las huellas fijadas
├── conectividad-*.yml / .json     ajustes, pruebas, rotación y auditoría de la vista Conectividad
├── inventario-operativo.yml       equipos dados de alta desde la consola
├── politica-operativa.yml         ajustes de la consola sobre la política (solo endurecen)
├── politica-auditoria.jsonl
├── watchlist.json, pausa.json     vigilancia e interruptor de parada
├── asistente-*.json               último escaneo y borrador del asistente de red
└── dbip-*.csv.gz                  bases de países y organizaciones (opcionales)
```

Recién instalado, `/var/lib/mdr` solo tiene `postura.json`. Lo demás aparece la primera vez que se
usa cada función. Al desinstalar se conservan `/etc/mdr` y `/var/lib/mdr`, y la traza no se borra
nunca.

**En cada equipo del cliente** (lo que deja su paquete de alta, sección 10):

```
/usr/local/sbin/mdr-accion         el envoltorio (root:root, 0755): lo único que el MDR ejecuta como root;
                                   comprueba cada argumento contra las acciones del papel del equipo
/etc/sudoers.d/mdr-triaje          una sola línea: triaje puede ejecutar el envoltorio, nada más (0440)
/home/triaje/.ssh/authorized_keys  la clave PÚBLICA del conector; el usuario no tiene contraseña
/root/mdr-sudoers-anterior.*       copia de un sudoers anterior del conector, si el alta lo apartó
```

Ni agente ni servicio. En el **SIEM** no se instala nada: el MDR lee su `alerts.json` o recibe las
alertas por la red (sección 8).

## 4. Lo que el cliente decide antes de instalar

Nada de esto lo resuelve el software. Conviene tenerlo por escrito antes del primer día.

| Qué | Por qué |
|---|---|
| **Autorización para actuar** | Qué puede contener el MDR y sobre qué equipos. Sin ella, todo lo decide un analista |
| **El equipo MDR** | Dónde corre, quién lo administra y con qué alcance de red |
| **El inventario de la red** | Equipos, zonas, cortafuegos y dependencias: es el perfil (sección 7) |
| **Cómo llegan las alertas** | Fichero local o envío por red, y desde qué IPs (sección 8) |
| **Quién administra cada equipo** | Es quien ejecuta en él el paquete de alta (sección 10) |
| **Los analistas** | Quién entra en la consola y con qué nombre firma (sección 9) |
| **El escaneo de postura** | Si se autoriza escanear los equipos y con qué cadencia. Sin él, nada se contiene solo (sección 7) |
| **Custodia de secretos** | Si la clave del conector y la de la traza viven en un gestor de secretos |
| **La política de la empresa** | Quién la escribe y quién la aprueba: en quién se confía y qué se automatiza (sección 12) |
| **Control de cambios** | Quién aprueba cambios en el perfil y en la política |

# Instalar

## 5. Requisitos del equipo MDR

> **Quién puede:** administración de sistemas del cliente, con `sudo` en el equipo MDR.

| Qué | Detalle |
|---|---|
| Sistema | Linux con systemd |
| Python 3.9 o superior y PyYAML | Probado con Python 3.14. Es la única dependencia |
| Cliente OpenSSH | `ssh` y `ssh-keygen`: el conector y la generación de su clave |
| `tail`, `curl` | Seguir el `alerts.json` y comprobar la salud |
| `nmap` | El escaneo de postura (sección 7). Opcional, pero sin él nada se automatiza |
| Red | Alcanzar el SIEM y la gestión SSH de cada equipo; NTP sincronizado con el SIEM y los equipos |
| Hardware | Modesto: no usa GPU. En un equipo sin GPU, el motor decide unas 565 alertas por segundo. Las bases de países y de organizaciones ocupan menos de 100 MB de memoria |
| Navegador de los analistas | Uno actual, en el puesto de cada analista |

> **Nota:** el reloj importa. El MDR correlaciona ráfagas por la hora de cada alerta; si el SIEM, el
> MDR y los equipos no comparten NTP, las ráfagas se cuentan mal.

No hace falta instalarlas antes: `instalar.sh` las comprueba y, si falta alguna, dice la orden exacta.
Para adelantarse:

```
# Debian, Ubuntu
sudo apt install python3 python3-yaml openssh-client curl nmap
# Red Hat, Rocky, Alma
sudo dnf install python3 python3-pyyaml openssh-clients curl nmap
```

## 6. Instalar el servicio

> **Quién puede:** administración de sistemas del cliente, con `sudo` en el equipo MDR.

### Antes de empezar

- El equipo cumple los requisitos de la sección 5.
- Tienes el paquete `mdr-<versión>.tar.gz` en el equipo.
- Sabes cómo llegarán las alertas del SIEM (sección 8). El perfil puede esperar: el asistente deja una
  plantilla si aún no lo tienes.

### Pasos

1. **Instala:**

   ```
   tar -xzf mdr-1.7.tar.gz && cd mdr-1.7
   sudo ./instalar.sh
   ```

   Comprueba las dependencias; crea el usuario del servicio (`triaje`, sin shell ni contraseña), el
   programa en `/opt/mdr`, la configuración en `/etc/mdr`, el estado en `/var/lib/mdr` y el servicio
   `mdr-triaje`; y deja la orden `mdr` disponible. No arranca nada todavía.
2. **Configura y arranca:**

   ```
   sudo mdr configurar
   ```

   El asistente pregunta, proponiendo siempre un valor:

   | Pregunta | Qué responder |
   |---|---|
   | Ruta del perfil | Si aún no existe, elige **m** (recomendado): un perfil mínimo con la IP de este equipo y los rangos de la red del cliente; el servicio arranca y la red se describe con el asistente de la consola (sección 7). O **p**: copia la plantilla para editarla a mano, y no arranca hasta que vuelvas a ejecutarlo |
   | Administradores y socios críticos | Solo con un perfil nuevo: las IPs de administración y las de los socios que nunca se bloquean sin un analista. Van a la política de la empresa, `/etc/mdr/politica.yml` (sección 12) |
   | Cómo llegan las alertas | `1` si el `alerts.json` del SIEM es legible aquí; `2` si llegan por la red: puerto, IPs del SIEM y, mejor, certificado TLS (sección 8) |
   | Ficheros de DB-IP | Los de países y de ASN, si ya los descargaste; si no, Enter (se instalan después) |

   Al terminar escribe `/etc/mdr/triaje.env`, genera la clave que firma la traza (**guárdala fuera del
   equipo**: sin ella la traza no se puede verificar), arranca el servicio y comprueba que responde.
3. **Da de alta a los analistas** (sección 9) y a los equipos (sección 10).
4. **Comprueba** con `sudo mdr estado` (sección 11).

### Qué ocurre después

El servicio arranca solo con el equipo y se reinicia si cae. Hasta la sección 10 no tiene acceso a los
equipos: el MDR decide y lo muestra en la consola, pero **no ejecuta nada** en ellos.

`mdr configurar` se puede repetir siempre que haya que cambiar algo de lo que pregunta: propone lo que
ya hay y no toca lo demás.

> **Nota:** mientras no haya ningún analista dado de alta (sección 9), la consola está **abierta** a
> cualquiera que llegue al puerto en el propio equipo MDR. Da de alta al primero en cuanto arranque el
> servicio; `mdr estado` lo marca como fallo hasta entonces.

> **Nota:** no hace falta editar `/etc/mdr/triaje.env` a mano. Si lo haces, los comentarios van
> **siempre en su propia línea**: systemd no quita un comentario puesto al final y lo tomaría como parte
> del valor.

### Las bases de países y de organizaciones

El país y la organización (el ASN, por ejemplo «Google LLC») de cada IP atacante salen de dos bases
locales: el MDR no consulta ningún servicio externo. Se usan las de **DB-IP**, gratuitas y actualizadas
cada mes: «IP to Country Lite» y «IP to ASN Lite».

1. En un equipo con internet, descarga los dos CSV, aceptando su licencia:
   https://db-ip.com/db/download/ip-to-country-lite (`dbip-country-lite-AAAA-MM.csv.gz`) y
   https://db-ip.com/db/download/ip-to-asn-lite (`dbip-asn-lite-AAAA-MM.csv.gz`).
2. Cópialos al equipo MDR y dáselos a `mdr configurar` cuando los pida, o instálalos aparte:

   ```
   sudo mdr instalar-geoip dbip-country-lite-2026-11.csv.gz
   sudo mdr instalar-asn dbip-asn-lite-2026-11.csv.gz
   sudo systemctl restart mdr-triaje
   ```

   Cada orden comprueba el fichero antes de sustituir la base instalada: uno defectuoso, o una base
   de un tipo por la del otro, no la estropea.
3. En la Consola salen «[inicio] geolocalización: … rangos» e «[inicio] ASN: … rangos». Sin una base,
   sale un aviso: sin la de países, los orígenes públicos aparecen como «Pública (sin base de
   geolocalización)»; sin la de ASN, sin organización.

> **Nota:** la licencia de las bases Lite de DB-IP (CC BY 4.0) exige mostrar su atribución donde se
> ven sus datos. La consola enlaza «IP Geolocation by DB-IP» al pie del menú mientras haya alguno en
> pantalla. Por eso `TRIAJE_GEOIP` y `TRIAJE_ASN` deben llevar «dbip» en el nombre, como en la
> plantilla. Las ediciones comerciales de DB-IP no exigen atribución.

## 7. Escribir el perfil del cliente

Todo lo que el MDR sabe de la red del cliente sale del perfil: los equipos, cuáles dependen de cuáles
y dónde se contiene. Qué se automatiza y en quién se confía no van aquí: son la política de la empresa
(sección 12).

> **Quién puede:** administración del MDR, con el inventario del cliente. Cada cambio pasa por el
> control de cambios del cliente.

| Sección | Qué define |
|---|---|
| `activos` | Los equipos: IP, función, criticidad, servicios y **de quién dependen** (`depende_de`) |
| `topologia` | La cadena de contención: qué equipos se contienen y cuál es su cortafuegos (`gateway`) |
| `red` | Para el mapa: nodos extra (internet, switches), enlaces y zonas |
| `ip_gestion`, `redes_internas` | El plano de gestión, que nunca se corta, y las redes propias |
| `rutas` | Adónde se deriva lo que no se contiene (por ejemplo, appsec) |
| `prefijo_id` | El prefijo de los ids de decisión, de 1 a 8 letras o cifras: con `EMP`, `EMP-20261123-0042` (cliente, día en UTC y orden en ese día) |

**Las dependencias** deciden la cascada: si `app01` depende de `db01` y cae `db01`, `app01` cae con
él. El MDR usa este dato para no aislar algo que tumbe servicios sin aprobación, y el mapa lo dibuja
en la capa «dependencias».

### Con el asistente de red (recomendado)

Si `mdr configurar` escribió el perfil mínimo, el servicio ya está en marcha y la consola tiene la vista
**Asistente de red** (en «Configurar»):

1. **Escanear.** Rangos de la red del cliente, la IP del MDR, una dirección de fuera para trazar la salida a
   internet, el ritmo (suave por defecto, por los equipos frágiles) y los puertos. Exige marcar que tienes la
   **autorización por escrito** del cliente; avisa también a quien vigila su SIEM, porque el escaneo puede
   verse. Tarda unos minutos. Hasta 8 rangos de las redes del cliente, de /22 como mucho; la dirección de fuera
   tiene que ser de internet; una lista de puertos propia, números separados por comas.
2. **Revisar.** El asistente propone **una fila por equipo**: los cortafuegos (por los saltos del traceroute,
   con sus otras interfaces agrupadas por la huella SSH, también si el MDR los ve por una IP de fuera de los
   rangos), el camino de cada equipo («Llega por», editable), una zona por subred y un papel. Completa lo que
   el escaneo no sabe: el **nombre de cada equipo en el SIEM**, las zonas, la criticidad, qué equipo **no se
   toca directamente**, de qué depende cada uno (se elige entre los equipos escaneados) y su **interfaz** de
   datos (`eth0`, `ens18`…: sin ella, una denegación de servicio contra él no se puede contener; el asistente
   avisa de los que no la tienen). El mapa se dibuja
   mientras tanto. Cada cambio se guarda solo; uno que no vale se queda marcado con su motivo. Avisa de un
   nombre que el SIEM no ha enviado nunca (con el parecido: suele ser una errata) y de un equipo del que solo
   se ve el SSH (su servicio puede estar en un puerto poco común). Volver a escanear conserva lo escrito.
3. **Validar y exportar.** Con las mismas reglas que `mdr validar-perfil`; sin errores, descarga
   `perfil.yml`, `postura.json` y una propuesta de `politica.yml` (sección 12).
4. **Instala** el perfil y la postura (`/etc/mdr/perfil.yml`, `/var/lib/mdr/postura.json`), y la política
   cuando la apruebe Seguridad; reinicia el servicio. «Siguientes pasos» dice las rutas de las que lee este
   MDR. Después, Conectividad (sección 10).

> **Nota:** la consola **nunca escribe el perfil vivo**: cambiar la red cambia dónde y cómo contiene el MDR, así
> que lo aplica el técnico. El escaneo sale del equipo MDR por la red del cliente; si el servicio no tiene
> privilegios para el traceroute, ejecuta `sudo mdr descubrir … --autorizado --salida /var/lib/mdr/asistente-descubrimiento.json`
> y la consola lo leerá (con `sudo`, el fichero queda del dueño del directorio, el usuario del servicio, en
> 0600); la primera vez que lo use, lo anota en la traza firmada con quién lo lanzó y qué rangos. Si la consola
> no puede leer un fichero del asistente, lo dice en la vista.

### Pasos (a mano)

1. **Parte de la plantilla**, que `mdr configurar` copia en `/etc/mdr/perfil.yml` si eliges **p** (el
   original está en `/opt/mdr/deploy/perfil.ejemplo.yml`). Describe una empresa con una DMZ,
   una red interna y dos cortafuegos, y explica cada apartado en sus comentarios.
2. **Nombra cada equipo como lo nombra el SIEM.** El MDR identifica el equipo atacado por el nombre
   de host que trae la alerta. Si en el SIEM se llama `srv-web01`, en `activos` también.
3. **Declara la cadena de contención** en `topologia`: cada servidor con su `gateway`, el cortafuegos
   que lo protege, y cada cortafuegos con el siguiente hacia internet. Sin ella, la contención sube a
   los cortafuegos perimetrales.
4. **Declara el plano de gestión** en `ip_gestion` y las redes propias en `redes_internas`. El MDR
   nunca corta el plano de gestión: la cuarentena de un equipo deja pasar lo que va a esa IP, para
   poder verificarla y deshacerla. Sin `ip_gestion` (una IPv4), el MDR no aísla ningún equipo.
5. **No escribas aquí las reglas de la empresa.** Quién es de confianza, qué se automatiza y qué
   no se toca nunca van en `politica.yml` (sección 12). Si una regla está en los dos ficheros, el
   servicio no arranca.
6. **Revisa el perfil** antes de instalarlo:

   ```
   sudo mdr validar-perfil /etc/mdr/perfil.yml
   ```

   Responde «perfil sin avisos» o explica cada incoherencia; por ejemplo, un `gateway` que no existe
   o un equipo que depende de otro que no está en el inventario.
7. La primera vez, ejecuta `sudo mdr configurar`, que arranca el servicio. Después, cada cambio exige
   **reiniciar el servicio**: el perfil solo se lee al arrancar.

> **Ejemplo:** en la plantilla, `web01` está en la DMZ detrás de `fw-dmz`. En `activos` lleva su IP,
> su criticidad y `depende_de: [app01]`; en `topologia`, `web01: {rol: host_victima, gateway: fw-dmz}`.
> `db01`, la base de datos, no está en `topologia`: una contención contra ella sube directamente al
> cortafuegos, sin tocar el equipo.

### La postura de los equipos

La postura dice qué puertos tiene abiertos cada equipo del perfil. Con ella, el MDR distingue un ataque
a un servicio expuesto, que contiene con confianza alta, de uno a un servicio cerrado, que es un falso
positivo. **Sin postura, los ataques a un servicio (fuerza bruta, reconocimiento, servicio expuesto)
quedan con confianza 0,5**: por debajo de cualquier umbral, así que no se contienen solos con
`si_hay_certeza` y esperan a un analista. Las familias que se reconocen por el propio evento
(por ejemplo, una sesión de intrusión ya abierta) no dependen de la postura.

Con autorización del cliente para escanear sus equipos:

```
sudo mdr escanear
sudo systemctl restart mdr-triaje
```

Escanea con Nmap los 1000 puertos habituales de cada equipo de `activos` y escribe
`/var/lib/mdr/postura.json`. `--puertos 22,443,5432` limita los puertos y `--equipos web01,app01`, los
equipos (la postura del resto se conserva). Un equipo que no responde no se escribe: queda como caso
gris, nunca como «sin puertos». El MDR lee la postura al arrancar, de ahí el reinicio. Repítelo cuando
cambien los servicios de la red.

### Añadir una red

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

## 8. Conectar el SIEM

El MDR no detecta: refina lo que ya detectó el SIEM. Entiende las alertas del SIEM **Wazuh** (su
`alerts.json`, una alerta JSON por línea), y hay dos formas de recibirlas.

> **Quién puede:** administración del MDR junto con quien administra el SIEM.

| Forma | Cuándo | Qué responder en `mdr configurar` |
|---|---|---|
| **Seguir el fichero** | El `alerts.json` del SIEM es legible desde el equipo MDR | `1` y su ruta. El usuario `triaje` debe poder leerlo |
| **Recibir por la red** | El SIEM está en otra máquina (lo normal) | `2`, el puerto, las IPs del SIEM y, mejor, el certificado TLS |

### Recibir por la red

1. En `mdr configurar`, elige `2`. Las **IPs del SIEM** son las únicas que podrán enviar. Con
   certificado TLS las alertas viajan cifradas; si además indicas la **CA del SIEM**, el SIEM tiene que
   presentar un certificado firmado por ella.
2. En el SIEM, un reenviador sigue el `alerts.json` y envía **una alerta JSON por línea** al puerto
   del MDR. Por ejemplo, con socat:

   ```
   tail -n0 -F /var/ossec/logs/alerts/alerts.json | \
     socat -u - OPENSSL:equipo-mdr:6514,cert=siem.pem,cafile=ca-mdr.crt
   ```

   Ese reenviador lo mantiene el cliente, como un servicio más del SIEM.

> **Nota:** el receptor admite 64 conexiones (8 por IP) y cierra las que pasan 15 minutos sin
> enviar; el reenviador debe reconectar solo. Un proxy TLS delante hace que el MDR vea la IP del
> proxy, no la del SIEM, y la lista de IPs deja de servir.

### Comprobar que el SIEM y el MDR se entienden

Antes de dar el sistema por bueno, pasa una muestra real de alertas del cliente por la herramienta:

```
sudo mdr validar-alertas muestra-alerts.json
```

Dice cuántas alertas sabe tratar el MDR, por familia, y qué reglas del SIEM quedan sin cubrir. Las que
quedan sin cubrir el MDR no las contiene. Revisa también que los nombres de host de la muestra
coinciden con los del perfil.

## 9. Base de datos PostgreSQL 16 y acceso unificado de operadores (RBAC)

A partir de **MDR v2.0.0**, el almacenamiento operativo y forense se respalda en **PostgreSQL 16+** mediante la capa `backend/mdr/datos/` (activada con `MDR_DB_URL`), con **autenticación unificada por token en base de datos** y control de acceso por roles (**RBAC**).

> **Quién puede:** administración del MDR (CLI `bin/mdr`) y rol `admin` desde la vista web **Configurar → Operadores**.

### 9.1 Despliegue y arquitectura de PostgreSQL 16+

El esquema (`backend/mdr/datos/migraciones/001_inicial_pg.sql`, desplegable con `deploy/docker-compose.postgres.yml`) define **14 tablas operativas** (+ `esquema_migraciones`) con garantías de producción:

- **Integridad forense append-only:** `traza_eventos` y `auditoria_cambios` tienen *triggers* que bloquean `UPDATE`/`DELETE`, y el rol de aplicación `mdr_app` solo dispone de `SELECT, INSERT` sobre ellas (sin permiso `CREATE` en `public`).
- **Particionado mensual automático:** `traza_eventos`, `decisiones` y `conectividad_pruebas` se particionan por rango de mes mediante la función `SECURITY DEFINER` con lista blanca `mdr_asegurar_particion_mensual`.
- **Concurrencia y resiliencia:** `aprobaciones_pendientes` usa `SELECT ... FOR UPDATE` para impedir dobles aprobaciones; `SpoolResiliente` escribe localmente en `spool_datos.jsonl` si ocurre un microcorte de PostgreSQL y drena automáticamente al reconectar sin detener el triaje.
- **Compatibilidad y migración:** el mismo contrato `RepositorioDatos` soporta `RepositorioSQLite` (modo WAL) para pruebas y despliegues mínimos.

```bash
# Levantar PostgreSQL 16 en loopback (puerto configurable vía MDR_PG_PORT)
MDR_PG_PORT=5433 docker compose -f deploy/docker-compose.postgres.yml up -d
export MDR_DB_URL="postgresql://mdr_app:mdr_app_dev@127.0.0.1:5433/mdr"

# Importar una traza JSONL histórica (y su estado operativo) a PostgreSQL
bin/mdr migrar-traza /var/lib/mdr/trazas-cliente.jsonl --con-estado

# Verificar salud, versión de migración, spool e integridad SHA-256 de la BD
bin/mdr bd-estado
```

### 9.2 Autenticación unificada por token y RBAC

Con `MDR_DB_URL` configurada, la consola es **siempre fail-closed**: toda la API (`/api/*`) exige `Authorization: Bearer <token>` validado contra `operador_tokens` (incluso con 0 operadores activos devuelve `401`). Solo `/healthz` y los estáticos de login quedan fuera.

| Rol | Permisos efectivos |
|---|---|
| `analista` | Solo lectura: tablero, trazas, métricas, verificación de cadena (`/api/verificar`) y **Asistente IA**. Toda escritura responde `403` |
| `operador` | Operación SOC: lo anterior + aprobar/rechazar/reclasificar, revertir contenciones, pausa, Watchlist, casos/notas y pruebas de conectividad (`/probar`, `/simular-politica`) |
| `admin` | Control total: lo anterior + editar Políticas, configurar Conectividad/Asistente de red y administrar **Operadores y tokens** |

### 9.3 Gestión de operadores por CLI y desde la consola

Los tokens llevan prefijo `mdr_` (256 bits), se muestran **una sola vez** y en BD solo se almacena su hash `SHA-256`. Todas las operaciones surten efecto **en caliente sin reiniciar el servicio** y quedan registradas en `auditoria_cambios`.

```bash
# Bootstrap del primer administrador (vigencia 90 días)
bin/mdr operador-db alta admin --rol admin --etiqueta principal --dias 90

# Listar operadores, roles y estado de sus tokens
bin/mdr operador-db lista

# Rotación sin corte: emitir un segundo token y luego revocar el anterior
bin/mdr operador-db token sofia.soc --etiqueta rotacion --dias 90
bin/mdr operador-db revocar 2

# Cambiar rol o desactivar (revoca todos los tokens al instante; protege al último admin activo)
bin/mdr operador-db rol sofia.soc operador
bin/mdr operador-db desactivar sofia.soc
```

Desde la web, cualquier usuario con rol **`admin`** dispone de la pestaña **Configurar → Operadores** para realizar exactamente las mismas operaciones (alta, copia única del token, rotación, revocación, cambio de rol y activar/desactivar). Para el acceso remoto por túnel SSH de los analistas en el equipo MDR, sigue disponible `sudo mdr analista alta <usuario> --clave-ssh <clave.pub>`.

### El túnel a la consola

Cada operador abre, desde su puesto, un túnel **con el mismo puerto** a los dos lados:

```
ssh -N -L 8787:127.0.0.1:8787 ana@equipo-mdr
```

y abre **http://127.0.0.1:8787** en su navegador (sección 13).

> **Nota:** el puerto local tiene que ser el mismo, 8787. La consola rechaza las peticiones que no
> vienen de su propio puerto: con `-L 9000:127.0.0.1:8787` se ve, pero no deja aprobar ni cambiar
> nada.

## 10. Dar al MDR acceso a los equipos

Para contener, el MDR entra por SSH en cada equipo con el usuario `triaje`, que solo puede ejecutar,
por `sudo`, los comandos de su papel. Todo se hace desde la vista **Conectividad** de la consola
(sección 25).

> **Quién puede:** un analista, junto con quien administra cada equipo.

### Antes de empezar

- En `/etc/mdr/triaje.env`, `TRIAJE_SSH_MODO=directo` y las rutas de `TRIAJE_SSH_CLAVE` y
  `TRIAJE_SSH_KNOWN_HOSTS` bajo `/var/lib/mdr/conector/`. Es lo que trae la plantilla.
- El equipo MDR alcanza por SSH la interfaz de gestión de cada equipo.

### Pasos

1. **Genera la clave del conector.** En Conectividad, «Generar la clave del conector» (ed25519). Se
   crea en el equipo MDR; la privada no sale de allí. No hace falta reiniciar.
2. **Para cada equipo del perfil**, ábrelo en Conectividad y pulsa «Dar de alta» («Alta pendiente»):
   1. En «Papel y reglas», elige su papel (servidor, cortafuegos o puesto) y los servicios y cuentas
      que se pueden tocar. Las cuentas del sistema nunca se bloquean. Pulsa «Generar el paquete de
      alta».
   2. Entrega el paquete a quien administra el equipo: un script, un playbook de Ansible o solo el
      sudoers. Lo ejecuta en el equipo como root: crea el usuario `triaje`, instala la clave pública,
      el envoltorio `/usr/local/sbin/mdr-accion` (root, 0755) y un sudoers de una línea en
      `/etc/sudoers.d/mdr-triaje` que **solo** permite ese envoltorio, e imprime la huella de la clave
      del equipo. No lleva secretos ni pide contraseñas. El envoltorio comprueba cada argumento (una IP,
      un puerto, una interfaz, un servicio o una cuenta de la lista del papel, nunca una cuenta del
      sistema) y ejecuta exactamente la acción del catálogo; cualquier otra cosa sale con el código 126.
      **Antes de tocar nada comprueba que está en su equipo**: si la máquina no tiene la IP del equipo
      para el que se generó, se para sin instalar nada. Si el MDR lo ve por otra IP (NAT), se repite con
      `MDR_SIN_COMPROBAR_IP=1` delante. Al final imprime **una** huella, la que se compara, marcada
      (ED25519).
   3. «Leer la clave del equipo», compara la huella (la consola dice su tipo) con la que imprimió el
      paquete, marca «Coincide…» y pulsa «Dar de alta»: fija la huella y prueba la conexión. Debe quedar
      **verificada**.
3. **Para un equipo que no está en el perfil**, pulsa «+ Añadir equipo» y sigue el asistente:
   inventario (nombre, IP, zona, función, criticidad, interfaz y dependencias), papel y reglas,
   paquete de alta y, al final, «Leer la clave del equipo», «Coincide con la que imprimió el equipo»
   y «Dar de alta». Su zona tiene que existir ya en el perfil.

> **Nota:** si una huella no coincide, **no la fijes**: compruébala con quien administra el equipo por
> otro canal. Una huella distinta puede ser una suplantación.

> **Nota:** el formato «solo el sudoers» es la línea que permite el envoltorio; no instala el
> envoltorio. Úsalo solo si el envoltorio ya está en el equipo (lo instalan el script y el playbook).
> Un equipo dado de alta antes del 16/11/2026 tiene el sudoers antiguo, con una regla por acción: la
> prueba de Conectividad lo marca y basta con volver a ejecutar su paquete de alta.

### Qué ocurre después

Cada equipo verificado ya puede recibir contenciones. Uno dado de alta con el asistente entra además
en el motor y en el mapa. Los que siguen «sin aprovisionar» aparecen en Conectividad; el MDR los deja
en manos de un analista.

> **Nota:** el MDR contiene por SSH en equipos Linux. Un cortafuegos o *appliance* sin SSH no se
> controla directamente: se contiene en el equipo Linux que hace de paso, o se deja en manos humanas.

## 11. Comprobar la instalación

> **Quién puede:** administración del MDR, con un analista en la consola.

### Pasos

1. **Comprueba todo de una vez:**

   ```
   sudo mdr estado
   ```

   Revisa el servicio, la salud, el perfil, la política, las alertas, los analistas, la firma de la traza, la
   postura, las bases de DB-IP, la clave del conector y los equipos verificados. Cada punto sale con
   `✔`, `!` (aviso) o `✗` (impide trabajar), y lo que falla dice qué ejecutar:

   ```
   MDR · estado de la instalación

     ✔ servicio   activo y habilitado
     ✔ salud      lazo vivo · última alerta hace 12 s · 142 alertas
     ✔ analistas  2 con token
     ! postura    vacía: nada que dependa de la confianza se automatiza
                  → sudo mdr escanear && sudo systemctl restart mdr-triaje
     ! equipos    3 de 4 contenibles verificados
                  → en la consola, Conectividad: da de alta o prueba los que faltan
   ```

2. **Una alerta de prueba llega.** Con permiso del cliente, provoca un evento controlado contra un
   equipo de prueba; por ejemplo, varios intentos de SSH fallidos desde una IP conocida. Debe salir
   en la Consola y, como todo está en `con_analista`, en Aprobaciones.
3. **La contención funciona.** Aprueba esa contención, comprueba en el equipo que la regla existe, y
   revírtela desde Contenciones activas.
4. **La traza verifica:** `sudo mdr verificar-traza`. Y la clave de la traza está guardada fuera del
   equipo.

## 12. La política de la empresa

La política dice cuándo puede actuar el MDR solo y cuándo debe esperar a un analista: en quién se
confía, qué se automatiza y qué no se toca nunca en automático. Vive en `/etc/mdr/politica.yml`,
aparte del perfil, y está escrita en términos de negocio para que la pueda leer y firmar Seguridad.

> **Quién puede:** la escribe y la aprueba la dirección de Seguridad del cliente (quien firma la
> autorización para actuar). La administración del MDR solo la instala.

| Sección | Qué define |
|---|---|
| `politica` | Versión, quién la aprobó y cuándo. Queda anotado en la traza firmada en cada arranque |
| `confianza` | `administradores` (actividad legítima), `socios_criticos` (nunca se bloquean sin un analista) y `sospechar_si_rafaga` (cuántas alertas bastan para sospechar igualmente) |
| `respuesta_automatica` | `certeza_minima` y, por nivel de impacto, `sola`, `si_hay_certeza` o `con_analista`; con excepciones `por_tipo_de_ataque`, `por_zona` y `por_equipo` |
| `nunca_tocar_en_automatico` | Los servicios que nunca se contienen solos, aunque el resto se automatice |
| `desconocidos_graves` | Desde qué nivel del SIEM una alerta que el MDR no sabe tratar pasa a un analista |

### Escribirla y aprobarla

1. **Parte de la plantilla**, que `mdr configurar` deja en `/etc/mdr/politica.yml` junto a un perfil
   copiado de la plantilla (respuesta **p**), con los administradores y socios críticos que se le
   indicaron (el original está en `/opt/mdr/deploy/politica.ejemplo.yml`). Trae todo en `con_analista`.
   Con el perfil mínimo (respuesta **m**), la propuesta la exporta el asistente de red (sección 7).
2. **Revísala** contra el perfil:

   ```
   sudo mdr validar-politica
   ```

   Rechaza las claves desconocidas, los equipos, zonas o tipos de ataque que no existen, las IPs mal
   escritas, las reglas repetidas en el perfil y cualquier intento de automatizar lo que el código
   prohíbe (los «frenos duros», como aislar un equipo).
3. **Que Seguridad la lea en frases** y la firme:

   ```
   sudo mdr explicar-politica
   ```

   Pon en `politica.aprobada_por` y `politica.fecha` quién la aprobó y cuándo.
4. **Instálala** y reinicia el servicio. Si no es válida, **el servicio no arranca** y el registro dice
   por qué. `mdr estado` muestra la versión vigente y quién la aprobó.

> **Nota:** una instalación anterior, con las reglas aún dentro del perfil, sigue funcionando igual.
> `sudo mdr migrar-politica` las saca a `/etc/mdr/politica.yml` (guarda el perfil anterior como
> `perfil.yml.antes-de-migrar`); después fija `TRIAJE_POLITICA` y reinicia.

### Abrir la automatización poco a poco

El primer día todo espera a un analista. La automatización se abre cuando las decisiones del MDR
se han visto acertar en la red del cliente. **Necesita postura** (sección 7): sin ella, los ataques a
servicios no alcanzan la confianza de `si_hay_certeza` y siguen esperando a un analista.

1. **Primeras semanas:** todo en `con_analista`. Los analistas aprueban o rechazan y el MDR deja
   constancia de cada decisión.
2. **Revisa** en el Informe cuántas propuestas se aprobaron tal cual y cuántas se rechazaron, por
   familia.
3. **Abre por impacto:** en la política, pasa `solo_observar` a `sola` y, después, `por_defecto` a
   `si_hay_certeza`. Sube la versión, que Seguridad la apruebe, y reinicia.
4. **Afina sin reiniciar** desde Políticas (sección 24): lo que se cambia allí solo puede **quitar**
   automatización, nunca añadirla, y queda firmado. Esos cambios no reescriben `politica.yml`: la
   consola los marca como pendientes y exporta una propuesta con la versión siguiente para que
   Seguridad la apruebe.

> **Nota:** las acciones con candado («nunca automática»), como aislar un equipo, esperan siempre a
> un analista, diga lo que diga la política.

# Usar la consola

## 13. Entrar y moverse por la consola

> **Quién puede:** cualquier analista con su token y el túnel abierto (sección 9).

### Entrar

1. Abre **http://127.0.0.1:8787**. Aparece «Entrar a la consola».
2. Escribe tu token en «Token de operador».
3. Deja marcada «Mantener la sesión en esta pestaña» si no quieres que se pida al recargar. El token
   se guarda solo en esa pestaña, nunca en disco.
4. Pulsa «Entrar». Mientras se comprueba, el botón dice «Comprobando…».

Para salir, pulsa tu nombre en la cabecera y elige «Cerrar sesión».

La vista activa va en la dirección de la página (`…/#/decisiones`): recargar te deja donde estabas y los
botones atrás y adelante del navegador recorren las vistas. «← Volver» del perfil de un atacante te devuelve
a la vista desde la que lo abriste.

| Mensaje | Qué hacer |
|---|---|
| «El daemon no reconoce ese token.» | Revisa el token, o pide uno a la administración del MDR |
| «Demasiados intentos.» | Cinco tokens distintos fallidos en un minuto bloquean 30 s. Por el túnel todos llegan desde el propio equipo, así que el bloqueo afecta a todos los analistas: espera la cuenta atrás |
| «No hay respuesta del servicio MDR…» | El túnel está cerrado o el servicio parado. La pantalla reintenta sola cada 5 s |
| «Volver a entrar» (sobre la vista) | Tu token dejó de valer mientras trabajabas. Al entrar sigues donde estabas |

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

### La cabecera

- **«en vivo · cada 2 s»** o **«sin conexión con el daemon»** (lo mismo arriba y en el pie del menú). Sin conexión, cada vista sigue mostrando
  lo último que recibió, con la hora.
- **La campana** activa los avisos del navegador. Cuando llega una decisión **nueva** que espera
  aprobación, el navegador lo notifica aunque estés en otra pestaña, con un pitido corto. La pestaña
  muestra siempre el número de pendientes: «(3) MDR — consola de triaje».
- **Sol o luna:** tema claro u oscuro.
- **Tu nombre:** cómo firmas, desde cuándo, y «Cerrar sesión».

Con la automatización en pausa, una banda roja arriba avisa de que «toda contención automática espera
aprobación humana». Su botón «Gestionar» lleva a Contenciones activas (sección 17).

## 14. El Panel

El Panel responde a dos preguntas al llegar: «¿funciona todo?» y «¿qué me toca?».

> **Quién puede:** cualquier analista.

### La línea de salud

Una frase y cuatro indicadores:

| Indicador | Qué mide | Cuándo preocupa |
|---|---|---|
| Servicios | Cuántos servicios del cliente están en pie (sección 29) | Si alguno cae |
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

Debajo están la actividad de las últimas 24 horas, **«Qué se está atacando»**, **«Equipos más atacados»** y **«Últimas decisiones»**: cada elemento es pulsable y abre la vista correspondiente filtrada (Decisiones por clase o ID, o Red con el equipo seleccionado).

## 15. Cómo resolver las aprobaciones

Aquí esperan las decisiones que el perfil del cliente no deja ejecutar solas: tocan un servicio, un
equipo crítico o son acciones que nunca se automatizan. Es el trabajo principal del analista.

> **Quién puede:** cualquier analista. La decisión queda firmada con su nombre.

### Antes de empezar

- **El SLA es de 15 minutos** desde que la decisión entra en la cola (se ajusta con
  `TRIAJE_SLA_SEG`).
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
   está en la Watchlist sale marcado ⚑, con la nota que dejó quien lo revirtió.
4. **Si quieres, escribe una observación** en «Observación para la traza». Se guarda en el caso, firmada con tu nombre, y se ve en Decisiones (paso «Analista») y en Trazas.
5. **Decide:**

| Botón | Tecla | Qué hace |
|---|---|---|
| «Aprobar» | A | Ejecuta la acción. Con cascada, pide confirmar «Aprobar igualmente» |
| «Rechazar» | R | No ejecuta nada. La amenaza queda registrada |
| «Reclasificar» | C | La clase estaba mal: eliges la correcta. No ejecuta nada y queda como corrección del motor. «Volver» deshace el paso sin decidir nada |

Tras decidir, el inspector salta a la siguiente pendiente.

> **Ejemplo:** llega «web01 · acceso_credenciales → BLOQUEAR_IP», de 203.0.113.9. «Si apruebas» dice
> que se bloquea esa IP en web01, sin servicios afectados. La pulsas «Aprobar» (o la tecla A); en la
> Consola aparece el comando `iptables` y, segundos después, «verificada».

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

## 16. Cómo seguir la Consola

La Consola es el registro vivo del MDR: incidentes, decisiones, cada comando que se ejecuta por SSH,
verificaciones, escaladas, reversiones y avisos. Guarda las últimas 1000 líneas.

> **Quién puede:** cualquier analista.

- **Filtros:** «Todo», «Decisiones», «Incidentes», «Ejecución», «Reversiones», «Avisos», y un campo
  para filtrar por texto.
- **Desplazamiento automático:** se pausa si subes a leer y se reanuda al bajar al final.

| Símbolo | Significado |
|---|---|
| ⚠ | Incidente nuevo |
| ▶ | Orden ejecutada en un equipo, con su comando exacto |
| ✔ | Verificada: la contención está puesta |
| ✗ … NO verificada / ✗ … no se ejecutó | La contención no quedó: dice dónde, por qué y qué hacer |
| · … evidencia: | La salida real de SSH o sudo que lo prueba |
| ⇪ | Escalada: dónde contuvo o en qué equipos falló, y «POSIBLE ATAQUE» si lo es |
| ↶ | Reversión, o **contención perdida**: la regla ya no estaba en el equipo y el ataque se decide de nuevo (sección 17) |
| ✓ ✋ ↻ | Veredicto de un analista |
| ☰ | Cambio en un caso |
| ↩ | Repetición suprimida (ruido): el ataque ya estaba decidido o su tarjeta espera a un analista |
| ↺ | Actividad propia del MDR, su propio SSH visto por el SIEM (al contener o al probar en Conectividad) |
| ⚑ | El origen está en la Watchlist («Revertir y vigilar»), con su nota |
| ⏻ | Pausa de la automatización |
| [aviso] | Aviso del sistema, por ejemplo «el MDR no tiene acceso a X» |

> **Ejemplo:** tras aprobar el caso de web01 verás, en este orden, «▶ … BLOQUEAR_IP en web01
> (192.0.2.10): iptables -A INPUT -s 203.0.113.9 -j DROP» y «✔ … verificada — contenida en web01».

## 17. Cómo pausar la automatización y revertir contenciones

«Contenciones activas» lista lo que está bloqueado **ahora**: qué se bloqueó, a quién protege,
quién lo decidió («automática», «vía escalada» o «aprobó Fulano»), su antigüedad y **cuántos intentos
paró**. Una contención con intentos parados está sirviendo. El inspector muestra la gráfica de
intentos antes y después del bloqueo, la regla exacta y el comando que la quita.

> **Quién puede:** cualquier analista. Cada reversión queda en la traza con su nombre.

### Pausar la automatización

1. Pulsa el interruptor «Automatización». **No pide confirmación.**
2. Desde ese momento, **toda** contención nueva espera a un analista. Arriba aparece la banda roja.
3. Para reanudar, vuelve a pulsarlo.

> **Nota:** pausar **no** retira las contenciones que ya están puestas. La pausa **se mantiene** aunque
> se reinicie el servicio (se guarda en `/var/lib/mdr/pausa.json`): solo la quita un analista.

### Revertir

| Botón | Qué hace |
|---|---|
| «Revertir…» | Quita una contención. Pide confirmación |
| «Revertir y vigilar…» | La quita y añade la IP a la Watchlist |
| «Revertir las N…» | Las seleccionadas |
| «Revertir todas (N)…» / «Revertir las de más de 7 días (N)…» | En masa. **Hay que escribir el número de contenciones** para habilitar el botón |

Revertir es real: el MDR quita la regla en el equipo y lo anota. Si el origen sigue intentándolo,
volverá a llegar.

**Si una regla desaparece del equipo sin pasar por aquí** (el equipo se reinició, alguien vació su
cortafuegos), el MDR lo detecta cuando el ataque se repite: vuelve a comprobar la regla en el equipo,
como mucho una vez cada 5 minutos por contención, y si ya no está la anota como **contención perdida**
(en la Consola, «↶ … contención perdida») y decide el ataque de nuevo. Si no puede comprobarlo (sin
conexión), sigue tratándolo como contenido.

> **Ejemplo:** el bloqueo de 203.0.113.9 en web01 muestra «12 intentos parados» en el día. Si fuera
> un falso positivo (una IP de un socio, por ejemplo), «Revertir y vigilar…» lo quita y deja la IP
> marcada en la Watchlist.

## 18. Cómo leer una decisión

«Decisiones» es el historial de lo que decidió el motor y en qué acabó.

> **Quién puede:** cualquier analista.

### Encontrarla

- **La franja de arriba** filtra al pulsarla: decisiones, contenidas en automático, pasaron por un
  analista, corregidas por el analista, frenadas por la política, contención fallida.
- **El buscador** encuentra por equipo, IP, identificador o país; el selector, por clase. El
  identificador dice de qué cliente y de qué día es cada decisión: `EMP-20261124-0042` es la 42.ª del
  24/11/2026 (el prefijo es el `prefijo_id` del perfil).
- **Orden:** lo más reciente arriba, como en Trazas.
- **Filtros:** «Contenidas», «Revertidas», «Pendientes», «Falsos positivos», «Decididas por mí»… y la casilla «Incluir registros
  del sistema» para ver reversiones y supresiones.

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

**Si la contención falló**, cada intento lleva su causa en lenguaje claro y la evidencia debajo, por
ejemplo «intento en app01: equipo sin aprovisionar — dalo de alta o fija su clave del host en
Conectividad». El anexo E tiene todas las causas.

> **Nota:** las causas marcadas **POSIBLE ATAQUE** (la clave del equipo cambió, alguien deshizo la
> contención, un equipo que funcionaba dejó de hacerlo) no son un problema de configuración.
> Compruébalo por otro canal antes de tocar nada.

«Salto de respaldo» significa que el perfil tenía la cadena de cortafuegos rota y la escalada siguió
hasta el perímetro: hay que corregir el perfil (sección 7).

El detalle incluye también la justificación, con los datos en que se apoya, el origen y «Qué hacer
después»: la recomendación y los pasos del runbook. Desde aquí se abren el grafo del incidente, el
perfil del atacante, la contención y la prueba en Trazas.

## 19. Cómo llevar un incidente

Un incidente agrupa los ataques de un mismo bloque de IPs (/24), la campaña. Cada uno muestra su
estado («Nuevo», «En revisión», «Resuelto»), si está activo ahora (punto rojo: atacó en la última
hora) y su responsable. El panel del caso cuenta la historia del ataque: contra qué equipos,
cuántas decisiones y bloqueos, y la cronología.

> **Quién puede:** cualquier analista. Cada cambio queda en la traza con su nombre y la hora.

1. En «Incidentes», elige la campaña. Por defecto se ven las abiertas.
2. Pulsa «asignarme» para hacerte responsable.
3. Pasa el estado a «En revisión» y escribe lo que vas viendo en «Nota»; «Guardar en el caso».
4. Para cerrarlo, escribe por qué y pulsa «Resolver con esta nota».

> **Ejemplo:** la campaña 203.0.113.0/24 tiene una decisión contenida contra web01. Te la asignas,
> compruebas en «Contra qué equipos» que no tocó a nadie más y la resuelves con la nota «Fuerza bruta
> contenida en el host; sin más actividad del bloque».

El historial de un caso no se puede borrar.

## 20. Cómo leer el mapa de la red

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
> Conectividad. Si el perfil tiene algo roto, una franja ámbar encima del mapa lo lista (sección 7).

**Perfil del atacante.** Se abre pulsando una IP: su riesgo, los equipos que atacó, su actividad y
su línea de tiempo. «DNS inverso: Resolver» solo consulta si lo pides y solo para IPs públicas.

## 21. Ubicaciones y Watchlist

> **Quién puede:** cualquier analista.

**Ubicaciones** muestra en un mapamundi de dónde vienen los ataques, por país. La geolocalización no
consulta servicios externos: usa la base de países instalada en el MDR (sección 6). Si no hay base, un aviso lo
dice y los orígenes públicos van a la tabla como «Pública (sin base de geolocalización)». Tres métricas: «En curso» (aún no contenidos), «Total»
y «Mitigados». Al pulsar un país, «En curso» lleva a Aprobaciones de ese país; las otras dos, a
Decisiones. Las IPs internas o sin geolocalizar solo salen en la tabla.

**Watchlist** es tu lista de indicadores sospechosos: una IP o un bloque /24, con una nota. **Es solo
una anotación**: no cambia ninguna decisión del motor. Las IPs vigiladas salen marcadas con ⚑ en la
Red y en el perfil del atacante. «Quitar» no pide confirmación.

## 22. Cómo comprobar la integridad de la traza

«Trazas» es el registro auditable: cada decisión, veredicto, reversión y cambio de caso, encadenado
por hash. Si alguien altera un registro, la cadena se rompe en ese punto y la consola lo dice.

> **Quién puede:** cualquier analista.

1. Mira la franja de arriba: «Cadena íntegra» o «Cadena rota en el registro #N». Se comprueba cada 30
   segundos; «Verificar ahora» la comprueba en el momento.
2. Lee la marca de cada fila: ✓ verificado, ✗ alterado, ⚠ posterior a una rotura.
3. Pulsa una fila para ver el registro, su «Causa del fallo» si la tiene, y la prueba de la cadena
   (el hash anterior y el suyo). «Copiar el registro (JSON)» lo copia para auditarlo fuera.

Si la cadena se rompe, el inspector abre directamente el registro alterado. Fuera de la consola, la
administración la comprueba con `sudo mdr verificar-traza`.

## 22b. Asistente IA de consulta (solo lectura)

«Asistente IA» (`#/asistente-ia`) permite consultar en español el estado vivo del MDR —ataques recibidos, equipos más atacados, posibles equipos vulnerados o comprometidos, contenciones fallidas y activas, aprobaciones pendientes con riesgo de cascada, MITRE ATT&CK, salud de servicios y SLA— sin capacidad de modificar políticas ni ejecutar contenciones.

> **Quién puede:** cualquier analista. **Solo lectura.**

> **Requisito obligatorio:** solo se habilita cuando el servicio corre conectado a un modelo LLM activo (`--con-llm`, local o gateway privado compatible OpenAI como Pepo). Si el servicio opera en modo plantilla o pierde conexión con el LLM, la vista deshabilita las consultas y responde HTTP 503; **no existe respaldo por plantilla**.

Incluye 8 preguntas rápidas, conversación multi-turno y envío con **Enter** (`Shift+Enter` para salto de línea).

## 23. Cómo sacar el informe en PDF

«Informe» resume un periodo: indicadores (tasa de falsos positivos, resuelto sin humano, escalado a
humano, tiempo medio de respuesta, dentro del SLA, ruido evitado), rankings de equipos, familias,
orígenes y analistas, la cobertura MITRE ATT&CK y un resumen redactado. En pantalla, todos los KPI, donuts, barras de ranking, filas de analistas, celdas activas de MITRE ATT&CK y el pie SHA-256 son pulsables y abren la vista correspondiente ya filtrada (sin afectar al PDF impreso).

> **Quién puede:** cualquier analista.

El modo «En vivo» no se exporta: elige un periodo cerrado («Este mes», «Este año» o «Rango…»).

1. Elige el periodo.
2. En «Qué incluir», marca las secciones. Por defecto van todas salvo el anexo con el detalle de
   cada decisión.
3. Rellena «Para» con el cliente y el área destinataria. Debajo verás el nombre del archivo, por
   ejemplo `Informe-MDR-2026-11`.
4. Pulsa «Vista previa del PDF». Se abre el documento en hojas A4: portada, comparación con el
   periodo anterior, recomendaciones e integridad de la traza.
5. Pulsa «Guardar PDF» y, en el diálogo de impresión del navegador, elige guardar como PDF.

> **Ejemplo:** el informe de noviembre incluye la campaña 203.0.113.0/24 entre los orígenes, web01
> entre los equipos atacados y su contención dentro del SLA.

# Configurar

## 24. Políticas de respuesta

Decide qué respuestas se ejecutan solas y cuáles esperan a un analista, sin tocar el perfil ni
reiniciar.

> **Quién puede:** cualquier analista. Cada clic se guarda al momento, **sin confirmación**, y queda
> en la auditoría con su nombre.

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

- **Origen de cada valor.** Cada fila dice de dónde sale: del código (freno duro), de la política de
  la empresa, de la consola o del perfil. Arriba se ve la versión de `politica.yml` vigente y quién
  la aprobó.
- **Cambios pendientes.** Lo que la consola ha endurecido sobre la política aparece en una lista, con
  quién lo cambió y cuándo. «Volver a la política» lo deshace; «Exportar propuesta» descarga la
  versión siguiente de `politica.yml` con esos cambios, para que la apruebe Seguridad (sección 12).
- **«Confianza».** Los administradores y socios críticos, la ráfaga que los anula y la certeza mínima.
- **Asistente por prompt («Con prompt»).** Permite describir cambios en lenguaje natural (enviando con **Enter**): propone los endurecimientos aplicables en vivo a `politica-operativa.yml` y separa en una propuesta descargable `politica-vN.yml` cualquier cambio de gobernanza o apertura que exija aprobación formal de Seguridad. Respeta todos los frenos duros del catálogo y la regla de no aflojar.

> **Nota:** si la familia **o** la zona está en HUMANO, prevalece HUMANO. Lo que se edita en la
> consola solo puede **quitar** automatización respecto a la política; nunca añadirla. Se conserva al
> reiniciar.

## 25. Conectividad

Gestiona cómo entra el MDR en cada equipo. Cómo dar de alta los equipos está en la sección 10; aquí,
lo que se ve y lo que se hace después.

> **Quién puede:** cualquier analista.

> **Nota:** es una vista delicada. La **clave privada del conector nunca llega al navegador**: solo se
> ven la pública y las huellas. **Ninguna clave del host se acepta sola**: siempre hay que confirmar
> que la huella coincide con la que imprimió el equipo.

- **Todo queda firmado:** cada prueba, alta, cambio de clave del host o rotación se anota en la traza
  encadenada, con el nombre de quien lo hizo; Trazas lo muestra como «Conectividad».
- **Las pruebas no son ataques:** cada prueba entra por SSH en el equipo y el SIEM registra ese login; el
  MDR lo reconoce como suyo («↺ actividad propia del MDR»).
- **Un candado dice por qué** un botón no está disponible: sin clave del conector, «falta la clave del
  conector»; sin token, «exige tu token de operador».
- **Sustituir una clave del host ya fijada** solo se puede hacer desde el diálogo de confirmación:
  el servidor rechaza la sustitución si no se pide explícitamente.
- **Apagarla:** con `TRIAJE_CONECTIVIDAD_DESACTIVADA=1` en `/etc/mdr/triaje.env` (y reiniciando), la
  vista solo muestra la configuración guardada; no prueba, no lee claves ni cambia nada. Es lo
  recomendable fuera de los periodos de alta de equipos.

### Lo que se ve

- **La franja de permisos**, con lo que puede hacer tu sesión.
- **La clave del conector**, con su huella y «Copiar clave pública».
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

### Un equipo que ya existe

- **«Alta pendiente»**, para un equipo del perfil al que el MDR aún no tiene acceso (por ejemplo, uno
  exportado por el asistente de red): «Dar de alta» abre los pasos en orden, papel y reglas → paquete de
  alta → verificar. En el último, compara la huella que enseña la consola, que dice su tipo (ED25519), con
  la que imprimió el paquete; marca «Coincide…» y pulsa «Dar de alta»: fija la huella y prueba la conexión.
- **«Clave del host cambiada»:** muestra la fijada frente a la que presenta ahora. **Compruébalo por
  otro canal** antes de «Aceptar la nueva clave…».
- **«Papel y reglas»:** cambia el papel, el cortafuegos/backend (10 backends: Linux `iptables`/`nftables`/`UFW`/`firewalld`, OpenWrt `fw4`, Windows Firewall, MikroTik RouterOS, OPNsense, pfSense y FortiGate) y el transporte (6 modos, incluida API REST HTTPS sin secretos en disco). Admite el catálogo cerrado de 20 acciones, puertos y servicios protegidos/bloqueables, IPs protegidas, TTL de expiración automática, reglas condicionales con simulador en seco y el **asistente por prompt («Con prompt»**, con envío con **Enter**). Si lo que admite el envoltorio del equipo (o su sudoers) no coincide con su papel, verás lo que **sobra** (rojo) y lo que **falta** (ámbar), y podrás «Generar paquete de corrección».
- **«Maniobras rápidas»:** bloqueos o liberaciones puntuales (IP, IP+puerto, puerto TCP/UDP o servicio, con TTL opcional) con motivo obligatorio, confirmación explícita y registro encadenado en la traza SHA-256.
- **«Cómo entra el conector»:** puerto y usuario. Sin cambios, «Probar la conexión». Al cambiar el
  puerto o el usuario, «Probar y guardar» (solo guarda si la prueba pasa) o «Probar sin guardar».

> **Nota:** la consola solo quita altas pendientes y papeles. Un equipo ya dado de alta lo quita la
> administración (sección 32).

### Rotar la clave del conector

Ningún equipo se queda sin acceso por el camino:

1. «Rotar la clave del conector…» e «Iniciar: generar el par nuevo».
2. «Añadir y probar en todos»: la clave nueva entra en cada equipo junto a la vieja y se prueba.
3. «Retirar la clave vieja…» (pide confirmación; desde ahí ya no se puede cancelar) y «Finalizar».

> **Ejemplo:** si la contención en web01 hubiera fallado con «equipo inalcanzable», su fila mostraría
> encima «la última contención falló · equipo inalcanzable · hace 1 min». Si el equipo estaba
> verificado, diría «posible ataque»: alguien pudo cortar el acceso del SOC.

## 26. Estado de servicios

Solo es de consulta.

> **Quién puede:** cualquier analista.

- **«MDR propio»:** si el lazo de decisión está vivo, cuándo llegó la última alerta del SIEM y
  cuántas se procesaron.
- **«Conector»:** cuántos equipos están verificados o con problemas, con el enlace a Conectividad.
- **Los servicios del cliente**, con los caídos primero. Un servicio caído dice «afecta a …» los que
  dependen de él; uno que depende de un caído, «responde, pero X está caído». Necesita el monitor de
  servicios del cliente (sección 29); sin él, «Sin datos del monitor de servicios».
- Si la muestra del monitor tiene más de un minuto, la vista avisa de que es lo último que se supo.

El icono de esta vista en el menú se pone **rojo** con cualquiera de esos problemas.

## 27. Recortes ante fallos de contención

Cinco ajustes que ahorran conexiones que no podían servir cuando un equipo falla. No cambian qué se
contiene. Están validados contra una red completa y van **encendidos por defecto**. Cada uno se apaga
con `=0` en `/etc/mdr/triaje.env`, reiniciando el servicio. Los tres que usan lo que sabe Conectividad
(los equipos aprovisionados y su última prueba) no hacen nada hasta que haya equipos dados de alta.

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

# Mantener

## 28. Arrancar, parar y ver el registro

> **Quién puede:** administración de sistemas del equipo MDR.

| Qué | Cómo |
|---|---|
| Estado | `systemctl status mdr-triaje` |
| Registro en vivo | `journalctl -u mdr-triaje -f` |
| Reiniciar (tras cambiar el perfil o `triaje.env`) | `sudo systemctl restart mdr-triaje` |
| Parar | `sudo systemctl stop mdr-triaje` |

Al reiniciar, el MDR recupera de la traza las contenciones activas y **las aprobaciones pendientes**
(vuelven a la cola con su hora original si la traza está íntegra; si no, quedan anotadas como «pendiente
perdida»), y conserva las políticas, el inventario y la pausa de la automatización. **Se pierden** el
estado operativo de Conectividad (los avisos de la última contención fallida) y la memoria de fallos, que
viven en memoria.

> **Nota:** parar el servicio **no** quita las contenciones puestas: siguen en los equipos. Para
> quitarlas, revírtelas desde la consola antes de parar.

## 29. Vigilar el MDR y los servicios

> **Quién puede:** administración de sistemas del equipo MDR.

### El propio MDR

Un monitor local debe avisar si el MDR se cuelga o si el SIEM deja de enviar. `/healthz` da las dos
cosas: `ok` dice si el MDR está vivo y `ingesta_silencio_s`, cuánto lleva sin alertas. Por ejemplo, en
`/etc/cron.d/mdr-salud`, una sonda cada minuto que avisa al syslog:

```
* * * * * root curl -fsS http://127.0.0.1:8787/healthz | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d["ok"] and (d["ingesta_silencio_s"] or 0) < 900 else 1)' || logger -p daemon.err "MDR: lazo no sano o ingesta en silencio"
```

Ajusta los 900 segundos al tráfico normal del cliente: una red tranquila puede pasar horas sin
alertas.

### Los servicios del cliente

Estado de servicios y el indicador «Servicios» del Panel muestran si los servicios del cliente están
en marcha. El MDR no los sondea: lee lo que publica el monitor de servicios del cliente en un fichero,
una línea JSON por muestra:

```
{"t": "2026-11-09T10:00:05Z", "estados": {"web01": "ok", "app01": "caido"}}
```

Indica su ruta en `TRIAJE_SALUD` y reinicia. Los nombres deben ser los del perfil, para que la vista
muestre de quién depende cada uno, y `triaje` debe poder leer el fichero.

## 30. Copias de seguridad y retención

> **Quién puede:** administración de sistemas del equipo MDR.

| Qué copiar | Por qué |
|---|---|
| `/var/lib/mdr` | La traza (la evidencia), lo editado en la consola, el inventario operativo y la clave del conector |
| `/etc/mdr` | La configuración y el perfil |
| `TRIAJE_TRAZA_CLAVE`, aparte | Sin ella, la traza firmada no se puede verificar |

> **Nota:** la copia contiene la clave privada del conector y los tokens de los analistas. Trátala
> como un secreto.

| Fichero de `/var/lib/mdr` | Contenido |
|---|---|
| `trazas-*.jsonl` | La traza encadenada. Al reiniciar, el MDR recupera de aquí las contenciones activas |
| `politica-operativa.yml`, `politica-auditoria.jsonl` | Lo editado en Políticas, y quién cambió qué |
| `conectividad-operativa.yml`, `conectividad-auditoria.jsonl` | Usuario y puerto por equipo, y cada prueba y cambio en Conectividad |
| `conectividad-pruebas.json`, `conectividad-rotacion.json` | La última prueba de cada equipo y la rotación de clave en curso |
| `inventario-operativo.yml` | Los equipos dados de alta desde la consola y sus papeles |
| `watchlist.json` | La Watchlist |
| `conector/` | La clave del conector y las claves de host fijadas |

La traza es **un solo fichero que crece** (`TRIAJE_SALIDA`), y no se recorta: es la evidencia y de
ella se recuperan las contenciones activas al reiniciar. Vigila su tamaño (`du -h /var/lib/mdr`) y
consérvala en las copias. `mdr podar-trazas` solo sirve para trazas antiguas que queden en el
directorio, y nunca toca la que está en uso ni una que no verifique. Las trazas firmadas con una clave
anterior (sección 33) no verifican con la actual, así que no se podan: archívalas a mano.

## 31. Actualizar el MDR

> **Quién puede:** administración de sistemas, con el paquete de la versión nueva.

### Pasos

1. Si la actualización cambia el comportamiento, pausa la automatización en la consola.
2. Instala la versión nueva encima de la que hay:

   ```
   tar -xzf mdr-1.8.tar.gz && cd mdr-1.8
   sudo ./instalar.sh
   ```

   Guarda la versión anterior en `/opt/mdr.anterior`, no toca la configuración ni el estado, y
   reinicia el servicio si estaba en marcha.
3. Comprueba con `sudo mdr estado`. Los analistas recargan la consola en el navegador.
4. Si las notas de la versión dicen que cambiaron los permisos de algún papel, Conectividad marca los
   equipos afectados: genera su paquete de corrección y que su administrador lo ejecute.

### Actualizar las bases de países y de organizaciones

DB-IP publica bases nuevas cada mes. Descárgalas e instálalas igual que la primera vez (sección 6),
con `mdr instalar-geoip` y `mdr instalar-asn`, y reinicia.

### Si algo falla

Vuelve a la versión anterior:

```
sudo rm -rf /opt/mdr && sudo mv /opt/mdr.anterior /opt/mdr && sudo systemctl restart mdr-triaje
```

## 32. Cambiar el perfil

Cambiar el perfil cambia lo que el MDR puede hacer en el cliente. Cada cambio pasa por el control de
cambios acordado (sección 4).

> **Quién puede:** administración del MDR, con la aprobación del cliente.

1. Edita una copia y revísala con `sudo mdr validar-perfil <copia>` (sección 7).
2. Instálala en `/etc/mdr/perfil.yml` y reinicia el servicio.
3. Comprueba en la Consola que el arranque no da avisos.

Para cambiar la **política** (en quién se confía, qué se automatiza), el camino es el de la
sección 12: Seguridad aprueba la versión nueva, se revisa con `sudo mdr validar-politica`, se instala
y se reinicia.

> **Nota:** un equipo dado de alta desde la consola se quita borrándolo de
> `/var/lib/mdr/inventario-operativo.yml` y reiniciando.

**Renombrar un equipo** (su nombre tiene que ser el que trae en las alertas del SIEM): cámbialo en el perfil
y reinicia. Conectividad sigue a cada equipo por su IP: su huella, su puerto y sus pruebas se conservan y su
papel pasa solo al nombre nuevo, sin repetir el alta.

## 33. Rotar claves y tokens

> **Quién puede:** administración del MDR; la clave del conector, un analista desde Conectividad.

| Qué | Cómo |
|---|---|
| **Clave del conector** | Desde Conectividad (sección 25). Ningún equipo se queda sin acceso |
| **Token de un analista** | `sudo mdr analista baja <nombre>` y de nuevo `alta <nombre> --clave-ssh <su-clave.pub>` (sección 9). Para quitarle el acceso, solo `baja` |
| **Clave de la traza** (`TRIAJE_TRAZA_CLAVE`) | **No la cambies** sobre la misma traza: lo ya firmado dejaría de verificar. Si hay que cambiarla, revierte antes las contenciones y empieza una traza nueva con otro `TRIAJE_SALIDA` |

## 34. Desinstalar

> **Quién puede:** administración de sistemas, con el visto bueno del cliente.

### Pasos

1. **Revierte todas las contenciones** desde la consola. Parar el servicio no las quita.
2. Quita el programa:

   ```
   sudo /opt/mdr/deploy/instalar.sh --desinstalar
   ```

   Pide confirmación, para y quita el servicio y el programa, y **conserva** `/etc/mdr` (la
   configuración) y `/var/lib/mdr` (la traza). Con `--desinstalar --purgar` borra también la
   configuración. La traza no se borra nunca: archívala o bórrala según la política de evidencias del
   cliente.
3. **En cada equipo**, quien lo administra quita el acceso del MDR:

   ```
   sudo rm /etc/sudoers.d/mdr-triaje /usr/local/sbin/mdr-accion
   sudo userdel -r triaje
   ```

# Anexos

## Anexo A. El fichero triaje.env

Lo escriben `mdr configurar` y `mdr analista`; no hace falta editarlo. Si se edita a mano: una
variable por línea, los comentarios en su propia línea y el JSON entre comillas simples. La plantilla
es `/opt/mdr/deploy/triaje.env.ejemplo`.

| Variable | Valor |
|---|---|
| `TRIAJE_ALERTS` | Ruta del `alerts.json` del SIEM. Sin uso si se recibe por red |
| `TRIAJE_PERFIL` | `/etc/mdr/perfil.yml` |
| `TRIAJE_POLITICA` | `/etc/mdr/politica.yml`, la política de la empresa (sección 12). Sin ella, las reglas se leen del perfil |
| `TRIAJE_HALLAZGOS` | `/var/lib/mdr/postura.json`. Lo escribe `mdr escanear` (sección 7) |
| `TRIAJE_SALIDA` | Ruta **fija** de la traza, en `/var/lib/mdr` |
| `TRIAJE_WEB_PUERTO` | `8787` |
| `TRIAJE_ESCUCHAR`, `TRIAJE_PERMITIR` | Recibir del SIEM por red, y desde qué IPs |
| `TRIAJE_TLS_CERT`, `TRIAJE_TLS_CLAVE`, `TRIAJE_TLS_CA` | TLS del receptor; con la CA, exige certificado al SIEM |
| `TRIAJE_SSH_MODO` | `directo` |
| `TRIAJE_SSH_PLAZO_CONEXION` | `5`: segundos que espera el SSH a que el equipo acepte la conexión (de 1 a 20). Súbelo si los equipos tardan en aceptar bajo carga, por ejemplo durante una fuerza bruta contra su SSH |
| `TRIAJE_SSH_USUARIO` | `triaje` |
| `TRIAJE_SSH_CLAVE`, `TRIAJE_SSH_KNOWN_HOSTS` | Bajo `/var/lib/mdr/conector/` |
| `TRIAJE_TRAZA_CLAVE` | Firma de la traza. Recomendada: sin ella, el arranque avisa «SIN firma HMAC» |
| `TRIAJE_ANCLA` | `host:puerto` del syslog del SIEM, para anclar la traza |
| `TRIAJE_CONSOLA_OPERADORES` | `'{"token":"nombre", …}'`: un token por analista |
| `TRIAJE_GEOIP` | `/var/lib/mdr/dbip-country-lite.csv.gz`. La base de países (sección 6) |
| `TRIAJE_ASN` | `/var/lib/mdr/dbip-asn-lite.csv.gz`. La base de organizaciones (sección 6) |
| `TRIAJE_CONECTIVIDAD_DESACTIVADA` | `1` apaga la vista Conectividad (sección 25) |
| `TRIAJE_SALUD` | Fichero del monitor de servicios del cliente (sección 29) |
| `TRIAJE_SLA_SEG` | Plazo de respuesta del analista, en segundos (900 por defecto) |
| `TRIAJE_RDNS` | `1` permite el DNS inverso de IPs públicas desde el perfil del atacante |
| Recortes ante fallos | Los cinco de la sección 27 |
| `TRIAJE_CORRELACION_LOGIN` | `0` apaga la correlación «login correcto tras fuerza bruta» (Anexo D). Encendida por defecto |
| `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODELO` | Opcional (`--con-llm`): endpoint compatible OpenAI (servidor local o gateway privado de la empresa, p. ej. Pepo), credencial Bearer y nombre del modelo |
| `LLM_TLS_INSEGURO`, `LLM_TLS_CA`, `LLAMA_ROL`, `LLM_SLOTS` | Opciones TLS para endpoints HTTPS internos, rol del mensaje (`system`/`user`) y concurrencia máxima hacia el LLM |
| `TRIAJE_CORRELACION_CADENA` | `0` apaga la cadena del origen (Anexo D). Encendida por defecto |

> **Nota:** no fijes `TRIAJE_CONSOLA_TOKEN` (un token compartido, sin nombre: nadie firmaría sus
> acciones), `TRIAJE_SSH_MODO=password`, `TRIAJE_CONECTIVIDAD_ABIERTA`,
> `TRIAJE_POLITICA_ABIERTA`, `TRIAJE_ASISTENTE_ABIERTO` ni `TRIAJE_CORS_DEV`. Son modos de prueba que quitan
> protecciones: entrar con contraseña, o cambiar Conectividad y Políticas, o escanear, sin un analista
> identificado.

## Anexo B. La herramienta mdr

`mdr` reúne las tareas de administración (`instalar.sh` la deja en `/usr/bin/mdr`). Se ejecuta con
`sudo`: así lee `/etc/mdr/triaje.env` y usa las mismas rutas y la misma clave de la traza que el
servicio.

| Orden | Qué hace |
|---|---|
| `mdr configurar` | Asistente: perfil, alertas del SIEM y bases de DB-IP; escribe `triaje.env` y arranca. Repetible |
| `mdr estado` | Comprueba la instalación entera y dice qué falta. Sale con error si algo impide trabajar |
| `mdr analista alta <nombre> [--clave-ssh <fichero.pub>]` | Token de la consola y cuenta limitada al túnel |
| `mdr analista baja <nombre>` / `lista` | Retira el acceso / lista quién lo tiene |
| `mdr validar-perfil [perfil.yml]` | Revisa el perfil (por defecto, el de `TRIAJE_PERFIL`). Sale con error si hay avisos |
| `mdr descubrir --gestion IP --rango R… --externo IP --salida F --autorizado` | Escanea la red del cliente con Nmap para el asistente de red (con `sudo`, por el traceroute). `--autorizado` confirma la autorización por escrito del cliente; sin él no escanea |
| `mdr validar-politica [politica.yml]` | Revisa la política contra el perfil (por defecto, la de `TRIAJE_POLITICA`). Sale con error si no es válida |
| `mdr explicar-politica [politica.yml]` | La política vigente contada en frases, con los cambios hechos en la consola |
| `mdr migrar-politica` | Saca del perfil las reglas de la empresa a un `politica.yml` nuevo; no pisa uno que exista |
| `mdr validar-alertas <muestra.json>` | Cuenta qué alertas de una muestra del SIEM sabe tratar el MDR y qué reglas quedan sin cubrir |
| `mdr escanear [--puertos …] [--equipos …]` | Escanea con Nmap los equipos del perfil y escribe la postura. Después, reinicia el servicio |
| `mdr instalar-geoip <fichero.csv.gz>` | Comprueba la base de países descargada y la instala en `TRIAJE_GEOIP`. Después, reinicia el servicio |
| `mdr instalar-asn <fichero.csv.gz>` | Lo mismo con la base de organizaciones (ASN), en `TRIAJE_ASN` |
| `mdr verificar-traza [traza.jsonl]` | Comprueba que la traza no se ha alterado (por defecto, la de `TRIAJE_SALIDA`) |
| `mdr podar-trazas <directorio> --max N` | Dice qué trazas antiguas borraría; con `--aplicar`, las borra. También `--max-dias D` y `--excepto <traza>` |
| `mdr ayuda` | La lista de órdenes |

## Anexo C. Puertos y flujos de red

| Desde | Hacia | Puerto | Para qué |
|---|---|---|---|
| SIEM | Equipo MDR | TCP 6514 (configurable) | Alertas, si se reciben por red |
| Equipo MDR | Gestión de cada equipo | TCP 22 (o el de Conectividad) | Contener, verificar y revertir |
| Equipo MDR | SIEM | El de su syslog | Anclar la traza, si `TRIAJE_ANCLA` está fijada |
| Analistas | Equipo MDR | TCP 22 | El túnel a la consola |
| Equipo MDR, SIEM y equipos | Servidor NTP | UDP 123 | Un reloj común |

La consola (`8787`) **no** se abre en el cortafuegos: solo escucha en `127.0.0.1`.

## Anexo D. Familias de ataque y su respuesta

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

**Cadena del origen.** El MDR recuerda 24 h las fases que ya decidió de cada origen. Si una fuerza bruta
llega después de un reconocimiento del mismo origen, la prioridad sube un nivel; si un acceso consumado
llega después de una fuerza bruta, sube a P4 y la decisión dice «fase avanzada: el atacante ya entró». No
retiene nada: la acción y si espera o no a un analista son las mismas que sin la cadena. No encadena la IP
de gestión, y una fase que el analista reclasificó como falso positivo no cuenta.
`TRIAJE_CORRELACION_CADENA=0` la apaga.

Lo que no encaja en ninguna familia se marca «no soportada» y no se actúa. Si es grave (nivel del SIEM
igual o mayor que `continuidad.revisar_no_soportada_nivel`, 10 en la plantilla), pasa a un analista.

## Anexo E. Por qué falló una contención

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

## Anexo F. Problemas frecuentes en la instalación

| Síntoma | Causa probable y qué hacer |
|---|---|
| Cualquier duda sobre la instalación | `sudo mdr estado`: dice qué falla y qué ejecutar |
| El servicio no arranca: «define TRIAJE_…» | Falta esa variable: `sudo mdr configurar` |
| El conector sigue «sin configurar» | Aún no se generó la clave en Conectividad, o `TRIAJE_SSH_MODO` no es `directo` (`sudo mdr estado` lo dice) |
| No llegan alertas por fichero | `triaje` no puede leer el `alerts.json`; dale lectura (por ejemplo, el grupo del SIEM) |
| No llegan alertas por red | La IP del SIEM no está en `TRIAJE_PERMITIR`, el cortafuegos corta el 6514, o falla el TLS. El registro del servicio dice por qué rechaza |
| Llegan alertas pero no se contiene nada | Sus reglas salen sin cubrir en `mdr validar-alertas`, o el nombre del equipo no coincide con el del perfil |
| Se abrió la automatización, pero todo sigue esperando a un analista | Falta la postura: ejecuta `mdr escanear` y reinicia (sección 7) |
| La consola se ve pero no deja aprobar | El túnel no usa el mismo puerto a los dos lados (sección 9) |
| «El daemon no reconoce ese token» | Mira `sudo mdr analista lista`; si no está, `mdr analista alta` |
| No se puede generar la clave del conector | `/var/lib/mdr` no es de `triaje`, o falta `ssh-keygen` |
| Un equipo queda «bloqueada» | Su clave del host cambió. Compruébalo con su administrador antes de aceptarla |
| Aviso «geolocalización: no se pudo cargar la base» (o «ASN: …») | Falta el fichero de `TRIAJE_GEOIP` (o de `TRIAJE_ASN`) o no es válido. Instálalo con `mdr instalar-geoip` (o `mdr instalar-asn`), sección 6 |
| «Sin datos del monitor de servicios» | Falta `TRIAJE_SALUD`, o `triaje` no puede leer ese fichero (sección 29) |

## Anexo G. Preguntas frecuentes

### Operar

**¿Por qué una contención no se ejecutó sola?** Porque el perfil del cliente la retiene: toca un
servicio, un equipo crítico, un equipo interno, o es de las acciones que nunca se automatizan. O
porque la automatización está en pausa. La decisión espera en Aprobaciones y su detalle dice por qué
necesita a un humano.

**¿Por qué no se automatiza nada si el perfil lo permite?** Lo más probable es que falte la postura:
sin saber qué puertos tiene abiertos el equipo, el MDR no alcanza la confianza necesaria. Pide a la
administración que ejecute `mdr escanear`.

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

**¿Se pierde algo al reiniciar el MDR?** El estado operativo de Conectividad y la memoria de fallos. La
traza, las políticas, el inventario, la pausa, las contenciones activas y las aprobaciones pendientes se
conservan.

### El sistema

**¿Encuentra vulnerabilidades en los servicios (versiones de Apache, SSH…)?** No: no es un escáner de
vulnerabilidades ni parchea; para eso, el escáner del cliente. Contiene el **ataque** cuando el SIEM lo ve:
el escaneo previo, la fuerza bruta y, sobre todo, lo que el atacante hace después de entrar (cuenta nueva,
ficheros, malware, salida a un destino malicioso). Un intento de explotación detectado
(`explotacion_conocida`) se **enruta** a AppSec, porque el arreglo es parchear. Para que el SIEM vea el
tráfico del exploit hace falta un IDS que le envíe sus alertas.

**¿Quién decide la acción?** Una política determinista, a partir de la familia del ataque, y la
filtra el perfil del cliente. La justificación que acompaña a cada decisión se apoya en los mismos
datos.

**¿Qué significa «no soportada»?** Que la alerta cae fuera de las diez familias que el MDR trata. El
sistema prefiere decirlo a inventar una respuesta. Si es grave y el perfil lo activa
(`revisar_no_soportada_nivel`, como hace la plantilla), pasa a un analista.

**¿El MDR sustituye al SIEM o a un antivirus?** No. Refina lo que el SIEM ya detecta; lo que el SIEM
no ve, el MDR tampoco.

## Anexo H. Glosario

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
| Equipo MDR | El equipo de la red del cliente donde corre el MDR |
| Escalada | Contener en el cortafuegos cuando no se puede en el equipo atacado |
| Familia | El tipo de ataque: fuerza bruta, reconocimiento, malware… Hay diez |
| Huella | La identidad de la clave del host de un equipo, que se fija una vez |
| Incidente | Un ataque concreto, con sus alertas agrupadas |
| Pausa de la automatización | El interruptor que hace que todo pase a esperar a un analista |
| Papel | Servidor, cortafuegos o puesto: decide qué acciones se pueden ejecutar en un equipo |
| Perfil | Todo lo que el MDR sabe del cliente: equipos, red, dependencias y política |
| Posible ataque | Fallo que no puede tratarse como configuración: clave cambiada, contención deshecha o regresión |
| Regresión | Un equipo que estaba verificado y dejó de funcionar |
| Reversión | Quitar una contención y devolver el equipo a como estaba |
| SIEM | El sistema de detección del cliente (Wazuh) |
| SLA | Plazo para que un analista resuelva una aprobación: 15 minutos por defecto |
| Supresión | Repeticiones de algo ya decidido que no se vuelven a procesar |
| Traza | El registro de todo lo que decide el MDR, encadenado por hash |
| Watchlist | Lista de IPs o bloques que el analista marca como sospechosos. No cambia decisiones |
| Zona | Grupo de equipos de la red del cliente, colgado de un cortafuegos |

## Anexo I. Límites conocidos

| Límite | Consecuencia |
|---|---|
| Solo entiende alertas de Wazuh, una por línea | Otro SIEM necesita un adaptador; syslog y CEF no se reciben todavía |
| Solo contiene por SSH en equipos Linux | Los equipos sin SSH quedan en manos humanas o se contienen en el equipo Linux de paso |
| La traza es un único fichero que crece | Hay que vigilar su tamaño; la retención no la recorta |
| La postura se lee al arrancar | Tras cada `mdr escanear` hay que reiniciar el servicio |
| La geolocalización es por país, no por ciudad | Las bases se actualizan cada mes; una IP reasignada puede salir con el país u organización anteriores hasta la siguiente |
| Sin inicio de sesión corporativo (SSO) | El acceso es por túnel SSH y token por analista |
| Un perfil por instalación | Varios clientes, varias instalaciones |
| Cambiar el perfil exige reiniciar | Lo que vive en memoria (avisos de Conectividad, memoria de fallos) se pierde al reiniciar |
| La memoria de fallos vive en el proceso | Tras reiniciar, vuelve a necesitar tres fallos seguidos de un equipo para abrirse (sección 27) |
| Conectividad: límites aceptados | El bloqueo frente a ediciones simultáneas es solo dentro del proceso; la rotación escribe en el `authorized_keys` del usuario `triaje` de cada equipo; un papel con «cualquier cuenta» deja en el motor la decisión de qué cuenta bloquear; una regla «que falta» no distingue un comando no instalado de una regla quitada |
