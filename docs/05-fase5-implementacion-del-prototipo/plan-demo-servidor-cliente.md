# Demo con el MDR instalado en un «servidor del cliente»: plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Que el banco ataque a un MDR instalado con el instalador de producción en un contenedor
Ubuntu 24.04 con systemd (`srv-mdr`), y que el usuario entre a su consola por túnel SSH.

**Architecture:** `lab/demo-servidor/` guarda la imagen y tres órdenes (`levantar.sh`, `estado.sh` y
`bajar.sh`). `levantar.sh` crea el servidor en la red `clab`, lo enruta a las redes 10.x a través de
`mdr-siem`, instala el paquete de `deploy/empaquetar.sh`, lo configura con `mdr configurar` y `mdr analista`,
da de alta la clave del conector en los equipos y arranca el reenvío de alertas desde Wazuh. `estado.sh`
hace de prueba: cada comprobación falla con un mensaje claro hasta que su paso existe.

**Tech Stack:** POSIX sh, Docker, Ubuntu 24.04 + systemd, el paquete del MDR (Python 3, PyYAML).

**Spec:** [diseno-demo-servidor-cliente.md](diseno-demo-servidor-cliente.md)

## Global Constraints

- Nada del laboratorio dentro de `srv-mdr`: ni `lab/`, ni `prototipo`, ni `/var/run/docker.sock`.
  Solo el paquete, `/etc/mdr`, `/var/lib/mdr` y las dependencias que pide `instalar.sh`.
- El producto no se cambia. Si aparece un fallo real, se para, se avisa y se arregla aparte con su
  prueba en rojo primero.
- Paquete con `sh deploy/empaquetar.sh` sin versión (sale la de `git describe`); no se publica ni se
  etiqueta.
- La consola en `127.0.0.1:8787` del servidor; se entra solo por `ssh -L 8787:127.0.0.1:8787`.
- Las alertas por TCP al puerto `6514`, con `TRIAJE_PERMITIR` igual a la IP de Wazuh y nada más.
- Lo generado (clave del analista, token, paquete copiado) va a `run/demo-servidor/` (git lo ignora).
- `levantar.sh` es idempotente: repetirlo no rompe nada y rehace lo que falte (p. ej., tras
  `banco.sh down/up`).
- Antes de levantar se para el daemon del laboratorio (ocupa el 8787 del portátil). Solo se paran
  procesos que haya lanzado esta sesión, por su id.
- El guion se actualiza en `/home/pc/pasantias/presentacion-pasantia/guion-presentacion.md`, nunca en el
  repositorio.

## Review Focus

1. **El banco se recreó** (`down/up`): `mdr-siem` cambia y el servidor pierde la ruta y las claves de
   host. `levantar.sh` repetido tiene que dejarlo todo en verde (prueba en la tarea 6).
2. **Wazuh se reinicia o el reenvío se corta:** las alertas dejan de llegar sin aviso. `estado.sh` tiene
   que decir «el reenvío de alertas no está en marcha» (tarea 4).
3. **El túnel apunta a un puerto ocupado** (el daemon del laboratorio sigue en el 8787): el navegador
   enseñaría la consola equivocada. `levantar.sh` avisa si el 8787 del portátil está ocupado (tarea 5).
4. **El token se pierde:** no se puede entrar a la consola. `estado.sh` dice dónde está el token y cómo
   dar uno nuevo (tarea 3).
5. **Contención sin alcance:** si un equipo no acepta la clave del conector, D1 escala en vez de
   contener. `estado.sh` prueba un comando del catálogo en fw-edge y en core-db (tarea 3).

---

### Task 1: Prueba de alcance (spike, sin commit)

Decide cómo llega `srv-mdr` a las redes 10.x. Lo que se aprenda pasa a la tarea 2.

**Files:** ninguno del repositorio (pruebas en el scratchpad).

- [ ] **Step 1:** con el banco levantado, crea un contenedor de prueba `ubuntu:24.04` en la red `clab`
  con IP `172.20.20.50`, ruta `10.0.0.0/8` y `198.51.100.0/24` vía la IP de mdr-siem en `clab` (la reparte Docker: se lee con `docker inspect`; en el ensayo era 172.20.20.10 y luego 172.20.20.12).
- [ ] **Step 2:** en `clab-banco-mdr-siem`: `sysctl -w net.ipv4.ip_forward=1` y, si hace falta, NAT
  (`iptables -t nat -A POSTROUTING -s 172.20.20.50 -o eth1 -j MASQUERADE`; si falta `iptables`,
  `apk add iptables`).
- [ ] **Step 3:** desde el contenedor de prueba: `ssh-keyscan -T 5 10.10.0.10 10.50.0.10 10.0.0.1 10.0.0.254`.
  Expected: una línea de clave por IP. Prueba primero sin NAT; si no responde, con NAT.
- [ ] **Step 4:** anota en el ledger qué combinación funcionó (`Ruling: alcance por <ruta|ruta+NAT>`) y
  borra el contenedor de prueba.

Si nada funciona: para y avisa. El respaldo del diseño (ataques contra el daemon de siempre) sigue en pie.

### Task 2: El servidor (imagen, contenedor y red)

**Files:**
- Create: `lab/demo-servidor/Dockerfile`
- Create: `lab/demo-servidor/levantar.sh`
- Create: `lab/demo-servidor/estado.sh`
- Create: `lab/demo-servidor/bajar.sh`

**Interfaces:**
- Produces: contenedor `srv-mdr` (hostname `srv-mdr`, IP `172.20.20.50`, red `clab`, privilegiado,
  systemd PID 1); `estado.sh` termina con 0 y una línea `ok …` por comprobación, o con 1 y `FALLO …`.
  Variables comunes al principio de cada script: `SRV=srv-mdr`, `IP_SRV=172.20.20.50`,
  `RUN=$RAIZ/run/demo-servidor`, `WAZUH=clab-red-cliente-wazuh`, `GESTION=clab-banco-mdr-siem`.

- [ ] **Step 1: Escribe `estado.sh` con estas comprobaciones** (y nada más por ahora): `srv-mdr` en
  marcha; `systemctl is-system-running` dentro devuelve `running` o `degraded`; `ssh-keyscan` desde
  `srv-mdr` a `10.10.0.10` y `10.0.0.254` responde.
- [ ] **Step 2:** `sh lab/demo-servidor/estado.sh`. Expected: `FALLO srv-mdr no está en marcha`, salida 1.
- [ ] **Step 3: Escribe el `Dockerfile`:** `FROM ubuntu:24.04`; instala `systemd systemd-sysv
  openssh-server openssh-client python3 python3-yaml curl nmap iproute2 tree sudo`; habilita `ssh`;
  `CMD ["/sbin/init"]`. Sin nada del MDR: lo instala `instalar.sh`.
- [ ] **Step 4: Escribe `levantar.sh`, primera parte:** construye la imagen `demo-srv-mdr` si cambió el
  Dockerfile; crea o reutiliza `srv-mdr` (`--privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw
  --network clab --ip 172.20.20.50 --hostname srv-mdr`); espera a systemd; aplica en el servidor la ruta
  de la tarea 1 y, en `mdr-siem`, el reenvío y NAT de la tarea 1 (idempotente: comprueba antes de
  añadir). `bajar.sh` borra `srv-mdr` y quita la regla NAT de `mdr-siem`; no toca el banco.
- [ ] **Step 5:** `sh lab/demo-servidor/levantar.sh && sh lab/demo-servidor/estado.sh`. Expected: tres
  `ok`, salida 0.
- [ ] **Step 6: Commit**

```bash
git add lab/demo-servidor/
git commit -m "feat(demo): servidor del cliente (Ubuntu 24.04 + systemd) en la red del laboratorio"
```

### Task 3: Instalar y configurar como en producción

**Files:**
- Modify: `lab/demo-servidor/levantar.sh`
- Modify: `lab/demo-servidor/estado.sh`

**Interfaces:**
- Consumes: `srv-mdr` de la tarea 2.
- Produces: en el servidor, `/opt/mdr`, `/etc/mdr/{triaje.env,perfil.yml,postura.json}`, `/var/lib/mdr`,
  `mdr-triaje` activo, `/usr/bin/mdr`; en el portátil, `run/demo-servidor/analista` (+ `.pub`) y
  `run/demo-servidor/token` (0600). Analista: `blanyer`.

- [ ] **Step 1: Añade a `estado.sh`:** `/opt/mdr/VERSION` existe; `systemctl is-active mdr-triaje` es
  `active`; `mdr estado` termina con 0; `run/demo-servidor/token` existe (si no: «sin token: sudo mdr
  analista baja blanyer && sh lab/demo-servidor/levantar.sh»); con la clave del conector, desde el
  servidor, `sudo /usr/local/sbin/mdr-accion` está permitido en `10.0.0.254` (fw-edge) y en `10.50.0.10`
  (core-db), con la misma orden de comprobación que usa `lab/scripts/aprovisionar-minimo-privilegio.sh`.
- [ ] **Step 2:** `sh lab/demo-servidor/estado.sh`. Expected: `FALLO /opt/mdr no está instalado`.
- [ ] **Step 3: Añade a `levantar.sh`:**
  1. `sh deploy/empaquetar.sh` (si el paquete de `git describe` no está ya en `dist/`), `docker cp` al
     servidor, `tar -xzf` en `/root` y `./instalar.sh` (solo si `/opt/mdr/VERSION` no coincide).
  2. Perfil y postura del cliente: `backend/mdr/perfiles/bancario.yml` → `/etc/mdr/perfil.yml`, y
     `lab/campañas/2026-09-22-banco-hallazgos/hallazgos.json` → `/etc/mdr/postura.json`.
  3. `mdr configurar` con las respuestas por la entrada estándar (ver las preguntas en
     `backend/mdr/herramientas/configurar.py`): perfil `/etc/mdr/perfil.yml`, alertas por la red,
     puerto `6514`, permitida solo la IP de Wazuh (de `docker inspect`), sin TLS, sin bases de DB-IP.
     Comprueba que `triaje.env` queda con `TRIAJE_SSH_MODO=directo`, `TRIAJE_HALLAZGOS=/etc/mdr/postura.json`
     y las rutas del conector bajo `/var/lib/mdr/conector/`; lo que `configurar` no pregunte se escribe
     con el mismo formato que `backend/mdr/herramientas/entorno.py` (una variable por línea, sin
     comentarios al final).
  4. Conector: `TRIAJE_NODO_GESTION=srv-mdr TRIAJE_SSH_CLAVE=/var/lib/mdr/conector/id_rsa
     TRIAJE_SSH_KNOWN_HOSTS=/var/lib/mdr/conector/known_hosts sh lab/banco/banco.sh aprovisionar`, y
     después `chown -R triaje:triaje /var/lib/mdr/conector`. Si `banco.sh aprovisionar` fija
     `TRIAJE_NODO_GESTION`, llama directamente a `lab/scripts/aprovisionar-minimo-privilegio.sh` con
     la misma lista de nodos.
  5. Analista: genera `run/demo-servidor/analista` (ed25519) si no existe; `mdr analista alta blanyer
     --clave-ssh <pub>` solo si no tiene token; guarda el token que imprime en `run/demo-servidor/token`.
  6. `systemctl restart mdr-triaje`.
- [ ] **Step 4:** `sh lab/demo-servidor/levantar.sh && sh lab/demo-servidor/estado.sh`. Expected: todo
  `ok`. Y `docker exec srv-mdr sh -c 'ls / /opt/mdr; ls -la /var/run/docker.sock'` no muestra nada del
  laboratorio y el socket no existe.
- [ ] **Step 5: Commit** (`feat(demo): instalar y configurar el MDR con las herramientas de producción`).

### Task 4: Alertas desde Wazuh por la red

**Files:**
- Create: `lab/demo-servidor/reenviar-alertas.sh` (se copia y se ejecuta dentro del contenedor de Wazuh)
- Modify: `lab/demo-servidor/levantar.sh`, `lab/demo-servidor/estado.sh`

**Interfaces:**
- Produces: un proceso en Wazuh que sigue `/var/ossec/logs/alerts/alerts.json` (`tail -n0 -F`) y manda
  cada línea a `172.20.20.50:6514`, y se reconecta si el MDR se reinicia. Lleva la marca
  `reenviar-alertas` en su línea de órdenes para encontrarlo y pararlo.

- [ ] **Step 1: Añade a `estado.sh`:** el proceso `reenviar-alertas` existe en Wazuh (si no: «el reenvío
  de alertas no está en marcha: sh lab/demo-servidor/levantar.sh»).
- [ ] **Step 2:** `estado.sh`. Expected: ese `FALLO`.
- [ ] **Step 3:** escribe `reenviar-alertas.sh` (bash y `/dev/tcp`, o `python3`: el contenedor no tiene
  `nc`); `levantar.sh` lo copia y lo lanza con `docker exec -d` si no está; `bajar.sh` lo para.
- [ ] **Step 4:** `levantar.sh`, luego `sh lab/banco/banco.sh comprobar-alertas`; en el servidor, la
  traza de `/var/lib/mdr` recibe una alerta nueva (el MDR la trata como actividad legítima del auditor).
  Expected: `estado.sh` todo `ok` y una línea nueva en la traza.
- [ ] **Step 5: Commit** (`feat(demo): Wazuh envía las alertas al servidor por la red`).

### Task 5: Túnel, consola y los tres ataques de punta a punta

**Files:**
- Create: `lab/demo-servidor/README.md` (qué es, las tres órdenes, el túnel y el respaldo)
- Modify: `lab/demo-servidor/levantar.sh` (aviso de puerto y resumen final)

- [ ] **Step 1:** `levantar.sh` avisa y para si el 8787 del portátil está ocupado por otro proceso, y
  termina imprimiendo: el túnel `ssh -i run/demo-servidor/analista -N -L 8787:127.0.0.1:8787
  blanyer@172.20.20.50`, la URL `http://127.0.0.1:8787` y dónde está el token.
- [ ] **Step 2:** abre el túnel; con `curl -H "Authorization: Bearer $(cat run/demo-servidor/token)"`:
  `/api/sesion` responde 200 y, sin token, 401.
- [ ] **Step 3:** lanza D1 (`lab.banco.demo.lanzar` del caso `D1` de `lab.banco.casos.CASOS`) y espera.
  Expected: `/api/contenciones` muestra el bloqueo, verificado.
- [ ] **Step 4:** lanza K1. Expected: tarjeta en `/api/pendientes` con la cascada; apruébala con
  `/api/aprobar`; queda contenida y verificada.
- [ ] **Step 5:** FIM en middleware (`ataque_integridad_fichero('middleware')`). Expected: middleware en
  `posiblemente_comprometido` en `/api/compromisos`, y la tarjeta con «valorar AISLAR_NODO».
- [ ] **Step 6:** en la consola, por el navegador de Windows, el mismo recorrido del guion: Panel,
  Contenciones, Aprobaciones, Red, Trazas → «Verificar ahora» íntegra con el nombre `blanyer`.
- [ ] **Step 7:** limpieza: cierra los compromisos de prueba (falso positivo), revierte las contenciones
  desde la consola, `sh lab/banco/banco.sh restaurar` → TODOS OK.
- [ ] **Step 8: Commit** (`docs(demo): README del servidor del cliente`).

### Task 6: Repetible tras recrear el banco

- [ ] **Step 1:** `sh lab/banco/banco.sh down && sh lab/banco/banco.sh up && sh lab/banco/banco.sh test`.
- [ ] **Step 2:** `sh lab/demo-servidor/estado.sh`. Expected: `FALLO` en la ruta o en el reenvío (no en
  la instalación).
- [ ] **Step 3:** `sh lab/demo-servidor/levantar.sh && sh lab/demo-servidor/estado.sh`. Expected: todo
  `ok`, sin reinstalar el paquete (la versión no cambió) y sin token nuevo.
- [ ] **Step 4:** si hizo falta tocar algo, commit (`fix(demo): …`).

### Task 7: Guion y memoria (fuera del repositorio)

- [ ] **Step 1:** en `guion-presentacion.md`, sustituye «Preparación de la demo» por: `banco.sh up` si
  hace falta → `banco.sh test` → `lab/demo-servidor/levantar.sh` → `estado.sh` → abrir el túnel → entrar
  con el token. Corrige las rutas viejas (`prototipo.servicio.stream`).
- [ ] **Step 2:** en el bloque 13, añade la apertura en el servidor (30 s: `tree -L 1 /opt/mdr /etc/mdr
  /var/lib/mdr`, `systemctl status mdr-triaje`, `mdr estado`) y el ataque FIM con su frase («el MDR
  recuerda que middleware está comprometido y lo dice en cada decisión que lo toca»). El respaldo: si
  `estado.sh` falla el día, `lab/banco/reiniciar.sh` y los mismos ataques; plan C, geo-demo.
- [ ] **Step 3:** actualiza la memoria del proyecto (un fichero nuevo sobre la demo del servidor y su
  línea en `MEMORY.md`).
