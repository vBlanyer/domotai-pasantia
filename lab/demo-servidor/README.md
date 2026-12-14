# Demo: el MDR instalado en un servidor del cliente

Un contenedor Ubuntu 24.04 con systemd (`srv-mdr`, 172.20.20.50) hace de servidor del cliente
dentro de la red del laboratorio del banco. El MDR se instala en él **como en producción**: con el
paquete de `deploy/empaquetar.sh`, `instalar.sh`, `mdr configurar` y `mdr analista alta`. El
servidor no tiene `lab/` ni acceso a Docker. Los ataques los recibe ese servidor: Wazuh le reenvía
las alertas por la red y él contiene en los equipos del banco por SSH.

```
/opt/mdr        el programa (VERSION, backend, frontend)
/etc/mdr        perfil.yml y triaje.env (lo que deja mdr configurar)
/var/lib/mdr    traza, compromisos, conector (clave + known_hosts), postura, bases geo
mdr-triaje.service · /usr/bin/mdr · consola solo en 127.0.0.1:8787
```

## Tres órdenes

Con el banco levantado (`sh lab/banco/banco.sh up` y `test`):

```sh
sh lab/demo-servidor/levantar.sh   # crea el servidor, instala, configura y engancha Wazuh (idempotente)
sh lab/demo-servidor/estado.sh     # una línea ok/FALLO por comprobación; sale con 0 si todo está bien
sh lab/demo-servidor/bajar.sh      # borra el servidor y el reenvío; no toca el banco
```

`levantar.sh` se puede repetir: solo reinstala si cambió el producto (`backend/mdr`, `bin`, `deploy`,
`frontend`), solo recrea el servidor si cambió su `Dockerfile`, y rehace lo que se pierde al recrear
el banco (ruta, NAT en mdr-siem, aprovisionamiento SSH, reenvío desde Wazuh).

## El modelo de lenguaje: Pepo, local o ninguno

Por defecto el MDR va sin modelo (determinista, como en producción). `modelo.sh` lo cambia como lo haría
el administrador: escribe las variables `LLM_*` en `/etc/mdr/triaje.env` y reinicia `mdr-triaje`. La
decisión es la misma con o sin modelo; el modelo redacta la justificación (con el RAG) y habilita el
Asistente IA de la consola.

```sh
sh lab/demo-servidor/modelo.sh pepo      # gateway Pepo (credenciales de .env.pepo; necesita la VPN)
sh lab/demo-servidor/modelo.sh local     # llama-server 1B en el portátil (sin GPU: ~1,5 min por alerta)
sh lab/demo-servidor/modelo.sh ninguno   # vuelta al determinista
sh lab/demo-servidor/modelo.sh           # cuál está puesto y si responde
```

Los dos modos con modelo arrancan en el portátil el embedder del RAG (bge-m3) escuchando en el puente de
Docker (172.20.20.1), y el local también el generador. Con Pepo, el servidor llega al gateway por una ruta
propia a través del portátil (su IP cae en 10.0.0.0/8, que va al banco). En la traza, la justificación
queda firmada como `llm-7e:soresu-llm` o `llm-7e:llama-3.2-1b-q4.gguf`; con plantilla, `plantilla-0`.
Si el servidor se recrea, hay que volver a elegir el modelo.

## La consola: túnel SSH del analista

`levantar.sh` imprime el comando al terminar. Es este:

```sh
ssh -i run/demo-servidor/analista -o UserKnownHostsFile=run/demo-servidor/known_hosts \
    -o StrictHostKeyChecking=accept-new -N -L 8787:127.0.0.1:8787 blanyer@172.20.20.50
```

Después abre http://127.0.0.1:8787 y entra con el token de `run/demo-servidor/token`. La cuenta
`blanyer` solo sirve para el túnel: no tiene shell.

Si el 8787 ya está ocupado (por ejemplo, por el daemon del laboratorio), `levantar.sh` avisa: hay que
pararlo antes de abrir el túnel.

## Ver el servidor por dentro

```sh
docker exec -it srv-mdr bash
tree -L 1 /opt/mdr /etc/mdr /var/lib/mdr
systemctl status mdr-triaje
mdr estado
```

## Respaldo

Si algo falla en directo, la demo de siempre sigue disponible: `bajar.sh`, luego `sh lab/banco/reiniciar.sh` para
el daemon del laboratorio en el portátil, y la consola en http://127.0.0.1:8787 como hasta ahora.

## Limpieza tras un ensayo

Desde la consola: cierra los equipos marcados con «Registrar remediación → falso positivo», resuelve
o rechaza las tarjetas pendientes y usa «Revertir todas» en Contenciones. Después ejecuta
`sh lab/banco/banco.sh restaurar`, que debe acabar en `TODOS OK`.
