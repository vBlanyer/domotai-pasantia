# Diseño: demo con el MDR instalado en un «servidor del cliente»

Aprobado por el usuario el 14/12/2026, para la demo del 15/12.

## Para qué

En la demo, el MDR tiene que verse como un **producto instalado en el servidor de un cliente**, no como
un proyecto de laboratorio (`python3 -m …` desde el repositorio). El banco hace de red del cliente; el
servidor recibe sus alertas y contiene en sus equipos.

- **Objetivos:** la demo es rápida (unos 6 minutos) y se parece lo más posible a un despliegue real.
- **Fuera de alcance:** AWS y la nube, publicar una versión, cambiar el producto (salvo que aparezca un
  fallo real) e instalar en vivo durante la presentación.
- **Lo que haría fracasar la demo aunque funcione:** que en el servidor se vea algo del laboratorio
  (`lab/`, `prototipo`, el socket de Docker montado), o que se necesiten pasos a mano el día de la demo
  que no estén en el guion.

## Enfoques considerados

1. **Contenedor con systemd que hace de servidor del cliente, instalado con el instalador de
   producción** (elegido): es lo más parecido a un despliegue real y se prepara de antemano.
2. Instalar en una carpeta del portátil (`MDR_INSTALAR_RAIZ`): el riesgo es bajo, pero sin systemd y
   con rutas prefijadas parece menos un servidor.
3. Reutilizar el simulacro completo del laboratorio de AWS: monta otro banco dentro (unos 25 minutos de
   arranque y 2,5 GB) y no tiene que ver con lo que se quiere enseñar. Descartado.

Respaldo, que el usuario pidió aparte: si el servidor falla, los mismos ataques contra el daemon de
siempre (`lab/banco/reiniciar.sh`); plan C, `lab/geo_demo/geo-demo.sh`.

## Diseño

- **Servidor:** contenedor `srv-mdr` con Ubuntu Server 24.04 y systemd como PID 1, con nombre de equipo
  propio, en la red de gestión del laboratorio (`clab`, 172.20.20.0/24), junto a Wazuh. Lleva su propio
  `sshd`.
- **Instalación como en el manual de producción:** un paquete generado con `deploy/empaquetar.sh` desde
  `main` (versión de `git describe`, sin publicar), descomprimido y con `sudo ./instalar.sh`. Quedan
  `/opt/mdr`, `/etc/mdr`, `/var/lib/mdr`, `mdr-triaje.service` y `/usr/bin/mdr`.
- **Configuración con las herramientas del producto:** el perfil del cliente es el del banco
  (`backend/mdr/perfiles/bancario.yml`), la postura son los hallazgos del banco, y el resto se configura
  con `mdr configurar` (alertas por la red, permitidas solo desde la IP de Wazuh) y `mdr analista alta`
  con la clave SSH del usuario, que da el token de la consola.
- **Alertas:** Wazuh las envía por TCP al receptor del MDR (`TRIAJE_ESCUCHAR`, `TRIAJE_PERMITIR`).
- **Contención:** SSH directo (`TRIAJE_SSH_MODO=directo`) con la clave del conector en
  `/var/lib/mdr/conector/`, dada de alta en los equipos del banco con el aprovisionamiento del
  laboratorio (el equivalente automatizado del paquete de alta de Conectividad). El servidor llega a las
  redes 10.x del banco a través del nodo de gestión del banco (`mdr-siem`).
- **Consola:** en `127.0.0.1:8787` del servidor; se entra por el túnel SSH del manual
  (`ssh -L 8787:127.0.0.1:8787 <analista>@srv-mdr`) y con el token.
- **Órdenes de preparación** en `lab/demo-servidor/`: `levantar.sh` (idempotente; se repite si el banco
  se recreó), `estado.sh` y `bajar.sh`. Lo que generan (token, clave del analista) va a
  `run/demo-servidor/`, que git ignora.
- **Guion:** se pone al día en la carpeta de la presentación, nunca en el repositorio.

## Lo que queda a quien lo construye

- Cómo llegan las redes 10.x del banco al servidor (ruta a través de `mdr-siem`, con o sin NAT): se
  decide con la prueba de alcance de la tarea 1.
- Cómo se reenvían las alertas desde el contenedor de Wazuh (tiene `bash` y `python3`, no `nc`).
- La vista Salud puede quedar sin datos: el monitor del banco escribe en `mdr-siem`, no en el servidor.
