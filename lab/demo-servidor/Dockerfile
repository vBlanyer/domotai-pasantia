# El «servidor del cliente» de la demo: Ubuntu Server 24.04 con systemd como PID 1 y lo que un servidor
# trae o se instala antes del MDR (las dependencias que pide instalar.sh, SSH y utilidades). Nada del MDR:
# lo instala el paquete con su instalar.sh, como en un cliente.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends systemd systemd-sysv openssh-server openssh-client \
      python3 python3-yaml curl nmap iproute2 tree sudo less ca-certificates tzdata \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && systemctl enable ssh \
 && rm -f /etc/ssh/ssh_host_*
# Las claves de host del SSH se generan al arrancar (cada servidor, las suyas).
RUN printf '[Unit]\nDescription=Claves de host del SSH\nBefore=ssh.service\nConditionPathExists=!/etc/ssh/ssh_host_ed25519_key\n[Service]\nType=oneshot\nExecStart=/usr/bin/ssh-keygen -A\n[Install]\nWantedBy=multi-user.target\n' \
      > /etc/systemd/system/claves-ssh.service && systemctl enable claves-ssh
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
