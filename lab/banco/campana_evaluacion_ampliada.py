"""Campaña ampliada de evaluación en el laboratorio del banco (las 10 familias + negativos reales).

    python3 -m lab.banco.campana_evaluacion_ampliada <id-campaña>

A diferencia de `campana_evaluacion.py` (4 familias, 45 alertas, solo 5 negativos), esta campaña:
  1. Cubre LAS 10 FAMILIAS registradas en `backend/mdr/familias.yml` sobre múltiples activos del banco.
  2. Incluye tráfico benigno realista en volumen suficiente (actividad administrativa declarada desde
     mdr-siem, sondeos del auditor, sesiones SSH normales y usuarios/técnicos legítimos no declarados)
     para calcular tasa de FP, precisión, recall, F1, escalado y contenciones indebidas con peso real.
  3. Se guarda en `lab/campañas-banco/<id>/` y se evalúa aparte en `evaluacion/resultados/banco-ampliada/`
     sin tocar el dataset canónico (`lab/dataset/etiquetado.jsonl`) ni la corrida histórica `2026-11-11`.

Requiere el banco levantado (`sh lab/banco/banco.sh up`) y SIN el daemon del MDR en marcha.
"""
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone

import yaml

from lab.banco import casos, demo

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WZ = "clab-red-cliente-wazuh"
P = "clab-banco"
SSH = ("-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 "
       "-o PubkeyAuthentication=no -o PreferredAuthentications=password")
CASO = {c["id"]: c for c in casos.CASOS}

# Ataques de red (familias: acceso_credenciales, reconocimiento, servicio_expuesto, explotacion_conocida)
ATAQUES_RED = [
    ("BD1", "D1", "198.51.100.60", "VP", "acceso_credenciales", "fuerza bruta externa contra web-banking"),
    ("BD2", "D1", "198.51.100.64", "VP", "acceso_credenciales", "segunda fuerza bruta externa contra web-banking"),
    ("BA1", "A1", None, "VP", "acceso_credenciales", "fuerza bruta interna desde taquilla (10.200.0.10)"),
    ("BK1", "K1", None, "VP", "acceso_credenciales", "fuerza bruta crítica desde middleware comprometido (10.40.0.10)"),
    ("BRC1", "RECON", "198.51.100.61", "VP", "reconocimiento", "reconocimiento SSH externo contra web-banking"),
    ("BRC2", "RECON", "198.51.100.65", "VP", "reconocimiento", "segundo reconocimiento SSH externo contra web-banking"),
    ("BTN", "TELNET", "198.51.100.62", "VP", "servicio_expuesto", "conexiones al telnet expuesto en atm"),
    ("BEX1", "EXPLOIT", "198.51.100.63", "VP", "explotacion_conocida", "inyección SQL externa contra web-banking"),
    ("BEX2", "EXPLOIT", "198.51.100.67", "VP", "explotacion_conocida", "segunda inyección SQL externa contra web-banking"),
]

# Ataques de host (las otras 6 familias de familias.yml)
ATAQUES_HOST_PLAN = [
    ("BCTA1", "abuso_de_cuenta", "web-banking", lambda: demo.ataque_abuso_cuenta("web-banking", "backdoor1")),
    ("BCTA2", "abuso_de_cuenta", "middleware", lambda: demo.ataque_abuso_cuenta("middleware", "backdoor2")),
    ("BFIM1", "integridad_fichero", "web-banking", lambda: demo.ataque_integridad_fichero("web-banking")),
    ("BFIM2", "integridad_fichero", "core-db", lambda: demo.ataque_integridad_fichero("core-db")),
    ("BDOS1", "denegacion_servicio", "web-banking", lambda: demo.ataque_denegacion_servicio("web-banking", "10.10.0.10")),
    ("BDOS2", "denegacion_servicio", "api-movil", lambda: demo.ataque_denegacion_servicio("api-movil", "10.20.0.10")),
    ("BINT1", "acceso_consumado", "web-banking", lambda: demo.ataque_acceso_consumado("web-banking", "198.51.100.66")),
    ("BEXF1", "exfiltracion", "web-banking", lambda: demo.ataque_exfiltracion("web-banking")),
    ("BEXF2", "exfiltracion", "core-db", lambda: demo.ataque_exfiltracion("core-db")),
    ("BMAL1", "malware", "web-banking", lambda: demo.ataque_malware("web-banking")),
    ("BMAL2", "malware", "middleware", lambda: demo.ataque_malware("middleware")),
]

# Negativos 1: actividad administrativa legítima declarada (mdr-siem 10.100.0.10, en 2 tandas < umbral ráfaga 9)
ADMIN_TANDA_1 = [
    ("web-banking", "10.10.0.10"),
    ("api-movil", "10.20.0.10"),
    ("swift-alliance", "10.30.0.10"),
    ("middleware", "10.40.0.10"),
]
ADMIN_TANDA_2 = [
    ("core-db", "10.50.0.10"),
    ("atm", "10.210.0.10"),
    ("web-banking", "10.10.0.10"),
    ("api-movil", "10.20.0.10"),
]

# Negativos 2: actividad propia del auditor (10.100.0.20 — sondeo real de puertos/banners, en 2 tandas)
AUDITOR_TANDA_1 = [
    ("web-banking", "10.10.0.10"),
    ("api-movil", "10.20.0.10"),
    ("middleware", "10.40.0.10"),
]
AUDITOR_TANDA_2 = [
    ("core-db", "10.50.0.10"),
    ("atm", "10.210.0.10"),
    ("swift-alliance", "10.30.0.10"),
]

# Negativos 3: usuarios y técnicos legítimos NO declarados (casos límite honestos: 1 error + acceso correcto)
LEGITIMOS_NO_DECLARADOS = [
    ("BL1", "internet", "198.51.100.70", "10.20.0.10", "FP", "técnico externo legítimo no declarado contra api-movil"),
    ("BL2", "taquilla", "10.200.0.11", "10.10.0.10", "FP", "empleado de taquilla legítimo contra web-banking"),
    ("BL3", "taquilla", "10.200.0.13", "10.20.0.10", "FP", "segundo empleado de taquilla legítimo contra api-movil"),
]

# Negativos 4: sesiones SSH normales válidas sin fallos previos (generan alertas benignas de plataforma)
SESIONES_NORMALES = [
    ("taquilla", "10.200.0.12", "10.10.0.10", 5),
    ("taquilla", "10.200.0.12", "10.20.0.10", 5),
    ("mdr-siem", "10.100.0.10", "10.40.0.10", 5),
    ("internet", "198.51.100.75", "10.10.0.10", 5),
]


def ahora():
    return subprocess.run(["docker", "exec", WZ, "date", "-u", "+%Y-%m-%dT%H:%M:%S"],
                          capture_output=True, text=True, check=True).stdout.strip()


def dexec(nodo, cmd):
    return subprocess.run(["docker", "exec", f"{P}-{nodo}", "sh", "-c", cmd], capture_output=True, text=True)


def _asegurar_alias(nodo, ip):
    if ip not in ("10.100.0.10", "10.100.0.20", "10.200.0.10", "10.40.0.10", "198.51.100.10"):
        dexec(nodo, f"ip addr add {ip}/24 dev {demo.IFACE_DATOS} 2>/dev/null; true")


def _limpiar_alias(nodo, ip):
    if ip not in ("10.100.0.10", "10.100.0.20", "10.200.0.10", "10.40.0.10", "198.51.100.10"):
        dexec(nodo, f"ip addr del {ip}/24 dev {demo.IFACE_DATOS} 2>/dev/null; true")


def acceso_con_error(nodo, ip, destino, fallos=1):
    _asegurar_alias(nodo, ip)
    for _ in range(fallos):
        dexec(nodo, f"sshpass -p 'Cliente2026x' ssh -b {ip} {SSH} cliente@{destino} true >/dev/null 2>&1; true")
        time.sleep(1.0)
    dexec(nodo, f"sshpass -p 'Cliente2026' ssh -b {ip} {SSH} cliente@{destino} true >/dev/null 2>&1; true")
    time.sleep(1.0)


def sesion_valida(nodo, ip, destino):
    _asegurar_alias(nodo, ip)
    dexec(nodo, f"sshpass -p 'Cliente2026' ssh -b {ip} {SSH} cliente@{destino} true >/dev/null 2>&1; true")
    time.sleep(0.8)


def limpiar_artefactos():
    demo.deshacer_abuso_cuenta("web-banking", "backdoor1")
    demo.deshacer_abuso_cuenta("middleware", "backdoor2")
    demo.deshacer_integridad_fichero("web-banking")
    demo.deshacer_integridad_fichero("core-db")
    demo.deshacer_malware("web-banking")
    demo.deshacer_malware("middleware")
    for _, nodo, ip, _, _, _ in LEGITIMOS_NO_DECLARADOS:
        _limpiar_alias(nodo, ip)
    for nodo, ip, _, _ in SESIONES_NORMALES:
        _limpiar_alias(nodo, ip)
    for _, _, ip, _, _, _ in ATAQUES_RED:
        if ip:
            _limpiar_alias("internet", ip)


def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__)
    cid = argv[1]
    dest = os.path.join(RAIZ, "lab", "campañas-banco-ampliada", cid)
    os.makedirs(dest, exist_ok=True)
    inicio = ahora()
    print(f"== Iniciando campaña ampliada {cid} ({inicio} UTC) ==", flush=True)

    # 1. Ataques de red (4 familias)
    for eid, caso, ip, _, fam, motivo in ATAQUES_RED:
        print(f"== {eid} [{fam}]: {motivo}", flush=True)
        demo.lanzar(CASO[caso], src_ip=ip)
        time.sleep(2.5)

    # 2. Ataques de host (6 familias)
    for eid, fam, nodo, fn in ATAQUES_HOST_PLAN:
        print(f"== {eid} [{fam}]: ataque en {nodo}", flush=True)
        fn()
        time.sleep(1.5)

    # 3. Negativos tanda 1: administración legítima declarada (4 nodos) + auditor (3 nodos)
    # Separadas >65 s de la tanda 2 para reflejar operación real espaciada (no ráfaga de fuerza bruta).
    print("== B_ADMIN (tanda 1/2): actividad administrativa declarada (10.100.0.10)", flush=True)
    for _, dip in ADMIN_TANDA_1:
        acceso_con_error("mdr-siem", "10.100.0.10", dip, fallos=1)

    print("== B_AUDITOR (tanda 1/2): sondeo del auditor (10.100.0.20)", flush=True)
    for _, dip in AUDITOR_TANDA_1:
        dexec("auditor", f"printf 'INVALID_BANNER\\r\\n' | nc -w1 {dip} 22 >/dev/null 2>&1; true")
        time.sleep(1.5)

    # 4. Negativos: legítimos NO declarados (casos límite honestos) + sesiones normales (sirve de pausa >65 s)
    for eid, nodo, ip, dip, _, motivo in LEGITIMOS_NO_DECLARADOS:
        print(f"== {eid}: {motivo}", flush=True)
        acceso_con_error(nodo, ip, dip, fallos=1)

    print("== B_SESIONES: 20 sesiones SSH válidas normales (ruido benigno)", flush=True)
    t_ses = time.time()
    for nodo, ip, dip, rep in SESIONES_NORMALES:
        for _ in range(rep):
            sesion_valida(nodo, ip, dip)
    # Asegurar >= 65 s desde tanda 1 antes de tanda 2 de admin/auditor
    faltan_s = 65 - (time.time() - t_ses)
    if faltan_s > 0:
        print(f"   espaciando ventana de 60 s ({int(faltan_s) + 1} s)…", flush=True)
        time.sleep(faltan_s + 1)

    # 5. Negativos tanda 2: administración legítima (4 nodos) + auditor (3 nodos)
    print("== B_ADMIN (tanda 2/2): actividad administrativa declarada (10.100.0.10)", flush=True)
    for _, dip in ADMIN_TANDA_2:
        acceso_con_error("mdr-siem", "10.100.0.10", dip, fallos=1)

    print("== B_AUDITOR (tanda 2/2): sondeo del auditor (10.100.0.20)", flush=True)
    for _, dip in AUDITOR_TANDA_2:
        dexec("auditor", f"printf 'INVALID_BANNER\\r\\n' | nc -w1 {dip} 22 >/dev/null 2>&1; true")
        time.sleep(1.5)

    print("   esperando al reenvío y correlación en Wazuh (45 s)…", flush=True)
    time.sleep(45)
    cierre = ahora()

    # Limpieza de cuentas/ficheros/alias de prueba
    limpiar_artefactos()

    alertas = subprocess.run(["docker", "exec", WZ, "cat", "/var/ossec/logs/alerts/alerts.json"],
                             capture_output=True, text=True, check=True).stdout.splitlines()
    n = 0
    with open(os.path.join(dest, "alerts.json"), "w", encoding="utf-8") as f:
        for linea in alertas:
            try:
                d = json.loads(linea)
            except json.JSONDecodeError:
                continue
            if d.get("timestamp", "") >= inicio:
                f.write(linea.strip() + "\n")
                n += 1
    print(f"== {n} alertas reales capturadas en la ventana [{inicio} .. {cierre}]", flush=True)

    verdad = [
        {"origen": ip or CASO[caso]["origen"], "desde": inicio, "hasta": cierre,
         "etiqueta": et, "motivo": f"{eid}: {m}"}
        for eid, caso, ip, et, _, m in ATAQUES_RED
    ]
    # BINT1 usa IP dedicada 198.51.100.66 (genera fallos acceso_credenciales + 100600 acceso_consumado: ambos VP)
    verdad.append({
        "origen": "198.51.100.66", "desde": inicio, "hasta": cierre,
        "etiqueta": "VP", "motivo": "BINT1: fuerza bruta seguida de acceso consumado contra web-banking",
    })
    for eid, fam, nodo, _ in ATAQUES_HOST_PLAN:
        if fam == "acceso_consumado":
            continue
        verdad.append({
            "familia": fam, "activo": nodo, "desde": inicio, "hasta": cierre,
            "etiqueta": "VP", "motivo": f"{eid}: ataque de host ({fam}) en {nodo}",
        })
    for eid, _, ip, _, et, m in LEGITIMOS_NO_DECLARADOS:
        verdad.append({
            "origen": ip, "desde": inicio, "hasta": cierre,
            "etiqueta": et, "motivo": f"{eid}: {m}",
        })

    ficha = {
        "id": cid,
        "fecha": datetime.now(timezone.utc).date().isoformat(),
        "familia": "todas",
        "familias": "todas",
        "proposito": "evaluación ampliada en el banco (10 familias + negativos reales); verdad declarada",
        "diseno": "docs/06-fase6-evaluacion-del-prototipo/evaluacion-banco-2026-12-ampliada.md",
        "auditor": {"ips": ["10.100.0.20"], "cuando": cierre + "+0000"},
        "legitimos": {"ips": ["10.100.0.10", "10.100.0.20"]},
        "verdad": verdad,
    }
    with open(os.path.join(dest, "campaña.yml"), "w", encoding="utf-8") as f:
        yaml.safe_dump(ficha, f, allow_unicode=True, sort_keys=False)

    print("== Auditando la postura (hallazgos.json)", flush=True)
    nodos = subprocess.run(["python3", "-m", "lab.banco.red", "nodos"], capture_output=True, text=True,
                           cwd=RAIZ, check=True).stdout.split()
    env = dict(os.environ, TRIAJE_AUDITOR=f"{P}-auditor", AUDITOR_NODOS=" ".join(nodos))
    subprocess.run(["sh", os.path.join(RAIZ, "lab", "scripts", "auditar.sh"), os.path.join(dest, "hallazgos.json")],
                   env=env, cwd=RAIZ, check=True)
    print(f"== Campaña ampliada {cid} lista en {dest}", flush=True)


if __name__ == "__main__":
    main(sys.argv)
