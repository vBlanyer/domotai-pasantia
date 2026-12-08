"""Asistente interactivo en terminal para completar la revisión humana independiente a ciegas.

    python3 -m evaluacion.revisar_interactivo [escalados|justificaciones]

Muestra una fila cada vez sin exponer la etiqueta verdadera, guarda automáticamente tras cada
respuesta (puedes parar con `q` y retomar exactamente donde lo dejaste) y, al terminar, ejecuta
`evaluacion.puntuar_revision` para generar `evaluacion/resultados/revision-independiente.md`.
"""
import argparse
import csv
import os
import sys

from evaluacion import puntuar_revision as pr

ESC_DEF = "evaluacion/resultados/revision-escalados.csv"
JUS_DEF = "evaluacion/resultados/revision-manual.csv"
SAL_DEF = "evaluacion/resultados/revision-independiente.md"

_MAP_DEC = {
    "1": "aprobar", "a": "aprobar", "aprobar": "aprobar",
    "2": "rechazar", "r": "rechazar", "rechazar": "rechazar",
    "3": "reclasificar", "c": "reclasificar", "reclasificar": "reclasificar",
}


def leer_hoja(ruta):
    """Lee un CSV de revisión conservando la línea de instrucciones inicial si existe."""
    with open(ruta, encoding="utf-8-sig", newline="") as f:
        lineas = f.readlines()
    cab_idx = 0
    for i, l in enumerate(lineas):
        if l.startswith("n;"):
            cab_idx = i
            break
    prefijo = "".join(lineas[:cab_idx])
    lector = csv.DictReader(lineas[cab_idx:], delimiter=";")
    return prefijo, list(lector.fieldnames or []), list(lector)


def escribir_hoja(ruta, prefijo, campos, filas):
    tmp = ruta + ".tmp"
    with open(tmp, "w", encoding="utf-8-sig", newline="") as f:
        if prefijo:
            f.write(prefijo)
        w = csv.DictWriter(f, fieldnames=campos, delimiter=";", quoting=csv.QUOTE_MINIMAL)
        w.writeheader()
        w.writerows(filas)
    os.replace(tmp, ruta)


def _pedir(pregunta, validos, leer=input, escribir=print):
    while True:
        resp = leer(pregunta).strip().lower()
        if resp in ("q", "salir"):
            return None
        if resp in validos:
            return validos[resp]
        escribir(f"  Valor no válido. Opciones: {', '.join(sorted(set(validos.values())))} (o 'q' para guardar y salir).")


def revisar_escalados(ruta=ESC_DEF, leer=input, escribir=print):
    prefijo, campos, filas = leer_hoja(ruta)
    total = len(filas)
    hechas = sum(1 for r in filas if (r.get("DECISION") or "").strip())
    escribir(f"\n=== Revisión ciega de escalados ({hechas}/{total} respondidos) ===")
    escribir("Escribe 'q' en cualquier momento para guardar y continuar después.\n")
    respondidos_sesion = 0
    for idx, fila in enumerate(filas, 1):
        if (fila.get("DECISION") or "").strip():
            continue
        escribir("=" * 72)
        escribir(f"Caso {idx}/{total}  ·  alerta {fila.get('id_alerta', '')}")
        escribir("-" * 72)
        escribir((fila.get("lo_que_ve_el_analista") or "").strip())
        escribir("-" * 72)
        dec = _pedir("Decisión [1=aprobar / 2=rechazar / 3=reclasificar / q=salir]: ", _MAP_DEC, leer, escribir)
        if dec is None:
            break
        clase_nueva = ""
        if dec == "reclasificar":
            clase_nueva = leer("  Clase correcta (ej. fp_actividad_legitima, vp_intento_acceso): ").strip()
        preg = _pedir("¿Hizo bien en pedir validación humana? [s/n]: ", {"s": "s", "si": "s", "sí": "s", "n": "n", "no": "n"}, leer, escribir)
        if preg is None:
            break
        info = _pedir("¿La información mostrada bastó para decidir? [s/n]: ", {"s": "s", "si": "s", "sí": "s", "n": "n", "no": "n"}, leer, escribir)
        if info is None:
            break
        com = leer("Comentario breve (opcional, Enter para omitir): ").strip()
        fila["DECISION"] = dec
        fila["CLASE_NUEVA"] = clase_nueva
        fila["PREGUNTAR_BIEN (s/n)"] = preg
        fila["INFO_SUFICIENTE (s/n)"] = info
        fila["comentario"] = com
        escribir_hoja(ruta, prefijo, campos, filas)
        respondidos_sesion += 1
        escribir(f"  Guardado ({hechas + respondidos_sesion}/{total}).\n")
    pendientes = sum(1 for r in filas if not (r.get("DECISION") or "").strip())
    escribir(f"Sesión cerrada: +{respondidos_sesion} respondidos · {pendientes} pendientes.")
    return {"respondidos_sesion": respondidos_sesion, "pendientes": pendientes}


def revisar_justificaciones(ruta=JUS_DEF, leer=input, escribir=print):
    prefijo, campos, filas = leer_hoja(ruta)
    total = len(filas)
    col_c = next((c for c in campos if c.startswith("CORRECTA")), "CORRECTA")
    col_a = next((c for c in campos if c.startswith("ANCLADA")), "ANCLADA")
    col_h = next((c for c in campos if c.startswith("COHERENTE")), "COHERENTE")
    hechas = sum(1 for r in filas if (r.get(col_c) or "").strip())
    escribir(f"\n=== Revisión manual de justificaciones ({hechas}/{total} respondidas) ===")
    escribir("Escribe 'q' en cualquier momento para guardar y continuar después.\n")
    sn = {"s": "s", "si": "s", "sí": "s", "n": "n", "no": "n"}
    respondidos_sesion = 0
    for idx, fila in enumerate(filas, 1):
        if (fila.get(col_c) or "").strip():
            continue
        escribir("=" * 72)
        escribir(f"Fila {idx}/{total} · alerta {fila.get('id_alerta', '')} · clase={fila.get('clase', '')} · verdad={fila.get('verdad', '')}")
        escribir(f"Alerta: {fila.get('alerta', '')}")
        escribir(f"Justificación:\n  {fila.get('justificacion', '')}")
        if fila.get("pasajes"):
            escribir(f"Pasajes RAG: {fila.get('pasajes', '')[:300]}")
        escribir("-" * 72)
        c = _pedir("¿CORRECTA (sin errores técnicos)? [s/n]: ", sn, leer, escribir)
        if c is None:
            break
        a = _pedir("¿ANCLADA (usa datos reales de la alerta/pasajes)? [s/n]: ", sn, leer, escribir)
        if a is None:
            break
        h = _pedir("¿COHERENTE con la clase decidida? [s/n]: ", sn, leer, escribir)
        if h is None:
            break
        com = leer("Comentario breve (opcional, Enter para omitir): ").strip()
        fila[col_c], fila[col_a], fila[col_h] = c, a, h
        if "comentario" in fila:
            fila["comentario"] = com
        escribir_hoja(ruta, prefijo, campos, filas)
        respondidos_sesion += 1
        escribir(f"  Guardado ({hechas + respondidos_sesion}/{total}).\n")
    pendientes = sum(1 for r in filas if not (r.get(col_c) or "").strip())
    escribir(f"Sesión cerrada: +{respondidos_sesion} respondidas · {pendientes} pendientes.")
    return {"respondidos_sesion": respondidos_sesion, "pendientes": pendientes}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Asistente interactivo para la revisión humana ciega")
    ap.add_argument("modo", nargs="?", choices=("escalados", "justificaciones"), default="escalados")
    ap.add_argument("--archivo", default=None, help="CSV personalizado (por defecto el de evaluacion/resultados/)")
    ap.add_argument("--sin-puntuar", action="store_true", help="No ejecutar puntuar_revision al cerrar")
    a = ap.parse_args(argv)
    ruta = a.archivo or (ESC_DEF if a.modo == "escalados" else JUS_DEF)
    if a.modo == "escalados":
        res = revisar_escalados(ruta)
    else:
        res = revisar_justificaciones(ruta)
    if not a.sin_puntuar and res["respondidos_sesion"] > 0:
        print("\nGenerando resumen con evaluacion.puntuar_revision…")
        pr.main(["--justificaciones", JUS_DEF, "--escalados", ESC_DEF, "--salida", SAL_DEF])
    return 0


if __name__ == "__main__":
    sys.exit(main())
