"""Capa narradora del lanzador de ataques: da forma a los mensajes de la consola donde se lanza el
script (cabecera por ataque, pasos, resumen). Pura: funciones str, el lanzador las imprime con su
`escribir`. No decide nada del ataque; solo lo hace legible.

`RESPUESTA_FAMILIA` dice, por familia, qué se espera que haga el MDR. Es una tabla del laboratorio (no
importa el motor), pero `tests/test_consola.py` la ancla a `backend/mdr/familias.yml`: si el motor añade o
quita una familia, la cambia de `actuar` a `triar_y_enrutar` o cambia si su acción espera a un analista
(`nunca_automatica` en el catálogo), la prueba falla. Así la consola no afirma
en silencio algo que el MDR ya no hace.
"""

RESPUESTA_FAMILIA = {
    "acceso_credenciales": "bloquea la IP del atacante (automática si hay certeza)",
    "reconocimiento": "bloquea la IP del atacante (automática si hay certeza)",
    "servicio_expuesto": "bloquea la IP del atacante (automática si hay certeza)",
    "explotacion_conocida": "enruta a appsec; no se bloquea (el arreglo es parchear)",
    "abuso_de_cuenta": "bloquea la cuenta (FORZAR_CAMBIO_PASS), espera a un analista",
    "integridad_fichero": "aísla el host en cuarentena, espera a un analista",
    "denegacion_servicio": "acota la banda del enlace, espera a un analista",
    "acceso_consumado": "corta la sesión viva del atacante (automática si hay certeza)",
    "exfiltracion": "bloquea el destino malicioso en el borde, espera a un analista",
    "malware": "aísla el host, espera a un analista",
}


def cabecera(n, familia, origen, destino, servicio=None):
    """Dos líneas: el titular del ataque (nº, familia, origen → destino, servicio) y qué espera del MDR."""
    partes = [f"▶ [{n}] {familia} · {origen} → {destino}"]
    if servicio:
        partes.append(f"· {servicio}")
    cab = " ".join(partes)
    if familia in RESPUESTA_FAMILIA:
        return f"{cab}\n   espera del MDR: {RESPUESTA_FAMILIA[familia]}"
    return cab


def linea_paso(clase, texto):
    """Una línea de preparación o deshacer, sangrada bajo su ataque."""
    return f"   · {clase}: {texto}"


def _corte(titulo, tally):
    cuerpo = ", ".join(f"{k}: {v}" for k, v in sorted(tally.items(), key=lambda kv: (-kv[1], kv[0]))) or "—"
    return f"  {titulo}: {cuerpo}"


def resumen(tally_familia, tally_servicio, tally_origen, total):
    """El resumen final del lanzador, con tres cortes (por familia, por servicio, por origen) y el total."""
    return [
        f"== Resumen: {total} ataque(s) ==",
        _corte("por familia", tally_familia),
        _corte("por servicio", tally_servicio),
        _corte("por origen", tally_origen),
    ]
