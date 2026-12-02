"""Herramientas CLI de base de datos (`mdr migrar-traza`, `mdr bd-estado`, `mdr operador-db`).

Permite migrar trazas `.jsonl` históricas y ficheros operativos adyacentes (`watchlist.json`,
`pausa.json`, `politica-operativa.yml`, `inventario-operativo.yml`) hacia PostgreSQL/SQLite,
comprobar salud e integridad de la BD, y gestionar operadores con tokens rotables.
"""
import argparse
import json
import os
import sys

import yaml

from mdr.servicio import persistencia_db, politica_store, traza, watchlist


def _resolver_db_url(arg_url):
    url = (arg_url or os.environ.get("MDR_DB_URL") or "").strip()
    if not url:
        raise SystemExit("mdr: define --db-url o la variable de entorno MDR_DB_URL")
    return url


def migrar_traza(ruta_traza, db_url=None, con_estado=False, clave_hmac=None):
    """Importa los registros de una traza JSONL (y opcionalmente el estado operativo adyacente) a la BD."""
    url = _resolver_db_url(db_url)
    if not os.path.exists(ruta_traza):
        raise FileNotFoundError(f"no existe la traza: {ruta_traza}")
    registros = traza.leer_registros(ruta_traza)
    puente = persistencia_db.abrir_desde_entorno(ruta_traza=ruta_traza, url=url, clave_hmac=clave_hmac)
    resumen = {
        "motor": puente.repo.motor,
        "registros_traza": 0,
        "watchlist": 0,
        "politica_operativa": 0,
        "equipos_inventario": 0,
        "pausa": False,
    }
    try:
        for reg in registros:
            puente.registrar_registro_traza(reg)
            resumen["registros_traza"] += 1

        if con_estado:
            carpeta = os.path.dirname(os.path.abspath(ruta_traza))
            ruta_wl = os.path.join(carpeta, "watchlist.json")
            if os.path.exists(ruta_wl):
                for item in watchlist.cargar(ruta_wl):
                    try:
                        puente.repo.watchlist_agregar(
                            item["indicador"],
                            nota=item.get("nota", ""),
                            operador_nombre=item.get("operador"),
                            ts=item.get("agregado_en"),
                        )
                        resumen["watchlist"] += 1
                    except ValueError:
                        pass

            ruta_pausa = os.path.join(carpeta, "pausa.json")
            if os.path.exists(ruta_pausa):
                try:
                    with open(ruta_pausa, encoding="utf-8") as f:
                        p = json.load(f)
                    if isinstance(p, dict) and "pausada" in p:
                        puente.sincronizar_pausa(bool(p["pausada"]), operador=p.get("operador") or "migracion")
                        resumen["pausa"] = True
                except (OSError, ValueError):
                    pass

            ruta_pol = os.path.join(carpeta, "politica-operativa.yml")
            if os.path.exists(ruta_pol):
                ov = politica_store.cargar_overlay(ruta_pol)
                inv_dim = {v: k for k, v in politica_store.DIMENSIONES.items()}
                for sec, entradas in (ov or {}).items():
                    dim = inv_dim.get(sec)
                    if not dim or not isinstance(entradas, dict):
                        continue
                    for clave, cfg in entradas.items():
                        val = (cfg or {}).get("automatizacion") if isinstance(cfg, dict) else None
                        if val in ("automatica_si_confianza", "humano_siempre"):
                            puente.repo.guardar_politica_operativa(dim, clave, val, operador="migracion")
                            resumen["politica_operativa"] += 1

            ruta_inv = os.path.join(carpeta, "inventario-operativo.yml")
            if os.path.exists(ruta_inv):
                with open(ruta_inv, encoding="utf-8") as f:
                    inv_data = yaml.safe_load(f) or {}
                for nombre, eq in (inv_data.get("equipos") or {}).items():
                    if isinstance(eq, dict):
                        puente.sincronizar_equipo(nombre, eq, operador=eq.get("actualizado_por") or "migracion")
                        resumen["equipos_inventario"] += 1

        ver = puente.verificar_cadena()
        resumen["cadena_valida"] = bool(ver.get("valida"))
        resumen["total_eventos_bd"] = ver.get("total", 0)
        return resumen
    finally:
        puente.cerrar()


def _cmd_migrar_traza(args):
    res = migrar_traza(args.traza, db_url=args.db_url, con_estado=args.con_estado)
    print(
        f"Migración completada ({res['motor']}): {res['registros_traza']} registros de traza, "
        f"{res['watchlist']} watchlist, {res['politica_operativa']} ajustes de política, "
        f"{res['equipos_inventario']} equipos · cadena BD: "
        f"{'VÁLIDA' if res['cadena_valida'] else 'ROTA'} ({res['total_eventos_bd']} eventos)"
    )
    return 0 if res["cadena_valida"] else 1


def _cmd_bd_estado(args):
    url = _resolver_db_url(args.db_url)
    puente = persistencia_db.abrir_desde_entorno(url=url)
    try:
        sal = puente.estado_salud()
        ver = puente.verificar_cadena()
        salida = {**sal, "cadena": ver}
        print(json.dumps(salida, ensure_ascii=False, indent=2))
        return 0 if sal.get("ok") and ver.get("valida") else 1
    finally:
        puente.cerrar()


def _cmd_operador_db(args):
    url = _resolver_db_url(args.db_url)
    puente = persistencia_db.abrir_desde_entorno(url=url)
    try:
        if args.accion == "lista":
            ops = puente.listar_operadores(incluir_inactivos=True)
            if not ops:
                print("No hay operadores registrados en la base de datos.")
                return 0
            for o in ops:
                est = "activo" if o["activo"] else "inactivo"
                print(f"[{o['id']}] {o['nombre']}  rol={o['rol']}  estado={est}")
                for t in o["tokens"]:
                    exp = f"  expira={t['expira_en']}" if t["expira_en"] else ""
                    uso = f"  ultimo_uso={t['ultimo_uso']}" if t["ultimo_uso"] else ""
                    print(f"    token #{t['id']} ({t['etiqueta']}) [{t['estado']}]{exp}{uso}")
            return 0

        if args.accion == "alta":
            res = puente.crear_operador_con_token(
                args.nombre, rol=args.rol, etiqueta=args.etiqueta,
                expira_en=args.expira, dias=args.dias, por_operador="cli",
            )
            op, tok = res["operador"], res["token"]
            print(f"Operador '{op['nombre']}' creado (id={op['id']}, rol={op['rol']}).")
            print(f"Token (id={tok['id']}, guárdalo ahora, no se vuelve a mostrar): {tok['token_plano']}")
            return 0

        if args.accion == "token":
            op = puente.repo.obtener_operador(nombre=args.nombre)
            if op is None:
                print(f"mdr: operador '{args.nombre}' no encontrado", file=sys.stderr)
                return 1
            res = puente.emitir_token_operador(
                op["id"], etiqueta=args.etiqueta, expira_en=args.expira, dias=args.dias, por_operador="cli",
            )
            tok = res["token"]
            print(f"Nuevo token para '{op['nombre']}' (id={tok['id']}, guárdalo ahora): {tok['token_plano']}")
            return 0

        if args.accion == "revocar":
            ok = puente.revocar_token_operador(int(args.token_id), por_operador="cli")
            if not ok:
                print(f"mdr: token id={args.token_id} no encontrado o ya revocado", file=sys.stderr)
                return 1
            print(f"Token id={args.token_id} revocado.")
            return 0

        if args.accion in ("desactivar", "activar", "rol"):
            op = puente.repo.obtener_operador(nombre=args.nombre)
            if op is None:
                print(f"mdr: operador '{args.nombre}' no encontrado", file=sys.stderr)
                return 1
            try:
                if args.accion == "desactivar":
                    act = puente.actualizar_operador(op["id"], activo=False, por_operador="cli")
                    print(f"Operador '{act['nombre']}' desactivado (todos sus tokens fueron revocados).")
                elif args.accion == "activar":
                    act = puente.actualizar_operador(op["id"], activo=True, por_operador="cli")
                    print(f"Operador '{act['nombre']}' reactivado (emite un nuevo token con `operador-db token`).")
                else:
                    act = puente.actualizar_operador(op["id"], rol=args.nuevo_rol, por_operador="cli")
                    print(f"Operador '{act['nombre']}' actualizado a rol={act['rol']}.")
            except ValueError as e:
                print(f"mdr: {e}", file=sys.stderr)
                return 1
            return 0

        return 2
    finally:
        puente.cerrar()


def main(argv=None):
    p = argparse.ArgumentParser(prog="mdr-db", description="Administración de base de datos del MDR")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_mig = sub.add_parser("migrar-traza", help="Importa una traza JSONL (y opcionalmente estado operativo) a la BD")
    p_mig.add_argument("traza", help="Ruta al fichero trazas.jsonl")
    p_mig.add_argument("--db-url", dest="db_url", default=None, help="URL de BD (por defecto MDR_DB_URL)")
    p_mig.add_argument("--con-estado", action="store_true", help="Importa también watchlist, pausa, política e inventario")
    p_mig.set_defaults(fn=_cmd_migrar_traza)

    p_est = sub.add_parser("bd-estado", help="Comprueba salud, migración y cadena SHA-256 de la BD")
    p_est.add_argument("--db-url", dest="db_url", default=None)
    p_est.set_defaults(fn=_cmd_bd_estado)

    p_op = sub.add_parser("operador-db", help="Gestiona operadores y tokens rotables en la BD")
    sub_op = p_op.add_subparsers(dest="accion", required=True)

    p_lst = sub_op.add_parser("lista", help="Lista operadores, roles y tokens")
    p_lst.add_argument("--db-url", dest="db_url", default=None)
    p_lst.set_defaults(fn=_cmd_operador_db)

    p_alta = sub_op.add_parser("alta", help="Crea un operador y genera su primer token")
    p_alta.add_argument("nombre")
    p_alta.add_argument("--rol", choices=("analista", "operador", "admin"), default="operador")
    p_alta.add_argument("--etiqueta", default="principal")
    p_alta.add_argument("--dias", type=int, default=None, help="Vigencia del token en días (opcional)")
    p_alta.add_argument("--expira", default=None, help="Fecha ISO UTC de expiración (opcional)")
    p_alta.add_argument("--db-url", dest="db_url", default=None)
    p_alta.set_defaults(fn=_cmd_operador_db)

    p_tok = sub_op.add_parser("token", help="Emite un token adicional/rotado para un operador existente")
    p_tok.add_argument("nombre")
    p_tok.add_argument("--etiqueta", default="rotacion")
    p_tok.add_argument("--dias", type=int, default=None, help="Vigencia del token en días (opcional)")
    p_tok.add_argument("--expira", default=None)
    p_tok.add_argument("--db-url", dest="db_url", default=None)
    p_tok.set_defaults(fn=_cmd_operador_db)

    p_rev = sub_op.add_parser("revocar", help="Revoca un token por su id")
    p_rev.add_argument("token_id", type=int)
    p_rev.add_argument("--db-url", dest="db_url", default=None)
    p_rev.set_defaults(fn=_cmd_operador_db)

    p_des = sub_op.add_parser("desactivar", help="Desactiva un operador y revoca todos sus tokens")
    p_des.add_argument("nombre")
    p_des.add_argument("--db-url", dest="db_url", default=None)
    p_des.set_defaults(fn=_cmd_operador_db)

    p_act = sub_op.add_parser("activar", help="Reactiva un operador previamente desactivado")
    p_act.add_argument("nombre")
    p_act.add_argument("--db-url", dest="db_url", default=None)
    p_act.set_defaults(fn=_cmd_operador_db)

    p_rol = sub_op.add_parser("rol", help="Cambia el rol de un operador (analista|operador|admin)")
    p_rol.add_argument("nombre")
    p_rol.add_argument("nuevo_rol", choices=("analista", "operador", "admin"))
    p_rol.add_argument("--db-url", dest="db_url", default=None)
    p_rol.set_defaults(fn=_cmd_operador_db)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
