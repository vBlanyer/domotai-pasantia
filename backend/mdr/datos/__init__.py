"""Capa de persistencia `mdr.datos` (PostgreSQL 16+ en producción, SQLite WAL en pruebas/mínimo).

Punto de entrada:
    from mdr import datos
    repo = datos.abrir("postgresql://mdr_app:...@localhost:5432/mdr")
    repo = datos.abrir("sqlite:///:memory:")
"""
import os

from .base import (
    GENESIS,
    ROLES_VALIDOS,
    RepositorioDatos,
    ahora_iso,
    calcular_hash,
    calcular_hmac,
    estado_token,
    generar_token,
    hash_token,
    normalizar_indicador,
    prefijo_origen,
)
from .resiliencia import SpoolResiliente

__all__ = [
    "GENESIS",
    "ROLES_VALIDOS",
    "RepositorioDatos",
    "SpoolResiliente",
    "abrir",
    "ahora_iso",
    "calcular_hash",
    "calcular_hmac",
    "estado_token",
    "generar_token",
    "hash_token",
    "normalizar_indicador",
    "prefijo_origen",
]


def abrir(url=None, clave_hmac=None, aplicar_migraciones=True):
    """Abre un repositorio según el esquema de `url` (o la variable `MDR_DB_URL`).

    Esquemas soportados:
      - `postgresql://...` / `postgres://...` -> RepositorioPostgreSQL (producción)
      - `sqlite:///ruta/al/fichero.db` o `sqlite:///:memory:` -> RepositorioSQLite (pruebas / ligero)
    """
    destino = (url or os.environ.get("MDR_DB_URL") or "").strip()
    if not destino:
        raise ValueError("Define una URL de base de datos (url o MDR_DB_URL)")
    bajo = destino.lower()
    if bajo.startswith(("postgresql://", "postgres://")):
        from .postgres_repo import RepositorioPostgreSQL
        return RepositorioPostgreSQL(destino, clave_hmac=clave_hmac, aplicar_migraciones=aplicar_migraciones)
    if bajo.startswith("sqlite://"):
        from .sqlite_repo import RepositorioSQLite
        ruta = destino[len("sqlite://"):]
        if ruta.startswith("/") and ruta != "/:memory:":
            # sqlite:///ruta/absoluta.db -> /ruta/absoluta.db; sqlite:///:memory: -> :memory:
            pass
        if ruta in ("/:memory:", ":memory:"):
            ruta = ":memory:"
        return RepositorioSQLite(ruta, clave_hmac=clave_hmac, aplicar_migraciones=aplicar_migraciones)
    raise ValueError(f"Esquema de base de datos no soportado: {destino!r} (usa postgresql:// o sqlite://)")
