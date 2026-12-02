"""Spool local write-ahead para tolerar microcortes de PostgreSQL sin perder eventos.

Si PostgreSQL se reinicia o falla brevemente en mitad de un ataque, el daemon no puede detener
las contenciones ni perder trazas: `SpoolResiliente` captura el fallo transitorio, persiste la
operación en un fichero JSONL local (con fsync) y la reinyecta en orden al recuperarse la BD.
"""
import json
import os
import threading

from .base import ahora_iso


class SpoolResiliente:
    """Envuelve cualquier RepositorioDatos con búfer local en disco ante caídas de BD."""

    def __init__(self, repo, ruta_spool):
        self.repo = repo
        self.ruta_spool = ruta_spool
        self._lock = threading.Lock()

    def pendientes(self):
        """Número de operaciones pendientes en el spool local."""
        with self._lock:
            if not os.path.exists(self.ruta_spool):
                return 0
            with open(self.ruta_spool, encoding="utf-8") as f:
                return sum(1 for linea in f if linea.strip())

    def _encolar(self, op, args):
        os.makedirs(os.path.dirname(os.path.abspath(self.ruta_spool)), exist_ok=True)
        entrada = {"op": op, "args": args, "encolado_en": ahora_iso()}
        with open(self.ruta_spool, "a", encoding="utf-8") as f:
            f.write(json.dumps(entrada, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def registrar_decision(self, decision, creado_en=None):
        """Intenta persistir en el repositorio; si falla la BD, guarda en spool local."""
        ts = creado_en or decision.get("timestamp") or ahora_iso()
        with self._lock:
            try:
                if os.path.exists(self.ruta_spool) and os.path.getsize(self.ruta_spool) > 0:
                    self._drenar_sin_lock()
                return self.repo.registrar_decision(decision, creado_en=ts)
            except Exception as e:
                self._encolar("registrar_decision", {"decision": decision, "creado_en": ts})
                return {"en_spool": True, "error": str(e)}

    def registrar_evento(self, tipo, payload, creado_en=None):
        """Intenta registrar un evento de traza; si falla la BD, guarda en spool local."""
        ts = creado_en or ahora_iso()
        with self._lock:
            try:
                if os.path.exists(self.ruta_spool) and os.path.getsize(self.ruta_spool) > 0:
                    self._drenar_sin_lock()
                return self.repo.registrar_evento(tipo, payload, creado_en=ts)
            except Exception as e:
                self._encolar("registrar_evento", {"tipo": tipo, "payload": payload, "creado_en": ts})
                return {"en_spool": True, "error": str(e)}

    def _drenar_sin_lock(self):
        if not os.path.exists(self.ruta_spool):
            return 0
        with open(self.ruta_spool, encoding="utf-8") as f:
            lineas = [l for l in f if l.strip()]
        if not lineas:
            return 0
        aplicadas = 0
        restantes = []
        for idx, linea in enumerate(lineas):
            item = json.loads(linea)
            try:
                if item["op"] == "registrar_decision":
                    self.repo.registrar_decision(**item["args"])
                elif item["op"] == "registrar_evento":
                    self.repo.registrar_evento(**item["args"])
                aplicadas += 1
            except Exception:
                restantes = lineas[idx:]
                break
        if restantes:
            tmp = self.ruta_spool + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.writelines(restantes)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.ruta_spool)
        else:
            os.unlink(self.ruta_spool)
        return aplicadas

    def drenar(self):
        """Reinyecta en orden las operaciones pendientes en el spool. Devuelve cuántas aplicó."""
        with self._lock:
            return self._drenar_sin_lock()
