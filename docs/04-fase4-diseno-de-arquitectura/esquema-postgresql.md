# Esquema de base de datos PostgreSQL (v2 · producción por cliente)

Diseño de persistencia de la capa [`backend/mdr/datos/`](../../backend/mdr/datos/) para despliegues **single-tenant** (una instancia + una base de datos PostgreSQL 16+ por cliente), con respaldo ligero en SQLite WAL para pruebas unitarias sin contenedor.

## Principios de producción

1. **Separación por capa (`mdr.datos`):** todo el acceso SQL vive encapsulado tras `RepositorioDatos` (`backend/mdr/datos/base.py`), verificado por `backend/tests/test_arquitectura.py` sin dependencias hacia otras capas de `mdr`.
2. **Inmutabilidad forense (RF-13):** `traza_eventos` y `auditoria_cambios` son *append-only* con doble barrera:
   - *Triggers* `BEFORE UPDATE OR DELETE` (`mdr_impedir_mutacion`).
   - Rol de aplicación `mdr_app` con `REVOKE UPDATE, DELETE, TRUNCATE` (`deploy/postgres/02-roles.sh`).
   - Cadena SHA-256 + firma HMAC opcional serializada mediante `pg_advisory_xact_lock`.
3. **Retención sin *bloat*:** particionado mensual (`PARTITION BY RANGE`) en `traza_eventos`, `decisiones` y `conectividad_pruebas` con partición `DEFAULT` de seguridad y helper `mdr_asegurar_particion_mensual(tabla, fecha)`.
4. **Anti doble-aprobación:** `aprobaciones_pendientes` resuelve veredictos con `SELECT ... FOR UPDATE`, evitando ejecuciones duplicadas si dos analistas pulsan a la vez.
5. **Tolerancia a microcortes:** `SpoolResiliente` (`backend/mdr/datos/resiliencia.py`) almacena en disco local (con `fsync`) cualquier evento/decisión que falle al escribir en PostgreSQL y lo drena en orden al recuperarse la conexión.
6. **Gobernanza preservada:** la política aprobada por Seguridad (`politica.yml`) sigue leyéndose desde fichero protegido de `root`; PostgreSQL almacena el *overlay* operativo (`politica_operativa`) y el histórico de versiones/propuestas (`politica_versiones`).

## Las 14 tablas (+ `esquema_migraciones`)

| Dominio | Tablas |
|---|---|
| Evidencia y operación | `traza_eventos` (particionada), `decisiones` (particionada, GIN en `mitre_tecnicas`), `aprobaciones_pendientes`, `contenciones` |
| Investigación | `casos`, `caso_notas`, `watchlist` (`CIDR` con índice GiST `inet_ops`) |
| Configuración y conectividad | `equipos_inventario`, `conectividad_pruebas` (particionada), `politica_operativa`, `politica_versiones` |
| Identidad, auditoría y sistema | `operadores`, `operador_tokens` (tokens rotables y revocables por hash), `auditoria_cambios`, `estado_sistema` |

## Arranque local con Docker

```sh
MDR_PG_PASS=mi-clave-segura docker compose -f deploy/docker-compose.postgres.yml up -d
export MDR_DB_URL="postgresql://mdr_app:mi-clave-segura@127.0.0.1:5432/mdr"
```
