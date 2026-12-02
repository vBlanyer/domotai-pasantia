-- Migración 001: Esquema equivalente para SQLite (modo WAL, pruebas unitarias y despliegues mínimos).
-- Mismas 14 tablas y garantías append-only que 001_inicial_pg.sql.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS esquema_migraciones (
    version      INTEGER PRIMARY KEY,
    nombre       TEXT NOT NULL,
    aplicada_en  TEXT NOT NULL
);

-- ============================================================================
-- DOMINIO 1: Evidencia forense, decisiones, aprobaciones y contenciones
-- ============================================================================

CREATE TABLE IF NOT EXISTS traza_eventos (
    indice         INTEGER PRIMARY KEY AUTOINCREMENT,
    creado_en      TEXT NOT NULL,
    tipo           TEXT NOT NULL,
    payload        TEXT NOT NULL,
    hash_anterior  TEXT NOT NULL,
    hash           TEXT NOT NULL UNIQUE,
    firma_hmac     TEXT
);

CREATE INDEX IF NOT EXISTS idx_traza_eventos_tipo_fecha ON traza_eventos (tipo, creado_en DESC);

CREATE TRIGGER IF NOT EXISTS trg_traza_eventos_no_update
    BEFORE UPDATE ON traza_eventos
BEGIN
    SELECT RAISE(ABORT, 'Operación UPDATE prohibida sobre la tabla append-only traza_eventos');
END;

CREATE TRIGGER IF NOT EXISTS trg_traza_eventos_no_delete
    BEFORE DELETE ON traza_eventos
BEGIN
    SELECT RAISE(ABORT, 'Operación DELETE prohibida sobre la tabla append-only traza_eventos');
END;

CREATE TABLE IF NOT EXISTS decisiones (
    indice                INTEGER PRIMARY KEY,
    timestamp             TEXT NOT NULL,
    id_decision           TEXT NOT NULL,
    id_alerta             TEXT,
    activo                TEXT NOT NULL,
    zona                  TEXT,
    servicio              TEXT,
    origen_ip             TEXT,
    origen_prefijo        TEXT,
    origen_pais           TEXT,
    origen_asn            INTEGER,
    origen_clasificacion  TEXT,
    familia               TEXT,
    clase                 TEXT NOT NULL,
    prioridad             INTEGER NOT NULL,
    confianza             REAL,
    mitre_tecnicas        TEXT NOT NULL DEFAULT '[]',
    accion_propuesta      TEXT,
    accion_final          TEXT,
    resultado_filtro      TEXT,
    requiere_humano       INTEGER NOT NULL DEFAULT 0,
    veredicto             TEXT,
    veredicto_por         TEXT,
    decidido_en           TEXT,
    espera_humana_s       REAL,
    ejecucion_exito       INTEGER,
    verificado            INTEGER,
    fallo_clase           TEXT,
    justificacion         TEXT,
    version_justificador  TEXT,
    correlacion           TEXT,
    detalle               TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_decisiones_ts ON decisiones (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_decisiones_id_decision ON decisiones (id_decision);
CREATE INDEX IF NOT EXISTS idx_decisiones_activo_ts ON decisiones (activo, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_decisiones_origen_ip ON decisiones (origen_ip);
CREATE INDEX IF NOT EXISTS idx_decisiones_origen_prefijo ON decisiones (origen_prefijo);
CREATE INDEX IF NOT EXISTS idx_decisiones_familia_clase ON decisiones (familia, clase);

CREATE TABLE IF NOT EXISTS aprobaciones_pendientes (
    decision_indice   INTEGER PRIMARY KEY,
    id_decision       TEXT NOT NULL,
    encolado_en       TEXT NOT NULL,
    sla_seg           INTEGER NOT NULL DEFAULT 900,
    estado            TEXT NOT NULL DEFAULT 'pendiente'
                      CHECK (estado IN ('pendiente', 'ejecutando', 'resuelta', 'expirada')),
    paso              INTEGER NOT NULL DEFAULT 1,
    severidad         INTEGER NOT NULL DEFAULT 3,
    activo            TEXT NOT NULL,
    origen_ip         TEXT,
    accion_propuesta  TEXT,
    opciones          TEXT NOT NULL DEFAULT '[]',
    bloqueada_por     TEXT,
    resuelta_en       TEXT,
    veredicto         TEXT,
    operador_nombre   TEXT
);

CREATE INDEX IF NOT EXISTS idx_aprobaciones_activas ON aprobaciones_pendientes (severidad DESC, encolado_en ASC)
    WHERE estado = 'pendiente';

CREATE TABLE IF NOT EXISTS contenciones (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_indice   INTEGER,
    origen_tipo       TEXT NOT NULL DEFAULT 'decision'
                      CHECK (origen_tipo IN ('decision', 'maniobra')),
    accion_id         TEXT NOT NULL,
    nodo_objetivo     TEXT NOT NULL,
    nodo_ip           TEXT,
    backend           TEXT,
    params            TEXT NOT NULL DEFAULT '{}',
    escalada          INTEGER NOT NULL DEFAULT 0,
    estado            TEXT NOT NULL DEFAULT 'activa'
                      CHECK (estado IN ('activa', 'revertida', 'expirada', 'perdida')),
    aplicada_en       TEXT NOT NULL,
    expira_en         TEXT,
    revertida_en      TEXT,
    revertida_por     TEXT,
    motivo_reversion  TEXT,
    reversion_indice  INTEGER
);

CREATE INDEX IF NOT EXISTS idx_contenciones_activas ON contenciones (aplicada_en DESC)
    WHERE estado = 'activa';
CREATE INDEX IF NOT EXISTS idx_contenciones_expira ON contenciones (expira_en ASC)
    WHERE estado = 'activa' AND expira_en IS NOT NULL;

-- ============================================================================
-- DOMINIO 2: Investigación (casos, notas y watchlist)
-- ============================================================================

CREATE TABLE IF NOT EXISTS casos (
    clave           TEXT PRIMARY KEY,
    ambito          TEXT NOT NULL CHECK (ambito IN ('decision', 'incidente')),
    estado          TEXT NOT NULL DEFAULT 'nuevo'
                    CHECK (estado IN ('nuevo', 'en_revision', 'resuelto')),
    asignado        TEXT,
    actualizado_en  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS caso_notas (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    caso_clave       TEXT NOT NULL REFERENCES casos(clave) ON DELETE CASCADE,
    texto            TEXT NOT NULL,
    operador_id      INTEGER,
    operador_nombre  TEXT,
    creado_en        TEXT NOT NULL,
    evento_indice    INTEGER
);

CREATE INDEX IF NOT EXISTS idx_caso_notas_clave ON caso_notas (caso_clave, creado_en ASC);

CREATE TABLE IF NOT EXISTS watchlist (
    indicador        TEXT PRIMARY KEY,
    nota             TEXT NOT NULL DEFAULT '',
    operador_id      INTEGER,
    operador_nombre  TEXT,
    agregado_en      TEXT NOT NULL
);

-- ============================================================================
-- DOMINIO 3: Configuración operativa y conectividad
-- ============================================================================

CREATE TABLE IF NOT EXISTS equipos_inventario (
    nombre           TEXT PRIMARY KEY,
    ip               TEXT,
    zona             TEXT,
    papel            TEXT,
    backend          TEXT,
    transporte       TEXT,
    puerto_ssh       INTEGER DEFAULT 22,
    usuario_ssh      TEXT,
    huella_host      TEXT,
    estado_alta      TEXT NOT NULL DEFAULT 'pendiente'
                     CHECK (estado_alta IN ('pendiente', 'verificado', 'bloqueada')),
    ttl_defecto_min  INTEGER,
    politica_equipo  TEXT NOT NULL DEFAULT '{}',
    activo           INTEGER NOT NULL DEFAULT 1,
    actualizado_en   TEXT NOT NULL,
    actualizado_por  TEXT
);

CREATE TABLE IF NOT EXISTS conectividad_pruebas (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    probado_en       TEXT NOT NULL,
    equipo_nombre    TEXT NOT NULL,
    ok               INTEGER NOT NULL,
    fallo_clase      TEXT,
    latencia_ms      INTEGER,
    detalle          TEXT NOT NULL DEFAULT '{}',
    operador_nombre  TEXT
);

CREATE INDEX IF NOT EXISTS idx_conectividad_pruebas_equipo ON conectividad_pruebas (equipo_nombre, probado_en DESC);

CREATE TABLE IF NOT EXISTS politica_operativa (
    dimension        TEXT NOT NULL CHECK (dimension IN ('familia', 'zona', 'activo')),
    clave            TEXT NOT NULL,
    automatizacion   TEXT NOT NULL CHECK (automatizacion IN ('automatica_si_confianza', 'humano_siempre')),
    actualizado_en   TEXT NOT NULL,
    actualizado_por  TEXT,
    PRIMARY KEY (dimension, clave)
);

CREATE TABLE IF NOT EXISTS politica_versiones (
    version         INTEGER PRIMARY KEY,
    yaml_contenido  TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    aprobado_por    TEXT,
    estado          TEXT NOT NULL DEFAULT 'borrador'
                    CHECK (estado IN ('borrador', 'activa', 'archivada')),
    creado_en       TEXT NOT NULL
);

-- ============================================================================
-- DOMINIO 4: Identidad, auditoría inmutable y estado del sistema
-- ============================================================================

CREATE TABLE IF NOT EXISTS operadores (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre     TEXT NOT NULL UNIQUE,
    rol        TEXT NOT NULL CHECK (rol IN ('analista', 'operador', 'admin')),
    activo     INTEGER NOT NULL DEFAULT 1,
    creado_en  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operador_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    operador_id  INTEGER NOT NULL REFERENCES operadores(id) ON DELETE CASCADE,
    etiqueta     TEXT NOT NULL DEFAULT 'principal',
    token_hash   TEXT NOT NULL UNIQUE,
    creado_en    TEXT NOT NULL,
    expira_en    TEXT,
    revocado_en  TEXT,
    ultimo_uso   TEXT
);

CREATE TABLE IF NOT EXISTS auditoria_cambios (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    categoria        TEXT NOT NULL
                     CHECK (categoria IN ('politica', 'conectividad', 'maniobra', 'operador', 'pausa', 'sistema')),
    dimension        TEXT,
    clave            TEXT,
    antes            TEXT,
    despues          TEXT,
    motivo           TEXT,
    operador_id      INTEGER,
    operador_nombre  TEXT,
    creado_en        TEXT NOT NULL,
    evento_indice    INTEGER
);

CREATE TRIGGER IF NOT EXISTS trg_auditoria_cambios_no_update
    BEFORE UPDATE ON auditoria_cambios
BEGIN
    SELECT RAISE(ABORT, 'Operación UPDATE prohibida sobre la tabla append-only auditoria_cambios');
END;

CREATE TRIGGER IF NOT EXISTS trg_auditoria_cambios_no_delete
    BEFORE DELETE ON auditoria_cambios
BEGIN
    SELECT RAISE(ABORT, 'Operación DELETE prohibida sobre la tabla append-only auditoria_cambios');
END;

CREATE TABLE IF NOT EXISTS estado_sistema (
    clave            TEXT PRIMARY KEY,
    valor            TEXT NOT NULL,
    actualizado_en   TEXT NOT NULL,
    actualizado_por  TEXT
);

INSERT OR IGNORE INTO esquema_migraciones (version, nombre, aplicada_en)
VALUES (1, '001_inicial_sqlite', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));
