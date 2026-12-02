-- Migración 001: Esquema inicial de producción para MDR (PostgreSQL 16+, single-tenant).
-- Diseño: docs/04-fase4-diseno-de-arquitectura/esquema-postgresql.md
-- Garantías:
--   1. Append-only forense en traza_eventos y auditoria_cambios (triggers + REVOKE UPDATE/DELETE al rol mdr_app).
--   2. Particionado mensual (PARTITION BY RANGE) en tablas de alto volumen para retención sin bloat.
--   3. Cola de aprobaciones transaccional (aprobaciones_pendientes) con soporte para SELECT ... FOR UPDATE.
--   4. Sin FK rígidas desde tablas forenses hacia inventario u operadores para no bloquear bajas.

CREATE TABLE IF NOT EXISTS esquema_migraciones (
    version      INTEGER PRIMARY KEY,
    nombre       TEXT NOT NULL,
    aplicada_en  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Función de protección append-only (RF-13): impide mutar o borrar registros forenses/auditoría.
CREATE OR REPLACE FUNCTION mdr_impedir_mutacion() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Operación % prohibida sobre la tabla append-only %', TG_OP, TG_TABLE_NAME
        USING ERRCODE = '42501';
END;
$$ LANGUAGE plpgsql;

-- Utilidad segura (SECURITY DEFINER con lista blanca) para crear particiones mensuales.
-- Permite que el rol sin privilegios `mdr_app` asegure la partición del mes sin ser dueño de la tabla.
CREATE OR REPLACE FUNCTION mdr_asegurar_particion_mensual(
    p_tabla TEXT,
    p_fecha DATE
) RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_inicio DATE := date_trunc('month', p_fecha)::DATE;
    v_fin    DATE := (v_inicio + INTERVAL '1 month')::DATE;
    v_nombre TEXT := format('%s_%s', p_tabla, to_char(v_inicio, 'YYYY_MM'));
BEGIN
    IF p_tabla NOT IN ('traza_eventos', 'decisiones', 'conectividad_pruebas') THEN
        RAISE EXCEPTION 'Tabla no permitida para particionado automático: %', p_tabla;
    END IF;
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
        v_nombre, p_tabla, v_inicio, v_fin
    );
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdr_app') THEN
        IF p_tabla = 'traza_eventos' THEN
            EXECUTE format('GRANT SELECT, INSERT ON TABLE %I TO mdr_app', v_nombre);
            EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON TABLE %I FROM mdr_app', v_nombre);
        ELSE
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %I TO mdr_app', v_nombre);
        END IF;
    END IF;
END;
$$;

-- ============================================================================
-- DOMINIO 1: Evidencia forense, decisiones, aprobaciones y contenciones
-- ============================================================================

CREATE SEQUENCE IF NOT EXISTS traza_eventos_indice_seq AS BIGINT START WITH 1 INCREMENT BY 1;

CREATE TABLE IF NOT EXISTS traza_eventos (
    indice         BIGINT NOT NULL DEFAULT nextval('traza_eventos_indice_seq'),
    creado_en      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    tipo           TEXT NOT NULL,
    payload        JSONB NOT NULL,
    hash_anterior  CHAR(64) NOT NULL,
    hash           CHAR(64) NOT NULL,
    firma_hmac     CHAR(64),
    PRIMARY KEY (creado_en, indice)
) PARTITION BY RANGE (creado_en);

CREATE TABLE IF NOT EXISTS traza_eventos_default PARTITION OF traza_eventos DEFAULT;
CREATE INDEX IF NOT EXISTS idx_traza_eventos_tipo_fecha ON traza_eventos (tipo, creado_en DESC);
CREATE INDEX IF NOT EXISTS idx_traza_eventos_indice ON traza_eventos (indice DESC);
CREATE INDEX IF NOT EXISTS idx_traza_eventos_hash ON traza_eventos (hash);

DROP TRIGGER IF EXISTS trg_traza_eventos_inmutable ON traza_eventos;
CREATE TRIGGER trg_traza_eventos_inmutable
    BEFORE UPDATE OR DELETE ON traza_eventos
    FOR EACH ROW EXECUTE FUNCTION mdr_impedir_mutacion();

CREATE TABLE IF NOT EXISTS decisiones (
    indice                BIGINT NOT NULL,
    timestamp             TIMESTAMPTZ NOT NULL,
    id_decision           TEXT NOT NULL,
    id_alerta             TEXT,
    activo                TEXT NOT NULL,
    zona                  TEXT,
    servicio              TEXT,
    origen_ip             INET,
    origen_prefijo        CIDR,
    origen_pais           CHAR(2),
    origen_asn            INTEGER,
    origen_clasificacion  TEXT,
    familia               TEXT,
    clase                 TEXT NOT NULL,
    prioridad             SMALLINT NOT NULL,
    confianza             REAL,
    mitre_tecnicas        TEXT[] NOT NULL DEFAULT '{}',
    accion_propuesta      TEXT,
    accion_final          TEXT,
    resultado_filtro      TEXT,
    requiere_humano       BOOLEAN NOT NULL DEFAULT FALSE,
    veredicto             TEXT,
    veredicto_por         TEXT,
    decidido_en           TIMESTAMPTZ,
    espera_humana_s       REAL,
    ejecucion_exito       BOOLEAN,
    verificado            BOOLEAN,
    fallo_clase           TEXT,
    justificacion         TEXT,
    version_justificador  TEXT,
    correlacion           JSONB,
    detalle               JSONB NOT NULL DEFAULT '{}'::JSONB,
    PRIMARY KEY (timestamp, indice)
) PARTITION BY RANGE (timestamp);

CREATE TABLE IF NOT EXISTS decisiones_default PARTITION OF decisiones DEFAULT;
CREATE INDEX IF NOT EXISTS idx_decisiones_indice ON decisiones (indice DESC);
CREATE INDEX IF NOT EXISTS idx_decisiones_id_decision ON decisiones (id_decision);
CREATE INDEX IF NOT EXISTS idx_decisiones_activo_ts ON decisiones (activo, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_decisiones_origen_ip ON decisiones (origen_ip);
CREATE INDEX IF NOT EXISTS idx_decisiones_origen_prefijo ON decisiones (origen_prefijo);
CREATE INDEX IF NOT EXISTS idx_decisiones_familia_clase ON decisiones (familia, clase);
CREATE INDEX IF NOT EXISTS idx_decisiones_mitre_gin ON decisiones USING GIN (mitre_tecnicas);
CREATE INDEX IF NOT EXISTS idx_decisiones_pendientes ON decisiones (prioridad DESC, timestamp ASC)
    WHERE requiere_humano = TRUE AND veredicto IS NULL;

CREATE TABLE IF NOT EXISTS aprobaciones_pendientes (
    decision_indice   BIGINT PRIMARY KEY,
    id_decision       TEXT NOT NULL,
    encolado_en       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sla_seg           INTEGER NOT NULL DEFAULT 900,
    estado            TEXT NOT NULL DEFAULT 'pendiente'
                      CHECK (estado IN ('pendiente', 'ejecutando', 'resuelta', 'expirada')),
    paso              INTEGER NOT NULL DEFAULT 1,
    severidad         SMALLINT NOT NULL DEFAULT 3,
    activo            TEXT NOT NULL,
    origen_ip         INET,
    accion_propuesta  TEXT,
    opciones          JSONB NOT NULL DEFAULT '[]'::JSONB,
    bloqueada_por     TEXT,
    resuelta_en       TIMESTAMPTZ,
    veredicto         TEXT,
    operador_nombre   TEXT
);

CREATE INDEX IF NOT EXISTS idx_aprobaciones_activas ON aprobaciones_pendientes (severidad DESC, encolado_en ASC)
    WHERE estado = 'pendiente';

CREATE TABLE IF NOT EXISTS contenciones (
    id                BIGSERIAL PRIMARY KEY,
    decision_indice   BIGINT,
    origen_tipo       TEXT NOT NULL DEFAULT 'decision'
                      CHECK (origen_tipo IN ('decision', 'maniobra')),
    accion_id         TEXT NOT NULL,
    nodo_objetivo     TEXT NOT NULL,
    nodo_ip           INET,
    backend           TEXT,
    params            JSONB NOT NULL DEFAULT '{}'::JSONB,
    escalada          BOOLEAN NOT NULL DEFAULT FALSE,
    estado            TEXT NOT NULL DEFAULT 'activa'
                      CHECK (estado IN ('activa', 'revertida', 'expirada', 'perdida')),
    aplicada_en       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expira_en         TIMESTAMPTZ,
    revertida_en      TIMESTAMPTZ,
    revertida_por     TEXT,
    motivo_reversion  TEXT,
    reversion_indice  BIGINT
);

CREATE INDEX IF NOT EXISTS idx_contenciones_activas ON contenciones (aplicada_en DESC)
    WHERE estado = 'activa';
CREATE INDEX IF NOT EXISTS idx_contenciones_expira ON contenciones (expira_en ASC)
    WHERE estado = 'activa' AND expira_en IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_contenciones_decision ON contenciones (decision_indice);

-- ============================================================================
-- DOMINIO 2: Investigación (casos, notas y watchlist)
-- ============================================================================

CREATE TABLE IF NOT EXISTS casos (
    clave           TEXT PRIMARY KEY,
    ambito          TEXT NOT NULL CHECK (ambito IN ('decision', 'incidente')),
    estado          TEXT NOT NULL DEFAULT 'nuevo'
                    CHECK (estado IN ('nuevo', 'en_revision', 'resuelto')),
    asignado        TEXT,
    actualizado_en  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_casos_estado ON casos (estado, actualizado_en DESC);

CREATE TABLE IF NOT EXISTS caso_notas (
    id               BIGSERIAL PRIMARY KEY,
    caso_clave       TEXT NOT NULL REFERENCES casos(clave) ON DELETE CASCADE,
    texto            TEXT NOT NULL,
    operador_id      BIGINT,
    operador_nombre  TEXT,
    creado_en        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    evento_indice    BIGINT
);

CREATE INDEX IF NOT EXISTS idx_caso_notas_clave ON caso_notas (caso_clave, creado_en ASC);

CREATE TABLE IF NOT EXISTS watchlist (
    indicador        CIDR PRIMARY KEY,
    nota             TEXT NOT NULL DEFAULT '',
    operador_id      BIGINT,
    operador_nombre  TEXT,
    agregado_en      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_watchlist_gist ON watchlist USING GIST (indicador inet_ops);

-- ============================================================================
-- DOMINIO 3: Configuración operativa y conectividad
-- ============================================================================

CREATE TABLE IF NOT EXISTS equipos_inventario (
    nombre           TEXT PRIMARY KEY,
    ip               INET,
    zona             TEXT,
    papel            TEXT,
    backend          TEXT,
    transporte       TEXT,
    puerto_ssh       SMALLINT DEFAULT 22,
    usuario_ssh      TEXT,
    huella_host      TEXT,
    estado_alta      TEXT NOT NULL DEFAULT 'pendiente'
                     CHECK (estado_alta IN ('pendiente', 'verificado', 'bloqueada')),
    ttl_defecto_min  INTEGER,
    politica_equipo  JSONB NOT NULL DEFAULT '{}'::JSONB,
    activo           BOOLEAN NOT NULL DEFAULT TRUE,
    actualizado_en   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actualizado_por  TEXT
);

CREATE SEQUENCE IF NOT EXISTS conectividad_pruebas_id_seq AS BIGINT START WITH 1 INCREMENT BY 1;

CREATE TABLE IF NOT EXISTS conectividad_pruebas (
    id               BIGINT NOT NULL DEFAULT nextval('conectividad_pruebas_id_seq'),
    probado_en       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    equipo_nombre    TEXT NOT NULL,
    ok               BOOLEAN NOT NULL,
    fallo_clase      TEXT,
    latencia_ms      INTEGER,
    detalle          JSONB NOT NULL DEFAULT '{}'::JSONB,
    operador_nombre  TEXT,
    PRIMARY KEY (probado_en, id)
) PARTITION BY RANGE (probado_en);

CREATE TABLE IF NOT EXISTS conectividad_pruebas_default PARTITION OF conectividad_pruebas DEFAULT;
CREATE INDEX IF NOT EXISTS idx_conectividad_pruebas_equipo ON conectividad_pruebas (equipo_nombre, probado_en DESC);

CREATE TABLE IF NOT EXISTS politica_operativa (
    dimension        TEXT NOT NULL CHECK (dimension IN ('familia', 'zona', 'activo')),
    clave            TEXT NOT NULL,
    automatizacion   TEXT NOT NULL CHECK (automatizacion IN ('automatica_si_confianza', 'humano_siempre')),
    actualizado_en   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actualizado_por  TEXT,
    PRIMARY KEY (dimension, clave)
);

CREATE TABLE IF NOT EXISTS politica_versiones (
    version         INTEGER PRIMARY KEY,
    yaml_contenido  TEXT NOT NULL,
    sha256          CHAR(64) NOT NULL,
    aprobado_por    TEXT,
    estado          TEXT NOT NULL DEFAULT 'borrador'
                    CHECK (estado IN ('borrador', 'activa', 'archivada')),
    creado_en       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- DOMINIO 4: Identidad, auditoría inmutable y estado del sistema
-- ============================================================================

CREATE TABLE IF NOT EXISTS operadores (
    id         BIGSERIAL PRIMARY KEY,
    nombre     TEXT NOT NULL UNIQUE,
    rol        TEXT NOT NULL CHECK (rol IN ('analista', 'operador', 'admin')),
    activo     BOOLEAN NOT NULL DEFAULT TRUE,
    creado_en  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS operador_tokens (
    id           BIGSERIAL PRIMARY KEY,
    operador_id  BIGINT NOT NULL REFERENCES operadores(id) ON DELETE CASCADE,
    etiqueta     TEXT NOT NULL DEFAULT 'principal',
    token_hash   TEXT NOT NULL UNIQUE,
    creado_en    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expira_en    TIMESTAMPTZ,
    revocado_en  TIMESTAMPTZ,
    ultimo_uso   TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_operador_tokens_activos ON operador_tokens (operador_id)
    WHERE revocado_en IS NULL;

CREATE TABLE IF NOT EXISTS auditoria_cambios (
    id               BIGSERIAL PRIMARY KEY,
    categoria        TEXT NOT NULL
                     CHECK (categoria IN ('politica', 'conectividad', 'maniobra', 'operador', 'pausa', 'sistema')),
    dimension        TEXT,
    clave            TEXT,
    antes            JSONB,
    despues          JSONB,
    motivo           TEXT,
    operador_id      BIGINT,
    operador_nombre  TEXT,
    creado_en        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    evento_indice    BIGINT
);

CREATE INDEX IF NOT EXISTS idx_auditoria_categoria_fecha ON auditoria_cambios (categoria, creado_en DESC);

DROP TRIGGER IF EXISTS trg_auditoria_cambios_inmutable ON auditoria_cambios;
CREATE TRIGGER trg_auditoria_cambios_inmutable
    BEFORE UPDATE OR DELETE ON auditoria_cambios
    FOR EACH ROW EXECUTE FUNCTION mdr_impedir_mutacion();

CREATE TABLE IF NOT EXISTS estado_sistema (
    clave            TEXT PRIMARY KEY,
    valor            JSONB NOT NULL,
    actualizado_en   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actualizado_por  TEXT
);

-- Particiones iniciales del mes actual y siguiente para arrancar listos en producción.
SELECT mdr_asegurar_particion_mensual('traza_eventos', CURRENT_DATE);
SELECT mdr_asegurar_particion_mensual('traza_eventos', (CURRENT_DATE + INTERVAL '1 month')::DATE);
SELECT mdr_asegurar_particion_mensual('decisiones', CURRENT_DATE);
SELECT mdr_asegurar_particion_mensual('decisiones', (CURRENT_DATE + INTERVAL '1 month')::DATE);
SELECT mdr_asegurar_particion_mensual('conectividad_pruebas', CURRENT_DATE);
SELECT mdr_asegurar_particion_mensual('conectividad_pruebas', (CURRENT_DATE + INTERVAL '1 month')::DATE);

INSERT INTO esquema_migraciones (version, nombre)
VALUES (1, '001_inicial_pg')
ON CONFLICT (version) DO NOTHING;
