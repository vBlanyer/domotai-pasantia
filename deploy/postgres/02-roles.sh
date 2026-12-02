#!/bin/sh
# Crea el rol de aplicación `mdr_app` con mínimo privilegio:
# - SELECT, INSERT, UPDATE, DELETE en tablas operativas.
# - SOLO SELECT e INSERT en las tablas forenses append-only (`traza_eventos`, `auditoria_cambios`).
set -eu

PASS="${MDR_APP_PASS:-mdr_app_dev}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v app_pass="$PASS" <<'SQL'
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mdr_app') THEN
        CREATE ROLE mdr_app LOGIN PASSWORD 'temporal';
    END IF;
END
$$;
SELECT format('ALTER ROLE mdr_app WITH PASSWORD %L', :'app_pass') \gexec

GRANT CONNECT ON DATABASE mdr TO mdr_app;
GRANT USAGE ON SCHEMA public TO mdr_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO mdr_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO mdr_app;
GRANT EXECUTE ON FUNCTION mdr_asegurar_particion_mensual(TEXT, DATE) TO mdr_app;

-- Inmutabilidad por privilegios además de por trigger (defensa en profundidad, RF-13).
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE traza_eventos, auditoria_cambios FROM mdr_app;
DO $$
DECLARE r RECORD;
BEGIN
    FOR r IN
        SELECT tablename FROM pg_tables
        WHERE schemaname = 'public' AND tablename LIKE 'traza_eventos_%'
    LOOP
        EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON TABLE %I FROM mdr_app', r.tablename);
    END LOOP;
END
$$;
SQL
