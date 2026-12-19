\set ON_ERROR_STOP on
\encoding UTF8
\if :{?with_pgaudit}
\else
  \set with_pgaudit true
\endif

BEGIN;
DO $$
BEGIN
    IF current_setting('server_version_num')::integer < 140000
       OR session_user <> 'postgres' OR current_database() <> 'dlm_rgz' THEN
        RAISE EXCEPTION 'Требуется PostgreSQL 14+, вход postgres и чистая база dlm_rgz';
    END IF;
END;
$$;

CREATE ROLE app_owner NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS;
CREATE ROLE app_reader NOLOGIN NOINHERIT;
CREATE ROLE app_writer NOLOGIN NOINHERIT;
CREATE ROLE auditor NOLOGIN NOINHERIT;
CREATE ROLE ddl_admin NOLOGIN NOINHERIT;
CREATE ROLE dml_admin NOLOGIN NOINHERIT;
CREATE ROLE security_admin NOLOGIN NOINHERIT;

CREATE ROLE usr_reader LOGIN NOINHERIT;
CREATE ROLE usr_writer LOGIN NOINHERIT;
CREATE ROLE usr_writer_b1 LOGIN NOINHERIT;
CREATE ROLE usr_auditor LOGIN NOINHERIT;
CREATE ROLE usr_dml LOGIN NOINHERIT;
CREATE ROLE usr_security LOGIN NOINHERIT;
GRANT app_reader TO usr_reader;
GRANT app_writer TO usr_writer, usr_writer_b1;
GRANT auditor TO usr_auditor;
GRANT dml_admin TO usr_dml;
GRANT security_admin TO usr_security;
GRANT app_owner TO ddl_admin;

REVOKE ALL ON DATABASE dlm_rgz FROM PUBLIC;
GRANT CONNECT ON DATABASE dlm_rgz
    TO usr_reader, usr_writer, usr_writer_b1, usr_auditor, usr_dml, usr_security;
GRANT TEMPORARY ON DATABASE dlm_rgz TO app_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE EXTENSION pgcrypto WITH SCHEMA public;
\if :with_pgaudit
  CREATE EXTENSION pgaudit WITH SCHEMA public;
\endif
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner REVOKE ALL ON SEQUENCES FROM PUBLIC;

CREATE SCHEMA app AUTHORIZATION app_owner;
CREATE SCHEMA ref AUTHORIZATION app_owner;
CREATE SCHEMA audit AUTHORIZATION app_owner;
CREATE SCHEMA stg AUTHORIZATION app_owner;
REVOKE ALL ON SCHEMA app, ref, audit, stg FROM PUBLIC;
COMMENT ON SCHEMA app IS 'Прикладные данные DLM';
COMMENT ON SCHEMA ref IS 'Справочники и доверенная привязка учётных записей';
COMMENT ON SCHEMA audit IS 'Журналы вызовов, изменений, входа и временного доступа';
COMMENT ON SCHEMA stg IS 'Буфер пакетной загрузки';

SET LOCAL ROLE app_owner;
\ir 01_model.sql
\ir 02_rls.sql
\ir 03_audit.sql
\ir 04_functions.sql
\ir 05_jit.sql
RESET ROLE;
\ir 06_seed.sql
\ir 07_index.sql
\if :with_pgaudit
  ALTER DATABASE dlm_rgz SET pgaudit.log = 'ddl,role';
  ALTER DATABASE dlm_rgz SET pgaudit.log_parameter = off;
\endif
COMMIT;

