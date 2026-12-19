\set ON_ERROR_STOP on
\encoding UTF8
\pset pager off
\pset format unaligned
\pset tuples_only on
BEGIN;
SET LOCAL jit = off;
DROP INDEX IF EXISTS app.documents_segment_status_deadline_idx;
\echo PLAN_BASE_BEGIN
\ir 31_plan_query.sql
\echo PLAN_BASE_END

SET SESSION AUTHORIZATION usr_writer;
SET ROLE app_writer;
\echo PLAN_RLS_BEGIN
\ir 31_plan_query.sql
\echo PLAN_RLS_END
RESET ROLE;
RESET SESSION AUTHORIZATION;

CREATE INDEX documents_segment_status_deadline_idx
    ON app.documents (segment_id, lifecycle_status, retention_deadline)
    INCLUDE (document_id);
SET SESSION AUTHORIZATION usr_writer;
SET ROLE app_writer;
\echo PLAN_INDEX_BEGIN
\ir 31_plan_query.sql
\echo PLAN_INDEX_END
RESET ROLE;
RESET SESSION AUTHORIZATION;
ROLLBACK;
