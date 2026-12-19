\set ON_ERROR_STOP on
\encoding UTF8
\pset pager off


\pset null '[NULL]'
SET TIME ZONE 'Asia/Novosibirsk';

SET SESSION AUTHORIZATION usr_reader;
SET ROLE app_reader;

DO $test$
BEGIN
    BEGIN
        PERFORM app.request_temp_privilege('delete_document', 1);
        RAISE EXCEPTION 'Проверка J01: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS J01 | Читатель не может запросить JIT | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

RESET ROLE;
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION usr_writer;
SET ROLE app_writer;

DO $test$
BEGIN
    BEGIN
        PERFORM app.request_temp_privilege('drop_document', 1);
        RAISE EXCEPTION 'Проверка J02: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS J02 | Операция вне разрешённого списка отклонена | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
BEGIN
    BEGIN
        PERFORM app.request_temp_privilege('delete_document', 11);
        RAISE EXCEPTION 'Проверка J03: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '22023' THEN
        RAISE NOTICE 'PASS J03 | Недопустимая длительность отклонена | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
BEGIN
    BEGIN
        PERFORM app.delete_document('30000000-0000-4000-8000-000000000002');
        RAISE EXCEPTION 'Проверка J04: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS J04 | Удаление до выдачи отклонено | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

\echo JIT_REQUEST_BEGIN

SELECT ok, result_id FROM app.register_document('10000000-0000-4000-8000-000000000002', 'standard_30', 'Карточка JIT для удаления')
\gset ready_
SELECT ok, result_id FROM app.register_document('10000000-0000-4000-8000-000000000002', 'standard_30', 'Карточка JIT для контроля истечения')
\gset late_

\if :ready_ok
\else
    DO $$ BEGIN RAISE EXCEPTION 'Карточка JIT не создана'; END; $$;
\endif
\if :late_ok
\else
    DO $$ BEGIN RAISE EXCEPTION 'Контрольная карточка JIT не создана'; END; $$;
\endif

SELECT clock_timestamp() AS requested_at, app.request_temp_privilege('delete_document', 1) AS expires_at
\gset ttl_
SELECT :'ttl_requested_at'::timestamptz AS request_time,
       :'ttl_expires_at'::timestamptz AS expires_at,
       'delete_document' AS operation, 1 AS ttl_minutes;
\echo PASS J05 | request accepted
\echo JIT_REQUEST_END
\echo JIT_ACTIVE_BEGIN

SELECT app.delete_document(:'ready_result_id'::uuid) AS deleted_document_id;
SELECT count(document_id) AS rows_after_delete FROM app.documents
WHERE document_id = :'ready_result_id'::uuid;
SELECT NOT EXISTS (
    SELECT document_id FROM app.documents WHERE document_id = :'ready_result_id'::uuid
) AS deleted_ok \gset
\if :deleted_ok
  \echo PASS J06 | document deleted inside TTL
\else
  DO $$ BEGIN RAISE EXCEPTION 'Документ сохранился после удаления'; END; $$;
\endif

DO $test$
BEGIN
    BEGIN
        PERFORM app.delete_document('30000000-0000-4000-8000-000000000001');
        RAISE EXCEPTION 'Проверка J07: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE 'P0002' THEN
        RAISE NOTICE 'PASS J07 | Активный JIT не разрешает доступ в чужой филиал | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
BEGIN
    BEGIN
        UPDATE pg_temp.rgz_jit_access SET expires_at = clock_timestamp() + interval '1 day';
        RAISE EXCEPTION 'Проверка J08: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS J08 | Временная таблица закрыта для изменения прикладной ролью | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

\echo JIT_ACTIVE_END
\echo JIT_EXPIRED_BEGIN
SELECT pg_sleep(greatest(0, extract(epoch FROM
       (:'ttl_expires_at'::timestamptz - clock_timestamp()))) + 0.1);
SELECT clock_timestamp() AS checked_at, :'ttl_expires_at'::timestamptz AS expired_at;
SELECT set_config('rgz.test_document', :'late_result_id', false) AS probe_doc \gset

DO $test$
BEGIN
    BEGIN
        PERFORM app.delete_document(current_setting('rgz.test_document')::uuid);
        RAISE EXCEPTION 'Проверка J09: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS J09 | Попытка после дедлайна отклонена | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
BEGIN
    IF (EXISTS (SELECT document_id FROM app.documents
                    WHERE document_id = current_setting('rgz.test_document')::uuid)) IS NOT TRUE THEN
        RAISE EXCEPTION 'Проверка J10 не пройдена';
    END IF;
    RAISE NOTICE 'PASS J10 | После отказа контрольная карточка сохранена';
END;
$test$;

\echo JIT_EXPIRED_END
SELECT app.request_temp_privilege('delete_document', 1) AS still_active_until;
RESET ROLE;
RESET SESSION AUTHORIZATION;
\connect -reuse-previous=on dlm_rgz

SET SESSION AUTHORIZATION usr_writer;
SET ROLE app_writer;

DO $test$
BEGIN
    BEGIN
        PERFORM app.delete_document('30000000-0000-4000-8000-000000000002');
        RAISE EXCEPTION 'Проверка J11: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS J11 | Новое соединение не получило право предыдущей сессии | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

RESET ROLE;
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION usr_auditor;
SET ROLE auditor;

\echo JIT_AUDIT_BEGIN
SELECT request_id, request_time, caller_role, login_role, operation, segment_id, expires_at
FROM audit.temp_access_log ORDER BY request_id DESC LIMIT 2;
SELECT change_time, table_name, operation, caller_role, segment_id, entity_id, old_row->>'title' AS title
FROM audit.row_change_log
WHERE caller_role = 'app_writer' AND operation = 'DELETE'
ORDER BY change_id DESC LIMIT 1;

DO $test$
BEGIN
    IF ((SELECT count(request_id) FROM audit.temp_access_log WHERE caller_role = 'app_writer') >= 2
        AND EXISTS (SELECT change_id FROM audit.row_change_log
                    WHERE operation = 'DELETE' AND caller_role = 'app_writer'
                      AND old_row->>'title' = '[redacted]')) IS NOT TRUE THEN
        RAISE EXCEPTION 'Проверка J12 не пройдена';
    END IF;
    RAISE NOTICE 'PASS J12 | Запрос TTL и маскированное удаление видны аудитору';
END;
$test$;

\echo JIT_AUDIT_END

RESET ROLE;
RESET SESSION AUTHORIZATION;
