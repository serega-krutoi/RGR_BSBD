\set ON_ERROR_STOP on
\encoding UTF8
\pset pager off

SET SESSION AUTHORIZATION usr_reader;


DO $test$
BEGIN
    BEGIN
        PERFORM policy_code FROM ref.retention_policies;
        RAISE EXCEPTION 'Проверка T01: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS T01 | До активации роли SELECT запрещён | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

SET ROLE app_reader;

DO $test$
BEGIN
    IF (EXISTS (SELECT policy_code FROM ref.retention_policies WHERE policy_code = 'standard_30')
        AND (SELECT count(document_id) > 0 AND bool_and(segment_id = 1 AND lifecycle_status = 'ACTIVE')
             FROM app.documents)) IS NOT TRUE THEN
        RAISE EXCEPTION 'Проверка T02 не пройдена';
    END IF;
    RAISE NOTICE 'PASS T02 | Справочник и активные карточки только филиала 1';
END;
$test$;

DO $test$
BEGIN
    BEGIN
        PERFORM email FROM app.data_subjects;
        RAISE EXCEPTION 'Проверка T03: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS T03 | Чтение закрытого поля запрещено | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
BEGIN
    BEGIN
        PERFORM ok FROM app.register_document('10000000-0000-4000-8000-000000000001', 'standard_30', 'Отказ');
        RAISE EXCEPTION 'Проверка T04: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS T04 | Читатель не может вызвать защищённую операцию | % | %', SQLSTATE, SQLERRM;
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
        CREATE TABLE app.denied_probe (x integer);
        RAISE EXCEPTION 'Проверка T05: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS T05 | DDL прикладной ролью запрещён | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
BEGIN
    BEGIN
        DELETE FROM app.documents WHERE document_id = '30000000-0000-4000-8000-000000000002';
        RAISE EXCEPTION 'Проверка T06: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS T06 | Прямой DELETE запрещён | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
BEGIN
    BEGIN
        UPDATE app.documents SET retention_deadline = clock_timestamp() WHERE document_id = '30000000-0000-4000-8000-000000000002';
        RAISE EXCEPTION 'Проверка T07: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS T07 | Прямой UPDATE срока запрещён | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

RESET ROLE;
DO $test$
BEGIN
    IF (app.log_login() > 0) IS NOT TRUE THEN
        RAISE EXCEPTION 'Проверка T08 не пройдена';
    END IF;
    RAISE NOTICE 'PASS T08 | Зарегистрирован вход с действительным SESSION_USER';
END;
$test$;
SET ROLE app_writer;

DO $test$
BEGIN
    PERFORM app.set_session_ctx(2::smallint, 'usr_writer');
    IF app.current_segment_id() IS DISTINCT FROM 2::smallint
       OR current_setting('app.actor_id') IS DISTINCT FROM 'usr_writer' THEN
        RAISE EXCEPTION 'Контекст не установлен';
    END IF;
    RAISE NOTICE 'PASS T09 | Проверенный контекст филиала 2';
END;
$test$;

DO $test$
BEGIN
    BEGIN
        PERFORM app.set_session_ctx(1::smallint, 'usr_writer');
        RAISE EXCEPTION 'Проверка T10: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS T10 | Установка чужого филиала запрещена | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
BEGIN
    IF (app.current_segment_id() = 2 AND coalesce(current_setting('app.segment_id', true), '') = '') IS NOT TRUE THEN
        RAISE EXCEPTION 'Проверка T11 не пройдена';
    END IF;
    RAISE NOTICE 'PASS T11 | После транзакции работает привязка без контекста';
END;
$test$;

DO $test$
BEGIN
    PERFORM set_config('app.segment_id', '1', true);
    IF app.current_segment_id() IS NOT NULL OR EXISTS (SELECT document_id FROM app.documents)
       OR EXISTS (SELECT segment_id FROM app.v_document_report) THEN
        RAISE EXCEPTION 'Изоляция филиала не подтверждена';
    END IF;
    RAISE NOTICE 'PASS T12 | Несогласованный контекст не открывает строки';
END;
$test$;

DO $test$
DECLARE
    r record;
    created uuid;
    due timestamptz;
BEGIN
    SELECT ok, result_id, message INTO r
    FROM app.register_document('10000000-0000-4000-8000-000000000002', 'standard_30', 'Карточка для теста защиты');
    IF r.ok IS DISTINCT FROM true THEN RAISE EXCEPTION '%', r.message; END IF;
    created := r.result_id;
    SELECT retention_deadline + interval '10 days' INTO due
    FROM app.documents
    WHERE document_id = created AND segment_id = 2
      AND retention_deadline - created_at = interval '30 days';
    IF due IS NULL THEN RAISE EXCEPTION 'Неверный исходный срок'; END IF;
    RAISE NOTICE 'PASS T13 | Успешная регистрация | %', created;

    SELECT ok, result_id, message INTO r
    FROM app.register_document('10000000-0000-4000-8000-000000000002', 'standard_30', ' ');
    IF r.ok IS DISTINCT FROM false THEN RAISE EXCEPTION 'Пустое название принято'; END IF;
    RAISE NOTICE 'PASS T14 | %', r.message;

    SELECT ok, result_id, message INTO r
    FROM app.register_document('10000000-0000-4000-8000-000000000001', 'standard_30', 'Чужой субъект');
    IF r.ok IS DISTINCT FROM false THEN RAISE EXCEPTION 'Субъект другого филиала принят'; END IF;
    RAISE NOTICE 'PASS T15 | RLS действует внутри функции | %', r.message;

    SELECT ok, result_id, message INTO r FROM app.extend_retention(created, due);
    IF r.ok IS DISTINCT FROM true OR NOT EXISTS (
        SELECT document_id FROM app.documents WHERE document_id = created AND retention_deadline = due
    ) THEN RAISE EXCEPTION 'Срок не продлён'; END IF;
    RAISE NOTICE 'PASS T16 | %', r.message;

    SELECT ok, result_id, message INTO r FROM app.extend_retention(created, due);
    IF r.ok IS DISTINCT FROM false THEN RAISE EXCEPTION 'Повтор даты разрешён'; END IF;
    RAISE NOTICE 'PASS T17 | %', r.message;
END;
$test$;

RESET ROLE;
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION usr_dml;
SET ROLE dml_admin;

DO $test$
BEGIN
    BEGIN
        INSERT INTO app.documents (subject_id, policy_code, title, created_at, updated_at, retention_deadline, segment_id)
        VALUES ('10000000-0000-4000-8000-000000000001', 'standard_30', 'Запись вне филиала', now(), now(), now(), 1);
        RAISE EXCEPTION 'Проверка T18: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS T18 | DML администратора ограничен своим филиалом | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
BEGIN
    BEGIN
        UPDATE app.v_working_documents SET lifecycle_status = 'ARCHIVED' WHERE document_id = '30000000-0000-4000-8000-000000000002';
        RAISE EXCEPTION 'Проверка T19: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '44000' THEN
        RAISE NOTICE 'PASS T19 | WITH CHECK OPTION запрещает вывести строку из представления | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
DECLARE
    v_id uuid;
BEGIN
    INSERT INTO app.documents (subject_id, policy_code, title, created_at, updated_at, retention_deadline, segment_id)
    VALUES ('10000000-0000-4000-8000-000000000002', 'standard_30', 'Регламентный DML', now(), now(), now() + interval '1 day', 2)
    RETURNING document_id INTO v_id;
    UPDATE app.v_working_documents SET retention_deadline = retention_deadline + interval '1 day'
    WHERE document_id = v_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'Обновление представления не выполнено'; END IF;
    DELETE FROM app.documents WHERE document_id = v_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'Удаление не выполнено'; END IF;
    RAISE NOTICE 'PASS T20 | Регламентный INSERT, UPDATE через VIEW и DELETE в своём филиале';
END;
$test$;

RESET ROLE;
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION usr_auditor;
SET ROLE auditor;

DO $test$
BEGIN
    IF ((SELECT count(segment_id) FROM app.v_document_report) = 2) IS NOT TRUE THEN
        RAISE EXCEPTION 'Проверка T21 не пройдена';
    END IF;
    RAISE NOTICE 'PASS T21 | Аудитор видит оба филиала через агрегатное представление';
END;
$test$;

DO $test$
BEGIN
    BEGIN
        DELETE FROM audit.function_calls;
        RAISE EXCEPTION 'Проверка T22: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS T22 | DML аудитора в журнале запрещён | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

DO $test$
BEGIN
    IF (EXISTS (SELECT call_id FROM audit.function_calls WHERE function_name = 'app.register_document' AND success)
        AND EXISTS (SELECT call_id FROM audit.function_calls WHERE function_name = 'app.register_document' AND error_code = 'P2001')
        AND NOT EXISTS (SELECT call_id FROM audit.function_calls WHERE input_params ? 'title')) IS NOT TRUE THEN
        RAISE EXCEPTION 'Проверка T23 не пройдена';
    END IF;
    RAISE NOTICE 'PASS T23 | Функции зарегистрировали успех и отказ';
END;
$test$;

DO $test$
BEGIN
    IF (EXISTS (SELECT log_id FROM audit.login_log WHERE username = 'usr_writer')
        AND EXISTS (SELECT change_id FROM audit.row_change_log
                    WHERE table_name = 'app.data_subjects' AND new_row->>'email' = '[redacted]')
        AND EXISTS (SELECT change_id FROM audit.row_change_log
                    WHERE table_name = 'app.document_payloads' AND new_row->>'encrypted_payload' = '[redacted]')) IS NOT TRUE THEN
        RAISE EXCEPTION 'Проверка T24 не пройдена';
    END IF;
    RAISE NOTICE 'PASS T24 | Запись подключения и единая маска PII подтверждены';
END;
$test$;

DO $test$
BEGIN
    BEGIN
        PERFORM audit.backup_audit_logs(30);
        RAISE EXCEPTION 'Проверка T25: команда ошибочно разрешена';
    EXCEPTION WHEN SQLSTATE '42501' THEN
        RAISE NOTICE 'PASS T25 | Аудитор не может архивировать журнал | % | %', SQLSTATE, SQLERRM;
    END;
END;
$test$;

RESET ROLE;
RESET SESSION AUTHORIZATION;

INSERT INTO audit.row_change_log
    (change_time, table_name, operation, login_role, caller_role, entity_id, segment_id, new_row)
VALUES (clock_timestamp() - interval '90 days', 'app.documents', 'INSERT',
        session_user, current_user, '30000000-0000-4000-8000-000000000002', 2, '{"title":"[redacted]","fixture":"archive_demo"}');

SET SESSION AUTHORIZATION usr_security;
SET ROLE security_admin;

DO $test$
BEGIN
    IF (audit.backup_audit_logs(30) >= 1) IS NOT TRUE THEN
        RAISE EXCEPTION 'Проверка T26 не пройдена';
    END IF;
    RAISE NOTICE 'PASS T26 | Обслуживающая функция перенесла устаревшие события';
END;
$test$;

RESET ROLE;
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION usr_auditor;
SET ROLE auditor;

DO $test$
BEGIN
    IF (EXISTS (SELECT change_id FROM audit.row_change_log_archive WHERE new_row->>'fixture' = 'archive_demo')
        AND NOT EXISTS (SELECT change_id FROM audit.row_change_log WHERE new_row->>'fixture' = 'archive_demo')
        AND EXISTS (SELECT change_id FROM audit.row_change_log WHERE change_time > clock_timestamp() - interval '1 day')) IS NOT TRUE THEN
        RAISE EXCEPTION 'Проверка T27 не пройдена';
    END IF;
    RAISE NOTICE 'PASS T27 | После переноса старые события в архиве, свежие в основном журнале';
END;
$test$;

RESET ROLE;
RESET SESSION AUTHORIZATION;

