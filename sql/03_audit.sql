CREATE TABLE audit.login_log (
    log_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login_time timestamptz NOT NULL DEFAULT clock_timestamp(),
    username name NOT NULL,
    client_ip inet,
    backend_pid integer NOT NULL
);
CREATE TABLE audit.row_change_log (
    change_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    change_time timestamptz NOT NULL DEFAULT clock_timestamp(),
    table_name text NOT NULL,
    operation text NOT NULL CHECK (operation IN ('INSERT', 'UPDATE', 'DELETE')),
    login_role name NOT NULL,
    caller_role name NOT NULL,
    entity_id uuid NOT NULL,
    segment_id smallint NOT NULL,
    old_row jsonb,
    new_row jsonb,
    CONSTRAINT row_change_shape CHECK (
        (operation = 'INSERT' AND old_row IS NULL AND new_row IS NOT NULL)
        OR (operation = 'UPDATE' AND old_row IS NOT NULL AND new_row IS NOT NULL)
        OR (operation = 'DELETE' AND old_row IS NOT NULL AND new_row IS NULL)
    )
);
CREATE INDEX row_change_time_idx ON audit.row_change_log (change_time);
CREATE TABLE audit.row_change_log_archive (
    LIKE audit.row_change_log INCLUDING CONSTRAINTS,
    archived_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (change_id)
);
COMMENT ON TABLE audit.login_log IS 'Регистрация входов, инициализированных SQL-клиентом';
COMMENT ON TABLE audit.row_change_log IS 'Действующий журнал маскированных снимков';
COMMENT ON TABLE audit.row_change_log_archive IS 'Архив с сохранением идентификаторов событий';
COMMENT ON INDEX audit.row_change_time_idx IS 'Отбор событий по возрасту при архивировании';

CREATE FUNCTION app.log_login() RETURNS bigint
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    INSERT INTO audit.login_log (username, client_ip, backend_pid)
    VALUES (session_user, inet_client_addr(), pg_backend_pid())
    RETURNING log_id
$$;
COMMENT ON FUNCTION app.log_login() IS 'Регистрирует вход по атрибутам реальной сессии';
GRANT EXECUTE ON FUNCTION app.log_login()
    TO usr_reader, usr_writer, usr_writer_b1, usr_auditor, usr_dml, usr_security;

CREATE FUNCTION audit.mask_row(p_table text, p_row jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE p_table
        WHEN 'documents' THEN jsonb_build_object(
            'document_id', p_row->'document_id', 'segment_id', p_row->'segment_id',
            'policy_code', p_row->'policy_code', 'retention_deadline', p_row->'retention_deadline',
            'title', '[redacted]', 'subject_id', '[redacted]', 'lifecycle_status', '[redacted]')
        WHEN 'data_subjects' THEN jsonb_build_object(
            'subject_id', p_row->'subject_id', 'segment_id', p_row->'segment_id',
            'first_name', '[redacted]', 'last_name', '[redacted]', 'middle_name', '[redacted]',
            'email', '[redacted]', 'phone_number', '[redacted]', 'consent', '[redacted]')
        WHEN 'document_payloads' THEN jsonb_build_object(
            'document_id', p_row->'document_id', 'segment_id', p_row->'segment_id',
            'payload_size_bytes', p_row->'payload_size_bytes',
            'key_id', '[redacted]', 'encrypted_payload', '[redacted]',
            'integrity_checksum', '[redacted]')
    END
$$;

CREATE FUNCTION audit.log_row_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_id uuid;
    v_segment smallint;
    v_old jsonb;
    v_new jsonb;
    v_row jsonb;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        v_old := audit.mask_row(TG_TABLE_NAME, to_jsonb(OLD));
    END IF;
    IF TG_OP <> 'DELETE' THEN
        v_new := audit.mask_row(TG_TABLE_NAME, to_jsonb(NEW));
    END IF;
    v_row := coalesce(v_new, v_old);
    v_id := coalesce(v_row->>'document_id', v_row->>'subject_id')::uuid;
    v_segment := (v_row->>'segment_id')::smallint;

    INSERT INTO audit.row_change_log
        (table_name, operation, login_role, caller_role, entity_id, segment_id, old_row, new_row)
    VALUES (TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME, TG_OP, session_user, app.active_role(),
            v_id, v_segment, v_old, v_new);
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION audit.mask_row(text, jsonb) IS 'Разрешённый перечень полей и единая маска';
COMMENT ON FUNCTION audit.log_row_change() IS 'Запись маскированной операции от имени владельца';
CREATE TRIGGER documents_audit AFTER INSERT OR UPDATE OR DELETE ON app.documents
FOR EACH ROW EXECUTE FUNCTION audit.log_row_change();
CREATE TRIGGER subjects_audit AFTER INSERT OR UPDATE OR DELETE ON app.data_subjects
FOR EACH ROW EXECUTE FUNCTION audit.log_row_change();
CREATE TRIGGER payloads_audit AFTER INSERT OR UPDATE OR DELETE ON app.document_payloads
FOR EACH ROW EXECUTE FUNCTION audit.log_row_change();
COMMENT ON TRIGGER documents_audit ON app.documents IS 'Маскированный аудит карточек';
COMMENT ON TRIGGER subjects_audit ON app.data_subjects IS 'Маскированный аудит персональных данных';
COMMENT ON TRIGGER payloads_audit ON app.document_payloads IS 'Маскированный аудит содержимого';

CREATE FUNCTION audit.backup_audit_logs(p_days integer) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_count bigint;
BEGIN
    IF p_days IS NULL OR p_days NOT BETWEEN 1 AND 3650 THEN
        RAISE invalid_parameter_value USING MESSAGE = 'Интервал архивации должен быть от 1 до 3650 суток';
    END IF;
    WITH moved AS (
        DELETE FROM audit.row_change_log
        WHERE change_time < clock_timestamp() - make_interval(days => p_days)
        RETURNING change_id, change_time, table_name, operation, login_role,
                  caller_role, entity_id, segment_id, old_row, new_row
    )
    INSERT INTO audit.row_change_log_archive
        (change_id, change_time, table_name, operation, login_role,
         caller_role, entity_id, segment_id, old_row, new_row)
    SELECT change_id, change_time, table_name, operation, login_role,
           caller_role, entity_id, segment_id, old_row, new_row
    FROM moved;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
END;
$$;
COMMENT ON FUNCTION audit.backup_audit_logs(integer) IS 'Атомарный перенос событий старше параметра p_days';
GRANT USAGE ON SCHEMA audit TO auditor, security_admin;
GRANT SELECT ON ALL TABLES IN SCHEMA audit TO auditor;
GRANT EXECUTE ON FUNCTION audit.backup_audit_logs(integer) TO security_admin;
