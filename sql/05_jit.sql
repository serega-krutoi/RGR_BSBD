CREATE TABLE audit.temp_access_log (
    request_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_time timestamptz NOT NULL,
    caller_role name NOT NULL,
    login_role name NOT NULL,
    operation text NOT NULL CHECK (operation = 'delete_document'),
    segment_id smallint NOT NULL REFERENCES ref.segment (segment_id),
    expires_at timestamptz NOT NULL,
    CONSTRAINT temp_access_ttl CHECK (
        expires_at - request_time BETWEEN interval '1 minute' AND interval '10 minutes'
    )
);
COMMENT ON TABLE audit.temp_access_log IS 'Успешные запросы на временный доступ';
GRANT SELECT ON audit.temp_access_log TO auditor;

CREATE FUNCTION app.jit_state_oid() RETURNS oid
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_oid oid := to_regclass('pg_temp.rgz_jit_access');
BEGIN
    IF v_oid IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM pg_class AS c
        WHERE c.oid = v_oid AND c.relowner = 'app_owner'::regrole
          AND c.relpersistence = 't' AND c.relkind = 'r'
          AND c.relnamespace = pg_my_temp_schema()
    ) THEN
        RAISE insufficient_privilege USING MESSAGE = 'Недоверенное хранилище временных прав';
    END IF;
    RETURN v_oid;
END;
$$;
COMMENT ON FUNCTION app.jit_state_oid() IS 'Проверяет владельца служебной временной таблицы';

CREATE FUNCTION app.request_temp_privilege(operation_name text, duration_min integer)
RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_role name := app.active_role();
    v_operation text := lower(btrim(operation_name));
    v_segment smallint := app.current_segment_id();
    v_at timestamptz;
    v_until timestamptz;
BEGIN
    IF v_role <> 'app_writer' OR NOT pg_has_role(session_user, 'app_writer', 'MEMBER')
       OR v_operation IS DISTINCT FROM 'delete_document' OR v_segment IS NULL THEN
        RAISE insufficient_privilege USING MESSAGE = 'Временный доступ к операции запрещён';
    END IF;
    IF duration_min IS NULL OR duration_min NOT BETWEEN 1 AND 10 THEN
        RAISE invalid_parameter_value USING MESSAGE = 'Срок доступа должен быть от 1 до 10 минут';
    END IF;

    IF app.jit_state_oid() IS NULL THEN
        CREATE TEMP TABLE pg_temp.rgz_jit_access (
            operation text PRIMARY KEY,
            login_role name NOT NULL,
            caller_role name NOT NULL,
            segment_id smallint NOT NULL,
            expires_at timestamptz NOT NULL
        ) ON COMMIT PRESERVE ROWS;
        REVOKE ALL ON pg_temp.rgz_jit_access FROM PUBLIC;
        COMMENT ON TABLE pg_temp.rgz_jit_access IS 'Временные права текущего соединения';
    END IF;

    v_at := clock_timestamp();
    v_until := v_at + make_interval(mins => duration_min);
    INSERT INTO pg_temp.rgz_jit_access (operation, login_role, caller_role, segment_id, expires_at)
    VALUES (v_operation, session_user, v_role, v_segment, v_until)
    ON CONFLICT (operation) DO UPDATE
    SET login_role = excluded.login_role, caller_role = excluded.caller_role,
        segment_id = excluded.segment_id, expires_at = excluded.expires_at;

    INSERT INTO audit.temp_access_log
        (request_time, caller_role, login_role, operation, segment_id, expires_at)
    VALUES (v_at, v_role, session_user, v_operation, v_segment, v_until);

    RETURN v_until;
END;
$$;
COMMENT ON FUNCTION app.request_temp_privilege(text, integer) IS 'Запрашивает право удаления на срок 1–10 минут';

CREATE FUNCTION app.delete_document(p_document_id uuid) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_role name := app.active_role();
    v_segment smallint := app.current_segment_id();
    v_until timestamptz;
    v_deleted uuid;
BEGIN
    IF v_role <> 'app_writer' OR NOT pg_has_role(session_user, 'app_writer', 'MEMBER')
       OR v_segment IS NULL OR app.jit_state_oid() IS NULL THEN
        RAISE insufficient_privilege USING MESSAGE = 'Временное право на удаление не выдано';
    END IF;

    SELECT j.expires_at INTO v_until
    FROM pg_temp.rgz_jit_access AS j
    WHERE j.operation = 'delete_document' AND j.login_role = session_user
      AND j.caller_role = v_role AND j.segment_id = v_segment;

    IF v_until IS NULL OR clock_timestamp() >= v_until THEN
        RAISE insufficient_privilege USING MESSAGE = 'Временное право на удаление истекло или отсутствует';
    END IF;

    PERFORM 1 FROM app.documents AS d
    WHERE d.document_id = p_document_id AND d.segment_id = v_segment
      AND d.lifecycle_status = 'ACTIVE'
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE no_data_found USING MESSAGE = 'Активный документ в разрешённом филиале не найден';
    END IF;

    DELETE FROM app.documents AS d
    WHERE d.document_id = p_document_id AND d.segment_id = v_segment
      AND clock_timestamp() < v_until
    RETURNING d.document_id INTO v_deleted;
    IF NOT FOUND THEN
        RAISE insufficient_privilege USING MESSAGE = 'Временное право на удаление истекло';
    END IF;
    RETURN v_deleted;
END;
$$;
COMMENT ON FUNCTION app.delete_document(uuid) IS 'Удаление из своего филиала только в пределах срока JIT';
GRANT EXECUTE ON FUNCTION app.request_temp_privilege(text, integer), app.delete_document(uuid) TO app_writer;
