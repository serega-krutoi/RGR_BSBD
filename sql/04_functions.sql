CREATE FUNCTION app.register_document(
    p_subject_id uuid, p_policy_code varchar, p_title text
) RETURNS TABLE (ok boolean, result_id uuid, message text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $$
DECLARE
    v_at timestamptz := clock_timestamp();
    v_caller name := coalesce(nullif(current_setting('role'), 'none'), session_user);
    v_segment smallint := app.current_segment_id();
    v_policy text := btrim(p_policy_code);
    v_title text := btrim(p_title);
    v_days integer;
    v_id uuid;
    v_message text;
    v_code text;
BEGIN
    BEGIN
        IF v_segment IS NULL THEN
            RAISE SQLSTATE 'P2001' USING MESSAGE = 'Контекст филиала недоступен';
        END IF;
        IF p_subject_id IS NULL THEN
            RAISE SQLSTATE 'P2001' USING MESSAGE = 'Укажите идентификатор субъекта';
        END IF;
        IF v_title IS NULL OR length(v_title) NOT BETWEEN 1 AND 200 THEN
            RAISE SQLSTATE 'P2001' USING MESSAGE = 'Название должно содержать от 1 до 200 символов';
        END IF;
        IF p_policy_code IS NULL OR char_length(v_policy) NOT BETWEEN 1 AND 30 THEN
            RAISE SQLSTATE 'P2001' USING MESSAGE = 'Укажите корректный код политики хранения';
        END IF;

        SELECT p.retention_period_days INTO v_days
        FROM ref.retention_policies AS p WHERE p.policy_code = v_policy;
        IF NOT FOUND THEN
            RAISE SQLSTATE 'P2001' USING MESSAGE = 'Политика хранения не найдена';
        END IF;

        PERFORM 1 FROM app.data_subjects AS s WHERE s.subject_id = p_subject_id;
        IF NOT FOUND THEN
            RAISE SQLSTATE 'P2001' USING MESSAGE = 'Субъект данных не найден';
        END IF;

        INSERT INTO app.documents
            (subject_id, policy_code, title, lifecycle_status,
             retention_deadline, created_at, updated_at, segment_id)
        VALUES (p_subject_id, v_policy, v_title, 'ACTIVE',
                v_at + make_interval(days => v_days), v_at, v_at, v_segment)
        RETURNING document_id INTO v_id;

        INSERT INTO audit.lifecycle_events
            (entity_type, entity_id, event_type, actor_user, details)
        VALUES ('DOCUMENT', v_id, 'REGISTERED', v_caller,
                jsonb_build_object('policy_code', v_policy));
    EXCEPTION
        WHEN SQLSTATE 'P2001' THEN
            v_code := SQLSTATE;
            v_message := SQLERRM;
        WHEN foreign_key_violation THEN
            v_code := SQLSTATE;
            v_message := 'Субъект или политика были удалены. Повторите операцию';
        WHEN OTHERS THEN
            v_code := SQLSTATE;
            v_message := 'Регистрация документа не выполнена';
    END;

    INSERT INTO audit.function_calls
        (call_time, function_name, caller_role, login_role,
         input_params, success, error_code)
    VALUES (v_at, 'app.register_document', v_caller, session_user,
            jsonb_build_object('subject_id', p_subject_id,
                               'policy_code', left(btrim(p_policy_code), 30),
                               'title_length', char_length(v_title)),
            v_code IS NULL, v_code);

    RETURN QUERY SELECT v_code IS NULL,
        CASE WHEN v_code IS NULL THEN v_id END,
        coalesce(v_message, 'Документ зарегистрирован');
END;
$$;

CREATE FUNCTION app.extend_retention(
    p_document_id uuid, p_deadline timestamptz
) RETURNS TABLE (ok boolean, result_id uuid, message text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $$
DECLARE
    v_at timestamptz := clock_timestamp();
    v_caller name := coalesce(nullif(current_setting('role'), 'none'), session_user);
    v_old_deadline timestamptz;
    v_status varchar(20);
    v_message text;
    v_code text;
BEGIN
    BEGIN
        IF p_document_id IS NULL THEN
            RAISE SQLSTATE 'P2001' USING MESSAGE = 'Укажите идентификатор документа';
        END IF;
        IF p_deadline IS NULL OR NOT isfinite(p_deadline) THEN
            RAISE SQLSTATE 'P2001' USING MESSAGE = 'Укажите конечную дату хранения';
        END IF;

        SELECT d.retention_deadline, d.lifecycle_status
        INTO v_old_deadline, v_status
        FROM app.documents AS d WHERE d.document_id = p_document_id
        FOR UPDATE;
        IF NOT FOUND OR v_status <> 'ACTIVE' THEN
            RAISE SQLSTATE 'P2001' USING MESSAGE = 'Активный документ не найден';
        END IF;
        IF p_deadline <= v_old_deadline OR p_deadline <= clock_timestamp() THEN
            RAISE SQLSTATE 'P2001'
                USING MESSAGE = 'Новый срок должен быть позже текущего срока и момента вызова';
        END IF;

        UPDATE app.documents
        SET retention_deadline = p_deadline, updated_at = clock_timestamp()
        WHERE document_id = p_document_id;

        INSERT INTO audit.lifecycle_events
            (entity_type, entity_id, event_type, actor_user, details)
        VALUES ('DOCUMENT', p_document_id, 'RETENTION_EXTENDED', v_caller,
                jsonb_build_object('old_deadline', v_old_deadline,
                                   'new_deadline', p_deadline));
    EXCEPTION
        WHEN SQLSTATE 'P2001' THEN
            v_code := SQLSTATE;
            v_message := SQLERRM;
        WHEN OTHERS THEN
            v_code := SQLSTATE;
            v_message := 'Срок хранения не изменён';
    END;

    INSERT INTO audit.function_calls
        (call_time, function_name, caller_role, login_role,
         input_params, success, error_code)
    VALUES (v_at, 'app.extend_retention', v_caller, session_user,
            jsonb_build_object('document_id', p_document_id, 'deadline', p_deadline),
            v_code IS NULL, v_code);

    RETURN QUERY SELECT v_code IS NULL,
        CASE WHEN v_code IS NULL THEN p_document_id END,
        coalesce(v_message, 'Срок хранения продлён');
END;
$$;

COMMENT ON FUNCTION app.register_document(uuid, varchar, text) IS
    'Регистрация активной карточки и расчёт срока по политике хранения';
COMMENT ON FUNCTION app.extend_retention(uuid, timestamptz) IS
    'Продление срока активного документа с блокировкой строки';

REVOKE ALL ON FUNCTION app.register_document(uuid, varchar, text),
    app.extend_retention(uuid, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.register_document(uuid, varchar, text),
    app.extend_retention(uuid, timestamptz) TO app_writer;

