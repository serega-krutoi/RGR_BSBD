CREATE FUNCTION app.active_role() RETURNS name
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT coalesce(nullif(current_setting('role', true), 'none'), session_user)::name
$$;
COMMENT ON FUNCTION app.active_role() IS 'Роль, явно активированная для учётной записи';

CREATE FUNCTION app.current_segment_id() RETURNS smallint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT m.segment_id
    FROM ref.segment_login AS m
    WHERE m.login_role = session_user
      AND (nullif(current_setting('app.segment_id', true), '') IS NULL
           OR current_setting('app.segment_id', true) = m.segment_id::text)
      AND (nullif(current_setting('app.actor_id', true), '') IS NULL
           OR current_setting('app.actor_id', true) = session_user::text)
$$;

CREATE FUNCTION app.set_session_ctx(p_segment_id smallint, p_actor_id name) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_actor_id IS DISTINCT FROM session_user OR NOT EXISTS (
        SELECT 1 FROM ref.segment_login AS m
        WHERE m.login_role = session_user AND m.segment_id = p_segment_id
    ) THEN
        RAISE insufficient_privilege USING MESSAGE = 'Запрошенный контекст филиала запрещён';
    END IF;
    PERFORM set_config('app.segment_id', p_segment_id::text, true);
    PERFORM set_config('app.actor_id', p_actor_id::text, true);
END;
$$;
COMMENT ON FUNCTION app.current_segment_id() IS 'Проверенный филиал по SESSION_USER и контексту';
COMMENT ON FUNCTION app.set_session_ctx(smallint, name) IS 'Установка проверенного контекста до конца транзакции';

CREATE FUNCTION app.session_is_auditor() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT app.active_role() = 'auditor' AND pg_has_role(session_user, 'auditor', 'MEMBER')
$$;
COMMENT ON FUNCTION app.session_is_auditor() IS 'Проверка явной роли аудитора и действительного членства';

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['data_subjects', 'crypto_keys_metadata', 'documents',
                             'document_payloads', 'archive_manifests', 'archived_records'] LOOP
        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE app.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY owner_scope ON app.%I TO app_owner
            USING (session_user = ''postgres'' OR segment_id = (SELECT app.current_segment_id()))
            WITH CHECK (session_user = ''postgres'' OR segment_id = (SELECT app.current_segment_id()))', t);
        EXECUTE format('COMMENT ON POLICY owner_scope ON app.%I IS %L', t,
            'Даже владелец фильтруется по доверенной привязке рабочего логина');
    END LOOP;
END;
$$;

CREATE POLICY document_audit_read ON app.documents FOR SELECT TO auditor USING (true);
CREATE POLICY document_owner_audit_read ON app.documents FOR SELECT TO app_owner
    USING ((SELECT app.session_is_auditor()));
CREATE POLICY document_reader_read ON app.documents FOR SELECT TO app_reader
    USING (segment_id = (SELECT app.current_segment_id()) AND lifecycle_status = 'ACTIVE');
CREATE POLICY document_writer_read ON app.documents FOR SELECT TO app_writer
    USING (segment_id = (SELECT app.current_segment_id()) AND lifecycle_status = 'ACTIVE');
CREATE POLICY document_dml_read ON app.documents FOR SELECT TO dml_admin
    USING (segment_id = (SELECT app.current_segment_id()));
CREATE POLICY document_dml_insert ON app.documents FOR INSERT TO dml_admin
    WITH CHECK (segment_id = (SELECT app.current_segment_id()));
CREATE POLICY document_dml_update ON app.documents FOR UPDATE TO dml_admin
    USING (segment_id = (SELECT app.current_segment_id()))
    WITH CHECK (segment_id = (SELECT app.current_segment_id()));
CREATE POLICY document_dml_delete ON app.documents FOR DELETE TO dml_admin
    USING (segment_id = (SELECT app.current_segment_id()));

COMMENT ON POLICY document_audit_read ON app.documents IS 'Сквозное чтение предоставленных столбцов';
COMMENT ON POLICY document_owner_audit_read ON app.documents IS 'Аудиторский просмотр через представления владельца';
COMMENT ON POLICY document_reader_read ON app.documents IS 'Действующие карточки своего филиала';
COMMENT ON POLICY document_writer_read ON app.documents IS 'Действующие карточки своего филиала';
COMMENT ON POLICY document_dml_read ON app.documents IS 'Чтение карточек только своего филиала';
COMMENT ON POLICY document_dml_insert ON app.documents IS 'Вставка только в свой филиал';
COMMENT ON POLICY document_dml_update ON app.documents IS 'Проверка старой и новой строки на принадлежность филиалу';
COMMENT ON POLICY document_dml_delete ON app.documents IS 'Удаление администратором данных только в своём филиале';

CREATE VIEW app.v_working_documents AS
SELECT document_id, segment_id, policy_code, lifecycle_status,
       retention_deadline, created_at, updated_at
FROM app.documents
WHERE lifecycle_status = 'ACTIVE' AND retention_deadline >= created_at
WITH CASCADED CHECK OPTION;
COMMENT ON VIEW app.v_working_documents IS 'Обновляемое представление активных карточек';

CREATE VIEW app.v_document_report WITH (security_barrier = true) AS
SELECT segment_id, count(document_id) AS document_count,
       count(document_id) FILTER (WHERE lifecycle_status = 'ACTIVE') AS active_count,
       count(document_id) FILTER (WHERE lifecycle_status = 'ARCHIVED') AS archived_count
FROM app.documents
GROUP BY segment_id;
COMMENT ON VIEW app.v_document_report IS 'Агрегаты по филиалам с барьером безопасности';

GRANT USAGE ON SCHEMA app TO app_reader, app_writer, auditor, dml_admin,
    usr_reader, usr_writer, usr_writer_b1, usr_auditor, usr_dml, usr_security;
GRANT USAGE ON SCHEMA ref TO app_reader, app_writer, auditor, dml_admin;
GRANT SELECT ON ref.data_classification_levels, ref.storage_tiers, ref.retention_policies, ref.segment
    TO app_reader, app_writer, auditor, dml_admin;
GRANT SELECT (document_id, segment_id, policy_code, lifecycle_status,
              retention_deadline, created_at, updated_at)
    ON app.documents TO app_reader, app_writer, auditor;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.documents TO dml_admin;
GRANT USAGE ON SCHEMA stg TO dml_admin;
GRANT SELECT, INSERT, UPDATE, DELETE ON stg.raw_ingest_data TO dml_admin;
GRANT SELECT ON app.v_working_documents, app.v_document_report TO app_reader, app_writer, auditor, dml_admin;
GRANT UPDATE (retention_deadline, lifecycle_status) ON app.v_working_documents TO dml_admin;
GRANT EXECUTE ON FUNCTION app.current_segment_id(), app.set_session_ctx(smallint, name)
    TO app_reader, app_writer, dml_admin;
GRANT EXECUTE ON FUNCTION app.session_is_auditor() TO app_reader, app_writer, auditor, dml_admin;
GRANT EXECUTE ON FUNCTION app.current_segment_id() TO auditor;
