CREATE TABLE ref.data_classification_levels (
    classification_code varchar(20) PRIMARY KEY,
    classification_name varchar(50) NOT NULL,
    description text,
    is_pii_applicable boolean NOT NULL DEFAULT false
);

CREATE TABLE ref.storage_tiers (
    tier_code varchar(20) PRIMARY KEY,
    tier_name varchar(50) NOT NULL,
    is_encrypted_storage boolean NOT NULL DEFAULT true,
    cost_per_gb_month numeric(10,4) NOT NULL CHECK (cost_per_gb_month >= 0)
);

CREATE TABLE ref.retention_policies (
    policy_code varchar(30) PRIMARY KEY,
    policy_name varchar(100) NOT NULL,
    classification_code varchar(20) NOT NULL
        REFERENCES ref.data_classification_levels (classification_code),
    target_tier_code varchar(20) NOT NULL REFERENCES ref.storage_tiers (tier_code),
    retention_period_days integer NOT NULL CHECK (retention_period_days > 0),
    purge_action varchar(20) NOT NULL
        CHECK (purge_action IN ('HARD_DELETE', 'ANONYMIZE', 'CRYPTO_SHRED')),
    requires_approval boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE app.data_subjects (
    subject_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    last_name varchar(50) NOT NULL,
    first_name varchar(50) NOT NULL,
    middle_name varchar(50),
    email varchar(100) UNIQUE NOT NULL
        CHECK (email ~ '^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$'),
    phone_number varchar(20) NOT NULL CHECK (phone_number ~ '^[+][1-9][0-9]{1,14}$'),
    consent_given boolean NOT NULL DEFAULT false,
    consent_date timestamptz,
    data_class varchar(20) NOT NULL
        REFERENCES ref.data_classification_levels (classification_code),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (consent_given = (consent_date IS NOT NULL))
);

CREATE TABLE app.crypto_keys_metadata (
    key_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    key_alias varchar(100) UNIQUE NOT NULL,
    algorithm varchar(30) NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    shredded_at timestamptz,
    shredded_by varchar(50)
);

CREATE TABLE app.documents (
    document_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_id uuid NOT NULL REFERENCES app.data_subjects (subject_id),
    policy_code varchar(30) NOT NULL REFERENCES ref.retention_policies (policy_code),
    title varchar(200) NOT NULL CHECK (length(btrim(title)) > 0),
    lifecycle_status varchar(20) NOT NULL DEFAULT 'ACTIVE'
        CHECK (lifecycle_status IN
            ('ACTIVE', 'PENDING_ARCHIVE', 'ARCHIVED', 'PURGED', 'SHREDDED')),
    retention_deadline timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT documents_valid_timeline CHECK (
        isfinite(created_at) AND isfinite(updated_at)
        AND isfinite(retention_deadline)
        AND updated_at >= created_at AND retention_deadline >= created_at
    )
);

CREATE TABLE app.document_payloads (
    document_id uuid PRIMARY KEY REFERENCES app.documents (document_id),
    key_id uuid NOT NULL REFERENCES app.crypto_keys_metadata (key_id),
    encrypted_payload bytea NOT NULL,
    integrity_checksum varchar(64) NOT NULL CHECK (integrity_checksum ~ '^[0-9a-f]{64}$'),
    payload_size_bytes bigint GENERATED ALWAYS AS (octet_length(encrypted_payload)) STORED
        CHECK (payload_size_bytes > 0),
    encrypted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE app.archive_manifests (
    manifest_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    manifest_name varchar(100) UNIQUE NOT NULL,
    tier_code varchar(20) NOT NULL REFERENCES ref.storage_tiers (tier_code),
    total_records integer NOT NULL DEFAULT 0 CHECK (total_records >= 0),
    sealed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    operator_role varchar(50) NOT NULL
);

CREATE TABLE app.archived_records (
    manifest_id uuid NOT NULL REFERENCES app.archive_manifests (manifest_id),
    document_id uuid NOT NULL REFERENCES app.documents (document_id),
    archived_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    original_checksum varchar(64) NOT NULL CHECK (original_checksum ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (manifest_id, document_id)
);

CREATE TABLE stg.raw_ingest_data (
    batch_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    source_system varchar(50) NOT NULL,
    raw_payload text NOT NULL,
    ingested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    is_processed boolean NOT NULL DEFAULT false,
    processing_error text
);

CREATE TABLE audit.lifecycle_events (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_time timestamptz NOT NULL DEFAULT clock_timestamp(),
    entity_type varchar(64) NOT NULL,
    entity_id uuid NOT NULL,
    event_type varchar(32) NOT NULL,
    actor_user name NOT NULL DEFAULT session_user,
    details jsonb
);

CREATE TABLE audit.function_calls (
    call_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    call_time timestamptz NOT NULL,
    function_name text NOT NULL,
    caller_role name NOT NULL,
    login_role name NOT NULL,
    input_params jsonb NOT NULL,
    success boolean NOT NULL,
    error_code text,
    CONSTRAINT function_calls_outcome
        CHECK (success = (error_code IS NULL))
);

COMMENT ON TABLE ref.data_classification_levels IS 'Уровни конфиденциальности';
COMMENT ON TABLE ref.storage_tiers IS 'Ярусы хранения';
COMMENT ON TABLE ref.retention_policies IS 'Правила хранения и уничтожения';
COMMENT ON TABLE app.data_subjects IS 'Субъекты данных и персональные сведения';
COMMENT ON TABLE app.crypto_keys_metadata IS 'Метаданные ключей шифрования';
COMMENT ON TABLE app.documents IS 'Карточки документов и их сроки хранения';
COMMENT ON TABLE app.document_payloads IS 'Зашифрованное содержимое и контрольные суммы';
COMMENT ON TABLE app.archive_manifests IS 'Архивные пакеты';
COMMENT ON TABLE app.archived_records IS 'Связь M:N между документами и пакетами';
COMMENT ON TABLE stg.raw_ingest_data IS 'Буфер входящей пакетной загрузки';
COMMENT ON TABLE audit.lifecycle_events IS 'Успешные изменения жизненного цикла';
COMMENT ON TABLE audit.function_calls IS 'Результаты вызовов защищённых функций';
COMMENT ON COLUMN audit.function_calls.caller_role IS 'Активная роль при входе в функцию';
COMMENT ON COLUMN audit.function_calls.login_role IS 'Роль подключения (SESSION_USER)';
COMMENT ON COLUMN audit.function_calls.input_params IS 'Диагностические параметры с маскированием';
COMMENT ON CONSTRAINT documents_valid_timeline ON app.documents IS
    'Конечные даты; изменение и окончание хранения не предшествуют созданию';

CREATE TABLE ref.segment (
    segment_id smallint PRIMARY KEY,
    segment_code text UNIQUE NOT NULL,
    segment_name text NOT NULL
);
CREATE TABLE ref.segment_login (
    login_role name PRIMARY KEY,
    segment_id smallint NOT NULL REFERENCES ref.segment (segment_id)
);
COMMENT ON TABLE ref.segment IS 'Филиалы организации';
COMMENT ON TABLE ref.segment_login IS 'Доверенное сопоставление SESSION_USER и филиала';

ALTER TABLE app.data_subjects ADD COLUMN segment_id smallint NOT NULL REFERENCES ref.segment;
ALTER TABLE app.crypto_keys_metadata ADD COLUMN segment_id smallint NOT NULL REFERENCES ref.segment;
ALTER TABLE app.documents ADD COLUMN segment_id smallint NOT NULL REFERENCES ref.segment;
ALTER TABLE app.document_payloads ADD COLUMN segment_id smallint NOT NULL REFERENCES ref.segment;
ALTER TABLE app.archive_manifests ADD COLUMN segment_id smallint NOT NULL REFERENCES ref.segment;
ALTER TABLE app.archived_records ADD COLUMN segment_id smallint NOT NULL REFERENCES ref.segment;

ALTER TABLE app.data_subjects ADD UNIQUE (segment_id, subject_id);
ALTER TABLE app.crypto_keys_metadata ADD UNIQUE (segment_id, key_id);
ALTER TABLE app.documents ADD UNIQUE (segment_id, document_id);
ALTER TABLE app.archive_manifests ADD UNIQUE (segment_id, manifest_id);
ALTER TABLE app.documents ADD CONSTRAINT document_subject_segment_fk
    FOREIGN KEY (segment_id, subject_id) REFERENCES app.data_subjects (segment_id, subject_id);
ALTER TABLE app.document_payloads ADD CONSTRAINT payload_document_segment_fk
    FOREIGN KEY (segment_id, document_id) REFERENCES app.documents (segment_id, document_id);
ALTER TABLE app.document_payloads ADD CONSTRAINT payload_key_segment_fk
    FOREIGN KEY (segment_id, key_id) REFERENCES app.crypto_keys_metadata (segment_id, key_id);
ALTER TABLE app.archived_records ADD CONSTRAINT archive_document_segment_fk
    FOREIGN KEY (segment_id, document_id) REFERENCES app.documents (segment_id, document_id);
ALTER TABLE app.archived_records ADD CONSTRAINT archive_manifest_segment_fk
    FOREIGN KEY (segment_id, manifest_id) REFERENCES app.archive_manifests (segment_id, manifest_id);

CREATE INDEX documents_segment_subject_idx ON app.documents (segment_id, subject_id);
CREATE INDEX documents_segment_status_idx ON app.documents (segment_id, lifecycle_status);
CREATE INDEX payloads_segment_key_idx ON app.document_payloads (segment_id, key_id);
CREATE INDEX archived_records_segment_document_idx ON app.archived_records (segment_id, document_id);
COMMENT ON INDEX app.documents_segment_subject_idx IS 'Проверка ссылки на субъекта в пределах филиала';
COMMENT ON INDEX app.documents_segment_status_idx IS 'Базовый фильтр филиала и статуса';
COMMENT ON INDEX app.payloads_segment_key_idx IS 'Поиск зашифрованных записей по ключу';
COMMENT ON INDEX app.archived_records_segment_document_idx IS 'Поиск размещений документа в архиве';
