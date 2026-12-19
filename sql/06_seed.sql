INSERT INTO ref.segment (segment_id, segment_code, segment_name)
VALUES (1, 'BRANCH_1', 'Первый филиал'), (2, 'BRANCH_2', 'Второй филиал');

INSERT INTO ref.segment_login (login_role, segment_id)
VALUES ('usr_reader', 1), ('usr_writer', 2), ('usr_writer_b1', 1), ('usr_dml', 2);

INSERT INTO ref.data_classification_levels
    (classification_code, classification_name, description, is_pii_applicable)
VALUES ('PUBLIC', 'Открытый', 'Общедоступные сведения', false),
       ('INTERNAL', 'Внутренний', 'Служебные сведения', false),
       ('CONFIDENTIAL', 'Конфиденциальный', 'Ограниченный доступ', true),
       ('RESTRICTED', 'Строго ограниченный', 'Чувствительные сведения', true);

INSERT INTO ref.storage_tiers (tier_code, tier_name, is_encrypted_storage, cost_per_gb_month)
VALUES ('HOT', 'Оперативное хранилище', true, 4.0000), ('COLD', 'Архив', true, 1.5000);
INSERT INTO ref.retention_policies
    (policy_code, policy_name, classification_code, target_tier_code,
     retention_period_days, purge_action, requires_approval)
VALUES ('standard_30', 'Стандартная политика', 'CONFIDENTIAL', 'COLD',
        30, 'CRYPTO_SHRED', true);

INSERT INTO app.data_subjects
    (subject_id, last_name, first_name, email, phone_number,
     consent_given, consent_date, data_class, segment_id)
VALUES ('10000000-0000-4000-8000-000000000001', 'Учебный', 'Первый',
        'branch1@example.invalid', '+12025550123', true, clock_timestamp(), 'RESTRICTED', 1),
       ('10000000-0000-4000-8000-000000000002', 'Учебный', 'Второй',
        'branch2@example.invalid', '+12025550124', true, clock_timestamp(), 'RESTRICTED', 2);

INSERT INTO app.crypto_keys_metadata (key_id, key_alias, algorithm, segment_id)
VALUES ('20000000-0000-4000-8000-000000000001', 'fixture-key-1', 'OpenPGP AES-256', 1),
       ('20000000-0000-4000-8000-000000000002', 'fixture-key-2', 'OpenPGP AES-256', 2);

INSERT INTO app.documents
    (document_id, subject_id, policy_code, title, lifecycle_status,
     retention_deadline, created_at, updated_at, segment_id)
SELECT doc_id, subject_id, 'standard_30', title, status,
       timestamptz '2026-03-01 09:00+00', timestamptz '2026-01-01 09:00+00',
       timestamptz '2026-01-01 09:00+00', branch
FROM (VALUES
    ('30000000-0000-4000-8000-000000000001'::uuid, '10000000-0000-4000-8000-000000000001'::uuid,
     'Учебная карточка первого филиала', 'ACTIVE', 1::smallint),
    ('30000000-0000-4000-8000-000000000002'::uuid, '10000000-0000-4000-8000-000000000002'::uuid,
     'Учебная карточка второго филиала', 'ACTIVE', 2::smallint),
    ('30000000-0000-4000-8000-000000000021'::uuid, '10000000-0000-4000-8000-000000000002'::uuid,
     'Учебный архивный документ', 'ARCHIVED', 2::smallint)
) AS fixture(doc_id, subject_id, title, status, branch);

WITH fixture AS MATERIALIZED (
    SELECT public.pgp_sym_encrypt('Учебное содержимое',
               encode(public.gen_random_bytes(32), 'hex'), 'cipher-algo=aes256') AS cipher
)
INSERT INTO app.document_payloads
    (document_id, key_id, encrypted_payload, integrity_checksum, segment_id)
SELECT '30000000-0000-4000-8000-000000000021', '20000000-0000-4000-8000-000000000002',
       cipher, encode(public.digest(cipher, 'sha256'), 'hex'), 2
FROM fixture;

INSERT INTO app.archive_manifests
    (manifest_id, manifest_name, tier_code, total_records, operator_role, segment_id)
VALUES ('40000000-0000-4000-8000-000000000001', 'fixture-archive', 'COLD', 1, 'app_owner', 2);
INSERT INTO app.archived_records (manifest_id, document_id, original_checksum, segment_id)
SELECT '40000000-0000-4000-8000-000000000001', p.document_id, p.integrity_checksum, p.segment_id
FROM app.document_payloads AS p;

INSERT INTO stg.raw_ingest_data (source_system, raw_payload)
VALUES ('fixture_import', '{"source":"synthetic"}');

INSERT INTO app.documents
    (subject_id, policy_code, title, lifecycle_status,
     retention_deadline, created_at, updated_at, segment_id)
SELECT CASE WHEN n <= 8000 THEN '10000000-0000-4000-8000-000000000001'::uuid
            ELSE '10000000-0000-4000-8000-000000000002'::uuid END,
       'standard_30', 'Синтетическая запись ' || n,
       CASE WHEN n % 2 = 0 THEN 'ACTIVE' ELSE 'ARCHIVED' END,
       ts + interval '30 days', ts, ts,
       CASE WHEN n <= 8000 THEN 1 ELSE 2 END
FROM (
    SELECT n, timestamptz '2026-07-01 00:00+00' + make_interval(mins => n) AS ts
    FROM generate_series(1, 12000) AS numbers(n)
) AS source;

INSERT INTO audit.row_change_log
    (change_time, table_name, operation, login_role, caller_role, entity_id, segment_id, new_row)
VALUES (clock_timestamp() - interval '90 days', 'app.documents', 'INSERT',
        session_user, current_user, '30000000-0000-4000-8000-000000000002', 2,
        '{"title":"[redacted]","fixture":"archive_demo"}');

ANALYZE app.documents;
