\set ON_ERROR_STOP on
\encoding UTF8
\pset pager off
\pset format csv
\echo ENV_CSV_BEGIN
SELECT current_setting('server_version') AS postgres_version,
       current_setting('jit') AS jit,
       current_setting('shared_buffers') AS shared_buffers;
\echo ENV_CSV_END

BEGIN;
SET LOCAL TIME ZONE 'UTC';
SET LOCAL jit = off;

CREATE TEMP TABLE bench_check (
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    retention_deadline timestamptz NOT NULL,
    CONSTRAINT bench_valid_timeline CHECK (
        isfinite(created_at) AND isfinite(updated_at)
        AND isfinite(retention_deadline)
        AND updated_at >= created_at AND retention_deadline >= created_at
    )
);
CREATE TEMP TABLE bench_trigger (
    LIKE bench_check EXCLUDING CONSTRAINTS
);

CREATE FUNCTION pg_temp.enforce_timeline() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.created_at IS NOT NULL AND NEW.updated_at IS NOT NULL
       AND NEW.retention_deadline IS NOT NULL
       AND NOT (
           isfinite(NEW.created_at) AND isfinite(NEW.updated_at)
           AND isfinite(NEW.retention_deadline)
           AND NEW.updated_at >= NEW.created_at
           AND NEW.retention_deadline >= NEW.created_at
       ) THEN
        RAISE check_violation USING
            MESSAGE = 'Изменение и окончание хранения должны быть не раньше создания',
            CONSTRAINT = 'bench_valid_timeline';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER enforce_timeline
BEFORE INSERT OR UPDATE ON bench_trigger
FOR EACH ROW EXECUTE FUNCTION pg_temp.enforce_timeline();
COMMENT ON FUNCTION pg_temp.enforce_timeline() IS 'Триггерный вариант правила для замеров';
COMMENT ON TRIGGER enforce_timeline ON bench_trigger IS 'Проверка дат на INSERT и UPDATE';

DO $$
DECLARE
    v_table text;
    v_actual text;
    v_insert text := 'INSERT INTO %I (created_at, updated_at, retention_deadline) VALUES ';
    v_case record;
BEGIN
    FOREACH v_table IN ARRAY ARRAY['bench_check', 'bench_trigger'] LOOP
        FOR v_case IN SELECT code, command, expected FROM (VALUES
            ('R01', v_insert || '(''2026-01-01'', ''2026-01-01'', ''2026-01-01'')', '00000'),
            ('R02', v_insert || '(''2026-01-02'', ''2026-01-02'', ''2026-01-01'')', '23514'),
            ('R03', v_insert || '(''2026-01-02'', ''2026-01-01'', ''2026-01-03'')', '23514'),
            ('R04', v_insert || '(''2026-01-01'', ''2026-01-01'', ''infinity'')', '23514'),
            ('R05', v_insert || '(''2026-01-01'', ''2026-01-01'', NULL)', '23502'),
            ('R06', 'UPDATE %I SET retention_deadline = created_at - interval ''1 second''', '23514'),
            ('R07', 'UPDATE %I SET retention_deadline = created_at + interval ''1 day''', '00000')
        ) AS cases (code, command, expected)
        ORDER BY code LOOP
            BEGIN
                EXECUTE format(v_case.command, v_table);
                v_actual := '00000';
            EXCEPTION
                WHEN check_violation OR not_null_violation THEN
                    v_actual := SQLSTATE;
            END;
            IF v_actual <> v_case.expected THEN
                RAISE EXCEPTION 'Тест % для %: ожидалось %, получено %',
                    v_case.code, v_table, v_case.expected, v_actual;
            END IF;
            RAISE NOTICE 'PASS % | % | %', v_case.code, v_table, v_actual;
        END LOOP;
    END LOOP;
END;
$$;

CREATE TEMP TABLE bench_input AS
SELECT t AS created_at, t + interval '1 minute' AS updated_at,
       t + interval '30 days' AS retention_deadline
FROM (
    SELECT timestamptz '2026-01-01 00:00+00'
           + n * interval '1 second' AS t
    FROM generate_series(1, 10000) AS series(n)
) AS samples;

CREATE TEMP TABLE bench_results (
    run_no integer, method text, elapsed_ms numeric(10,3), inserted_rows bigint
);

DO $$
DECLARE
    v_run integer;
    v_method text;
    v_order text[];
    v_start timestamptz;
    v_ms numeric;
    v_count bigint;
BEGIN
    FOR v_run IN 0..5 LOOP
        IF v_run % 2 = 1 THEN
            v_order := ARRAY['check', 'trigger'];
        ELSE
            v_order := ARRAY['trigger', 'check'];
        END IF;
        FOREACH v_method IN ARRAY v_order LOOP
            EXECUTE format('TRUNCATE pg_temp.%I', 'bench_' || v_method);
            v_start := clock_timestamp();
            EXECUTE format('INSERT INTO pg_temp.%I
                (created_at, updated_at, retention_deadline)
                SELECT created_at, updated_at, retention_deadline FROM pg_temp.bench_input',
                'bench_' || v_method);
            GET DIAGNOSTICS v_count = ROW_COUNT;
            v_ms := extract(epoch FROM clock_timestamp() - v_start) * 1000;
            IF v_count <> 10000 THEN
                RAISE EXCEPTION 'Ожидалось 10000 строк, вставлено %', v_count;
            END IF;
            IF v_run > 0 THEN
                INSERT INTO bench_results (run_no, method, elapsed_ms, inserted_rows)
                VALUES (v_run, v_method, v_ms, v_count);
            END IF;
        END LOOP;
    END LOOP;
END;
$$;

\echo BENCH_CSV_BEGIN
SELECT run_no, method, elapsed_ms, inserted_rows FROM bench_results
ORDER BY run_no, method;
\echo BENCH_CSV_END
\echo MEDIAN_CSV_BEGIN
SELECT method, round(
    (percentile_cont(0.5) WITHIN GROUP (ORDER BY elapsed_ms))::numeric, 3
) AS median_ms
FROM bench_results GROUP BY method ORDER BY method;
\echo MEDIAN_CSV_END
ROLLBACK;
