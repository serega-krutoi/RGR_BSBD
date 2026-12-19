EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
SELECT document_id, retention_deadline
FROM app.documents
WHERE segment_id = 2 AND lifecycle_status = 'ACTIVE'
  AND retention_deadline >= timestamptz '2026-08-06 00:00+00'
  AND retention_deadline < timestamptz '2026-08-07 00:00+00'
ORDER BY retention_deadline
LIMIT 40;
