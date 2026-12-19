CREATE INDEX documents_segment_status_deadline_idx
    ON app.documents (segment_id, lifecycle_status, retention_deadline)
    INCLUDE (document_id);
COMMENT ON INDEX app.documents_segment_status_deadline_idx IS
    'Составной покрывающий индекс для диапазона сроков хранения';
