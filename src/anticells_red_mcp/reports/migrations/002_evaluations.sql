CREATE TABLE evaluations (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL,
    document BLOB NOT NULL
);
CREATE INDEX evaluations_run ON evaluations(run_id, created_at);
CREATE TABLE evaluation_results (
    evaluation_id TEXT NOT NULL REFERENCES evaluations(id) ON DELETE CASCADE,
    result_id TEXT NOT NULL REFERENCES results(id) ON DELETE CASCADE,
    document BLOB NOT NULL,
    PRIMARY KEY(evaluation_id, result_id)
);
INSERT INTO report_schema_migrations VALUES (2);
