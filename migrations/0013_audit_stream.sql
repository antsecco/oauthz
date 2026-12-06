-- Audit streaming. Every committed audit event is queued, in the same
-- transaction, for each registered sink; workers ship queued events as
-- JSON Lines and delete them once the sink accepted them (at least once).

CREATE TABLE audit_sinks (
    name          TEXT PRIMARY KEY,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Refreshed by instances that have the sink configured; sinks no
    -- instance has seen for a week are dropped with their backlog.
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_sink_queue (
    sink TEXT NOT NULL REFERENCES audit_sinks (name) ON DELETE CASCADE,
    seq  BIGINT NOT NULL REFERENCES audit_events (seq) ON DELETE CASCADE,
    PRIMARY KEY (sink, seq)
);
CREATE INDEX audit_sink_queue_seq ON audit_sink_queue (seq);

CREATE FUNCTION audit_events_enqueue() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO audit_sink_queue (sink, seq) SELECT name, NEW.seq FROM audit_sinks;
    RETURN NULL;
END $$;

CREATE TRIGGER audit_events_enqueue AFTER INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_enqueue();
