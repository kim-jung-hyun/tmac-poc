CREATE TABLE IF NOT EXISTS threat_events (
    id            SERIAL PRIMARY KEY,
    threat_id     VARCHAR(20)  NOT NULL,
    threat_name   VARCHAR(100) NOT NULL,
    boundary_id   VARCHAR(10),
    severity      VARCHAR(20)  NOT NULL,
    action        VARCHAR(30)  NOT NULL,
    session_id    VARCHAR(100),
    user_input    TEXT,
    matched_rule  VARCHAR(50),
    confidence    FLOAT,
    risk_score    FLOAT,
    extra         JSONB,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_events_threat_id   ON threat_events(threat_id);
CREATE INDEX IF NOT EXISTS idx_threat_events_session_id  ON threat_events(session_id);
CREATE INDEX IF NOT EXISTS idx_threat_events_created_at  ON threat_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_threat_events_severity    ON threat_events(severity);

CREATE OR REPLACE VIEW risk_summary AS
SELECT
    threat_id,
    threat_name,
    severity,
    COUNT(*)                                          AS total_count,
    COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '24 hours') AS count_24h,
    AVG(confidence)                                   AS avg_confidence,
    MAX(created_at)                                   AS last_seen
FROM threat_events
GROUP BY threat_id, threat_name, severity
ORDER BY count_24h DESC;