-- Inert persistence prerequisite. Existing probes and notification paths do not use it.
CREATE TABLE op_origin_alert_state (
    site_id TEXT NOT NULL REFERENCES op_sites(id) ON DELETE CASCADE,
    origin_id TEXT NOT NULL CHECK (length(origin_id)>0),
    incarnation TEXT NOT NULL CHECK (length(incarnation)>0),
    revision BIGINT NOT NULL DEFAULT 0 CHECK (revision>=0),
    state SMALLINT NOT NULL DEFAULT 0 CHECK (state IN (0,1,2)),
    down_event_id TEXT,
    PRIMARY KEY(site_id,origin_id),
    CHECK ((state=2 AND down_event_id IS NOT NULL AND length(down_event_id)>0)
        OR (state IN (0,1) AND down_event_id IS NULL))
);
