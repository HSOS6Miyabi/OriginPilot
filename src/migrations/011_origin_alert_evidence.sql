-- Dormant observation provenance. Never infer it from existing check history.
ALTER TABLE op_origin_alert_state ADD CONSTRAINT op_origin_alert_state_incarnation_unique UNIQUE(site_id,origin_id,incarnation);
CREATE TABLE op_origin_alert_evidence (
    site_id TEXT NOT NULL,
    origin_id TEXT NOT NULL,
    incarnation TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK(revision>=0),
    observer_epoch TEXT NOT NULL CHECK(length(observer_epoch)>0),
    observed_ts BIGINT NOT NULL CHECK(observed_ts>0),
    source_site TEXT NOT NULL CHECK(length(source_site)>0),
    source_origin TEXT NOT NULL CHECK(length(source_origin)>0),
    source_incarnation TEXT NOT NULL CHECK(length(source_incarnation)>0),
    source_ts BIGINT NOT NULL CHECK(source_ts=observed_ts),
    source_digest BYTEA NOT NULL CHECK(octet_length(source_digest)=32),
    direct BOOLEAN NOT NULL,
    source_kind SMALLINT NOT NULL CHECK(source_kind IN (0,1)),
    source_members JSONB NOT NULL CHECK(jsonb_typeof(source_members)='array'),
    fails SMALLINT NOT NULL CHECK(fails BETWEEN 0 AND 20),
    successes SMALLINT NOT NULL CHECK(successes BETWEEN 0 AND 20),
    PRIMARY KEY(site_id,origin_id),
    FOREIGN KEY(site_id,origin_id,incarnation) REFERENCES op_origin_alert_state(site_id,origin_id,incarnation) ON DELETE CASCADE,
    CHECK(fails=0 OR successes=0),
    CHECK((source_kind=0 AND source_members='[]'::jsonb) OR (source_kind=1 AND jsonb_array_length(source_members)>0)),
    CHECK((direct AND source_site=site_id AND source_origin=origin_id AND source_incarnation=incarnation)
        OR (NOT direct AND source_site<>site_id))
);
