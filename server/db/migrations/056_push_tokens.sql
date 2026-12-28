-- APNs device push tokens for on-demand silent-push HealthKit sync.
-- Each row maps one (user_id, device_id) pair to its current APNs token and
-- environment. Invalidated tokens (HTTP 410 Unregistered or 400 BadDeviceToken)
-- keep their timestamp for diagnostics and are skipped by active lookups.

CREATE TABLE IF NOT EXISTS push_tokens (
    user_id          uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id        text        NOT NULL,
    apns_token       text        NOT NULL,
    environment      text        NOT NULL CHECK (environment IN ('production', 'sandbox')),
    bundle_id        text        NOT NULL DEFAULT '',
    device_token_id  bigint      REFERENCES device_tokens(id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    last_push_at     timestamptz,
    last_push_status text,
    invalidated_at   timestamptz,
    PRIMARY KEY (user_id, device_id)
);

CREATE INDEX IF NOT EXISTS push_tokens_active_user_idx
    ON push_tokens (user_id, updated_at DESC)
    WHERE invalidated_at IS NULL;
