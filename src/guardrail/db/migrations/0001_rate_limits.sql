-- The gateway logs in as a member of this role. It owns nothing and gets only the grants below.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'guardrail_app') THEN
        CREATE ROLE guardrail_app NOLOGIN;
    END IF;
EXCEPTION WHEN duplicate_object OR unique_violation THEN
    NULL; -- Roles are shared by the whole cluster and another database may be migrating.
END $$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO guardrail_app;

CREATE TABLE rate_limits (
    key text PRIMARY KEY,
    tat_us bigint NOT NULL
);
GRANT SELECT, INSERT, UPDATE ON rate_limits TO guardrail_app;
