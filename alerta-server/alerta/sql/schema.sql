
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'history' AND typnamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())) THEN
        CREATE TYPE history AS (
            id text,
            event text,
            severity text,
            status text,
            value text,
            text text,
            type text,
            update_time timestamp without time zone,
            "user" text,
            timeout integer
        );
    ELSE
        BEGIN
            ALTER TYPE history ADD ATTRIBUTE "user" text CASCADE;
        EXCEPTION
            WHEN duplicate_column THEN RAISE NOTICE 'column "user" already exists in history type.';
        END;
        BEGIN
            ALTER TYPE history ADD ATTRIBUTE timeout integer CASCADE;
        EXCEPTION
            WHEN duplicate_column THEN RAISE NOTICE 'column "timeout" already exists in history type.';
        END;
    END IF;
END$$;


CREATE TABLE IF NOT EXISTS alerts (
    id text PRIMARY KEY,
    resource text NOT NULL,
    event text NOT NULL,
    environment text,
    severity text,
    correlate text[],
    status text,
    service text[],
    "group" text,
    value text,
    text text,
    tags text[],
    attributes jsonb,
    origin text,
    type text,
    create_time timestamp without time zone,
    timeout integer,
    raw_data text,
    customer text,
    duplicate_count integer,
    repeat boolean,
    previous_severity text,
    trend_indication text,
    receive_time timestamp without time zone,
    last_receive_id text,
    last_receive_time timestamp without time zone,
    history history[]
);

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS update_time timestamp without time zone;


CREATE TABLE IF NOT EXISTS incidents (
    id uuid PRIMARY KEY,
    incident_code text,
    title text NOT NULL,
    severity text NOT NULL DEFAULT 'indeterminate',
    status text NOT NULL DEFAULT 'open',
    assignee text,
    tags text[] DEFAULT '{}',
    attributes jsonb DEFAULT '{}'::jsonb,
    create_time timestamp without time zone DEFAULT (NOW() at time zone 'utc'),
    update_time timestamp without time zone DEFAULT (NOW() at time zone 'utc'),
    last_receive_time timestamp without time zone DEFAULT (NOW() at time zone 'utc'),
    history jsonb DEFAULT '[]'::jsonb,
    notes jsonb DEFAULT '[]'::jsonb
);

-- Idempotent column migrations for any pre-existing incidents table
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS incident_code text;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS title text;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS severity text NOT NULL DEFAULT 'indeterminate';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'open';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS assignee text;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS tags text[] DEFAULT '{}';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS attributes jsonb DEFAULT '{}'::jsonb;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS create_time timestamp without time zone DEFAULT (NOW() at time zone 'utc');
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS update_time timestamp without time zone DEFAULT (NOW() at time zone 'utc');
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS last_receive_time timestamp without time zone DEFAULT (NOW() at time zone 'utc');
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS history jsonb DEFAULT '[]'::jsonb;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS notes jsonb DEFAULT '[]'::jsonb;

-- Convert legacy schema types / relax legacy NOT NULL constraints if migrating from an older incidents table
DO $$
DECLARE
    col text;
BEGIN
    -- NOTE: PostgreSQL forbids subqueries inside ALTER COLUMN ... TYPE USING (...).
    -- Use a temporary column swap to safely convert legacy jsonb tags -> text[].
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'incidents'
          AND column_name = 'tags'
          AND data_type = 'jsonb'
    ) THEN
        BEGIN
            ALTER TABLE incidents ADD COLUMN IF NOT EXISTS tags_tmp text[] DEFAULT '{}'::text[];
            UPDATE incidents i
               SET tags_tmp = COALESCE(
                   (SELECT ARRAY_AGG(elem)
                      FROM jsonb_array_elements_text(
                          CASE WHEN jsonb_typeof(i.tags) = 'array' THEN i.tags ELSE '[]'::jsonb END
                      ) AS elem),
                   '{}'::text[]
               );
            ALTER TABLE incidents DROP COLUMN tags;
            ALTER TABLE incidents RENAME COLUMN tags_tmp TO tags;
            ALTER TABLE incidents ALTER COLUMN tags SET DEFAULT '{}'::text[];
        EXCEPTION
            WHEN OTHERS THEN
                RAISE NOTICE 'Legacy incidents.tags jsonb->text[] migration skipped: %', SQLERRM;
        END;
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'incidents'
          AND column_name = 'last_receive_time'
          AND data_type = 'timestamp with time zone'
    ) THEN
        BEGIN
            ALTER TABLE incidents
                ALTER COLUMN last_receive_time DROP DEFAULT,
                ALTER COLUMN last_receive_time TYPE timestamp without time zone
                    USING (last_receive_time AT TIME ZONE 'UTC'),
                ALTER COLUMN last_receive_time SET DEFAULT (NOW() at time zone 'utc');
        EXCEPTION
            WHEN OTHERS THEN
                RAISE NOTICE 'Legacy incidents.last_receive_time migration skipped: %', SQLERRM;
        END;
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'incidents'
          AND column_name = 'created_at'
    ) THEN
        BEGIN
            EXECUTE 'UPDATE incidents SET create_time = COALESCE(create_time, created_at AT TIME ZONE ''UTC'') WHERE create_time IS NULL AND created_at IS NOT NULL';
        EXCEPTION
            WHEN OTHERS THEN
                RAISE NOTICE 'Legacy created_at backfill skipped: %', SQLERRM;
        END;
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'incidents'
          AND column_name = 'updated_at'
    ) THEN
        BEGIN
            EXECUTE 'UPDATE incidents SET update_time = COALESCE(update_time, updated_at AT TIME ZONE ''UTC'') WHERE update_time IS NULL AND updated_at IS NOT NULL';
        EXCEPTION
            WHEN OTHERS THEN
                RAISE NOTICE 'Legacy updated_at backfill skipped: %', SQLERRM;
        END;
    END IF;

    FOR col IN SELECT unnest(ARRAY['external_id', 'description', 'created_by', 'created_at', 'updated_at']) LOOP
        IF EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name = 'incidents'
              AND column_name = col
              AND is_nullable = 'NO'
        ) THEN
            BEGIN
                EXECUTE format('ALTER TABLE incidents ALTER COLUMN %I DROP NOT NULL', col);
            EXCEPTION
                WHEN undefined_column THEN NULL;
                WHEN OTHERS THEN
                    RAISE NOTICE 'Could not drop NOT NULL on incidents.%: %', col, SQLERRM;
            END;
        END IF;
    END LOOP;
END$$;

UPDATE incidents
   SET incident_code = LOWER(SUBSTRING(REPLACE(id::text, '-', ''), 1, 8))
 WHERE incident_code IS NULL OR incident_code = '';
UPDATE incidents
   SET incident_code = LOWER(incident_code)
 WHERE incident_code <> LOWER(incident_code);

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS incident_id uuid REFERENCES incidents(id) ON DELETE SET NULL;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS incident_title text;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS incident_code text;

UPDATE alerts a
   SET incident_code = i.incident_code
  FROM incidents i
 WHERE a.incident_id = i.id
   AND (a.incident_code IS DISTINCT FROM i.incident_code);

CREATE INDEX IF NOT EXISTS alerts_incident_id_idx ON alerts (incident_id);
CREATE INDEX IF NOT EXISTS incidents_status_idx ON incidents (status);
CREATE INDEX IF NOT EXISTS incidents_assignee_idx ON incidents (assignee);

DO $$
BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS incidents_code_idx ON incidents (incident_code);
EXCEPTION
    WHEN unique_violation THEN
        RAISE NOTICE 'Duplicate incident_code rows detected; creating non-unique incidents_code_idx';
        CREATE INDEX IF NOT EXISTS incidents_code_idx ON incidents (incident_code);
END$$;


CREATE TABLE IF NOT EXISTS notes (
    id text PRIMARY KEY,
    text text,
    "user" text,
    attributes jsonb,
    type text NOT NULL,
    create_time timestamp without time zone NOT NULL,
    update_time timestamp without time zone,
    alert text,
    customer text
);


CREATE TABLE IF NOT EXISTS blackouts (
    id text PRIMARY KEY,
    priority integer NOT NULL,
    environment text NOT NULL,
    service text[],
    resource text,
    event text,
    "group" text,
    tags text[],
    customer text,
    start_time timestamp without time zone NOT NULL,
    end_time timestamp without time zone NOT NULL,
    duration integer
);

ALTER TABLE blackouts
ADD COLUMN IF NOT EXISTS "user" text,
ADD COLUMN IF NOT EXISTS create_time timestamp without time zone,
ADD COLUMN IF NOT EXISTS text text,
ADD COLUMN IF NOT EXISTS origin text;


CREATE TABLE IF NOT EXISTS customers (
    id text PRIMARY KEY,
    match text NOT NULL,
    customer text
);

ALTER TABLE customers DROP CONSTRAINT IF EXISTS customers_match_key;


CREATE TABLE IF NOT EXISTS heartbeats (
    id text PRIMARY KEY,
    origin text NOT NULL,
    tags text[],
    type text,
    create_time timestamp without time zone,
    timeout integer,
    receive_time timestamp without time zone,
    customer text
);

ALTER TABLE heartbeats ADD COLUMN IF NOT EXISTS attributes jsonb;


CREATE TABLE IF NOT EXISTS keys (
    id text PRIMARY KEY,
    key text UNIQUE NOT NULL,
    "user" text NOT NULL,
    scopes text[],
    text text,
    expire_time timestamp without time zone,
    count bigint,
    last_used_time timestamp without time zone,
    customer text
);


CREATE TABLE IF NOT EXISTS metrics (
    "group" text NOT NULL,
    name text NOT NULL,
    title text,
    description text,
    value integer,
    count integer,
    total_time integer,
    type text NOT NULL,
    CONSTRAINT metrics_pkey PRIMARY KEY ("group", name, type)
);
ALTER TABLE metrics ALTER COLUMN total_time TYPE BIGINT;
ALTER TABLE metrics ALTER COLUMN count TYPE BIGINT;


CREATE TABLE IF NOT EXISTS perms (
    id text PRIMARY KEY,
    match text UNIQUE NOT NULL,
    scopes text[]
);


CREATE TABLE IF NOT EXISTS users (
    id text PRIMARY KEY,
    name text,
    email text UNIQUE,
    password text NOT NULL,
    status text,
    roles text[],
    attributes jsonb,
    create_time timestamp without time zone NOT NULL,
    last_login timestamp without time zone,
    text text,
    update_time timestamp without time zone,
    email_verified boolean,
    hash text
);
ALTER TABLE users ALTER COLUMN email DROP NOT NULL;

DO $$
BEGIN
    ALTER TABLE users ADD COLUMN login text UNIQUE;
    UPDATE users SET login = email;
    ALTER TABLE users ALTER COLUMN login SET NOT NULL;
EXCEPTION
    WHEN duplicate_column THEN RAISE NOTICE 'column "login" already exists in users.';
END$$;

CREATE TABLE IF NOT EXISTS groups (
    id text PRIMARY KEY,
    name text UNIQUE NOT NULL,
    users text[],
    text text,
    tags text[],
    attributes jsonb,
    update_time timestamp without time zone
);


CREATE UNIQUE INDEX IF NOT EXISTS env_res_evt_cust_key ON alerts USING btree (environment, resource, event, (COALESCE(customer, ''::text)));


CREATE UNIQUE INDEX IF NOT EXISTS org_cust_key ON heartbeats USING btree (origin, (COALESCE(customer, ''::text)));

-- One-time idempotent migration: rename legacy service 'Observium' -> 'OBS'
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'alerts'
          AND column_name = 'service'
    ) THEN
        UPDATE alerts
           SET service = ARRAY['OBS']
         WHERE 'Observium' = ANY(service)
           AND array_length(service, 1) = 1;

        UPDATE alerts
           SET service = ARRAY(
               SELECT DISTINCT CASE WHEN s = 'Observium' THEN 'OBS' ELSE s END
               FROM unnest(service) AS s
           )
         WHERE 'Observium' = ANY(service)
           AND array_length(service, 1) > 1;
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'blackouts'
          AND column_name = 'service'
    ) THEN
        UPDATE blackouts
           SET service = ARRAY(
               SELECT DISTINCT CASE WHEN s = 'Observium' THEN 'OBS' ELSE s END
               FROM unnest(service) AS s
           )
         WHERE 'Observium' = ANY(service);
    END IF;
END$$;
