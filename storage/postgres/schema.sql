-- Synthetic reference fixture only; not a network-accessible database API.
BEGIN;
CREATE ROLE open_sync_owner NOLOGIN;
CREATE ROLE open_sync_gateway NOLOGIN;
CREATE ROLE open_sync_recovery NOLOGIN;
CREATE SCHEMA open_sync AUTHORIZATION open_sync_owner;
SET LOCAL ROLE open_sync_owner;
REVOKE ALL ON SCHEMA open_sync FROM PUBLIC;
SET search_path = open_sync, pg_catalog;

CREATE TABLE scopes (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account text NOT NULL CHECK (account ~ '^[A-Za-z0-9_.-]{1,96}$'),
    app text NOT NULL CHECK (app ~ '^[A-Za-z0-9_.-]{1,96}$'),
    profile text NOT NULL CHECK (profile ~ '^[A-Za-z0-9_.-]{1,96}$'),
    collection text NOT NULL CHECK (collection ~ '^[A-Za-z0-9_.-]{1,96}$'),
    -- 2^52 - 1: exact in JSON; positions are never reused.
    cursor bigint NOT NULL DEFAULT 0 CHECK (cursor BETWEEN 0 AND 4503599627370495),
    -- Everything up to this position was deleted for good. The revisions of all
    -- records add up to cursor - start.
    start bigint NOT NULL DEFAULT 0 CHECK (start BETWEEN 0 AND cursor),
    UNIQUE(account, app, profile, collection)
);
CREATE TABLE grants (
    scope_id bigint REFERENCES scopes(id),
    device text NOT NULL CHECK (device ~ '^[A-Za-z0-9_.-]{1,96}$'),
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY(scope_id, device)
);
CREATE TABLE records (
    scope_id bigint REFERENCES scopes(id),
    record_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    PRIMARY KEY(scope_id, record_id)
);
-- Only the newest change of each record, so replaced versions are forgotten and
-- positions have gaps. Tombstones stay.
CREATE TABLE events (
    scope_id bigint REFERENCES scopes(id),
    cursor bigint NOT NULL CHECK (cursor > 0),
    record_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    operation text NOT NULL CHECK (operation IN ('put','delete')),
    payload bytea,
    CHECK ((operation='put' AND payload IS NOT NULL AND octet_length(payload) BETWEEN 1 AND 65536)
        OR (operation='delete' AND payload IS NULL)),
    PRIMARY KEY(scope_id, cursor),
    UNIQUE(scope_id, record_id)
);
-- The newest 256 of each device. A receipt outlives the version it acknowledged,
-- so it keeps a digest of the request and none of its content.
CREATE TABLE receipts (
    scope_id bigint NOT NULL,
    device text NOT NULL,
    mutation_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    cursor bigint NOT NULL,
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND cursor),
    PRIMARY KEY(scope_id, device, mutation_id),
    UNIQUE(scope_id, device, cursor),
    FOREIGN KEY(scope_id, device) REFERENCES grants(scope_id, device)
);

-- Database-enforced recovery fence. Epoch 0 admits nobody, so a new database is
-- closed until the recovery authority opens it at an independently reserved epoch.
CREATE TABLE recovery_fence (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    epoch bigint NOT NULL CHECK (epoch >= 0),
    origin text,
    instance text CHECK (instance ~ '^[A-Za-z0-9_.-]{1,96}$'),
    -- The epoch whose complete grants are in place. Until it catches up with
    -- epoch, nobody is admitted.
    grants_epoch bigint NOT NULL DEFAULT 0 CHECK (grants_epoch BETWEEN 0 AND epoch),
    CHECK ((epoch = 0) = (origin IS NULL) AND (epoch = 0) = (instance IS NULL))
);
INSERT INTO recovery_fence(epoch) VALUES (0);

-- Identifies this physical database. A logical restore into another cluster or
-- database keeps the fence row but not this value, so it starts closed too.
CREATE FUNCTION database_origin() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT c.system_identifier::text || '/' || d.oid::text
    FROM pg_control_system() c, pg_database d WHERE d.datname = current_database()
$$;

-- FOR SHARE is held to the end of the caller's transaction. Take it before any
-- scope or grant lock so that lock order is always fence, scope, grant.
CREATE FUNCTION require_epoch(p_epoch bigint) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, open_sync, pg_temp AS $$
DECLARE f recovery_fence%ROWTYPE;
BEGIN
    SELECT * INTO f FROM recovery_fence FOR SHARE;
    IF NOT FOUND OR p_epoch IS NULL OR p_epoch < 1 OR f.epoch IS DISTINCT FROM p_epoch
        OR f.origin IS DISTINCT FROM database_origin() OR f.grants_epoch <> p_epoch THEN
        RAISE EXCEPTION 'stale epoch' USING ERRCODE='GC003';
    END IF;
END $$;

-- For the recovery authority's calls about its own, current epoch. The table lock
-- waits for every admitted transaction and holds back later ones.
CREATE FUNCTION require_recovery(p_instance text, p_epoch bigint) RETURNS recovery_fence
LANGUAGE plpgsql SET search_path = pg_catalog, open_sync, pg_temp AS $$
DECLARE f recovery_fence%ROWTYPE;
BEGIN
    LOCK TABLE recovery_fence IN EXCLUSIVE MODE;
    SELECT * INTO f FROM recovery_fence FOR UPDATE;
    IF f.instance IS DISTINCT FROM p_instance AND f.epoch > 0 THEN
        RAISE EXCEPTION 'wrong instance' USING ERRCODE='GC004';
    END IF;
    IF NOT FOUND OR p_epoch IS NULL OR p_epoch < 1 OR f.epoch <> p_epoch
        OR f.origin IS DISTINCT FROM database_origin() THEN
        RAISE EXCEPTION 'stale epoch' USING ERRCODE='GC003';
    END IF;
    RETURN f;
END $$;

-- Recovery authority only. Sets the complete grants of the epoch it just opened,
-- as [account, device, app, profile, collection] rows, and only then admits
-- gateways. Within one epoch it can be repeated and can add grants, but never
-- take one away: that needs a new epoch, which locks out running gateways.
-- Rows of removed grants stay, inactive, because receipts refer to them.
CREATE FUNCTION set_grants(p_instance text, p_epoch bigint, p_grants jsonb) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
DECLARE f recovery_fence%ROWTYPE; bad boolean;
BEGIN
    f := require_recovery(p_instance, p_epoch);
    IF p_grants IS NULL OR jsonb_typeof(p_grants) <> 'array' OR jsonb_array_length(p_grants) > 4096 THEN
        RAISE EXCEPTION 'invalid grants' USING ERRCODE='22023';
    END IF;
    SELECT bool_or(CASE WHEN jsonb_typeof(g) <> 'array' THEN true
        ELSE jsonb_array_length(g) <> 5 OR EXISTS (SELECT 1 FROM jsonb_array_elements(g) v
            WHERE jsonb_typeof(v) <> 'string' OR v #>> '{}' !~ '^[A-Za-z0-9_.-]{1,96}$') END)
        OR count(*) <> count(DISTINCT g) INTO bad FROM jsonb_array_elements(p_grants) g;
    IF bad THEN
        RAISE EXCEPTION 'invalid grants' USING ERRCODE='22023';
    END IF;
    -- Lock order stays fence, scope, grant.
    INSERT INTO scopes(account, app, profile, collection)
        SELECT DISTINCT g->>0, g->>2, g->>3, g->>4 FROM jsonb_array_elements(p_grants) g
        ON CONFLICT DO NOTHING;
    UPDATE grants t SET active = false FROM scopes s
        WHERE s.id = t.scope_id AND t.active
            AND jsonb_build_array(s.account, t.device, s.app, s.profile, s.collection)
                NOT IN (SELECT jsonb_array_elements(p_grants));
    IF FOUND AND f.grants_epoch = p_epoch THEN
        -- Rolls back the whole call.
        RAISE EXCEPTION 'grants removed within one epoch' USING ERRCODE='22023';
    END IF;
    INSERT INTO grants(scope_id, device)
        SELECT s.id, g->>1 FROM jsonb_array_elements(p_grants) g
        JOIN scopes s ON (s.account, s.app, s.profile, s.collection) = (g->>0, g->>2, g->>3, g->>4)
        ON CONFLICT (scope_id, device) DO UPDATE SET active = true WHERE NOT grants.active;
    UPDATE recovery_fence SET grants_epoch = p_epoch WHERE grants_epoch <> p_epoch;
    RETURN p_epoch;
END $$;

-- Recovery authority only. The table lock waits for every admitted transaction
-- and queues later ones behind it: once this commits, no older epoch can write.
-- Repeating the current epoch is a harmless retry, except after a restore.
-- The first advance claims the database for one Open Sync instance for good, so
-- a recovery aimed at the wrong database cannot lock out its gateways.
CREATE FUNCTION advance_recovery_epoch(p_instance text, p_epoch bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
DECLARE f recovery_fence%ROWTYPE; here text := database_origin();
BEGIN
    LOCK TABLE recovery_fence IN EXCLUSIVE MODE;
    SELECT * INTO f FROM recovery_fence FOR UPDATE;
    IF p_instance IS NULL OR p_instance !~ '^[A-Za-z0-9_.-]{1,96}$' THEN
        RAISE EXCEPTION 'invalid instance' USING ERRCODE='22023';
    END IF;
    IF f.instance <> p_instance THEN
        RAISE EXCEPTION 'wrong instance' USING ERRCODE='GC004';
    END IF;
    IF NOT FOUND OR here IS NULL OR p_epoch IS NULL OR p_epoch < 1 OR p_epoch < f.epoch
        OR (p_epoch = f.epoch AND f.origin IS DISTINCT FROM here) THEN
        RAISE EXCEPTION 'stale epoch' USING ERRCODE='GC003';
    END IF;
    IF p_epoch > f.epoch THEN
        UPDATE recovery_fence SET epoch = p_epoch, origin = here, instance = p_instance;
    END IF;
    RETURN p_epoch;
END $$;

-- Account/device are trusted harness inputs, not proof of identity.
-- Lock scope then grant to serialize writers and coordinate grant changes.
CREATE FUNCTION push(p_account text, p_device text, p_app text, p_profile text,
                     p_collection text, batch jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
DECLARE s scopes%ROWTYPE; m jsonb; prior receipts%ROWTYPE; head bigint; new_cursor bigint;
        new_revision bigint; payload_bytes bytea; digest bytea; result jsonb := '[]'::jsonb;
        before_batch jsonb := '{}'::jsonb;
BEGIN
    SELECT * INTO s FROM scopes WHERE account=p_account AND app=p_app AND profile=p_profile
        AND collection=p_collection FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'denied' USING ERRCODE='42501'; END IF;
    PERFORM 1 FROM grants WHERE scope_id=s.id AND device=p_device AND active FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'denied' USING ERRCODE='42501'; END IF;
    IF batch IS NULL OR jsonb_typeof(batch) IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'invalid batch' USING ERRCODE='22023';
    END IF;
    IF jsonb_array_length(batch) NOT BETWEEN 1 AND 32 THEN
        RAISE EXCEPTION 'invalid batch length' USING ERRCODE='22023';
    END IF;
    FOR m IN SELECT value FROM jsonb_array_elements(batch) LOOP
        IF jsonb_typeof(m) IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION 'invalid mutation' USING ERRCODE='22023';
        END IF;
        IF NOT (m ?& ARRAY['id','record','base','schema','op','payload'])
            OR (SELECT count(*) FROM jsonb_object_keys(m)) <> 6
            OR jsonb_typeof(m->'id') IS DISTINCT FROM 'string'
            OR jsonb_typeof(m->'record') IS DISTINCT FROM 'string'
            OR jsonb_typeof(m->'base') IS DISTINCT FROM 'number'
            OR jsonb_typeof(m->'schema') IS DISTINCT FROM 'number'
            OR jsonb_typeof(m->'op') IS DISTINCT FROM 'string'
            OR (m->>'id') !~ '^[A-Za-z0-9_.-]{1,96}$'
            OR (m->>'record') !~ '^[A-Za-z0-9_.-]{1,96}$'
            OR (m->>'base') !~ '^(0|[1-9][0-9]{0,18})$'
            OR (m->>'schema') IS DISTINCT FROM '1'
            OR (m->>'op') NOT IN ('put','delete') THEN
            RAISE EXCEPTION 'invalid mutation' USING ERRCODE='22023';
        END IF;
        IF (m->>'base')::numeric > 9223372036854775807 THEN
            RAISE EXCEPTION 'invalid revision' USING ERRCODE='22023';
        END IF;
        IF m->>'op'='put' THEN
            IF jsonb_typeof(m->'payload') IS DISTINCT FROM 'string'
                OR length(m->>'payload') NOT BETWEEN 2 AND 131072
                OR length(m->>'payload') % 2 <> 0
                OR (m->>'payload') !~ '^[0-9a-f]+$' THEN
                RAISE EXCEPTION 'invalid payload' USING ERRCODE='22023';
            END IF;
            payload_bytes := decode(m->>'payload','hex');
        ELSE
            IF m->'payload' IS DISTINCT FROM 'null'::jsonb THEN
                RAISE EXCEPTION 'invalid tombstone' USING ERRCODE='22023';
            END IF;
            payload_bytes := NULL;
        END IF;
        -- The checks above leave one spelling for each request, and jsonb prints
        -- equal values alike, so equal requests have equal digests.
        digest := sha256(convert_to(m::text,'UTF8'));
        SELECT * INTO prior FROM receipts WHERE scope_id=s.id AND device=p_device AND mutation_id=m->>'id';
        IF FOUND THEN
            IF prior.request_digest IS DISTINCT FROM digest THEN RAISE EXCEPTION 'replay mismatch' USING ERRCODE='GC002'; END IF;
            result := result || jsonb_build_array(jsonb_build_object('cursor',prior.cursor,'revision',prior.revision));
            CONTINUE;
        END IF;
        SELECT revision INTO head FROM records WHERE scope_id=s.id AND record_id=m->>'record';
        head := coalesce(head,0);
        IF head <> (m->>'base')::bigint THEN
            -- Revisions staged by this batch must not masquerade as committed
            -- state if the whole batch is rejected.
            RAISE EXCEPTION 'revision conflict' USING ERRCODE='GC001',
                DETAIL=jsonb_build_object('mutation_id',m->>'id','record',m->>'record',
                    'current_revision',head,'committed_revision',
                    coalesce((before_batch->>(m->>'record'))::bigint,head))::text;
        END IF;
        -- Replacing a record never needs room; a new one does.
        IF s.cursor >= 4503599627370495 OR (head = 0
            AND (SELECT count(*) FROM records WHERE scope_id=s.id) >= 2048) THEN
            RAISE EXCEPTION 'capacity' USING ERRCODE='54000';
        END IF;
        IF NOT before_batch ? (m->>'record') THEN
            before_batch := before_batch || jsonb_build_object(m->>'record',head);
        END IF;
        new_revision := head+1;
        new_cursor := s.cursor+1;
        INSERT INTO records VALUES(s.id,m->>'record',new_revision)
            ON CONFLICT(scope_id,record_id) DO UPDATE SET revision=excluded.revision;
        INSERT INTO events VALUES(s.id,new_cursor,m->>'record',new_revision,m->>'op',payload_bytes)
            ON CONFLICT(scope_id,record_id) DO UPDATE SET cursor=excluded.cursor,
                revision=excluded.revision,operation=excluded.operation,payload=excluded.payload;
        INSERT INTO receipts VALUES(s.id,p_device,m->>'id',digest,new_cursor,new_revision);
        UPDATE scopes SET cursor=new_cursor WHERE id=s.id;
        s.cursor := new_cursor;
        result := result || jsonb_build_array(jsonb_build_object('cursor',new_cursor,'revision',new_revision));
    END LOOP;
    -- A retry whose receipt is gone meets a newer revision and conflicts. It can
    -- never be applied twice.
    DELETE FROM receipts WHERE scope_id=s.id AND device=p_device AND cursor <= (
        SELECT cursor FROM receipts WHERE scope_id=s.id AND device=p_device
        ORDER BY cursor DESC OFFSET 256 LIMIT 1);
    RETURN result;
END $$;

CREATE FUNCTION pull(p_account text, p_device text, p_app text, p_profile text,
                     p_collection text, after_cursor bigint, page_limit integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
DECLARE s scopes%ROWTYPE; page jsonb; next_cursor bigint;
BEGIN
    SELECT * INTO s FROM scopes WHERE account=p_account AND app=p_app AND profile=p_profile
        AND collection=p_collection FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'denied' USING ERRCODE='42501'; END IF;
    PERFORM 1 FROM grants WHERE scope_id=s.id AND device=p_device AND active FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'denied' USING ERRCODE='42501'; END IF;
    IF after_cursor IS NULL OR after_cursor NOT BETWEEN 0 AND s.cursor OR
       (after_cursor > 0 AND after_cursor < s.start) OR
       page_limit IS NULL OR page_limit NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION 'invalid cursor or page' USING ERRCODE='22023';
    END IF;
    SELECT coalesce(jsonb_agg(jsonb_build_object('cursor',e.cursor,'record',e.record_id,
        'revision',e.revision,'schema',1,'op',e.operation,'payload',encode(e.payload,'hex')) ORDER BY e.cursor),'[]'::jsonb),
        coalesce(max(e.cursor),greatest(after_cursor,s.start)) INTO page,next_cursor
    FROM (SELECT * FROM events WHERE scope_id=s.id AND cursor>after_cursor ORDER BY cursor LIMIT page_limit) e;
    RETURN jsonb_build_object('events',page,'next_cursor',next_cursor,'has_more',next_cursor<s.cursor,
        'start',s.start);
END $$;

-- The caller holds the scope's lock. Its positions go on after p_start.
CREATE FUNCTION clear_scope(p_scope bigint, p_start bigint) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, open_sync, pg_temp AS $$
BEGIN
    DELETE FROM receipts WHERE scope_id=p_scope;
    DELETE FROM events WHERE scope_id=p_scope;
    DELETE FROM records WHERE scope_id=p_scope;
    UPDATE scopes SET cursor=p_start, start=p_start WHERE id=p_scope;
END $$;

-- Deletes everything one account keeps for one application, at the request of any
-- of its devices that may use it. All or nothing, and harmless to repeat.
CREATE FUNCTION forget(p_account text, p_device text, p_app text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
BEGIN
    PERFORM 1 FROM scopes WHERE account=p_account AND app=p_app ORDER BY id FOR UPDATE;
    PERFORM 1 FROM grants g JOIN scopes t ON t.id=g.scope_id
        WHERE t.account=p_account AND t.app=p_app AND g.device=p_device AND g.active FOR SHARE OF g;
    IF NOT FOUND THEN RAISE EXCEPTION 'denied' USING ERRCODE='42501'; END IF;
    PERFORM expire(p_account, p_app);
END $$;
-- The same without a device, for someone who withdrew consent and may have none left.
CREATE FUNCTION expire(p_account text, p_app text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
DECLARE s scopes%ROWTYPE;
BEGIN
    PERFORM 1 FROM scopes WHERE account=p_account AND app=p_app ORDER BY id FOR UPDATE;
    FOR s IN SELECT * FROM scopes WHERE account=p_account AND app=p_app AND cursor > start ORDER BY id LOOP
        -- Uses up one position, so that every earlier one is outdated.
        PERFORM clear_scope(s.id, least(s.cursor+1, 4503599627370495));
    END LOOP;
    -- As many as the recovery authority can remember.
    IF (SELECT count(*) FROM scopes WHERE start > 0) > 4096 THEN
        RAISE EXCEPTION 'capacity' USING ERRCODE='54000';
    END IF;
END $$;

-- Recovery authority only: names and positions of what was deleted, no content,
-- as [account, app, profile, collection, start] rows.
CREATE FUNCTION deletions(p_instance text, p_epoch bigint) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
BEGIN
    PERFORM require_recovery(p_instance, p_epoch);
    RETURN (SELECT coalesce(jsonb_agg(jsonb_build_array(account,app,profile,collection,start) ORDER BY id),'[]'::jsonb)
        FROM scopes WHERE start > 0);
END $$;
-- Recovery authority only, before the epoch's grants admit anybody. Repeats every
-- deletion that this database does not know, because it was restored from an older
-- backup, and returns the complete list.
CREATE FUNCTION restore_deletions(p_instance text, p_epoch bigint, p_known jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
DECLARE f recovery_fence%ROWTYPE; bad boolean; s record;
BEGIN
    f := require_recovery(p_instance, p_epoch);
    IF f.grants_epoch = p_epoch THEN
        RAISE EXCEPTION 'already admitted' USING ERRCODE='GC003';
    END IF;
    IF p_known IS NULL OR jsonb_typeof(p_known) <> 'array' OR jsonb_array_length(p_known) > 4096 THEN
        RAISE EXCEPTION 'invalid deletions' USING ERRCODE='22023';
    END IF;
    SELECT bool_or(CASE WHEN jsonb_typeof(k) <> 'array' THEN true
        WHEN jsonb_array_length(k) <> 5 OR jsonb_typeof(k->4) <> 'number' THEN true
        ELSE (k->>4) !~ '^[1-9][0-9]{0,15}$' OR (k->>4)::numeric > 4503599627370495
            OR EXISTS (SELECT 1 FROM jsonb_array_elements(k - 4) v
                WHERE jsonb_typeof(v) <> 'string' OR v #>> '{}' !~ '^[A-Za-z0-9_.-]{1,96}$') END)
        OR count(*) <> count(DISTINCT jsonb_build_array(k->0,k->1,k->2,k->3))
        INTO bad FROM jsonb_array_elements(p_known) k;
    IF bad THEN
        RAISE EXCEPTION 'invalid deletions' USING ERRCODE='22023';
    END IF;
    -- A collection that this backup does not have yet starts there as well.
    INSERT INTO scopes(account, app, profile, collection)
        SELECT k->>0, k->>1, k->>2, k->>3 FROM jsonb_array_elements(p_known) k ON CONFLICT DO NOTHING;
    FOR s IN SELECT t.id, greatest(t.cursor, (k->>4)::bigint) AS start
        FROM scopes t JOIN jsonb_array_elements(p_known) k
            ON (t.account, t.app, t.profile, t.collection) = (k->>0, k->>1, k->>2, k->>3)
        WHERE t.start < (k->>4)::bigint ORDER BY t.id FOR UPDATE OF t LOOP
        PERFORM clear_scope(s.id, s.start);
    END LOOP;
    RETURN deletions(p_instance, p_epoch);
END $$;
-- Recovery authority only; takes no lock and reveals no synchronized data.
CREATE FUNCTION recovery_fence_status(OUT instance text, OUT epoch bigint, OUT open_here boolean,
                                      OUT granted boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
    SELECT f.instance, f.epoch, coalesce(f.origin = database_origin(), false),
        f.epoch > 0 AND f.grants_epoch = f.epoch FROM recovery_fence f
$$;

-- The only routines a gateway may call. The unfenced ones stay owner-only.
CREATE FUNCTION confirm_epoch(p_instance text, p_epoch bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM recovery_fence WHERE instance IS DISTINCT FROM p_instance AND epoch > 0) THEN
        RAISE EXCEPTION 'wrong instance' USING ERRCODE='GC004';
    END IF;
    PERFORM require_epoch(p_epoch);
    RETURN p_epoch;
END $$;
CREATE FUNCTION fenced_push(p_epoch bigint, p_account text, p_device text, p_app text,
                            p_profile text, p_collection text, batch jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
BEGIN
    PERFORM require_epoch(p_epoch);
    RETURN push(p_account, p_device, p_app, p_profile, p_collection, batch);
END $$;
CREATE FUNCTION fenced_pull(p_epoch bigint, p_account text, p_device text, p_app text,
                            p_profile text, p_collection text, after_cursor bigint,
                            page_limit integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
BEGIN
    PERFORM require_epoch(p_epoch);
    RETURN pull(p_account, p_device, p_app, p_profile, p_collection, after_cursor, page_limit);
END $$;
CREATE FUNCTION fenced_forget(p_epoch bigint, p_account text, p_device text, p_app text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
BEGIN
    PERFORM require_epoch(p_epoch);
    PERFORM forget(p_account, p_device, p_app);
    RETURN p_epoch;
END $$;
CREATE FUNCTION fenced_expire(p_epoch bigint, p_account text, p_app text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
BEGIN
    PERFORM require_epoch(p_epoch);
    PERFORM expire(p_account, p_app);
    RETURN p_epoch;
END $$;
-- Whether anything is left to delete. Names nobody: the caller has to know whom it means.
CREATE FUNCTION fenced_holds(p_epoch bigint, p_account text, p_app text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, open_sync, pg_temp AS $$
BEGIN
    PERFORM require_epoch(p_epoch);
    RETURN EXISTS (SELECT 1 FROM scopes WHERE account=p_account AND app=p_app AND cursor > start);
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA open_sync FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA open_sync FROM PUBLIC;
GRANT USAGE ON SCHEMA open_sync TO open_sync_gateway, open_sync_recovery;
GRANT EXECUTE ON FUNCTION confirm_epoch(text,bigint) TO open_sync_gateway;
GRANT EXECUTE ON FUNCTION fenced_push(bigint,text,text,text,text,text,jsonb) TO open_sync_gateway;
GRANT EXECUTE ON FUNCTION fenced_pull(bigint,text,text,text,text,text,bigint,integer) TO open_sync_gateway;
GRANT EXECUTE ON FUNCTION fenced_forget(bigint,text,text,text) TO open_sync_gateway;
GRANT EXECUTE ON FUNCTION fenced_expire(bigint,text,text) TO open_sync_gateway;
GRANT EXECUTE ON FUNCTION fenced_holds(bigint,text,text) TO open_sync_gateway;
GRANT EXECUTE ON FUNCTION advance_recovery_epoch(text,bigint) TO open_sync_recovery;
GRANT EXECUTE ON FUNCTION deletions(text,bigint) TO open_sync_recovery;
GRANT EXECUTE ON FUNCTION restore_deletions(text,bigint,jsonb) TO open_sync_recovery;
GRANT EXECUTE ON FUNCTION set_grants(text,bigint,jsonb) TO open_sync_recovery;
GRANT EXECUTE ON FUNCTION recovery_fence_status() TO open_sync_recovery;
COMMIT;
