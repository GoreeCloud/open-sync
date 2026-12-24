-- Fixture-only bridge; invoker has the existing gateway role's permissions.
BEGIN;
CREATE SCHEMA fixture_bridge;
REVOKE ALL ON SCHEMA fixture_bridge FROM PUBLIC;
GRANT USAGE ON SCHEMA fixture_bridge TO open_sync_gateway;
-- Disposable fixture only: restart epoch numbering for the client scenarios.
UPDATE open_sync.recovery_fence SET epoch=0,grants_epoch=0,origin=NULL,instance=NULL;
CREATE FUNCTION fixture_bridge.bind(i text,e bigint)
RETURNS SETOF text LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,open_sync,pg_temp AS $$
BEGIN
    PERFORM open_sync.confirm_epoch(i,e);
    RETURN NEXT 'ok';
EXCEPTION
    WHEN SQLSTATE 'GC003' THEN RETURN NEXT 'stale';
    WHEN SQLSTATE 'GC004' THEN RETURN NEXT 'denied';
END $$;
CREATE FUNCTION fixture_bridge.push(e bigint,a text,d text,app text,p text,c text,b jsonb)
RETURNS SETOF text LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,open_sync,pg_temp AS $$
DECLARE result jsonb; item jsonb; detail text; diag jsonb;
BEGIN
    result:=open_sync.fenced_push(e,a,d,app,p,c,b);
    RETURN NEXT 'ok';
    FOR item IN SELECT value FROM jsonb_array_elements(result) LOOP
        RETURN NEXT concat_ws('|','r',item->>'cursor',item->>'revision');
    END LOOP;
EXCEPTION
    WHEN SQLSTATE 'GC001' THEN
        GET STACKED DIAGNOSTICS detail=PG_EXCEPTION_DETAIL;
        diag:=detail::jsonb;
        RETURN NEXT concat_ws('|','conflict',diag->>'mutation_id',diag->>'record',
            diag->>'current_revision',diag->>'committed_revision');
    WHEN SQLSTATE 'GC002' THEN RETURN NEXT 'replay';
    WHEN SQLSTATE 'GC003' THEN RETURN NEXT 'stale';
    WHEN insufficient_privilege THEN RETURN NEXT 'denied';
    WHEN invalid_parameter_value THEN RETURN NEXT 'invalid';
    WHEN program_limit_exceeded THEN RETURN NEXT 'capacity';
    WHEN serialization_failure OR deadlock_detected THEN RETURN NEXT 'retry';
END $$;
CREATE FUNCTION fixture_bridge.pull(e bigint,a text,d text,app text,p text,c text,pos bigint,lim int)
RETURNS SETOF text LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,open_sync,pg_temp AS $$
DECLARE result jsonb; item jsonb;
BEGIN
    result:=open_sync.fenced_pull(e,a,d,app,p,c,pos,lim);
    RETURN NEXT concat_ws('|','page',result->>'next_cursor',result->>'has_more',result->>'start');
    FOR item IN SELECT value FROM jsonb_array_elements(result->'events') LOOP
        RETURN NEXT concat_ws('|','e',item->>'cursor',item->>'record',
            item->>'revision',item->>'schema',item->>'op',coalesce(item->>'payload','-'));
    END LOOP;
EXCEPTION
    WHEN insufficient_privilege THEN RETURN NEXT 'denied';
    WHEN invalid_parameter_value THEN RETURN NEXT 'cursor';
    WHEN SQLSTATE 'GC003' THEN RETURN NEXT 'stale';
    WHEN serialization_failure OR deadlock_detected THEN RETURN NEXT 'retry';
END $$;
CREATE FUNCTION fixture_bridge.forget(e bigint,a text,d text,app text)
RETURNS SETOF text LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,open_sync,pg_temp AS $$
BEGIN
    PERFORM open_sync.fenced_forget(e,a,d,app);
    RETURN NEXT 'ok';
EXCEPTION
    WHEN insufficient_privilege THEN RETURN NEXT 'denied';
    WHEN SQLSTATE 'GC003' THEN RETURN NEXT 'stale';
    WHEN program_limit_exceeded THEN RETURN NEXT 'capacity';
    WHEN serialization_failure OR deadlock_detected THEN RETURN NEXT 'retry';
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA fixture_bridge FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA fixture_bridge TO open_sync_gateway;
INSERT INTO open_sync.scopes(account,app,profile,collection) VALUES
('bridge','browser','default','settings');
INSERT INTO open_sync.grants(scope_id,device)
SELECT id,device FROM open_sync.scopes CROSS JOIN (VALUES ('d1'),('d2')) AS devices(device)
WHERE account='bridge';
COMMIT;
