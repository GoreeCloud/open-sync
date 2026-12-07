\set ON_ERROR_STOP on
SET search_path=open_sync,pg_catalog;
INSERT INTO scopes(account,app,profile,collection) VALUES
('a','browser','default','settings'),('b','browser','default','settings'),('a','keyboard','default','settings');
INSERT INTO grants(scope_id,device) SELECT id,'d' FROM scopes WHERE account='a' AND app='browser';
INSERT INTO grants(scope_id,device) SELECT id,'other' FROM scopes WHERE account='a' AND app='browser';
INSERT INTO grants(scope_id,device) SELECT id,'b-device' FROM scopes WHERE account='b';
DO $$
DECLARE m jsonb := '[{"id":"one","record":"r","base":0,"schema":1,"op":"put","payload":"01"}]'; r jsonb; detail text;
BEGIN
 r:=push('a','d','browser','default','settings',m);
 IF r <> '[{"cursor":1,"revision":1}]'::jsonb THEN RAISE EXCEPTION 'initial receipt'; END IF;
 IF push('a','d','browser','default','settings',m) <> r THEN RAISE EXCEPTION 'retry receipt'; END IF;
 BEGIN
   PERFORM push('a','d','browser','default','settings',jsonb_set(m,'{0,payload}','"02"'));
   RAISE EXCEPTION 'accepted changed replay' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC002' THEN
   IF SQLERRM <> 'replay mismatch' THEN RAISE; END IF;
 END;
 BEGIN
   PERFORM push('a','d','browser','default','settings',
   '[{"id":"two","record":"r","base":1,"schema":1,"op":"put","payload":"03"},{"id":"three","record":"r","base":1,"schema":1,"op":"put","payload":"04"}]');
   RAISE EXCEPTION 'accepted stale write' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC001' THEN
   GET STACKED DIAGNOSTICS detail = PG_EXCEPTION_DETAIL;
   IF detail::jsonb IS DISTINCT FROM '{"mutation_id":"three","record":"r","current_revision":2,"committed_revision":1}'::jsonb THEN
     RAISE EXCEPTION 'incorrect staged/committed conflict detail';
   END IF;
 END;
 IF (pull('a','d','browser','default','settings',0,100)->>'next_cursor')::int <> 1 THEN RAISE EXCEPTION 'partial commit'; END IF;
 IF (SELECT count(*) FROM receipts) <> 1 THEN RAISE EXCEPTION 'partial receipt'; END IF;
 BEGIN
   PERFORM pull('a','d','keyboard','default','settings',0,100);
   RAISE EXCEPTION 'cross-app access' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
   PERFORM pull('b','d','browser','default','settings',0,100);
   RAISE EXCEPTION 'cross-account access' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 IF pull('b','b-device','browser','default','settings',0,100)->'events' <> '[]' THEN RAISE EXCEPTION 'account leak'; END IF;
 BEGIN
   PERFORM push('a','d','browser','default','settings',jsonb_set(m,'{0,payload}',to_jsonb(repeat('a',131074))));
   RAISE EXCEPTION 'oversize accepted' USING ERRCODE='XX000';
 EXCEPTION WHEN invalid_parameter_value THEN NULL;
 END;
 BEGIN
   PERFORM push('a','d','browser','default','settings',jsonb_set(m,'{0,id}','null'));
   RAISE EXCEPTION 'null accepted' USING ERRCODE='XX000';
 EXCEPTION WHEN invalid_parameter_value THEN NULL;
 END;
 r:=push('a','d','browser','default','settings','[{"id":"two","record":"r","base":1,"schema":1,"op":"delete","payload":null}]');
 IF r <> '[{"cursor":2,"revision":2}]'::jsonb THEN RAISE EXCEPTION 'delete receipt'; END IF;
 BEGIN
   PERFORM push('a','other','browser','default','settings','[{"id":"one","record":"r","base":1,"schema":1,"op":"put","payload":"04"}]');
   RAISE EXCEPTION 'resurrected stale record' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC001' THEN
   GET STACKED DIAGNOSTICS detail = PG_EXCEPTION_DETAIL;
   IF detail::jsonb IS DISTINCT FROM '{"mutation_id":"one","record":"r","current_revision":2,"committed_revision":2}'::jsonb THEN
     RAISE EXCEPTION 'incorrect tombstone conflict detail';
   END IF;
 END;
 r:=pull('a','other','browser','default','settings',0,1);
 IF r->>'has_more' <> 'true' OR r->>'next_cursor' <> '1' THEN RAISE EXCEPTION 'pagination'; END IF;
 r:=pull('a','other','browser','default','settings',1,1);
 IF r->>'has_more' <> 'false' OR r#>>'{events,0,op}' <> 'delete' OR r#>'{events,0,schema}' IS DISTINCT FROM '1'::jsonb OR r#>'{events,0,payload}' <> 'null'::jsonb THEN RAISE EXCEPTION 'tombstone page'; END IF;
 BEGIN
   PERFORM pull('a','d','browser','default','settings',3,1);
   RAISE EXCEPTION 'invalid cursor accepted' USING ERRCODE='XX000';
 EXCEPTION WHEN invalid_parameter_value THEN NULL;
 END;
 UPDATE grants SET active=false WHERE device='other';
 BEGIN
   PERFORM pull('a','other','browser','default','settings',0,1);
   RAISE EXCEPTION 'revoked device allowed' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 RAISE NOTICE 'PASS: receipt, changed replay, rollback, account/app isolation, limits, tombstone, pagination, cursor, revocation';
END $$;
