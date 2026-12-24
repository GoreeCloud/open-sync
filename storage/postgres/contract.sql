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
 -- The deleted record's first version is forgotten; its tombstone is not.
 IF (SELECT count(*) FROM events) <> 1 THEN RAISE EXCEPTION 'replaced version kept'; END IF;
 IF pull('a','other','browser','default','settings',0,1) <> pull('a','other','browser','default','settings',1,1) THEN
   RAISE EXCEPTION 'skipped position';
 END IF;
 r:=pull('a','other','browser','default','settings',1,1);
 IF r->>'has_more' <> 'false' OR r->>'next_cursor' <> '2' OR r#>>'{events,0,op}' <> 'delete' OR r#>'{events,0,schema}' IS DISTINCT FROM '1'::jsonb OR r#>'{events,0,payload}' <> 'null'::jsonb THEN RAISE EXCEPTION 'tombstone page'; END IF;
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
 PERFORM push('b','b-device','browser','default','settings','[{"id":"p1","record":"x","base":0,"schema":1,"op":"put","payload":"01"},{"id":"p2","record":"y","base":0,"schema":1,"op":"put","payload":"02"}]');
 r:=pull('b','b-device','browser','default','settings',0,1);
 IF r->>'has_more' <> 'true' OR r->>'next_cursor' <> '1' THEN RAISE EXCEPTION 'pagination'; END IF;
 RAISE NOTICE 'PASS: receipt, changed replay, rollback, account/app isolation, limits, tombstone, pagination, cursor, revocation';
END $$;
-- Replaced versions are forgotten; records, positions and safe retries are not.
INSERT INTO scopes(account,app,profile,collection) VALUES('forget','browser','default','settings'),('full','browser','default','settings');
INSERT INTO grants(scope_id,device) SELECT id,d FROM scopes CROSS JOIN (VALUES('d'),('e')) v(d) WHERE account IN ('forget','full');
DO $$
DECLARE s bigint := (SELECT id FROM scopes WHERE account='forget'); r jsonb; first jsonb; last jsonb; detail text;
        change text := '{"id":"%s","record":"r","base":%s,"schema":1,"op":"put","payload":"%s"}';
BEGIN
 first:=jsonb_build_array(format(change,'n0',0,'feedface')::jsonb);
 PERFORM push('forget','d','browser','default','settings',first);
 PERFORM push('forget','e','browser','default','settings','[{"id":"n0","record":"gone","base":0,"schema":1,"op":"put","payload":"01"},{"id":"n1","record":"gone","base":1,"schema":1,"op":"delete","payload":null}]');
 -- An exact retry of a forgotten version still returns its receipt.
 PERFORM push('forget','d','browser','default','settings',jsonb_build_array(format(change,'n1',1,'01')::jsonb));
 IF push('forget','d','browser','default','settings',first) <> '[{"cursor":1,"revision":1}]' THEN RAISE EXCEPTION 'receipt lost with its version'; END IF;
 -- Neither a table nor a receipt keeps the forgotten content.
 IF EXISTS (SELECT 1 FROM events e WHERE e::text LIKE '%feedface%') OR EXISTS (SELECT 1 FROM receipts x WHERE x::text LIKE '%feedface%') THEN
   RAISE EXCEPTION 'forgotten content kept';
 END IF;
 FOR n IN 2..2100 LOOP
   last:=jsonb_build_array(format(change,'n'||n,n,'02')::jsonb);
   r:=push('forget','d','browser','default','settings',last);
 END LOOP;
 IF r <> '[{"cursor":2103,"revision":2101}]' THEN RAISE EXCEPTION 'replacing filled the collection'; END IF;
 IF push('forget','d','browser','default','settings',last) <> r THEN RAISE EXCEPTION 'last retry'; END IF;
 IF (SELECT count(*) FROM events WHERE scope_id=s) <> 2 THEN RAISE EXCEPTION 'replaced versions kept'; END IF;
 IF (SELECT array_agg(n ORDER BY n) FROM (SELECT count(*) n FROM receipts WHERE scope_id=s GROUP BY device) x) <> '{2,256}' THEN
   RAISE EXCEPTION 'receipt bound';
 END IF;
 -- Its receipt is gone: a very late retry conflicts and changes nothing.
 BEGIN
   PERFORM push('forget','d','browser','default','settings',first);
   RAISE EXCEPTION 'late retry accepted' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC001' THEN NULL;
 END;
 -- Two staged versions of one record do not hide the committed revision.
 BEGIN
   PERFORM push('forget','d','browser','default','settings',jsonb_build_array(
     format(change,'a',2101,'03')::jsonb,format(change,'b',2102,'03')::jsonb,format(change,'c',2101,'03')::jsonb));
   RAISE EXCEPTION 'stale batch accepted' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC001' THEN
   GET STACKED DIAGNOSTICS detail = PG_EXCEPTION_DETAIL;
   IF detail::jsonb IS DISTINCT FROM '{"mutation_id":"c","record":"r","current_revision":2103,"committed_revision":2101}' THEN
     RAISE EXCEPTION 'conflict detail after forgetting: %', detail;
   END IF;
 END;
 -- A device that saw only the first position gets the current state.
 r:=pull('forget','e','browser','default','settings',1,100);
 IF jsonb_path_query_array(r,'$.events[*].cursor') <> '[3,2103]' OR r->>'next_cursor' <> '2103' OR r->>'has_more' <> 'false'
   OR r#>>'{events,0,op}' <> 'delete' OR r#>>'{events,1,payload}' <> '02' THEN RAISE EXCEPTION 'absent device'; END IF;
 RAISE NOTICE 'PASS: endless replacement, forgotten content, bounded receipts, late retry, absent device';
END $$;
DO $$
DECLARE change text := '{"id":"%s","record":"%s","base":%s,"schema":1,"op":"%s","payload":%s}'; r jsonb;
BEGIN
 FOR n IN 0..63 LOOP
   PERFORM push('full','d','browser','default','settings',(SELECT jsonb_agg(format(change,'m'||i,'r'||i,0,'put','"01"')::jsonb) FROM generate_series(n*32,n*32+31) i));
 END LOOP;
 FOR n IN 1..2 LOOP
   BEGIN
     PERFORM push('full','d','browser','default','settings',jsonb_build_array(format(change,'x','r1',n,'put','"02"')::jsonb,format(change,'y','extra',0,'put','"01"')::jsonb));
     RAISE EXCEPTION 'too many records' USING ERRCODE='XX000';
   EXCEPTION WHEN program_limit_exceeded THEN NULL;
   END;
   -- Replacing needs no room. A deleted record keeps its place.
   r:=push('full','d','browser','default','settings',jsonb_build_array(format(change,'z'||n,'r1',n,'delete','null')::jsonb));
   IF r <> jsonb_build_array(jsonb_build_object('cursor',2048+n,'revision',1+n)) THEN RAISE EXCEPTION 'full collection'; END IF;
 END LOOP;
 UPDATE scopes SET cursor=4503599627370495 WHERE account='full';
 BEGIN
   PERFORM push('full','d','browser','default','settings',jsonb_build_array(format(change,'end','r2',1,'put','"02"')::jsonb));
   RAISE EXCEPTION 'position after the last' USING ERRCODE='XX000';
 EXCEPTION WHEN program_limit_exceeded THEN NULL;
 END;
 RAISE NOTICE 'PASS: record limit, replacement and deletion when full, last position';
END $$;
INSERT INTO scopes(account,app,profile,collection) VALUES ('gone','browser','default','settings'),
 ('gone','browser','work','tabs'),('gone','browser','work','unused'),('gone','keyboard','default','settings'),('stay','browser','default','settings');
INSERT INTO grants(scope_id,device,active) SELECT id,d,d<>'old' FROM scopes CROSS JOIN (VALUES ('d'),('e'),('old')) v(d) WHERE account IN ('gone','stay');
UPDATE grants SET active=false WHERE device='e' AND scope_id IN (SELECT id FROM scopes WHERE account='gone' AND app='browser');
DO $$
DECLARE m text := '[{"id":"%s","record":"%s","base":%s,"schema":1,"op":"put","payload":"0%s"}]'; r jsonb; kept jsonb; f record;
BEGIN
 FOR f IN SELECT account,app,profile,collection FROM scopes WHERE account IN ('gone','stay') AND collection<>'unused' LOOP
   PERFORM push(f.account,'d',f.app,f.profile,f.collection,format(m,'one','r',0,1)::jsonb);
   PERFORM push(f.account,'d',f.app,f.profile,f.collection,format(m,'two','r',1,2)::jsonb);
 END LOOP;
 kept:=(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.scope_id,e.cursor) FROM events e JOIN scopes s ON s.id=e.scope_id WHERE s.account='stay' OR s.app='keyboard');
 -- A device without this application, a removed one, a stranger and another account.
 FOR f IN SELECT * FROM (VALUES ('gone','e','browser'),('gone','old','browser'),('gone','x','browser'),('none','d','browser'),
   ('gone','d','nothing'),('gone','d',NULL)) v(a,d,p) LOOP
   BEGIN
     PERFORM forget(f.a,f.d,f.p);
     RAISE EXCEPTION 'deletion by %',f USING ERRCODE='XX000';
   EXCEPTION WHEN insufficient_privilege THEN NULL;
   END;
 END LOOP;
 IF pull('gone','d','browser','work','tabs',0,9)->>'next_cursor' <> '2' THEN RAISE EXCEPTION 'refused deletion deleted'; END IF;
 -- The same call twice deletes once.
 PERFORM forget('gone','d','browser');
 PERFORM forget('gone','d','browser');
 IF EXISTS (SELECT 1 FROM scopes s WHERE s.account='gone' AND s.app='browser' AND ((s.cursor,s.start) <> (CASE WHEN s.collection='unused' THEN (0::bigint,0::bigint) ELSE (3::bigint,3::bigint) END)
     OR EXISTS (SELECT 1 FROM events WHERE scope_id=s.id) OR EXISTS (SELECT 1 FROM records WHERE scope_id=s.id) OR EXISTS (SELECT 1 FROM receipts WHERE scope_id=s.id))) THEN
   RAISE EXCEPTION 'something is left';
 END IF;
 IF kept IS DISTINCT FROM (SELECT jsonb_agg(to_jsonb(e) ORDER BY e.scope_id,e.cursor) FROM events e JOIN scopes s ON s.id=e.scope_id WHERE s.account IN ('gone','stay')) THEN
   RAISE EXCEPTION 'someone else lost data';
 END IF;
 -- Catching up shows where the collection starts now; earlier positions are useless.
 r:=pull('gone','d','browser','default','settings',0,9);
 IF r <> '{"events":[],"next_cursor":3,"has_more":false,"start":3}' THEN RAISE EXCEPTION 'empty collection: %',r; END IF;
 IF pull('gone','d','browser','default','settings',3,9) <> r THEN RAISE EXCEPTION 'start as position'; END IF;
 FOR f IN SELECT n FROM (VALUES (1),(2),(4)) v(n) LOOP
   BEGIN
     PERFORM pull('gone','d','browser','default','settings',f.n,9);
     RAISE EXCEPTION 'outdated position accepted' USING ERRCODE='XX000';
   EXCEPTION WHEN invalid_parameter_value THEN NULL;
   END;
 END LOOP;
 -- Old work conflicts. New work starts again at revision 1 and a new position.
 BEGIN
   PERFORM push('gone','d','browser','default','settings',format(m,'three','r',2,3)::jsonb);
   RAISE EXCEPTION 'old revision accepted' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC001' THEN NULL;
 END;
 r:=push('gone','d','browser','default','settings',format(m,'one','r',0,3)::jsonb);
 IF r <> '[{"cursor":4,"revision":1}]' THEN RAISE EXCEPTION 'new start: %',r; END IF;
 r:=pull('gone','d','browser','default','settings',0,1);
 IF r->>'start' <> '3' OR r->>'next_cursor' <> '4' OR r->>'has_more' <> 'false' THEN RAISE EXCEPTION 'after the new start: %',r; END IF;
 -- Nobody's device is needed when consent was withdrawn.
 UPDATE grants SET active=false WHERE scope_id IN (SELECT id FROM scopes WHERE account='gone');
 PERFORM expire('gone','browser');
 PERFORM expire('gone','browser');
 PERFORM expire('nobody','browser');
 UPDATE grants SET active=true WHERE device='d' AND scope_id IN (SELECT id FROM scopes WHERE account='gone');
 IF (SELECT array_agg(start ORDER BY id) FROM scopes WHERE account='gone') <> '{5,3,0,0}' THEN RAISE EXCEPTION 'second deletion'; END IF;
 IF pull('stay','d','browser','default','settings',0,9)->>'next_cursor' <> '2' THEN RAISE EXCEPTION 'someone else expired'; END IF;
 -- Nothing goes past the last position, and there is a limit to what can be remembered.
 UPDATE scopes SET cursor=4503599627370495 WHERE account='gone' AND collection='tabs';
 PERFORM forget('gone','d','browser');
 IF (SELECT start FROM scopes WHERE account='gone' AND collection='tabs') <> 4503599627370495 THEN RAISE EXCEPTION 'last position'; END IF;
 BEGIN
   INSERT INTO scopes(account,app,profile,collection,cursor,start) SELECT 'many','a','p','c'||n,1,1 FROM generate_series(1,4095) n;
   PERFORM forget('gone','d','keyboard');
   RAISE EXCEPTION 'deleted without remembering' USING ERRCODE='XX000';
 EXCEPTION WHEN program_limit_exceeded THEN NULL;
 END;
 IF pull('gone','d','keyboard','default','settings',0,9)->>'next_cursor' <> '2' THEN RAISE EXCEPTION 'half a deletion'; END IF;
 RAISE NOTICE 'PASS: deletion of one application, denied callers, repetition, outdated positions, new start, limits';
END $$;
DELETE FROM receipts WHERE scope_id IN (SELECT id FROM scopes WHERE account IN ('gone','stay'));
DELETE FROM events WHERE scope_id IN (SELECT id FROM scopes WHERE account IN ('gone','stay'));
DELETE FROM records WHERE scope_id IN (SELECT id FROM scopes WHERE account IN ('gone','stay'));
DELETE FROM grants WHERE scope_id IN (SELECT id FROM scopes WHERE account IN ('gone','stay'));
DELETE FROM scopes WHERE account IN ('gone','stay');
DELETE FROM receipts WHERE scope_id IN (SELECT id FROM scopes WHERE account IN ('forget','full'));
DELETE FROM events WHERE scope_id IN (SELECT id FROM scopes WHERE account IN ('forget','full'));
DELETE FROM records WHERE scope_id IN (SELECT id FROM scopes WHERE account IN ('forget','full'));
DELETE FROM grants WHERE scope_id IN (SELECT id FROM scopes WHERE account IN ('forget','full'));
DELETE FROM scopes WHERE account IN ('forget','full');
