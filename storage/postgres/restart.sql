\set ON_ERROR_STOP on
SET search_path=open_sync,pg_catalog;
DO $$
DECLARE r jsonb;
BEGIN
 r:=push('a','d','browser','default','settings','[{"id":"one","record":"r","base":0,"schema":1,"op":"put","payload":"01"}]');
 IF r <> '[{"cursor":1,"revision":1}]'::jsonb THEN RAISE EXCEPTION 'receipt not durable'; END IF;
 r:=pull('a','d','browser','default','settings',1,100);
 IF r->>'next_cursor' <> '2' OR r#>>'{events,0,op}' <> 'delete' THEN RAISE EXCEPTION 'tombstone not durable'; END IF;
 IF (SELECT count(*) FROM receipts WHERE scope_id=(SELECT id FROM scopes WHERE account='a' AND app='browser' AND profile='default' AND collection='settings')) <> 2 THEN RAISE EXCEPTION 'duplicate receipt'; END IF;
 BEGIN
  PERFORM pull('a','other','browser','default','settings',0,1);
  RAISE EXCEPTION 'revocation not durable' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 RAISE NOTICE 'PASS: restart persistence, lost-ACK retry, tombstone, revoked grant';
END $$;
