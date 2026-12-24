\set ON_ERROR_STOP on
SET search_path=pg_catalog,open_sync,pg_temp;
-- Before the authority advances it, neither a new nor a restored database admits
-- any gateway, including one presenting the epoch stored in the fence row.
SELECT epoch AS stored, epoch+1 AS next FROM open_sync.recovery_fence \gset
SELECT set_config('fixture.stored',:'stored',false), set_config('fixture.epoch',:'next',false) \g /dev/null
SELECT coalesce(jsonb_agg(jsonb_build_array(s.account,g.device,s.app,s.profile,s.collection)),'[]') AS active
 FROM open_sync.grants g JOIN open_sync.scopes s ON s.id=g.scope_id WHERE g.active \gset
SELECT set_config('fixture.grants',:'active',false) \g /dev/null
SET ROLE open_sync_gateway;
DO $$
DECLARE e bigint;
BEGIN
 FOREACH e IN ARRAY ARRAY[current_setting('fixture.stored')::bigint,current_setting('fixture.epoch')::bigint,0,-1,NULL] LOOP
  BEGIN
   PERFORM open_sync.confirm_epoch('fixture',e);
   RAISE EXCEPTION 'closed database admitted epoch %',e USING ERRCODE='XX000';
  EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
  END;
 END LOOP;
 BEGIN
  PERFORM open_sync.advance_recovery_epoch('fixture',current_setting('fixture.epoch')::bigint);
  RAISE EXCEPTION 'gateway advanced its own fence' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  PERFORM open_sync.set_grants('fixture',current_setting('fixture.epoch')::bigint,'[]');
  RAISE EXCEPTION 'gateway changed grants' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  PERFORM open_sync.recovery_fence_status();
  RAISE EXCEPTION 'gateway read recovery status' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  PERFORM open_sync.deletions('fixture',current_setting('fixture.stored')::bigint);
  RAISE EXCEPTION 'gateway listed deletions' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  PERFORM open_sync.restore_deletions('fixture',current_setting('fixture.stored')::bigint,'[]');
  RAISE EXCEPTION 'gateway restored deletions' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
END $$;
SET ROLE open_sync_recovery;
DO $$
DECLARE e bigint := current_setting('fixture.epoch')::bigint; bad bigint; f record; who text;
        g jsonb := current_setting('fixture.grants')::jsonb;
BEGIN
 SELECT * INTO f FROM open_sync.recovery_fence_status();
 BEGIN
  PERFORM open_sync.set_grants('fixture',e,g);
  RAISE EXCEPTION 'grants set before the epoch' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
 END;
 IF f.open_here OR f.epoch <> e-1 OR (f.instance IS NULL) <> (e = 1) THEN
  RAISE EXCEPTION 'closed fence misreported';
 END IF;
 IF e > 1 THEN
  BEGIN
   PERFORM open_sync.advance_recovery_epoch('fixture',e-1);
   RAISE EXCEPTION 'restored epoch reopened' USING ERRCODE='XX000';
  EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
  END;
 END IF;
 IF open_sync.advance_recovery_epoch('fixture',e) <> e OR open_sync.advance_recovery_epoch('fixture',e) <> e THEN
  RAISE EXCEPTION 'advance or exact retry failed';
 END IF;
 SELECT * INTO f FROM open_sync.recovery_fence_status();
 IF (f.instance,f.epoch,f.open_here) IS DISTINCT FROM ('fixture'::text,e,true) OR f.granted THEN
  RAISE EXCEPTION 'advanced fence misreported';
 END IF;
 -- A database never changes hands, not even for a newer epoch.
 BEGIN
  PERFORM open_sync.advance_recovery_epoch('another',e+1);
  RAISE EXCEPTION 'another instance took the database' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC004' THEN NULL;
 END;
 FOREACH who IN ARRAY ARRAY['','a b',NULL] LOOP
  BEGIN
   PERFORM open_sync.advance_recovery_epoch(who,e+1);
   RAISE EXCEPTION 'invalid instance accepted' USING ERRCODE='XX000';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
 END LOOP;
 FOREACH bad IN ARRAY ARRAY[e-1,0,-1,NULL] LOOP
  BEGIN
   PERFORM open_sync.advance_recovery_epoch('fixture',bad);
   RAISE EXCEPTION 'fence moved backwards' USING ERRCODE='XX000';
  EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
  END;
 END LOOP;
 BEGIN
  PERFORM open_sync.fenced_pull(e,'a','d','browser','default','settings',0,1);
  RAISE EXCEPTION 'recovery role read data' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  PERFORM open_sync.fenced_forget(e,'a','d','browser');
  RAISE EXCEPTION 'recovery role used the gateway''s deletion' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  PERFORM open_sync.fenced_expire(e,'a','browser');
  RAISE EXCEPTION 'recovery role expired data' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  UPDATE open_sync.recovery_fence SET epoch=e;
  RAISE EXCEPTION 'recovery role wrote the fence directly' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
END $$;
SET ROLE open_sync_gateway;
DO $$
BEGIN
 PERFORM open_sync.confirm_epoch('fixture',current_setting('fixture.epoch')::bigint);
 RAISE EXCEPTION 'gateway admitted before its grants' USING ERRCODE='XX000';
EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
END $$;
SET ROLE open_sync_recovery;
DO $$
DECLARE e bigint := current_setting('fixture.epoch')::bigint; f record; wrong jsonb;
        g jsonb := current_setting('fixture.grants')::jsonb; row jsonb;
BEGIN
 IF jsonb_array_length(g) = 0 THEN RAISE EXCEPTION 'fixture has no active grants'; END IF;
 row := g->0;
 BEGIN
  PERFORM open_sync.set_grants('another',e,g);
  RAISE EXCEPTION 'another instance set grants' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC004' THEN NULL;
 END;
 FOR wrong IN SELECT * FROM (VALUES (NULL::jsonb),('{}'),('"x"'),('[1]'),('[[]]'),
   ('[["a","d","app","p"]]'),('[["a","d","app","p","c","x"]]'),('[["a","d","app","p",1]]'),
   ('[["a","d","app","p",null]]'),('[["a b","d","app","p","c"]]'),('[["","d","app","p","c"]]'),
   (g || jsonb_build_array(row)),
   ((SELECT jsonb_agg(jsonb_build_array('a','d'||n,'app','p','c')) FROM generate_series(1,4097) n))) v LOOP
  BEGIN
   PERFORM open_sync.set_grants('fixture',e,wrong);
   RAISE EXCEPTION 'invalid grants accepted: %',left(wrong::text,60) USING ERRCODE='XX000';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
 END LOOP;
 SELECT * INTO f FROM open_sync.recovery_fence_status();
 IF f.granted THEN RAISE EXCEPTION 'refused grants opened the epoch'; END IF;
 -- Before anyone is admitted, deletions that this database lost are repeated.
 BEGIN
  PERFORM open_sync.restore_deletions('another',e,'[]');
  RAISE EXCEPTION 'another instance restored deletions' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC004' THEN NULL;
 END;
 BEGIN
  PERFORM open_sync.restore_deletions('fixture',e-1,'[]');
  RAISE EXCEPTION 'deletions restored for an earlier epoch' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
 END;
 FOR wrong IN SELECT * FROM (VALUES (NULL::jsonb),('{}'),('[1]'),('[[]]'),('[["a","app","p","c"]]'),('[["a","app","p","c","5"]]'),
   ('[["a","app","p","c",0]]'),('[["a","app","p","c",-1]]'),('[["a","app","p","c",1.5]]'),('[["a","app","p","c",4503599627370496]]'),
   ('[["a","app","p","c",1e30]]'),('[["a","app","p",1,5]]'),('[["a b","app","p","c",5]]'),('[["a","app","p","c",5,6]]'),
   ('[["a","app","p","c",5],["a","app","p","c",6]]'),
   ((SELECT jsonb_agg(jsonb_build_array('a','app','p','c'||n,5)) FROM generate_series(1,4097) n))) v LOOP
  BEGIN
   PERFORM open_sync.restore_deletions('fixture',e,wrong);
   RAISE EXCEPTION 'invalid deletions accepted: %',left(wrong::text,60) USING ERRCODE='XX000';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
 END LOOP;
 IF open_sync.restore_deletions('fixture',e,'[]') <> '[]' OR open_sync.deletions('fixture',e) <> '[]' THEN RAISE EXCEPTION 'unexpected deletions'; END IF;
 IF open_sync.set_grants('fixture',e,g) <> e OR open_sync.set_grants('fixture',e,g) <> e THEN
  RAISE EXCEPTION 'grants or exact retry failed';
 END IF;
 SELECT * INTO f FROM open_sync.recovery_fence_status();
 IF NOT f.granted THEN RAISE EXCEPTION 'granted epoch misreported'; END IF;
 BEGIN
  PERFORM open_sync.restore_deletions('fixture',e,'[]');
  RAISE EXCEPTION 'deletions restored into an open epoch' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
 END;
 IF open_sync.deletions('fixture',e) <> '[]' THEN RAISE EXCEPTION 'open epoch not listed'; END IF;
 -- Taking a grant away needs a new epoch.
 BEGIN
  PERFORM open_sync.set_grants('fixture',e,g - 0);
  RAISE EXCEPTION 'grant removed within one epoch' USING ERRCODE='XX000';
 EXCEPTION WHEN invalid_parameter_value THEN NULL;
 END;
 BEGIN
  PERFORM open_sync.set_grants('fixture',e+1,g);
  RAISE EXCEPTION 'grants set for a later epoch' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
 END;
END $$;
SET ROLE open_sync_gateway;
DO $$
DECLARE r jsonb; e bigint := current_setting('fixture.epoch')::bigint; bad bigint;
BEGIN
 IF current_user <> 'open_sync_gateway' THEN RAISE EXCEPTION 'wrong role'; END IF;
 IF has_table_privilege(current_user,'open_sync.scopes','SELECT') OR
    has_table_privilege(current_user,'open_sync.records','INSERT') OR
    has_table_privilege(current_user,'open_sync.grants','UPDATE') OR
    has_schema_privilege(current_user,'open_sync','CREATE') THEN
   RAISE EXCEPTION 'gateway has excessive privileges';
 END IF;
 BEGIN
   PERFORM count(*) FROM open_sync.receipts;
   RAISE EXCEPTION 'direct table read allowed' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
   UPDATE open_sync.grants SET active=true;
   RAISE EXCEPTION 'direct grant update allowed' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
   PERFORM open_sync.confirm_epoch('another',e);
   RAISE EXCEPTION 'foreign gateway admitted' USING ERRCODE='XX000';
 EXCEPTION WHEN SQLSTATE 'GC004' THEN NULL;
 END;
 BEGIN
   PERFORM open_sync.pull('a','d','browser','default','settings',0,1);
   RAISE EXCEPTION 'unfenced pull allowed' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
   PERFORM open_sync.push('a','d','browser','default','settings','[]');
   RAISE EXCEPTION 'unfenced push allowed' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
   PERFORM open_sync.forget('a','d','browser');
   RAISE EXCEPTION 'unfenced deletion allowed' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
   PERFORM open_sync.expire('a','browser');
   RAISE EXCEPTION 'unfenced expiry allowed' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
   PERFORM open_sync.clear_scope(1,1);
   RAISE EXCEPTION 'direct deletion allowed' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 FOREACH bad IN ARRAY ARRAY[e-1,e+1,NULL] LOOP
  BEGIN
   PERFORM open_sync.fenced_pull(bad,'a','d','browser','default','settings',0,1);
   RAISE EXCEPTION 'wrong epoch read data' USING ERRCODE='XX000';
  EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
  END;
  BEGIN
   PERFORM open_sync.fenced_push(bad,'a','d','browser','default','settings','[{"id":"one","record":"r","base":0,"schema":1,"op":"put","payload":"01"}]');
   RAISE EXCEPTION 'wrong epoch replayed a write' USING ERRCODE='XX000';
  EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
  END;
  BEGIN
   PERFORM open_sync.fenced_forget(bad,'a','d','browser');
   RAISE EXCEPTION 'wrong epoch deleted' USING ERRCODE='XX000';
  EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
  END;
  BEGIN
   PERFORM open_sync.fenced_expire(bad,'a','browser');
   RAISE EXCEPTION 'wrong epoch expired data' USING ERRCODE='XX000';
  EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
  END;
  BEGIN
   PERFORM open_sync.fenced_holds(bad,'a','browser');
   RAISE EXCEPTION 'wrong epoch looked' USING ERRCODE='XX000';
  EXCEPTION WHEN SQLSTATE 'GC003' THEN NULL;
  END;
 END LOOP;
 IF NOT open_sync.fenced_holds(e,'a','browser') OR open_sync.fenced_holds(e,'a','nothing') OR open_sync.fenced_holds(e,'nobody','browser')
    OR open_sync.fenced_holds(e,NULL,NULL) THEN RAISE EXCEPTION 'holdings'; END IF;
 r:=open_sync.fenced_pull(e,'a','d','browser','default','settings',0,1);
 IF r->>'next_cursor' <> '2' OR r#>>'{events,0,op}' <> 'delete' THEN RAISE EXCEPTION 'gateway pull failed'; END IF;
 r:=open_sync.fenced_push(e,'a','d','browser','default','settings','[{"id":"one","record":"r","base":0,"schema":1,"op":"put","payload":"01"}]');
 IF r <> '[{"cursor":1,"revision":1}]'::jsonb THEN RAISE EXCEPTION 'gateway retry failed'; END IF;
 BEGIN
   PERFORM open_sync.fenced_pull(e,'a','other','browser','default','settings',0,1);
   RAISE EXCEPTION 'gateway accepted revoked grant' USING ERRCODE='XX000';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
END $$;
RESET ROLE;
CREATE ROLE open_sync_untrusted NOLOGIN;
SET ROLE open_sync_untrusted;
DO $$
BEGIN
 IF has_schema_privilege(current_user,'open_sync','USAGE') OR
    has_function_privilege(current_user,'open_sync.fenced_pull(bigint,text,text,text,text,text,bigint,integer)'::regprocedure,'EXECUTE') THEN
   RAISE EXCEPTION 'untrusted role has sync privilege';
 END IF;
EXCEPTION WHEN insufficient_privilege THEN NULL;
END $$;
-- Actual access attempt, independently of privilege introspection.
DO $$
BEGIN
 PERFORM open_sync.fenced_pull(current_setting('fixture.epoch')::bigint,'a','d','browser','default','settings',0,1);
 RAISE EXCEPTION 'untrusted role called function' USING ERRCODE='XX000';
EXCEPTION WHEN insufficient_privilege THEN NULL;
END $$;
RESET ROLE;
DROP ROLE open_sync_untrusted;
DO $$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('open_sync_owner','open_sync_gateway','open_sync_recovery') AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolcanlogin OR rolbypassrls)) THEN
   RAISE EXCEPTION 'fixture role has unsafe attributes';
 END IF;
 RAISE NOTICE 'PASS: closed-by-default recovery fence, restricted gateway routines, denied table/grant access, denied untrusted role, non-superuser NOLOGIN owner';
END $$;
