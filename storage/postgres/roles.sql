\set ON_ERROR_STOP on
SET ROLE open_sync_gateway;
SET search_path=pg_catalog,open_sync,pg_temp;
DO $$
DECLARE r jsonb;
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
 r:=open_sync.pull('a','d','browser','default','settings',0,1);
 IF r->>'next_cursor' <> '1' THEN RAISE EXCEPTION 'gateway pull failed'; END IF;
 r:=open_sync.push('a','d','browser','default','settings','[{"id":"one","record":"r","base":0,"schema":1,"op":"put","payload":"01"}]');
 IF r <> '[{"cursor":1,"revision":1}]'::jsonb THEN RAISE EXCEPTION 'gateway retry failed'; END IF;
 BEGIN
   PERFORM open_sync.pull('a','other','browser','default','settings',0,1);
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
    has_function_privilege(current_user,'open_sync.pull(text,text,text,text,text,bigint,integer)'::regprocedure,'EXECUTE') THEN
   RAISE EXCEPTION 'untrusted role has sync privilege';
 END IF;
EXCEPTION WHEN insufficient_privilege THEN NULL;
END $$;
-- Actual access attempt, independently of privilege introspection.
DO $$
BEGIN
 PERFORM open_sync.pull('a','d','browser','default','settings',0,1);
 RAISE EXCEPTION 'untrusted role called function' USING ERRCODE='XX000';
EXCEPTION WHEN insufficient_privilege THEN NULL;
END $$;
RESET ROLE;
DROP ROLE open_sync_untrusted;
DO $$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('open_sync_owner','open_sync_gateway') AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolcanlogin OR rolbypassrls)) THEN
   RAISE EXCEPTION 'fixture role has unsafe attributes';
 END IF;
 RAISE NOTICE 'PASS: restricted gateway routines, denied table/grant access, denied untrusted role, non-superuser NOLOGIN owner';
END $$;
