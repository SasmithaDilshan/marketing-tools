-- Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
--
-- WSO2 LLC. licenses this file to you under the Apache License,
-- Version 2.0 (the "License"); you may not use this file except
-- in compliance with the License.
-- You may obtain a copy of the License at
--
-- http://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing,
-- software distributed under the License is distributed on an
-- "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
-- KIND, either express or implied.  See the License for the
-- specific language governing permissions and limitations
-- under the License.

-- V032: amplify-api's own login (ADR-050, threat model AMP-R16).
--
-- Under ADR-043 every component connected as the owner of every table, so a compromised amplify-api could disable the
-- V021 triggers, truncate the ledger or drop tables. With a second login that owns nothing, amplify-api keeps the row
-- access it needs and loses the rest: only an owner can ALTER, DISABLE TRIGGER or DROP, and TRUNCATE is never granted.
--
-- The DBA creates the login (`CREATE ROLE ... LOGIN`, `GRANT CONNECT ON DATABASE`). This script only adds the function
-- that grants it; the migrate runner calls `amplify_grant_api_access(apiLogin)` after every run when `apiLogin` is set,
-- so a table a later migration adds is granted on the next run. The grants are rebuilt from nothing each time.
--
-- What the login gets:
--   * USAGE on the schema;
--   * SELECT, INSERT, UPDATE, DELETE on every table and SELECT on every view, except:
--       scoring_points_ledger: SELECT, INSERT, and UPDATE of the settlement columns only (V021 enforces the same);
--       audit_log: SELECT, INSERT;
--       schema_version: nothing;
--   * USAGE, SELECT on every sequence;
--   * EXECUTE only on the functions amplify-api calls (`API_FUNCTIONS` below). Every other function in the schema
--     (partition upkeep, retention, prunes, the recognition rebuild, the erase) loses PUBLIC EXECUTE, so only the
--     owner login (migrations, amplify-jobs) can run them.
-- A new function amplify-api must call goes into the list with a later migration (CREATE OR REPLACE).

CREATE OR REPLACE FUNCTION amplify_grant_api_access(p_login text)
RETURNS integer
LANGUAGE plpgsql
SET search_path FROM CURRENT
AS $$
DECLARE
    v_schema text := current_schema();
    v_api_functions constant text[] := ARRAY[
        'config_int_setting', 'uuidv7',
        'recognition_action_delta', 'recognition_apply_ledger_entry', 'recognition_rerank'];
    r record;
    v_tables integer := 0;
BEGIN
    IF p_login IS NULL OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_login AND rolcanlogin) THEN
        RAISE EXCEPTION 'login % does not exist: the DBA creates it first', p_login;
    END IF;
    IF p_login = current_user OR p_login = session_user THEN
        RAISE EXCEPTION 'the amplify-api login must not be the owner login %', p_login;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_login AND (rolsuper OR rolcreaterole OR rolbypassrls)) THEN
        RAISE EXCEPTION 'login % must not be a superuser, create roles or bypass row security', p_login;
    END IF;

    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', v_schema, p_login);

    FOR r IN
        SELECT c.relname, c.relkind
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = v_schema AND c.relkind IN ('r', 'p', 'v', 'm') AND NOT c.relispartition
        ORDER BY c.relname
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE %I FROM %I', r.relname, p_login);
        IF r.relname = 'schema_version' THEN
            CONTINUE;
        ELSIF r.relname = 'scoring_points_ledger' THEN
            EXECUTE format('GRANT SELECT, INSERT ON TABLE %I TO %I', r.relname, p_login);
            EXECUTE format('GRANT UPDATE (status, status_changed_at, paid_at, coin_reference) ON TABLE %I TO %I',
                r.relname, p_login);
        ELSIF r.relname = 'audit_log' THEN
            EXECUTE format('GRANT SELECT, INSERT ON TABLE %I TO %I', r.relname, p_login);
        ELSIF r.relkind IN ('v', 'm') THEN
            EXECUTE format('GRANT SELECT ON TABLE %I TO %I', r.relname, p_login);
        ELSE
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %I TO %I', r.relname, p_login);
        END IF;
        v_tables := v_tables + 1;
    END LOOP;

    FOR r IN
        SELECT c.relname
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = v_schema AND c.relkind = 'S'
    LOOP
        EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE %I TO %I', r.relname, p_login);
    END LOOP;

    FOR r IN
        SELECT p.oid::regprocedure AS signature, p.proname
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = v_schema AND p.prokind = 'f' AND p.proname <> 'amplify_grant_api_access'
    LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', r.signature);
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM %I', r.signature, p_login);
        IF r.proname = ANY (v_api_functions) THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', r.signature, p_login);
        END IF;
    END LOOP;

    RETURN v_tables;
END
$$;

REVOKE ALL ON FUNCTION amplify_grant_api_access(text) FROM PUBLIC;
