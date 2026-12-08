// Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
//
// WSO2 LLC. licenses this file to you under the Apache License,
// Version 2.0 (the "License"); you may not use this file except
// in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

// V032: amplify-api's own login (ADR-050). A login that owns nothing gets amplify-api's row access and nothing more:
// it can't disable the V021 triggers, truncate, rewrite ledger facts, change audit rows or run the upkeep functions.

import ballerina/test;
import ballerinax/postgresql;

const string IT_API_LOGIN = "amplify_it_api_user";
const string IT_API_PASSWORD = "it-api-password-0001";

function apiLoginClient() returns postgresql:Client|error =>
    new (host = dbHost, username = IT_API_LOGIN, password = IT_API_PASSWORD, database = itDbName, port = dbPort,
        options = {ssl: {mode: dbSslMode}}, connectionPool = {maxOpenConnections: 1, minIdleConnections: 0});

@test:Config {groups: ["integration"], dependsOn: [testFreshRunThenIdempotentRerun], enable: itEnabled}
function testV032ApiLoginHasRowAccessOnly() returns error? {
    // The DBA's part: the login and CONNECT. Constant identifiers.
    postgresql:Client su = check adminClient(itDbName);
    boolean exists = check su->queryRow(`SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = ${IT_API_LOGIN})`);
    if !exists {
        check ddl(su, string `CREATE ROLE ${IT_API_LOGIN} LOGIN PASSWORD '${IT_API_PASSWORD}'`);
    }
    check ddl(su, string `GRANT CONNECT ON DATABASE ${itDbName} TO ${IT_API_LOGIN}`);
    check su.close();

    // The runner's part, as the owner login; twice, so a rerun rebuilds the same grants.
    postgresql:Client owner = check loginClient();
    check grantApiAccess(owner, itLoginUser, IT_API_LOGIN);
    check grantApiAccess(owner, itLoginUser, IT_API_LOGIN);
    test:assertTrue(failure(owner, `SELECT amplify_grant_api_access(${itLoginUser})`).includes("must not be the owner"));
    test:assertTrue(failure(owner, `SELECT amplify_grant_api_access('nobody_here')`).includes("does not exist"));

    postgresql:Client api = check apiLoginClient();
    // Everyday work still runs: reads, inserts, settlement updates, deletes outside the ledger and audit log.
    int settings = check api->queryRow(`SELECT count(*)::int FROM config_app_setting`);
    test:assertTrue(settings > 0);
    _ = check api->execute(`INSERT INTO scoring_points_ledger (reference, employee_id, source_type, points, actor_id, reason)
                            VALUES ('ADJ-v032-1', 'v032-emp', 'ADJUSTMENT', 5, 'it', 'v032 test')`);
    _ = check api->execute(`UPDATE scoring_points_ledger SET status = 'HELD', status_changed_at = now()
                            WHERE reference = 'ADJ-v032-1'`);
    _ = check api->execute(`INSERT INTO audit_log (actor_id, action, entity_type, entity_id, outcome)
                            VALUES ('it', 'V032_TEST', 'it', 'v032-audit', 'SUCCESS')`);
    _ = check api->execute(`INSERT INTO connection_oauth_state (state, employee_id, provider, provider_api, nonce,
                            expires_at) VALUES ('v032-state-0000000000000000000000000', 'v032-emp', 'linkedin',
                            'SHARE_ON_LINKEDIN', 'n', now() + interval '5 minutes')`);
    _ = check api->execute(`DELETE FROM connection_oauth_state WHERE state = 'v032-state-0000000000000000000000000'`);
    int recognised = check api->queryRow(`SELECT recognition_apply_ledger_entry('ADJ-v032-1', 3)`);
    test:assertTrue(recognised >= 0, "the ledger append applies recognition (B12)");

    // What only an owner could do is gone.
    test:assertTrue(failure(api, `ALTER TABLE scoring_points_ledger DISABLE TRIGGER scoring_points_ledger_guard`)
        .includes("must be owner"), "can't switch off the V021 guard");
    test:assertTrue(failure(api, `ALTER TABLE audit_log DISABLE TRIGGER audit_log_guard`).includes("must be owner"));
    test:assertTrue(failure(api, `DROP TRIGGER scoring_points_ledger_guard ON scoring_points_ledger`)
        .includes("must be owner"));
    test:assertTrue(failure(api, `TRUNCATE scoring_points_ledger`).includes("permission denied"));
    test:assertTrue(failure(api, `DROP TABLE campaign`).includes("must be owner"));
    // Ledger facts and audit rows: no grant, before the trigger even runs.
    test:assertTrue(failure(api, `UPDATE scoring_points_ledger SET points = 99 WHERE reference = 'ADJ-v032-1'`)
        .includes("permission denied"));
    test:assertTrue(failure(api, `DELETE FROM scoring_points_ledger WHERE reference = 'ADJ-v032-1'`)
        .includes("permission denied"));
    test:assertTrue(failure(api, `UPDATE audit_log SET reason = 'x' WHERE entity_id = 'v032-audit'`)
        .includes("permission denied"));
    test:assertTrue(failure(api, `DELETE FROM audit_log WHERE entity_id = 'v032-audit'`).includes("permission denied"));
    test:assertTrue(selectFailure(api, `SELECT count(*)::int FROM schema_version`).includes("permission denied"));
    // Upkeep, retention, rebuild and erase are the owner's (amplify-jobs, migrations).
    test:assertTrue(selectFailure(api, `SELECT recognition_rebuild(3)`).includes("permission denied"));
    test:assertTrue(selectFailure(api, `SELECT audit_drop_old_audit_partitions(60)`).includes("permission denied"));
    test:assertTrue(selectFailure(api, `SELECT connection_drop_expired_token_partitions(1)`).includes("permission denied"));
    test:assertTrue(failure(api, `SELECT identity_erase_employee('v032-emp', 'it', 'test')`).includes("permission denied"));
    check api.close();
    check owner.close();
}
