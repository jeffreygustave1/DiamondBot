import {test} from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
const root=new URL("../worker/migrations/",import.meta.url);
const sql=name=>readFileSync(new URL(name,root),"utf8");
test("disabled exact first-party client is additive, PKCE-only, consent-required and idempotent",()=>{
 const db=new DatabaseSync(":memory:");
 for(const f of ["0001_initial.sql","0013_oauth_provider.sql","0014_first_party_identity_clients.sql"])db.exec(sql(f));
 const original=db.prepare("SELECT * FROM oauthClient ORDER BY id").all();
 db.exec(sql("0034_lounge_secure_oidc_client.sql"));db.exec(sql("0034_lounge_secure_oidc_client.sql"));
 assert.deepEqual(db.prepare("SELECT * FROM oauthClient WHERE referenceId='diamond-first-party' ORDER BY id").all(),original);
 const client=db.prepare("SELECT * FROM oauthClient WHERE id=?").get("diamondlounge-secure-first-party");
 assert.ok(client);assert.equal(client.disabled,1);assert.equal(client.skipConsent,0);assert.equal(client.requirePKCE,1);assert.equal(client.clientSecret,null);assert.equal(client.tokenEndpointAuthMethod,"none");
 assert.deepEqual(JSON.parse(client.redirectUris),["https://diamond-lounge.pages.dev/login.html?diamond_secure_callback=1","https://diamond-lounge.pages.dev/account-linking.html?diamond_link_callback=1"]);
 assert.deepEqual(JSON.parse(client.scopes),["openid","profile"]);assert.deepEqual(JSON.parse(client.grantTypes),["authorization_code"]);assert.deepEqual(JSON.parse(client.responseTypes),["code"]);
 assert.equal(db.prepare("SELECT count(*) count FROM oauthClient WHERE disabled=0").get().count,4);
 assert.equal(db.prepare("SELECT count(*) count FROM oauthConsent").get().count,0);
});
