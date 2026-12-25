import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {claimLegacyId} from "../worker/src/identity-claim.mjs";
const origin="https://diamondbot.pages.dev";
const now=Date.now();
function fixture(){
 const sql=new DatabaseSync(":memory:");
 sql.exec("CREATE TABLE user(id TEXT PRIMARY KEY,username TEXT COLLATE NOCASE UNIQUE,displayUsername TEXT,updatedAt TEXT,email TEXT,emailVerified INTEGER);CREATE TABLE account(userId TEXT,providerId TEXT,password TEXT);INSERT INTO user VALUES('legacy',NULL,NULL,'old','legacy@example.invalid',0),('other','existing','existing','old','other@example.invalid',1),('social',NULL,NULL,'old','social@example.invalid',1);INSERT INTO account VALUES('legacy','credential','synthetic-hash'),('other','credential','synthetic-hash'),('social','oauth',NULL);");
 const db={prepare(query){return {bind(...params){return {async run(){const result=sql.prepare(query).run(...params);return {success:true,meta:{changes:Number(result.changes)}}}}}}}};
 const session=(id="legacy",created=now-1000,expires=now+60000)=>({user:{id},session:{createdAt:new Date(created),expiresAt:new Date(expires)}});
 const request=(username,overrides={})=>new Request(origin+"/api/identity/claim-id",{method:"POST",headers:{origin,"content-type":"application/json",...overrides.headers},body:JSON.stringify(overrides.body??{username})});
 const call=(req,auth=session())=>claimLegacyId(req,{origin,getSession:async()=>auth,db,now:()=>now});
 return {sql,call,request,session};
}
test("legacy ID claim preserves account subject, password and unverified email",async()=>{
 const f=fixture();const res=await f.call(f.request("Jeffrey.Test"));assert.equal(res.status,200);assert.deepEqual(await res.json(),{ok:true,username:"jeffrey.test",verificationUnchanged:true});
 const row=f.sql.prepare("SELECT * FROM user WHERE id=?").get("legacy");assert.equal(row.username,"jeffrey.test");assert.equal(row.id,"legacy");assert.equal(row.email,"legacy@example.invalid");assert.equal(row.emailVerified,0);assert.equal(f.sql.prepare("SELECT password FROM account WHERE userId='legacy'").get().password,"synthetic-hash");
 assert.equal((await f.call(f.request("replacement"))).status,409);
});
test("collision, stale session, no credential, and cross-origin request fail closed",async()=>{
 const f=fixture();assert.equal((await f.call(f.request("EXISTING"))).status,409);
 assert.equal((await f.call(f.request("good-id"),null)).status,401);
 assert.equal((await f.call(f.request("good-id"),f.session("legacy",now-300001))).status,401);
 assert.equal((await f.call(f.request("good-id"),f.session("legacy",now-1000,now-1))).status,401);
 assert.equal((await f.call(f.request("good-id"),f.session("social"))).status,409);
 assert.equal((await f.call(f.request("good-id",{headers:{origin:"https://example.invalid"}}))).status,403);
 assert.equal((await f.call(f.request("good-id",{body:{username:"good-id",userId:"other"}}))).status,400);
 assert.equal((await f.call(f.request("x@Diamond.com"))).status,400);
 assert.equal(f.sql.prepare("SELECT username FROM user WHERE id='legacy'").get().username,null);
});
