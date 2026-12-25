import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {execFileSync} from "node:child_process";
const origin="http://127.0.0.1:18787";
const persist="/tmp/dot-diamond-id-claim-private";
function localSql(sql){
  const raw=execFileSync("./node_modules/.bin/wrangler",["d1","execute","diamond-bot-db","--local","--persist-to",persist,"--config","worker/wrangler.toml","--command",sql,"--json"],{encoding:"utf8",env:{...process.env,WRANGLER_SEND_METRICS:"false"}});
  return JSON.parse(raw);
}
const email="legacy-"+randomBytes(5).toString("hex")+"@example.invalid",password=randomBytes(24).toString("hex");
const original="old"+randomBytes(4).toString("hex"),next="new"+randomBytes(4).toString("hex");
const post=(path,body,cookie="")=>fetch(origin+path,{method:"POST",headers:{origin,"content-type":"application/json",cookie},body:JSON.stringify(body)});
const signUp=await post("/api/auth/sign-up/email",{email,password,name:"Legacy fixture",username:original});
assert.equal(signUp.status,200); const first=(await signUp.json()).user;
assert.match(first.id,/^[A-Za-z0-9_-]+$/);
localSql("UPDATE user SET username=NULL,displayUsername=NULL WHERE id='"+first.id+"'");
const signed=await post("/api/auth/sign-in/email",{email,password});
assert.equal(signed.status,200);const auth=await signed.json();assert.equal(auth.user.id,first.id);assert.equal(auth.user.username,null);
const cookies=signed.headers.getSetCookie().map(c=>c.split(";")[0]).join("; ");assert.ok(cookies.includes("better-auth"));
const anonymous=await post("/api/identity/claim-id",{username:next});assert.equal(anonymous.status,401);
const claim=await post("/api/identity/claim-id",{username:next},cookies);
assert.equal(claim.status,200,"Actual authenticated Worker ID claim status");
assert.deepEqual(await claim.json(),{ok:true,username:next,verificationUnchanged:true});
const row=localSql("SELECT id,username,emailVerified FROM user WHERE id='"+first.id+"'")[0].results[0];assert.equal(row.id,first.id);assert.equal(row.username,next);assert.equal(row.emailVerified,0);
const again=await post("/api/identity/claim-id",{username:"different.fixture"},cookies);assert.equal(again.status,409);
const newLogin=await post("/api/auth/sign-in/username",{username:next+"@Diamond.com",password});assert.equal(newLogin.status,200);assert.equal((await newLogin.json()).user.id,first.id);
console.log("Actual Worker + disposable D1: same immutable account, unverified email preserved, new ID login succeeds, repeated and anonymous claims denied.");
