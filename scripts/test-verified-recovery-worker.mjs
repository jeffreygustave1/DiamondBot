// Run only against a disposable local Wrangler fixture with a fake email sink.
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {execFileSync} from "node:child_process";
const origin="http://127.0.0.1:18789",persist=process.env.RECOVERY_FIXTURE_D1;
assert.ok(persist?.startsWith("/tmp/dot-recovery-fixture-"));
const execSql=sql=>JSON.parse(execFileSync("./node_modules/.bin/wrangler",["d1","execute","diamond-bot-db","--local","--persist-to",persist,"--config","worker/wrangler.toml","--command",sql,"--json"],{encoding:"utf8",env:{...process.env,WRANGLER_SEND_METRICS:"false"}}));
const post=(path,body,cookie="")=>fetch(origin+path,{method:"POST",headers:{origin,"content-type":"application/json","CF-Connecting-IP":"203.0.113.9",cookie},body:JSON.stringify(body)});
const email="recovery-"+randomBytes(4).toString("hex")+"@example.invalid",password=randomBytes(24).toString("hex"),newPassword=randomBytes(24).toString("hex");
const signed=await post("/api/auth/sign-up/email",{email,password,name:"Recovery fixture",username:"recovery"+randomBytes(4).toString("hex")});
assert.equal(signed.status,200);const account=(await signed.json()).user;assert.match(account.id,/^[A-Za-z0-9_-]+$/);
const cookie=signed.headers.getSetCookie().map(c=>c.split(";")[0]).join("; ");
await post("/api/identity/recovery/request",{identifier:email});
await new Promise(r=>setTimeout(r,500));assert.equal(execSql("SELECT count(*) AS n FROM fixture_reset_capture")[0].results[0].n,0,"Unverified fixture cannot recover");
execSql("UPDATE user SET emailVerified=1 WHERE id='"+account.id+"'");
const ask=await post("/api/identity/recovery/request",{identifier:email});assert.equal(ask.status,202);
let token;
for(let i=0;i<8;i++){
 const row=execSql("SELECT token FROM fixture_reset_capture WHERE user_id='"+account.id+"'")[0].results[0];if(row?.token){token=row.token;break;}await new Promise(r=>setTimeout(r,500));
}
assert.match(token,/^[A-Za-z0-9_-]{20,128}$/);
assert.equal((await post("/api/auth/reset-password",{token,newPassword})).status,404);
const response=await post("/api/identity/recovery/reset",{token,newPassword});assert.equal(response.status,200);
assert.equal((await post("/api/identity/recovery/reset",{token,newPassword})).status,400,"Token must be single use");
const old=await post("/api/auth/sign-in/email",{email,password});assert.notEqual(old.status,200);
const next=await post("/api/auth/sign-in/email",{email,password:newPassword});assert.equal(next.status,200);assert.equal((await next.json()).user.id,account.id);
const revoked=await fetch(origin+"/api/auth/get-session?disableCookieCache=true",{headers:{origin,cookie}});assert.equal(await revoked.json(),null,"Original sessions must be revoked");
console.log("Actual signed Worker: unverified recovery denied; verified recovery link single-use; password changed, subject preserved, existing session revoked.");
