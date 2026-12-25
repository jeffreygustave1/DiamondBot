import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {handleIdentityRecovery,createBrevoRecoverySender} from "../worker/src/identity-recovery.mjs";
const origin="https://diamondbot.pages.dev",secret="test-only-key-long-enough-for-fixture";
function fixture(){
 const sql=new DatabaseSync(":memory:");
 sql.exec("CREATE TABLE user(id TEXT PRIMARY KEY,email TEXT UNIQUE,username TEXT,emailVerified INTEGER);CREATE TABLE account(userId TEXT,providerId TEXT,password TEXT);INSERT INTO user VALUES('verified','verified@example.invalid','verified',1),('legacy','legacy@example.invalid',NULL,0);INSERT INTO account VALUES('verified','credential','synthetic'),('legacy','credential','synthetic');");
 for(const file of ["0016_identity_email_verification.sql","0017_identity_recovery_rate.sql"])sql.exec(readFileSync(new URL("../worker/migrations/"+file,import.meta.url),"utf8"));
 const db={prepare(q){return {bind(...args){return {async all(){return {results:sql.prepare(q).all(...args)}},async run(){return {meta:{changes:Number(sql.prepare(q).run(...args).changes)}}},_q:q,_args:args}}}},async batch(stms){sql.exec("BEGIN");try{const r=stms.map(s=>({meta:{changes:Number(sql.prepare(s._q).run(...s._args).changes)}}));sql.exec("COMMIT");return r}catch(e){sql.exec("ROLLBACK");throw e}}};
 const issued=[],resets=[],pending=[];
 const call=async(action,body,overrides={})=>{
  const r=await handleIdentityRecovery(new Request(origin+"/api/identity/recovery/"+action,{method:"POST",headers:{origin,"content-type":"application/json",...overrides.headers},body:JSON.stringify(body)}),{origin,db,secret,enabled:true,edgeLimit:async()=>({success:true}),ip:"203.0.113.10",queue:p=>pending.push(p),issueReset:async x=>issued.push(x),resetPassword:async x=>{resets.push(x);return {status:true}},...overrides.options});
  await Promise.all(pending.splice(0));return r;
 };
 return {call,issued,resets,sql};
}
test("only verified password-backed accounts are eligible; unknown and unverified return identical response",async()=>{
 const f=fixture(),a=await f.call("request",{identifier:"verified@Diamond.com"}),b=await f.call("request",{identifier:"legacy@example.invalid"}),c=await f.call("request",{identifier:"unknown@example.invalid"});
 assert.equal(a.status,202);assert.equal(b.status,202);assert.equal(c.status,202);assert.deepEqual(await a.json(),await b.json());assert.equal((await c.json()).ok,true);
 assert.deepEqual(f.issued,[{email:"verified@example.invalid"}]);
 for(let i=0;i<4;i++)assert.equal((await f.call("request",{identifier:"verified@example.invalid"})).status,202);
 assert.equal(f.issued.length,3);
 assert.equal(f.sql.prepare("SELECT reserved_count FROM identity_email_budget").get().reserved_count,3);
});
test("invalid origin, unavailable flag, invalid token and client supplied email cannot bypass policy",async()=>{
 const f=fixture();
 assert.equal((await f.call("request",{identifier:"verified"},{headers:{origin:"https://evil.invalid"}})).status,403);
 assert.equal((await f.call("request",{identifier:"verified"},{options:{enabled:false}})).status,503);
 assert.equal((await f.call("request",{identifier:"verified",email:"other@example.invalid"})).status,400);
 assert.equal((await f.call("reset",{token:"short",newPassword:"synthetic-long-password"})).status,400);
 assert.equal((await f.call("reset",{token:"abcdefghijklmnopqrstuvwxyz1234",newPassword:"synthetic-long-password"})).status,200);
 assert.equal(f.resets.length,1);
});
test("Brevo only receives a fixed Cloud recovery link for a previously verified email",async()=>{
 let data;const send=createBrevoRecoverySender({apiKey:"synthetic-recovery-key-long-enough",from:"sender@example.invalid",fetcher:async(url,opt)=>{assert.equal(url,"https://api.brevo.com/v3/smtp/email");data=JSON.parse(opt.body);return Response.json({messageId:"fixture"},{status:201});}});
 const token="abcdefghijklmnopqrstuvwxyz1234";
 assert.equal(await send({user:{email:"legacy@example.invalid",emailVerified:false},token}),false);assert.equal(data,undefined);
 assert.equal(await send({user:{email:"verified@example.invalid",emailVerified:true},token}),true);
 assert.deepEqual(data.to,[{email:"verified@example.invalid"}]);
 assert.ok(data.textContent.includes("https://diamondcloud.pages.dev/reset-password#token="+token));
});

test("missing, failed and exceeded edge limiter never touches the database or sender",async()=>{
 const f=fixture(),blocked={options:{edgeLimit:async()=>({success:false})}},missing={options:{edgeLimit:undefined}};
 assert.equal((await f.call("request",{identifier:"verified"},blocked)).status,202);
 assert.equal((await f.call("request",{identifier:"verified"},missing)).status,503);
 assert.equal((await f.call("request",{identifier:"verified"},{options:{edgeLimit:async()=>{throw Error()}}})).status,503);
 assert.equal(f.sql.prepare("SELECT count(*) AS n FROM identity_recovery_rate").get().n,0);
 assert.equal(f.issued.length,0);
});

test("reset transport rejects redirects without following them",async()=>{
 const seen=[];
 const send=createBrevoRecoverySender({apiKey:"synthetic-key-long-enough",from:"sender@example.invalid",fetcher:async(url,opt)=>{
  seen.push({url,redirect:opt.redirect});
  return new Response(null,{status:302,headers:{location:"https://other.example.invalid"}});
 }});
 assert.equal(await send({user:{email:"only@example.invalid",emailVerified:true},token:"abcdefghijklmnopqrstuvwxyz1234"}),false);
 assert.deepEqual(seen,[{url:"https://api.brevo.com/v3/smtp/email",redirect:"manual"}]);
});
