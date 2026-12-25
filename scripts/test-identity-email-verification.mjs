import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {handleEmailVerification,createBrevoVerificationSender} from "../worker/src/identity-email-verification.mjs";
const origin="https://diamondbot.pages.dev",secret="synthetic-test-secret-not-production-123456";
function fixture(){
 const sql=new DatabaseSync(":memory:");
 sql.exec("CREATE TABLE user(id TEXT PRIMARY KEY,email TEXT,emailVerified INTEGER,updatedAt TEXT);INSERT INTO user VALUES('owner','owner@example.invalid',0,'old'),('other','other@example.invalid',0,'old');");
 sql.exec(readFileSync(new URL("../worker/migrations/0016_identity_email_verification.sql",import.meta.url),"utf8"));
 const db={prepare(q){return {bind(...args){return {async first(){return sql.prepare(q).get(...args)},async run(){return {meta:{changes:Number(sql.prepare(q).run(...args).changes)}}},_q:q,_args:args}}}},async batch(statements){sql.exec("BEGIN");try{const r=statements.map(s=>({meta:{changes:Number(sql.prepare(s._q).run(...s._args).changes)}}));sql.exec("COMMIT");return r}catch(e){sql.exec("ROLLBACK");throw e}}};
 let time=Date.now(),accepted=true,captured=[];
 const call=(action,body={},options={})=>handleEmailVerification(new Request(origin+"/api/identity/email-verification/"+action,{method:"POST",headers:{origin,"content-type":"application/json",...options.headers},body:JSON.stringify(body)}),{origin,db,secret,now:()=>time,getSession:async()=>options.auth===false?null:{user:{id:"owner",email:"owner@example.invalid"},session:{createdAt:new Date(time-1000),expiresAt:new Date(time+60000)}},send:async data=>{captured.push(data);return accepted}});
 return {sql,call,captured,advance:ms=>time+=ms,fail:()=>accepted=false};
}
test("six digit code verifies only the current backup email and is consumed exactly once",async()=>{
 const f=fixture();let r=await f.call("request");assert.equal(r.status,200);assert.equal((await r.json()).accepted,true);assert.match(f.captured[0].code,/^[0-9]{6}$/);assert.equal(f.captured[0].email,"owner@example.invalid");
 const row=f.sql.prepare("SELECT code_hash,state FROM identity_email_challenge").get();assert.equal(row.state,"sent");assert.notEqual(row.code_hash,f.captured[0].code);assert.match(row.code_hash,/^[a-f0-9]{64}$/);
 assert.equal((await f.call("request")).status,429);
 assert.equal((await f.call("confirm",{code:f.captured[0].code})).status,200);
 assert.equal(f.sql.prepare("SELECT emailVerified FROM user WHERE id='owner'").get().emailVerified,1);
 assert.equal(f.sql.prepare("SELECT emailVerified FROM user WHERE id='other'").get().emailVerified,0);
 assert.equal((await f.call("confirm",{code:f.captured[0].code})).status,400);
 assert.equal((await f.call("request")).status,200);
 assert.equal(f.captured.length,1);
});
test("delivery failure, anonymous, cross-origin and recipient injection fail closed",async()=>{
 const f=fixture();assert.equal((await f.call("request",{}, {auth:false})).status,401);
 assert.equal((await f.call("request",{}, {headers:{origin:"https://evil.invalid"}})).status,403);
 assert.equal((await f.call("request",{email:"other@example.invalid"})).status,400);
 assert.equal(f.captured.length,0);f.fail();assert.equal((await f.call("request")).status,503);assert.equal((await f.call("confirm",{code:f.captured[0].code})).status,400);
 assert.equal(f.sql.prepare("SELECT emailVerified FROM user WHERE id='owner'").get().emailVerified,0);
});
test("attempt limit and expiry",async()=>{
 const f=fixture();await f.call("request");const code=f.captured[0].code,wrong=code==="000000"?"111111":"000000";
 for(let n=0;n<5;n++)assert.equal((await f.call("confirm",{code:wrong})).status,400);
 assert.equal((await f.call("confirm",{code})).status,400);
 f.advance(61000);assert.equal((await f.call("request")).status,200);
 f.advance(601000);assert.equal((await f.call("confirm",{code:f.captured[1].code})).status,400);
});
test("provider only reports acceptance from actual 201 message ID and fixed limited endpoint",async()=>{
 let sent;const fetcher=async(url,options)=>{sent={url,options};return Response.json({messageId:"synthetic"}, {status:201})};
 const send=createBrevoVerificationSender({apiKey:"synthetic-api-key-not-production",from:"owner@example.invalid",fetcher});
 const id="a1234567-1234-1234-1234-123456789012";assert.equal(await send({email:"recipient@example.invalid",code:"012345",requestId:id}),true);
 assert.equal(sent.url,"https://api.brevo.com/v3/smtp/email");assert.equal(sent.options.redirect,"manual");
 const body=JSON.parse(sent.options.body);assert.deepEqual(body.to,[{email:"recipient@example.invalid"}]);assert.equal(body.sender.name,"DIAMOND Identity");assert.match(body.textContent,/012345/);assert.equal(body.headers.IdempotencyKey,id);
 const fail=createBrevoVerificationSender({apiKey:"synthetic-api-key-not-production",from:"owner@example.invalid",fetcher:async()=>Response.json({},{status:429})});
 assert.equal(await fail({email:"recipient@example.invalid",code:"012345",requestId:id}),false);
 assert.equal(createBrevoVerificationSender({apiKey:"synthetic-api-key-not-production",from:"owner@diamond.com",fetcher}),null);
});

test("per-account and global ceilings stay within the free delivery budget",async()=>{
 const f=fixture();for(let n=0;n<5;n++){assert.equal((await f.call("request")).status,200);f.advance(61000);}
 assert.equal((await f.call("request")).status,429);assert.equal(f.captured.length,5);
 const g=fixture();const day=new Date().toISOString().slice(0,10);
 g.sql.prepare("INSERT INTO identity_email_budget(day,reserved_count) VALUES(?,200)").run(day);
 assert.equal((await g.call("request")).status,429);assert.equal(g.captured.length,0);
 assert.equal(g.sql.prepare("SELECT reserved_count FROM identity_email_budget WHERE day=?").get(day).reserved_count,200);
});

test("legacy Worker compatibility uses manual redirect and fails closed on provider 3xx",async()=>{
 const seen=[];
 const send=createBrevoVerificationSender({apiKey:"synthetic-key-long-enough",from:"sender@example.invalid",fetcher:async(url,opt)=>{
  seen.push({url,redirect:opt.redirect});
  return new Response(null,{status:302,headers:{location:"https://other.example.invalid"}});
 }});
 assert.equal(await send({email:"only@example.invalid",code:"123456",requestId:"00000000-0000-4000-8000-000000000000"}),false);
 assert.deepEqual(seen,[{url:"https://api.brevo.com/v3/smtp/email",redirect:"manual"}]);
});
