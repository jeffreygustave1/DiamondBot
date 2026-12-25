import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {createECDH,createDecipheriv,hkdfSync,createPublicKey,verify,randomBytes} from "node:crypto";
import {createTrustedSigninPush,trustedPushEndpoint} from "../worker/src/identity-trusted-push.mjs";

const INITIAL=Date.parse("2026-12-25T06:00:00Z");
const subkey=async()=>crypto.subtle.exportKey("jwk",(await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"])).privateKey);
const b64=b=>Buffer.from(b).toString("base64url");
const decode=s=>Buffer.from(s,"base64url");
function newSub(endpoint="https://fcm.googleapis.com/fcm/send/SYNTHETIC-ONLY"){
 const ecdh=createECDH("prime256v1");ecdh.generateKeys();
 const publicKey=ecdh.getPublicKey(),auth=randomBytes(16);
 return {ecdh,auth,publicKey,subscription:{endpoint,expirationTime:null,keys:{p256dh:b64(publicKey),auth:b64(auth)}}};
}
function fixture(){
 const native=new DatabaseSync(":memory:");
 native.exec("PRAGMA foreign_keys=ON; CREATE TABLE user(id TEXT PRIMARY KEY,emailVerified INTEGER);CREATE TABLE session(id TEXT PRIMARY KEY,userId TEXT REFERENCES user(id) ON DELETE CASCADE,expiresAt TEXT);CREATE TABLE identity_signin_policy(user_id TEXT PRIMARY KEY REFERENCES user(id) ON DELETE CASCADE);CREATE TABLE identity_trusted_session(session_id TEXT PRIMARY KEY REFERENCES session(id) ON DELETE CASCADE,user_id TEXT REFERENCES user(id) ON DELETE CASCADE,created_ms INTEGER);CREATE TABLE identity_locked_session(session_id TEXT PRIMARY KEY);CREATE VIEW identity_active_trusted_session AS SELECT t.* FROM identity_trusted_session t WHERE NOT EXISTS(SELECT 1 FROM identity_locked_session l WHERE l.session_id=t.session_id);CREATE TABLE identity_pending_signin(id TEXT PRIMARY KEY,user_id TEXT,state TEXT,attempts INTEGER,expires_ms INTEGER,created_ms INTEGER);");
 native.exec(readFileSync(new URL("../worker/migrations/0019_identity_trusted_push.sql",import.meta.url),"utf8"));
 let time=INITIAL;
 const stmt=(sql,values=[])=>{const s=native.prepare(sql);return {bind(...a){return stmt(sql,a)},first(){return s.get(...values)||null},all(){return {results:s.all(...values)}},run(){return {meta:{changes:Number(s.run(...values).changes)}}}}};
 function user(uid,verified=1){native.prepare("INSERT INTO user VALUES (?,?)").run(uid,verified);native.prepare("INSERT INTO identity_signin_policy VALUES (?)").run(uid);}
 function session(uid,sid,trusted=true,expire=INITIAL+2*86400000){native.prepare("INSERT INTO session VALUES (?,?,?)").run(sid,uid,new Date(expire).toISOString());if(trusted)native.prepare("INSERT INTO identity_trusted_session VALUES(?,?,?)").run(sid,uid,time);}
 function pending(uid,id){native.prepare("INSERT INTO identity_pending_signin VALUES(?,?,'pending',0,?,?)").run(id,uid,time+300000,time);}
 return {native,db:{prepare:stmt},user,session,pending,now:()=>time,advance:ms=>{time+=ms}};
}
function checkPayload(request,vapid,sub,now){
 const {headers,body}=request;
 assert.match(headers.Authorization,/^vapid t=[\w.-]+, k=[\w-]+$/);
 const [,jwt,key]=/^vapid t=(.*), k=(.*)$/.exec(headers.Authorization);
 const [header,claims,signature]=jwt.split(".");
 assert.deepEqual(JSON.parse(decode(header)),{typ:"JWT",alg:"ES256"});
 assert.deepEqual(JSON.parse(decode(claims)),{aud:new URL(sub.subscription.endpoint).origin,exp:Math.floor(now/1000)+300,sub:"https://diamondcloud.pages.dev"});
 assert.deepEqual(decode(key),Buffer.concat([Buffer.from([4]),decode(vapid.x),decode(vapid.y)]));
 assert.ok(verify("sha256",Buffer.from(header+"."+claims),{key:createPublicKey({key:{kty:"EC",crv:"P-256",x:vapid.x,y:vapid.y},format:"jwk"}),dsaEncoding:"ieee-p1363"},decode(signature)));
 assert.equal(headers.TTL,"60");assert.equal(headers.Topic,"diamond-signin");assert.equal(headers["Content-Encoding"],"aes128gcm");assert.equal(request.redirect,"manual");assert.equal(request.credentials,"omit");
 const encrypted=Buffer.from(body),salt=encrypted.subarray(0,16);
 assert.equal(encrypted.readUInt32BE(16),4096);assert.equal(encrypted[20],65);
 const serverKey=encrypted.subarray(21,86),ciphertext=encrypted.subarray(86);
 assert.notDeepEqual(serverKey,decode(key));
 const ikm=hkdfSync("sha256",sub.ecdh.computeSecret(serverKey),sub.auth,Buffer.concat([Buffer.from("WebPush: info\0"),sub.publicKey,serverKey]),32);
 const cek=hkdfSync("sha256",ikm,salt,Buffer.from("Content-Encoding: aes128gcm\0"),16);
 const nonce=hkdfSync("sha256",ikm,salt,Buffer.from("Content-Encoding: nonce\0"),12);
 const decipher=createDecipheriv("aes-128-gcm",cek,nonce);
 decipher.setAuthTag(ciphertext.subarray(-16));
 const plain=Buffer.concat([decipher.update(ciphertext.subarray(0,-16)),decipher.final()]);
 assert.equal(plain.at(-1),2);
 assert.equal(plain.subarray(0,-1).toString(),"DIAMOND sign-in request. Open Cloud to review");
 assert.ok(!encrypted.includes(Buffer.from("DIAMOND sign-in request")));
}
test("strict official push endpoints; reject redirects and SSRF input before any request",()=>{
 for(const valid of ["https://web.push.apple.com/SYNTHETIC-ONLY","https://updates.push.services.mozilla.com/wpush/v2/SYNTHETIC-ONLY","https://fcm.googleapis.com/fcm/send/SYNTHETIC:ONLY"])assert.ok(trustedPushEndpoint(valid));
 for(const bad of ["http://fcm.googleapis.com/fcm/send/x","https://127.0.0.1/x","https://[::1]/x","https://fcm.googleapis.com@localhost/x","https://x.fcm.googleapis.com/fcm/send/x","https://web.push.apple.com.attacker.test/x","https://fcm.googleapis.com:443/fcm/send/x","https://fcm.googleapis.com/fcm/send/x?next=127.0.0.1","https://web.push.apple.com/%2fetc","https://web.push.apple.com/../bad","https://fcm.googleapis.com/foo/bar","https://fcm.googleapis.com/fcm/send/","https://web.push.apple.com/#code","https://foo.push.apple.com\\@localhost/a"])assert.equal(trustedPushEndpoint(bad),null,bad);
});
test("real Web Crypto ciphertext decrypts independently; ES256 audience/signature exact; no sensitive payload",async()=>{
 const f=fixture(),vapid=await subkey(),a=newSub();
 f.user("owner-private");f.session("owner-private","trusted-device");f.pending("owner-private","private-challenge-id");
 let calls=0;
 const api=createTrustedSigninPush({db:f.db,enabled:true,vapidPrivateJwk:JSON.stringify(vapid),vapidSubject:"https://diamondcloud.pages.dev",now:f.now,fetcher:async(url,init)=>{calls++;assert.equal(url,a.subscription.endpoint);checkPayload(init,vapid,a,f.now());return new Response(null,{status:201});}});
 assert.equal((await api.status({userId:"owner-private",sessionId:"trusted-device"})).enrolled,false);
 assert.deepEqual(await api.subscribe({userId:"owner-private",sessionId:"trusted-device",subscription:a.subscription}),{ok:true,enrolled:true});
 assert.equal((await api.status({userId:"owner-private",sessionId:"trusted-device"})).enrolled,true);
 const results=await Promise.all([api.notify({userId:"owner-private",code:"123456"}),api.notify({userId:"owner-private"})]);
 assert.equal(results.reduce((s,r)=>s+r.accepted,0),1);assert.equal(calls,1);
 f.advance(59000);assert.equal((await api.notify({userId:"owner-private"})).attempted,0);
});
test("disabled or invalid VAPID, invalid key bytes, unverified owner and untrusted/foreign session fail closed",async()=>{
 const f=fixture(),vapid=await subkey(),a=newSub();let calls=0;
 f.user("alice");f.user("bob",0);f.session("alice","a");f.session("alice","other",false);f.session("bob","b");f.session("alice","expired",true,INITIAL-1);
 const options={db:f.db,vapidPrivateJwk:vapid,vapidSubject:"https://diamondcloud.pages.dev",now:f.now,fetcher:async()=>{calls++;throw Error("no calls")}};
 const disabled=createTrustedSigninPush(options),invalid=createTrustedSigninPush({...options,enabled:true,vapidPrivateJwk:{...vapid,d:b64(randomBytes(32))}}),api=createTrustedSigninPush({...options,enabled:true});
 for(const x of [disabled,invalid]){assert.equal((await x.status({userId:"alice",sessionId:"a"})).enabled,false);assert.equal((await x.subscribe({userId:"alice",sessionId:"a",subscription:a.subscription})).ok,false);}
 for(const [userId,sessionId,subscription] of [["alice","other",a.subscription],["alice","b",a.subscription],["bob","b",a.subscription],["alice","expired",a.subscription],["alice","a",{...a.subscription,keys:{...a.subscription.keys,p256dh:"AAAA"}}],["alice","a",{...a.subscription,expirationTime:INITIAL-1}]])assert.equal((await api.subscribe({userId,sessionId,subscription})).ok,false);
 assert.equal(calls,0);
});
test("fanout, owner isolation, stale provider subscription cleanup, revoked session and no retries",async()=>{
 const f=fixture(),vapid=await subkey();f.user("alice");f.user("bob");
 const statuses=new Map();const seen=[];
 const api=createTrustedSigninPush({db:f.db,enabled:true,vapidPrivateJwk:vapid,vapidSubject:"https://diamondcloud.pages.dev",now:f.now,fetcher:async(url,init)=>{seen.push(url);assert.equal(init.redirect,"manual");return new Response(null,{status:statuses.get(url)||201});}});
 const a=[0,1,2,3].map(i=>newSub("https://web.push.apple.com/SYNTHETIC-"+i));
 const bob=newSub("https://updates.push.services.mozilla.com/wpush/v2/SYNTHETIC-BOB");
 for(let i=0;i<4;i++){f.session("alice","a"+i);assert.equal((await api.subscribe({userId:"alice",sessionId:"a"+i,subscription:a[i].subscription})).ok,i<3);}
 f.session("bob","b");assert.equal((await api.subscribe({userId:"bob",sessionId:"b",subscription:a[0].subscription})).ok,false);
 assert.equal((await api.subscribe({userId:"bob",sessionId:"b",subscription:bob.subscription})).ok,true);
 assert.equal((await api.notify({userId:"alice"})).attempted,0);
 f.pending("alice","pending-a");f.pending("bob","pending-b");
 statuses.set(a[0].subscription.endpoint,410);statuses.set(a[1].subscription.endpoint,503);
 assert.deepEqual(await api.notify({userId:"alice"}),{accepted:1,attempted:3});
 assert.equal(seen.length,3);assert.ok(!seen.includes(bob.subscription.endpoint));
 assert.equal((await api.status({userId:"alice",sessionId:"a0"})).enrolled,false);
 assert.equal((await api.notify({userId:"alice"})).attempted,0);
 f.native.prepare("DELETE FROM session WHERE id=?").run("b");
 assert.equal(f.native.prepare("SELECT COUNT(*) AS n FROM identity_trusted_push WHERE session_id='b'").get().n,0);
 assert.equal((await api.notify({userId:"bob"})).attempted,0);
 await api.unsubscribe({userId:"alice",sessionId:"a2"});
 assert.equal((await api.status({userId:"alice",sessionId:"a2"})).enrolled,false);
});
test("pending age, global and daily owner quotas are durable; no retry on redirect/error",async()=>{
 const f=fixture(),vapid=await subkey(),sub=newSub(),seen=[];
 f.user("alice");f.session("alice","a");
 const api=createTrustedSigninPush({db:f.db,enabled:true,vapidPrivateJwk:vapid,vapidSubject:"https://diamondcloud.pages.dev",now:f.now,fetcher:async(url,init)=>{seen.push(url);assert.equal(init.redirect,"manual");return new Response(null,{status:302,headers:{location:"https://private.example.invalid/never-follow"}});}});
 assert.equal((await api.subscribe({userId:"alice",sessionId:"a",subscription:sub.subscription})).ok,true);
 f.pending("alice","one");
 const denied=await api.notify({userId:"alice"});assert.deepEqual(denied,{accepted:0,attempted:1});
 f.pending("alice","two-at-same-time");assert.equal((await api.notify({userId:"alice"})).attempted,0);
 for(let i=0;i<5;i++){f.advance(61000);f.pending("alice","new-"+i);assert.equal((await api.notify({userId:"alice"})).attempted,i<4?1:0);}
 assert.equal(seen.length,5);
 f.user("bob");f.session("bob","b");assert.equal((await api.subscribe({userId:"bob",sessionId:"b",subscription:newSub("https://web.push.apple.com/SYNTHETIC-BOB").subscription})).ok,true);
 const insert=f.native.prepare("INSERT INTO identity_push_dispatch VALUES(?,?,?,?)");
 for(let i=0;i<95;i++)insert.run("synthetic-"+i,"other-"+i,"2026-12-25",f.now());
 f.pending("bob","pending-b");assert.equal((await api.notify({userId:"bob"})).attempted,0);
 f.advance(86400000);f.pending("bob","next-day");assert.equal((await api.notify({userId:"bob"})).attempted,1);
 assert.equal((await api.prune()).ok,true);
});
