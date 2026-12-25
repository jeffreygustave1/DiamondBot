import assert from 'node:assert/strict';
import {randomBytes,createHash,generateKeyPairSync,sign,verify,createPublicKey,createECDH,hkdfSync,createDecipheriv} from 'node:crypto';
import {mkdtemp,readFile,writeFile,readdir,rm,symlink,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {encodeCBOR} from '@levischuck/tiny-cbor';
const root=resolve(new URL('..',import.meta.url).pathname),dir=await mkdtemp(join(tmpdir(),'diamond-id-recovery-'));
const cloud='https://diamondcloud.pages.dev',identity='https://diamondbot.fixture.invalid',password=randomBytes(24).toString('hex');
const oldFetch=globalThis.fetch;let sqlite,afterAliasLookup=null,afterRecoveryLookup=null;
const b64=x=>Buffer.from(x).toString('base64url');
const sha=x=>createHash('sha256').update(x).digest();
const keyPair=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),jwk=keyPair.publicKey.export({format:'jwk'});
const credentialId=randomBytes(32),credentialB64=b64(credentialId);
const pubKey=encodeCBOR(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]]));
function makeRegistration(options,{origin=cloud,rp='diamondcloud.pages.dev',uv=true,crossOrigin=false,id=credentialId,pub=pubKey}={}){
 const client=Buffer.from(JSON.stringify({type:'webauthn.create',challenge:options.challenge,origin,crossOrigin}));
 const size=Buffer.alloc(2);size.writeUInt16BE(id.length);
 const data=Buffer.concat([sha(rp),Buffer.from([uv?0x45:0x41]),Buffer.alloc(4),Buffer.alloc(16),size,id,Buffer.from(pub)]);
 return {id:b64(id),rawId:b64(id),type:'public-key',response:{clientDataJSON:b64(client),attestationObject:b64(encodeCBOR(new Map([['fmt','none'],['attStmt',new Map()],['authData',data]]))),transports:['internal']},clientExtensionResults:{}};
}
function makeAssertion(options,{origin=cloud,rp='diamondcloud.pages.dev',uv=true,crossOrigin=false,key=keyPair.privateKey,counter=1,id=credentialId}={}){
 const client=Buffer.from(JSON.stringify({type:'webauthn.get',challenge:options.challenge,origin,crossOrigin}));
 const count=Buffer.alloc(4);count.writeUInt32BE(counter);
 const data=Buffer.concat([sha(rp),Buffer.from([uv?0x05:0x01]),count]);
 return {id:b64(id),rawId:b64(id),type:'public-key',response:{clientDataJSON:b64(client),authenticatorData:b64(data),signature:b64(sign('sha256',Buffer.concat([data,sha(client)]),key)),userHandle:null},clientExtensionResults:{}};
}
function wrap(native){const brand=new WeakSet();const stmt=(sql,values=[])=>{const s=native.prepare(sql),w={bind(...a){return stmt(sql,a)},first(){const r=s.get(...values)??null;if(r&&afterAliasLookup&&sql.includes("SELECT user_id,email_normalized,lookup_hash FROM identity_verified_email_alias")){const fn=afterAliasLookup;afterAliasLookup=null;fn(r);}if(r&&afterRecoveryLookup&&sql.includes("SELECT u.id,u.username,a.email_normalized AS recipient FROM user u JOIN identity_verified_email_alias")){const fn=afterRecoveryLookup;afterRecoveryLookup=null;fn(r);}return r;},all(){return {results:s.all(...values)}},run(){return {meta:{changes:Number(s.run(...values).changes)}}}};brand.add(w);return w};return {native,prepare:stmt,batch(stmts){assert.ok(stmts.every(s=>brand.has(s)));native.exec('BEGIN IMMEDIATE');try{const result=stmts.map(s=>s.run());native.exec('COMMIT');return result}catch(error){native.exec('ROLLBACK');throw error}}};}
try{
 await symlink(join(root,'node_modules'),join(dir,'node_modules'),'dir');await mkdir(join(dir,'src'));
 for(const file of await readdir(join(root,'worker/src')))await writeFile(join(dir,'src',file),await readFile(join(root,'worker/src',file)));
 const entry=join(dir,'src/index.ts'),source=await readFile(entry,'utf8');
 await writeFile(entry,source.replace('database: env.DB,','database: env.DB.native,'));
 const bundle=join(dir,'worker.mjs');execFileSync(join(root,'node_modules/.bin/esbuild'),[entry,'--bundle','--platform=node','--format=esm','--packages=external','--outfile='+bundle],{stdio:'ignore'});
 const {default:worker}=await import(bundle);sqlite=new DatabaseSync(join(dir,'native.sqlite'));sqlite.exec('PRAGMA foreign_keys=ON');
 for(const file of (await readdir(join(root,'worker/migrations'))).filter(x=>x.endsWith('.sql')).sort())sqlite.exec(await readFile(join(root,'worker/migrations',file),'utf8'));
 const vapid=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),vapidJwk=await crypto.subtle.exportKey('jwk',vapid.privateKey);
 const pushEcdh=createECDH('prime256v1'),pushPublic=pushEcdh.generateKeys(),pushAuth=randomBytes(16),pushEndpoint='https://web.push.apple.com/NATIVE-SYNTHETIC-ONLY';
 const subscription={endpoint:pushEndpoint,expirationTime:null,keys:{p256dh:b64(pushPublic),auth:b64(pushAuth)}};
 const tasks=[];let deliveries=0,mailDeliveries=0,legacyOTP=null,forceAliasFailure=false,forceReminderFailure=false,holdReminder=null;const reminders=[];const aliasCodes=new Map(),aliasRequestCodes=new Map();
 const env={DB:wrap(sqlite),APP_ORIGIN:identity,BETTER_AUTH_SECRET:randomBytes(48).toString('hex'),DIAMOND_NATIVE_FIRST_ENABLED:'1',DIAMOND_NATIVE_ONBOARDING_ENABLED:'1',DIAMOND_ID_RECOVERY_ENABLED:'1',RECOVERY_EDGE_LIMITER:{limit:async()=>({success:true})},DIAMOND_EMAIL_ALIAS_ENABLED:'1',DIAMOND_EMAIL_ALIAS_SECRET:randomBytes(32).toString('hex'),DIAMOND_ACCOUNT_SETTINGS_ENABLED:'1',DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER:{limit:async()=>({success:true})},DIAMOND_ACCOUNT_SETTINGS_SECRET:randomBytes(32).toString('hex'),DIAMOND_EMAIL_VERIFICATION_ENABLED:'1',DIAMOND_OTP_SECRET:randomBytes(32).toString('hex'),BREVO_API_KEY:randomBytes(32).toString('hex'),BREVO_VERIFICATION_FROM:'verify@example.net',DIAMOND_NATIVE_FIRST_SECRET:randomBytes(32).toString('hex'),DIAMOND_NATIVE_FIRST_RATE_LIMITER:{limit:async()=>({success:true})},DIAMOND_TRUSTED_SIGNIN_ENABLED:'1',DIAMOND_TRUSTED_PUSH_ENABLED:'1',DIAMOND_TRUSTED_PUSH_VAPID_PRIVATE_JWK:JSON.stringify(vapidJwk),DIAMOND_TRUSTED_PUSH_VAPID_SUBJECT:cloud,DIAMOND_TRUSTED_SIGNIN_SECRET:randomBytes(32).toString('hex'),DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER:{limit:async()=>({success:true})}};
 globalThis.fetch=async(input,init)=>{
  if(String(input)==='https://api.brevo.com/v3/smtp/email'){
   const payload=JSON.parse(init.body);assert.equal(init.redirect,"manual");
   if(payload.subject==="Your DIAMOND ID"){
    assert.equal(payload.to.length,1);assert.match(payload.to[0].email,/^[a-z0-9]+@example\.net$/);
    assert.match(payload.textContent,/Your DIAMOND sign-in ID is [a-z0-9._-]+@Diamond.com\./);
    assert.ok(!payload.textContent.includes("#token="));assert.ok(!payload.textContent.includes("verification code is"));
    reminders.push(payload);
    if(holdReminder)await holdReminder;
    if(forceReminderFailure)return new Response(null,{status:503});
   }else if(payload.subject==="Verify your DIAMOND sign-in email"){
    if(forceAliasFailure)return new Response(null,{status:503});
    assert.match(payload.to[0].email,/^[a-z0-9]+@example\.net$/);
    const value=/verification code is (\d{6})\./.exec(payload.textContent)[1];aliasCodes.set(payload.to[0].email,value);aliasRequestCodes.set(payload.headers.IdempotencyKey,value);
   }else{
    assert.ok(['legacyfixture@example.invalid','legacyprimary@example.net'].includes(payload.to[0].email));
    legacyOTP=/verification code is (\d{6})\./.exec(payload.textContent)[1];mailDeliveries++;
   }
   return Response.json({messageId:'synthetic-only'},{status:201});
  }
  assert.equal(String(input),pushEndpoint,'Only synthetic push or legacy-only email; no external requests');
  deliveries++;assert.equal(init.redirect,'manual');
  const encrypted=Buffer.from(init.body),salt=encrypted.subarray(0,16),serverKey=encrypted.subarray(21,86),cipher=encrypted.subarray(86);
  const ikm=hkdfSync('sha256',pushEcdh.computeSecret(serverKey),pushAuth,Buffer.concat([Buffer.from('WebPush: info\0'),pushPublic,serverKey]),32);
  const key=hkdfSync('sha256',ikm,salt,Buffer.from('Content-Encoding: aes128gcm\0'),16),nonce=hkdfSync('sha256',ikm,salt,Buffer.from('Content-Encoding: nonce\0'),12);
  const d=createDecipheriv('aes-128-gcm',key,nonce);d.setAuthTag(cipher.subarray(-16));
  const plain=Buffer.concat([d.update(cipher.subarray(0,-16)),d.final()]);
  assert.equal(plain.subarray(0,-1).toString(),'DIAMOND sign-in request. Open Cloud to review');
  return new Response(null,{status:201});
 };
 const call=async(path,{cookie='',body,expected=200,origin=cloud,extra={}}={})=>{
  const response=await worker.fetch(new Request(identity+path,{method:body===undefined?'GET':'POST',headers:{origin,cookie,'cf-connecting-ip':'192.0.2.10',...(body===undefined?{}:{'content-type':'application/json'}),...extra},...(body===undefined?{}:{body:JSON.stringify(body)})}),env,{waitUntil(task){tasks.push(task)}});
  await Promise.all(tasks.splice(0));
  const content=await response.text();assert.equal(response.status,expected,path+': '+content.slice(0,300));const data=JSON.parse(content);const cookies=response.headers.getSetCookie();return {data,cookies,cookie:cookies.map(x=>x.split(';')[0]).join('; ')};
 };



 const route="/api/identity/native-first/",alias="/api/identity/account/email",recovery="/api/identity/recovery/id/";
 const expected={ok:true,message:"If this email is a verified DIAMOND contact, your DIAMOND ID will be sent to it."};
 const remind=async(email)=>{const r=await call(recovery+"request",{origin:identity,body:{email},expected:202});assert.deepEqual(r.data,expected);return r;};
 const post=(cookie,suffix,body,expected=200)=>call(alias+suffix,{cookie,origin:identity,body,expected});
 assert.deepEqual((await call(recovery+"capability",{origin:identity})).data,{idRecoveryEnabled:true});
 env.DIAMOND_ID_RECOVERY_ENABLED="0";
 assert.deepEqual((await call(recovery+"capability",{origin:identity})).data,{idRecoveryEnabled:false});
 await call(recovery+"request",{origin:identity,body:{email:"unknown@example.net"},expected:503});
 env.DIAMOND_ID_RECOVERY_ENABLED="1";
 await call(recovery+"request",{origin:"https://evil.invalid",body:{email:"unknown@example.net"},expected:403});
 await call(recovery+"request",{origin:identity,body:{email:"unknown@example.net",userId:"other"},expected:400});
 for(const address of ["unknown@example.net","fake@Diamond.com","not-an-email"])await remind(address);
 assert.equal(reminders.length,0);
 // Native V2 full verified account with actual signed UV proof, no outside email.
 const bootstrap=await call(route+"start",{body:{name:"Native fixture",username:"nativefixture",password}});
 const reg=(await call(route+"registration-options",{cookie:bootstrap.cookie,body:{}})).data.options;
 await call(route+"register-passkey",{cookie:bootstrap.cookie,body:makeRegistration(reg)});
 const opts=(await call(route+"assertion-options",{cookie:bootstrap.cookie,body:{}})).data.options;
 await call(route+"verify-passkey",{cookie:bootstrap.cookie,body:makeAssertion(opts)});
 const activated=await call(route+"activate",{cookie:bootstrap.cookie,body:{}});
 const a=activated.cookie,native=sqlite.prepare("SELECT id,email,emailVerified FROM user WHERE username='nativefixture'").get();
 assert.equal(native.emailVerified,0);assert.match(native.email,/@identity\.diamond\.invalid$/);
 await remind(native.email);assert.equal(reminders.length,0);
 const start=(await post(a,"/start",{action:"link",email:"nativealias@example.net",currentPassword:password})).data;
 await post(a,"/prove",{challengeId:start.challengeId,currentPassword:password,assertion:makeAssertion(start.options,{counter:2})});
 await remind("nativealias@example.net");assert.equal(reminders.length,0); // not verified yet
 await post(a,"/confirm",{challengeId:start.challengeId,code:aliasCodes.get("nativealias@example.net")});
 const contact=sqlite.prepare("SELECT * FROM identity_verified_email_alias WHERE user_id=?").get(native.id);
 // Account lookup race: unlink after resolving contact but before reservation.
 afterRecoveryLookup=()=>sqlite.prepare("DELETE FROM identity_verified_email_alias WHERE user_id=?").run(native.id);
 await remind("nativealias@example.net");assert.equal(reminders.length,0);
 sqlite.prepare("INSERT INTO identity_verified_email_alias VALUES(?,?,?,?)").run(contact.user_id,contact.email_normalized,contact.lookup_hash,contact.verified_ms);
 // Public response must complete before waiting on the synthetic provider.
 let release;holdReminder=new Promise(r=>{release=r});
 const response=await worker.fetch(new Request(identity+recovery+"request",{method:"POST",headers:{origin:identity,"content-type":"application/json","cf-connecting-ip":"192.0.2.20"},body:JSON.stringify({email:"NATIVEALIAS@EXAMPLE.NET"})}),env,{waitUntil(task){tasks.push(task)}});
 assert.equal(response.status,202);assert.deepEqual(await response.json(),expected);
 release();holdReminder=null;await Promise.all(tasks.splice(0));assert.equal(reminders.length,1);
 assert.equal(reminders[0].to[0].email,"nativealias@example.net");
 assert.match(reminders[0].textContent,/nativefixture@Diamond.com/);
 assert.deepEqual(sqlite.prepare("SELECT id,email,emailVerified FROM user WHERE id=?").get(native.id),native);
 // No ID or raw recovery email stored in limiter or dispatch. Exact shared
 // email quota increments only for actual eligible reservations.
 const ledger=JSON.stringify(sqlite.prepare("SELECT * FROM identity_id_recovery_dispatch").all());
 assert.ok(!ledger.includes(native.id)&&!ledger.includes("nativealias")&&!ledger.includes("nativefixture"));
 const nowDay=new Date().toISOString().slice(0,10),prior=sqlite.prepare("SELECT reserved_count FROM identity_email_budget WHERE day=?").get(nowDay).reserved_count;
 // Contact quota already exhausted (3 requests). Reset only synthetic rate
 // rows to test shared-budget and provider-failure branches independently.
 sqlite.exec("DELETE FROM identity_id_recovery_rate;");
 sqlite.prepare("UPDATE identity_email_budget SET reserved_count=200 WHERE day=?").run(nowDay);
 await remind("nativealias@example.net");assert.equal(reminders.length,1);
 sqlite.prepare("UPDATE identity_email_budget SET reserved_count=? WHERE day=?").run(prior,nowDay);
 forceReminderFailure=true;await remind("nativealias@example.net");forceReminderFailure=false;
 assert.equal(reminders.length,2);assert.equal(sqlite.prepare("SELECT reserved_count FROM identity_email_budget WHERE day=?").get(nowDay).reserved_count,prior+1);
 await remind("nativealias@example.net");assert.equal(reminders.length,2); // owner cap includes provider failure
 // Existing password recovery cannot use verified alias, and no reset token
 // is generated or emailed to either native alias or account placeholder.
 env.DIAMOND_PASSWORD_RECOVERY_ENABLED="1";
 await call("/api/identity/recovery/request",{origin:identity,body:{identifier:"nativealias@example.net"},expected:202});
 assert.equal(reminders.length,2);env.DIAMOND_PASSWORD_RECOVERY_ENABLED="0";
 // Genuine verified legacy primary address and optional alias share owner cap.
 const legacy=await call("/api/auth/sign-up/email",{origin:identity,body:{name:"Legacy",username:"legacyfixture",email:"legacyprimary@example.net",password}});
 const l=legacy.cookie,luid=legacy.data.user.id;
 await remind("legacyprimary@example.net");assert.equal(reminders.length,2);
 await call("/api/identity/email-verification/request",{cookie:l,origin:identity,body:{}});
 await call("/api/identity/email-verification/confirm",{cookie:l,origin:identity,body:{code:legacyOTP}});
 await remind("LEGACYPRIMARY@example.net");assert.equal(reminders.length,3);
 assert.equal(reminders[2].to[0].email,"legacyprimary@example.net");assert.match(reminders[2].textContent,/legacyfixture@Diamond.com/);
 await call("/api/identity/trusted-device/enroll/request",{cookie:l,origin:identity,body:{}});
 await call("/api/identity/trusted-device/enroll/confirm",{cookie:l,origin:identity,body:{code:legacyOTP}});
 sqlite.prepare("UPDATE identity_trusted_session SET created_ms=created_ms-120000 WHERE user_id=?").run(luid);
 const linked=(await post(l,"/start",{action:"link",email:"legacyalias@example.net",currentPassword:password})).data;
 const trusted=(await call(alias+"/inbox",{cookie:l,origin:identity})).data.messages.find(x=>x.challengeId===linked.challengeId);
 await post(l,"/prove",{challengeId:linked.challengeId,currentPassword:password,code:trusted.code});
 await post(l,"/confirm",{challengeId:linked.challengeId,code:aliasCodes.get("legacyalias@example.net")});
 await remind("legacyalias@example.net");assert.equal(reminders.length,4);
 assert.equal(reminders[3].to[0].email,"legacyalias@example.net");assert.match(reminders[3].textContent,/legacyfixture@Diamond.com/);
 sqlite.exec("DELETE FROM identity_id_recovery_rate;");
 await remind("legacyprimary@example.net");await remind("legacyalias@example.net");
 assert.equal(reminders.length,4); // two contacts, still 2/day per owner
 // Unlink native alias after actual fresh UV proof; no stale reminders even
 // with cleared synthetic rate/owner ledger.
 sqlite.prepare("UPDATE identity_email_alias_rate SET created_ms=created_ms-11000 WHERE user_id=? AND kind='start'").run(native.id);
 const remove=(await post(a,"/start",{action:"unlink",currentPassword:password})).data;
 await post(a,"/prove",{challengeId:remove.challengeId,currentPassword:password,assertion:makeAssertion(remove.options,{counter:3})});
 sqlite.exec("DELETE FROM identity_id_recovery_rate;DELETE FROM identity_id_recovery_dispatch;");
 await remind("nativealias@example.net");assert.equal(reminders.length,4);
 env.RECOVERY_EDGE_LIMITER={limit:async()=>({success:false})};
 await remind("legacyprimary@example.net");assert.equal(reminders.length,4);
 env.RECOVERY_EDGE_LIMITER=undefined;
 await call(recovery+"request",{origin:identity,body:{email:"legacyprimary@example.net"},expected:503});
 assert.deepEqual(sqlite.prepare("PRAGMA foreign_key_check").all(),[]);
 console.log("PASS verified-contact forgot-ID Worker generic response, actual signed V2 native/legacy contacts, synthetic Brevo delivery only to linked contact, no reset, unlink/race/rate/shared-budget/provider failure, no ID leakage");
}finally{globalThis.fetch=oldFetch;sqlite?.close();await rm(dir,{recursive:true,force:true});}
