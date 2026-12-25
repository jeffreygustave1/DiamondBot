import assert from 'node:assert/strict';
import {randomBytes,createHash,generateKeyPairSync,sign,verify,createPublicKey,createECDH,hkdfSync,createDecipheriv} from 'node:crypto';
import {mkdtemp,readFile,writeFile,readdir,rm,symlink,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {encodeCBOR} from '@levischuck/tiny-cbor';
const root=resolve(new URL('..',import.meta.url).pathname),dir=await mkdtemp(join(tmpdir(),'diamond-email-alias-'));
const cloud='https://diamondcloud.pages.dev',identity='https://diamondbot.fixture.invalid',password=randomBytes(24).toString('hex');
const oldFetch=globalThis.fetch;let sqlite,afterAliasLookup=null;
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
function wrap(native){const brand=new WeakSet();const stmt=(sql,values=[])=>{const s=native.prepare(sql),w={bind(...a){return stmt(sql,a)},first(){const r=s.get(...values)??null;if(r&&afterAliasLookup&&sql.includes("SELECT user_id,email_normalized,lookup_hash FROM identity_verified_email_alias")){const fn=afterAliasLookup;afterAliasLookup=null;fn(r);}return r;},all(){return {results:s.all(...values)}},run(){return {meta:{changes:Number(s.run(...values).changes)}}}};brand.add(w);return w};return {native,prepare:stmt,batch(stmts){assert.ok(stmts.every(s=>brand.has(s)));native.exec('BEGIN IMMEDIATE');try{const result=stmts.map(s=>s.run());native.exec('COMMIT');return result}catch(error){native.exec('ROLLBACK');throw error}}};}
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
 const tasks=[];let deliveries=0,mailDeliveries=0,backupDeliveries=0,legacyOTP=null,forceAliasFailure=false;const aliasCodes=new Map(),aliasRequestCodes=new Map(),backupCodes=new Map();
 const env={DB:wrap(sqlite),APP_ORIGIN:identity,BETTER_AUTH_SECRET:randomBytes(48).toString('hex'),DIAMOND_NATIVE_FIRST_ENABLED:'1',DIAMOND_FULL_ID_REQUIRED:'1',DIAMOND_EMAIL_ALIAS_ENABLED:'1',DIAMOND_EMAIL_ALIAS_SECRET:randomBytes(32).toString('hex'),DIAMOND_ACCOUNT_SETTINGS_ENABLED:'1',DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER:{limit:async()=>({success:true})},DIAMOND_ACCOUNT_SETTINGS_SECRET:randomBytes(32).toString('hex'),DIAMOND_EMAIL_VERIFICATION_ENABLED:'1',DIAMOND_OTP_SECRET:randomBytes(32).toString('hex'),BREVO_API_KEY:randomBytes(32).toString('hex'),BREVO_VERIFICATION_FROM:'verify@example.net',DIAMOND_NATIVE_FIRST_SECRET:randomBytes(32).toString('hex'),DIAMOND_NATIVE_FIRST_RATE_LIMITER:{limit:async()=>({success:true})},DIAMOND_TRUSTED_SIGNIN_ENABLED:'1',DIAMOND_BACKUP_SIGNIN_ENABLED:'1',DIAMOND_TRUSTED_PUSH_ENABLED:'1',DIAMOND_TRUSTED_PUSH_VAPID_PRIVATE_JWK:JSON.stringify(vapidJwk),DIAMOND_TRUSTED_PUSH_VAPID_SUBJECT:cloud,DIAMOND_TRUSTED_SIGNIN_SECRET:randomBytes(32).toString('hex'),DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER:{limit:async()=>({success:true})}};
 globalThis.fetch=async(input,init)=>{
  if(String(input)==='https://api.brevo.com/v3/smtp/email'){
   const payload=JSON.parse(init.body);assert.equal(init.redirect,"manual");
   if(payload.subject==="Verify your DIAMOND sign-in email"){
    if(forceAliasFailure)return new Response(null,{status:503});
    assert.match(payload.to[0].email,/^[a-z0-9]+@example\.net$/);
    const value=/verification code is (\d{6})\./.exec(payload.textContent)[1];aliasCodes.set(payload.to[0].email,value);aliasRequestCodes.set(payload.headers.IdempotencyKey,value);
   }else if(payload.subject==="DIAMOND backup sign-in code"){
    assert.ok(["first@example.net","legacyprimary@example.net"].includes(payload.to[0].email));
    backupDeliveries++;backupCodes.set(payload.to[0].email,/backup sign-in code is (\d{6})\./.exec(payload.textContent)[1]);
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


 const route="/api/identity/native-first/",email="/api/identity/account/email";
 const get=async(cookie="",suffix="",expected=200)=>call(email+suffix,{cookie,origin:identity,expected});
 const post=async(cookie,suffix,body,expected=200)=>call(email+suffix,{cookie,origin:identity,body,expected});
 const bootstrap=await call(route+"start",{body:{name:"Native fixture",username:"nativefixture",password}});
 await get(bootstrap.cookie,"",401);
 const reg=(await call(route+"registration-options",{cookie:bootstrap.cookie,body:{}})).data.options;
 await call(route+"register-passkey",{cookie:bootstrap.cookie,body:makeRegistration(reg)});
 const opts=(await call(route+"assertion-options",{cookie:bootstrap.cookie,body:{}})).data.options;
 await call(route+"verify-passkey",{cookie:bootstrap.cookie,body:makeAssertion(opts)});
 const code=(await call(route+"activation-code",{cookie:bootstrap.cookie})).data.code;
 const activated=await call(route+"activate",{cookie:bootstrap.cookie,body:{code}});
 const a=activated.cookie,native=sqlite.prepare("SELECT id,email,emailVerified FROM user WHERE username='nativefixture'").get();
 assert.equal(native.emailVerified,0);assert.match(native.email,/@identity\.diamond\.invalid$/);
 await get("","",401);assert.deepEqual((await get(a)).data,{linked:false,verificationAvailable:true,proof:"passkey"});
 await call(email+"/start",{cookie:a,origin:"https://evil.invalid",body:{action:"link",email:"first@example.net",currentPassword:password},expected:403});
 await post(a,"/start",{action:"link",email:"nativefixture@diamond.com",currentPassword:password},400);
 await post(a,"/start",{action:"link",email:"https://bad.example.net/",currentPassword:password},400);
 await post(a,"/start",{action:"link",email:"first@example.net",currentPassword:password,userId:"other"},400);
 const start=(await post(a,"/start",{action:"link",email:"First@EXAMPLE.NET",currentPassword:password})).data;
 assert.equal(start.proof,"passkey");assert.equal(start.options.userVerification,"required");assert.equal(aliasCodes.size,0);
 await post(a,"/prove",{challengeId:start.challengeId,currentPassword:password,assertion:makeAssertion(start.options,{uv:false,counter:2})},400);
 const proved=(await post(a,"/prove",{challengeId:start.challengeId,currentPassword:password,assertion:makeAssertion(start.options,{counter:2})})).data;
 assert.equal(proved.verificationRequired,true);assert.equal(proved.maskedAddress,"f***@example.net");assert.equal(aliasCodes.size,1);
 assert.equal((await get(a)).data.linked,false);

 await call(route+"return/start",{body:{identifier:"first@example.net",password},expected:401});
 const externalCode=aliasCodes.get("first@example.net");
 await post(a,"/confirm",{challengeId:start.challengeId,code:externalCode==="000000"?"000001":"000000"},400);
 await post(a,"/prove",{challengeId:start.challengeId,currentPassword:password,assertion:makeAssertion(start.options,{counter:2})},400);
 assert.deepEqual((await post(a,"/confirm",{challengeId:start.challengeId,code:externalCode})).data,{ok:true,linked:true,maskedAddress:"f***@example.net"});
 await post(a,"/confirm",{challengeId:start.challengeId,code:externalCode},400);
 const contact=sqlite.prepare("SELECT * FROM identity_verified_email_alias WHERE user_id=?").get(native.id);
 assert.equal(contact.email_normalized,"first@example.net");assert.match(contact.lookup_hash,/^[a-f0-9]{64}$/);assert.ok(!contact.lookup_hash.includes(contact.email_normalized));
 assert.deepEqual(sqlite.prepare("SELECT id,email,emailVerified FROM user WHERE id=?").get(native.id),native);
 assert.deepEqual((await get(a)).data,{linked:true,maskedAddress:"f***@example.net",verificationAvailable:true,proof:"passkey"});
 assert.equal(sqlite.prepare("SELECT reserved_count FROM identity_email_budget WHERE day=?").get(new Date().toISOString().slice(0,10)).reserved_count,1);
 // Simulated concurrent unlink exactly after successful HMAC lookup but before
 // new pending-session INSERT. The DB-bound alias snapshot must fail all
 // three authentication stages, without burning the offline recovery code.
 function concurrentUnlink(){afterAliasLookup=()=>{sqlite.exec("BEGIN IMMEDIATE");try{sqlite.prepare("DELETE FROM identity_verified_email_alias WHERE user_id=?").run(native.id);sqlite.prepare("UPDATE identity_signin_policy SET epoch=epoch+1 WHERE user_id=?").run(native.id);sqlite.exec("COMMIT");}catch(e){sqlite.exec("ROLLBACK");throw e;}};}
 function restoreSyntheticAlias(){sqlite.prepare("INSERT INTO identity_verified_email_alias(user_id,email_normalized,lookup_hash,verified_ms) VALUES(?,?,?,?)").run(contact.user_id,contact.email_normalized,contact.lookup_hash,contact.verified_ms);}
 concurrentUnlink();await call(route+"return/start",{body:{identifier:"first@example.net",password},expected:429});restoreSyntheticAlias();
 concurrentUnlink();await call("/api/identity/sign-in/start",{origin:identity,body:{identifier:"first@example.net",password},expected:429});restoreSyntheticAlias();
 concurrentUnlink();await call(route+"recovery/start",{body:{identifier:"first@example.net",password,recoveryCode:activated.data.recoveryCodes[0]},expected:400});restoreSyntheticAlias();
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM identity_native_recovery_code WHERE user_id=? AND consumed_ms IS NULL").get(native.id).n,8);
 // Clear only synthetic rate fixtures so the rest of the independent end-to-end
 // tests do not depend on wall-clock time or the extra intentionally failed races.
 sqlite.exec("DELETE FROM identity_native_rate;DELETE FROM identity_signin_budget;");
 // Verified alias works with direct native passkey returning path, not before verify.
 const ret=await call(route+"return/start",{body:{identifier:"FIRST@example.net",password}});
 const b=(await call(route+"return/verify",{cookie:ret.cookie,body:makeAssertion(ret.data.options,{counter:3})})).cookie;
 assert.equal((await call("/api/auth/get-session",{cookie:b,origin:identity})).data.user.id,native.id);
 // Standard trusted device login start accepts alias, requires normal internal Mail sign-in code.
 const pending=await call("/api/identity/sign-in/start",{origin:identity,body:{identifier:"first@example.net",password}});
 assert.equal(pending.data.challengeRequired,true);
 const signInCodeRequest=(await call("/api/identity/sign-in-requests",{origin:identity,cookie:b})).data.requests[0];
 const signInCode=(await call("/api/identity/sign-in-requests/decision",{origin:identity,cookie:b,body:{id:signInCodeRequest.id,decision:"allow"}})).data.code;
 const trustedLogin=await call("/api/identity/sign-in/confirm",{origin:identity,cookie:pending.cookie,body:{code:signInCode}});
 assert.equal((await call("/api/auth/get-session",{cookie:trustedLogin.cookie,origin:identity})).data.user.id,native.id);
 const backup="/api/identity/sign-in/backup/";
 await call(backup+"start",{origin:identity,body:{identifier:"nativefixture",password},expected:400});
 const trustRows=uid=>sqlite.prepare("SELECT session_id FROM identity_trusted_session WHERE user_id=? ORDER BY session_id").all(uid).map(r=>r.session_id);
 const nativeTrustBefore=trustRows(native.id);
 const backupCap=(await call("/api/identity/sign-in-capability",{origin:identity})).data;
 assert.equal(backupCap.backupSignInEnabled,true);
 const beforeWrong=backupDeliveries;
 await call(backup+"start",{origin:"https://evil.invalid",body:{identifier:"first@example.net",password},expected:403});
 await call(backup+"start",{origin:identity,body:{identifier:"first@example.net",password,recipient:"outside@example.net"},expected:400});
 assert.equal(backupDeliveries,beforeWrong);
 const nativeBackup=await call(backup+"start",{origin:identity,body:{identifier:"first@example.net",password}});
 assert.deepEqual(Object.keys(nativeBackup.data).sort(),["accepted","expiresAt"]);
 assert.match(nativeBackup.cookies[0],/^__Host-diamond-pending-backup-signin=[a-f0-9]{64}; Max-Age=300; Path=\/; HttpOnly; Secure; SameSite=Strict$/);
 await call("/api/identity/sign-in-requests",{origin:identity,cookie:nativeBackup.cookie,expected:401});
 const backupCode=backupCodes.get("first@example.net");
 await call(backup+"confirm",{origin:identity,body:{code:backupCode},expected:400});
 await call(backup+"confirm",{origin:identity,cookie:nativeBackup.cookie,body:{code:backupCode==="000000"?"000001":"000000"},expected:400});
 await call(backup+"confirm",{origin:identity,cookie:nativeBackup.cookie,body:{code:backupCode,trustThisDevice:true},expected:400});
 const nativeBackupSigned=await call(backup+"confirm",{origin:identity,cookie:nativeBackup.cookie,body:{code:backupCode}});
 assert.deepEqual(nativeBackupSigned.data,{ok:true});
 assert.equal((await call("/api/auth/get-session",{origin:identity,cookie:nativeBackupSigned.cookie})).data.user.id,native.id);
 await call("/api/identity/sign-in-requests",{origin:identity,cookie:nativeBackupSigned.cookie,expected:403});
 await call(backup+"confirm",{origin:identity,cookie:nativeBackup.cookie,body:{code:backupCode},expected:400});
 assert.deepEqual(trustRows(native.id),nativeTrustBefore);
 // Fixture-only age prior delivery spacing, not budget count.
 sqlite.prepare("UPDATE identity_backup_signin SET created_ms=created_ms-61000 WHERE user_id=?").run(native.id);
 // Existing test has already exercised an identifier-race; age window only.
 sqlite.prepare("DELETE FROM identity_signin_budget").run();
 const staleBackup=await call(backup+"start",{origin:identity,body:{identifier:"first@example.net",password}});
 const staleBackupCode=backupCodes.get("first@example.net");

 // Legacy primary signup colliding with verified alias is not allowed even in a
 // separate transaction; DB trigger protects actual concurrent signup/link race.
 const collision=await worker.fetch(new Request(identity+"/api/auth/sign-up/email",{method:"POST",headers:{origin:identity,"content-type":"application/json"},body:JSON.stringify({name:"Alias Collision",username:"aliascollision",email:"FIRST@example.net",password})}),env);
 assert.notEqual(collision.status,200);assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM user WHERE username='aliascollision'").get().n,0);
 const legacy=await call("/api/auth/sign-up/email",{origin:identity,body:{name:"Legacy",username:"legacyfixture",email:"legacyprimary@example.net",password}});
 const l=legacy.cookie,luid=legacy.data.user.id;
 await call("/api/identity/email-verification/request",{cookie:l,origin:identity,body:{}});
 await call("/api/identity/email-verification/confirm",{cookie:l,origin:identity,body:{code:legacyOTP}});
 await get(l,"",200);assert.equal((await get(l)).data.proof,"trust-required");
 await post(l,"/start",{action:"link",email:"legacyalias@example.net",currentPassword:password},403);
 // Enroll the real legacy trusted session with mocked delivery to its actual
 // verified primary address (sender fixture allows this synthetic address).
 await call("/api/identity/trusted-device/enroll/request",{cookie:l,origin:identity,body:{}});
 await call("/api/identity/trusted-device/enroll/confirm",{cookie:l,origin:identity,body:{code:legacyOTP}});
 sqlite.prepare("UPDATE identity_trusted_session SET created_ms=created_ms-120000 WHERE user_id=?").run(luid);
 assert.equal((await get(l)).data.proof,"security-mail");
 await post(l,"/start",{action:"link",email:"first@example.net",currentPassword:password},409);
 sqlite.prepare("UPDATE identity_email_alias_rate SET created_ms=created_ms-11000 WHERE user_id=? AND kind='start'").run(luid);
 await post(l,"/start",{action:"link",email:"legacyprimary@example.net",currentPassword:password},409);
 sqlite.prepare("UPDATE identity_email_alias_rate SET created_ms=created_ms-11000 WHERE user_id=? AND kind='start'").run(luid);
 const legacyStart=(await post(l,"/start",{action:"link",email:"legacyalias@example.net",currentPassword:password})).data;
 assert.equal(legacyStart.proof,"security-mail");await get(a,"/inbox",403);
 const trusted=(await get(l,"/inbox")).data.messages[0];assert.equal(trusted.purpose,"email-alias");
 await post(l,"/prove",{challengeId:legacyStart.challengeId,currentPassword:password,code:trusted.code});
 const legacyCode=aliasCodes.get("legacyalias@example.net");
 await post(a,"/confirm",{challengeId:legacyStart.challengeId,code:legacyCode},400);
 await post(l,"/confirm",{challengeId:legacyStart.challengeId,code:legacyCode});
 assert.equal(sqlite.prepare("SELECT email FROM user WHERE id=?").get(luid).email,"legacyprimary@example.net");
 const legacyPending=await call("/api/identity/sign-in/start",{origin:identity,body:{identifier:"legacyalias@example.net",password}});
 const legacySignInCodeRequest=(await call("/api/identity/sign-in-requests",{origin:identity,cookie:l})).data.requests[0];
 const legacySignInCode=(await call("/api/identity/sign-in-requests/decision",{origin:identity,cookie:l,body:{id:legacySignInCodeRequest.id,decision:"allow"}})).data.code;
 const legacyLogin=await call("/api/identity/sign-in/confirm",{origin:identity,cookie:legacyPending.cookie,body:{code:legacySignInCode}});
 assert.equal((await call("/api/auth/get-session",{cookie:legacyLogin.cookie,origin:identity})).data.user.id,luid);
 const legacyTrustBefore=trustRows(luid);
 const legacyBackup=await call(backup+"start",{origin:identity,body:{identifier:"legacyfixture@Diamond.com",password}});
 const legacyBackupCode=backupCodes.get("legacyprimary@example.net");
 const legacyBackupSigned=await call(backup+"confirm",{origin:identity,cookie:legacyBackup.cookie,body:{code:legacyBackupCode}});
 assert.deepEqual(legacyBackupSigned.data,{ok:true});assert.deepEqual(trustRows(luid),legacyTrustBefore);
 assert.equal((await call("/api/auth/get-session",{origin:identity,cookie:legacyBackupSigned.cookie})).data.user.id,luid);
 await call("/api/identity/sign-in-requests",{origin:identity,cookie:legacyBackupSigned.cookie,expected:403});
 assert.equal((await call("/api/auth/get-session",{origin:identity,cookie:l})).data.user.id,luid);

 // Unlink actual native alias using fresh UV assertion; native placeholder and
 // remaining offline recovery codes persist. Pending alias login invalidated.
 const stale=await call(route+"return/start",{body:{identifier:"first@example.net",password}});
 const offline=await call(route+"recovery/start",{body:{identifier:"first@example.net",password,recoveryCode:activated.data.recoveryCodes[0]}});
 assert.ok(offline.cookie.includes("__Host-diamond-native-recovery="));
 assert.equal((await call("/api/auth/get-session",{cookie:offline.cookie,origin:identity})).data,null);
 // Existing actual password reset lookup is unchanged; alias is not a recovery email.
 env.DIAMOND_PASSWORD_RECOVERY_ENABLED="1";env.RECOVERY_EDGE_LIMITER={limit:async()=>({success:true})};
 const mailBefore=aliasCodes.size+mailDeliveries;
 await call("/api/identity/recovery/request",{origin:identity,body:{identifier:"first@example.net"},expected:202});
 assert.equal(aliasCodes.size+mailDeliveries,mailBefore);
 env.DIAMOND_PASSWORD_RECOVERY_ENABLED="0";
 sqlite.prepare("UPDATE identity_email_alias_rate SET created_ms=created_ms-11000 WHERE user_id=? AND kind='start'").run(native.id);
 const remove=(await post(a,"/start",{action:"unlink",currentPassword:password})).data;
 assert.deepEqual((await post(a,"/prove",{challengeId:remove.challengeId,currentPassword:password,assertion:makeAssertion(remove.options,{counter:4})})).data,{ok:true,linked:false});
 assert.equal((await get(a)).data.linked,false);
 await call(backup+"confirm",{origin:identity,cookie:staleBackup.cookie,body:{code:staleBackupCode},expected:400});
 await call(backup+"start",{origin:identity,body:{identifier:"first@example.net",password},expected:401});
 await call(route+"return/verify",{cookie:stale.cookie,body:makeAssertion(stale.data.options,{counter:5}),expected:400});
 await call(route+"return/start",{body:{identifier:"first@example.net",password},expected:401});
 assert.deepEqual(sqlite.prepare("SELECT id,email,emailVerified FROM user WHERE id=?").get(native.id),native);
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM identity_native_recovery_code WHERE user_id=? AND consumed_ms IS NULL").get(native.id).n,7);
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM identity_native_recovery WHERE user_id=?").get(native.id).n,0);
 // Two different signed accounts authorize the exact same new address before
 // either verifies it. Concurrent confirms cannot both claim it.
 sqlite.prepare("UPDATE identity_email_alias_rate SET created_ms=created_ms-11000 WHERE kind='start'").run();
 const nRace=(await post(a,"/start",{action:"link",email:"race@example.net",currentPassword:password})).data;
 const lRace=(await post(l,"/start",{action:"link",email:"race@example.net",currentPassword:password})).data;
 await post(a,"/prove",{challengeId:nRace.challengeId,currentPassword:password,assertion:makeAssertion(nRace.options,{counter:5})});
 const lRaceProof=(await get(l,"/inbox")).data.messages.find(x=>x.challengeId===lRace.challengeId);
 await post(l,"/prove",{challengeId:lRace.challengeId,currentPassword:password,code:lRaceProof.code});
 async function rawConfirm(cookie,id){return worker.fetch(new Request(identity+email+"/confirm",{method:"POST",headers:{origin:identity,cookie,"cf-connecting-ip":"192.0.2.10","content-type":"application/json"},body:JSON.stringify({challengeId:id,code:aliasRequestCodes.get(id)})}),env);}
 const raced=await Promise.all([rawConfirm(a,nRace.challengeId),rawConfirm(l,lRace.challengeId)]);
 assert.equal(raced.filter(r=>r.status===200).length,1,"exactly one verified alias owner claims concurrent normalized address");
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM identity_verified_email_alias WHERE email_normalized='race@example.net'").get().n,1);
 // Real signup and alias confirmation racing at the boundary. Trigger on both
 // tables ensures exactly one owner succeeds even if both passed prechecks.
 sqlite.prepare("UPDATE identity_email_alias_rate SET created_ms=created_ms-11000 WHERE kind='start'").run();
 const signupRace=(await post(a,"/start",{action:"link",email:"signuprace@example.net",currentPassword:password})).data;
 await post(a,"/prove",{challengeId:signupRace.challengeId,currentPassword:password,assertion:makeAssertion(signupRace.options,{counter:6})});
 const outcomes=await Promise.all([rawConfirm(a,signupRace.challengeId),worker.fetch(new Request(identity+"/api/auth/sign-up/email",{method:"POST",headers:{origin:identity,"content-type":"application/json"},body:JSON.stringify({name:"Signup race",username:"signuprace",email:"SIGNUPRACE@example.net",password})}),env)]);
 assert.equal(outcomes.filter(r=>r.status===200).length,1);
 const primaryCount=sqlite.prepare("SELECT COUNT(*) AS n FROM user WHERE lower(trim(email))='signuprace@example.net'").get().n,aliasCount=sqlite.prepare("SELECT COUNT(*) AS n FROM identity_verified_email_alias WHERE email_normalized='signuprace@example.net'").get().n;
 assert.equal(primaryCount+aliasCount,1);
 // Two in-flight changes on the same verified legacy slot: replacing contact
 // versus unlink. Exact old-alias snapshot and policy epoch prevent both
 // changes succeeding. Age only synthetic rate accounting into previous day.
 sqlite.prepare("UPDATE identity_email_alias_rate SET day='2000-01-01' WHERE user_id=? AND kind='start'").run(luid);
 const changeLegacy=(await post(l,"/start",{action:"link",email:"replacement@example.net",currentPassword:password})).data;
 const replaceProof=(await get(l,"/inbox")).data.messages.find(x=>x.challengeId===changeLegacy.challengeId);
 await post(l,"/prove",{challengeId:changeLegacy.challengeId,currentPassword:password,code:replaceProof.code});
 sqlite.prepare("UPDATE identity_email_alias_rate SET created_ms=created_ms-11000 WHERE user_id=? AND kind='start'").run(luid);
 const unlinkRace=(await post(l,"/start",{action:"unlink",currentPassword:password})).data;
 const unlinkProof=(await get(l,"/inbox")).data.messages.find(x=>x.challengeId===unlinkRace.challengeId);
 const finalRace=await Promise.all([
  rawConfirm(l,changeLegacy.challengeId),
  worker.fetch(new Request(identity+email+"/prove",{method:"POST",headers:{origin:identity,cookie:l,"cf-connecting-ip":"192.0.2.10","content-type":"application/json"},body:JSON.stringify({challengeId:unlinkRace.challengeId,currentPassword:password,code:unlinkProof.code})}),env)
 ]);
 assert.equal(finalRace.filter(r=>r.status===200).length,1);
 const finalLegacy=sqlite.prepare("SELECT email_normalized FROM identity_verified_email_alias WHERE user_id=?").get(luid);
 assert.ok(!finalLegacy||finalLegacy.email_normalized==="replacement@example.net");
 assert.equal(sqlite.prepare("SELECT email FROM user WHERE id=?").get(luid).email,"legacyprimary@example.net");
 // Actual sender errors are not reported as sent, and durable shared daily
 // cap stops a new delivery before the provider is invoked.
 sqlite.prepare("UPDATE identity_email_alias_rate SET created_ms=created_ms-11000 WHERE user_id=? AND kind='start'").run(luid);
 const failStart=(await post(l,"/start",{action:"link",email:"failure@example.net",currentPassword:password})).data;
 const failProof=(await get(l,"/inbox")).data.messages.find(x=>x.challengeId===failStart.challengeId);
 const today=new Date().toISOString().slice(0,10),beforeBudget=sqlite.prepare("SELECT reserved_count FROM identity_email_budget WHERE day=?").get(today).reserved_count;
 forceAliasFailure=true;await post(l,"/prove",{challengeId:failStart.challengeId,currentPassword:password,code:failProof.code},503);forceAliasFailure=false;
 const failedRow=sqlite.prepare("SELECT state,email_normalized,email_code_hash FROM identity_email_alias_challenge WHERE id=?").get(failStart.challengeId);
 assert.deepEqual({...failedRow},{state:"failed",email_normalized:null,email_code_hash:null});
 assert.equal(sqlite.prepare("SELECT reserved_count FROM identity_email_budget WHERE day=?").get(today).reserved_count,beforeBudget+1);
 sqlite.prepare("UPDATE identity_email_alias_rate SET created_ms=created_ms-11000 WHERE user_id=? AND kind='start'").run(luid);
 const capStart=(await post(l,"/start",{action:"link",email:"capped@example.net",currentPassword:password})).data;
 const capProof=(await get(l,"/inbox")).data.messages.find(x=>x.challengeId===capStart.challengeId);
 sqlite.prepare("UPDATE identity_email_budget SET reserved_count=200 WHERE day=?").run(today);
 const aliasCountBefore=aliasRequestCodes.size;
 await post(l,"/prove",{challengeId:capStart.challengeId,currentPassword:password,code:capProof.code},429);
 assert.equal(aliasRequestCodes.size,aliasCountBefore);
 sqlite.prepare("UPDATE identity_backup_signin SET created_ms=created_ms-61000 WHERE user_id=?").run(luid);
 const backupBefore=backupDeliveries;
 await call(backup+"start",{origin:identity,body:{identifier:"legacyfixture@Diamond.com",password},expected:429});
 assert.equal(backupDeliveries,backupBefore);

 env.DIAMOND_BACKUP_SIGNIN_ENABLED="0";
 assert.equal((await call("/api/identity/sign-in-capability",{origin:identity})).data.backupSignInEnabled,false);
 await call(backup+"start",{origin:identity,body:{identifier:"legacyfixture@Diamond.com",password},expected:503});
 env.DIAMOND_EMAIL_ALIAS_ENABLED="0";await get(a,"",503);
 assert.deepEqual(sqlite.prepare("PRAGMA foreign_key_check").all(),[]);
 console.log("PASS actual signed native/legacy alias link+step-up+mocked Brevo+verified lookup, primary collision triggers, replay/owner restrictions, alias unlink/pending sign-in invalidation, immutable subject and native emailVerified unchanged");
}finally{globalThis.fetch=oldFetch;sqlite?.close();await rm(dir,{recursive:true,force:true});}
