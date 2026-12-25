import assert from 'node:assert/strict';
import {randomBytes,createHash,generateKeyPairSync,sign,verify,createPublicKey,createECDH,hkdfSync,createDecipheriv} from 'node:crypto';
import {mkdtemp,readFile,writeFile,readdir,rm,symlink,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {encodeCBOR} from '@levischuck/tiny-cbor';
const root=resolve(new URL('..',import.meta.url).pathname),dir=await mkdtemp(join(tmpdir(),'diamond-account-settings-'));
const cloud='https://diamondcloud.pages.dev',identity='https://diamondbot.fixture.invalid',password=randomBytes(24).toString('hex');
const oldFetch=globalThis.fetch;let sqlite;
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
let managedRemoveCascadeCount=0;
function wrap(native){const brand=new WeakSet();const stmt=(sql,values=[])=>{const s=native.prepare(sql),w={bind(...a){return stmt(sql,a)},first(){return s.get(...values)??null},all(){return {results:s.all(...values)}},run(){const managedDelete=sql.startsWith('DELETE FROM session WHERE id=? AND userId=? AND EXISTS(SELECT 1 FROM identity_managed_device_attempt');
  const before=managedDelete?native.prepare('SELECT total_changes() AS n').get().n:0;
  const result=s.run(...values);
  const changes=managedDelete?native.prepare('SELECT total_changes() AS n').get().n-before:Number(result.changes);
  if(managedDelete&&changes>1)managedRemoveCascadeCount++;
  return {meta:{changes}}}};brand.add(w);return w};return {native,prepare:stmt,batch(stmts){assert.ok(stmts.every(s=>brand.has(s)));native.exec('BEGIN IMMEDIATE');try{const result=stmts.map(s=>s.run());native.exec('COMMIT');return result}catch(error){native.exec('ROLLBACK');throw error}}};}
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
 const tasks=[];let deliveries=0,mailDeliveries=0,legacyOTP=null;
 const env={DB:wrap(sqlite),APP_ORIGIN:identity,BETTER_AUTH_SECRET:randomBytes(48).toString('hex'),DIAMOND_NATIVE_FIRST_ENABLED:'1',DIAMOND_FULL_ID_REQUIRED:'1',DIAMOND_ACCOUNT_SETTINGS_ENABLED:'1',DIAMOND_MANAGED_DEVICES_ENABLED:'1',DIAMOND_MANAGED_DEVICE_SECRET:randomBytes(32).toString('hex'),DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER:{limit:async()=>({success:true})},DIAMOND_ACCOUNT_SETTINGS_SECRET:randomBytes(32).toString('hex'),DIAMOND_EMAIL_VERIFICATION_ENABLED:'1',DIAMOND_OTP_SECRET:randomBytes(32).toString('hex'),BREVO_API_KEY:randomBytes(32).toString('hex'),BREVO_VERIFICATION_FROM:'verify@fixture.invalid',DIAMOND_NATIVE_FIRST_SECRET:randomBytes(32).toString('hex'),DIAMOND_NATIVE_FIRST_RATE_LIMITER:{limit:async()=>({success:true})},DIAMOND_TRUSTED_SIGNIN_ENABLED:'1',DIAMOND_TRUSTED_PUSH_ENABLED:'1',DIAMOND_TRUSTED_PUSH_VAPID_PRIVATE_JWK:JSON.stringify(vapidJwk),DIAMOND_TRUSTED_PUSH_VAPID_SUBJECT:cloud,DIAMOND_TRUSTED_SIGNIN_SECRET:randomBytes(32).toString('hex'),DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER:{limit:async()=>({success:true})}};
 globalThis.fetch=async(input,init)=>{
  if(String(input)==='https://api.brevo.com/v3/smtp/email'){
   const payload=JSON.parse(init.body);assert.equal(payload.to[0].email,'legacyfixture@example.invalid');
   legacyOTP=/verification code is (\d{6})\./.exec(payload.textContent)[1];mailDeliveries++;
   return Response.json({messageId:'synthetic-legacy-only'},{status:201});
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

 const route="/api/identity/native-first/",settings="/api/identity/account/";
 const get=async(action,cookie="",expected=200)=>call(settings+action,{cookie,origin:identity,expected});
 const post=async(action,cookie,body,expected=200)=>call(settings+action,{cookie,origin:identity,body,expected});
 const nextNative=randomBytes(24).toString("hex"),nextLegacy=randomBytes(24).toString("hex");
 // No authenticated full session from the native bootstrap.
 const bootstrap=await call(route+"start",{body:{name:"Native fixture",username:"nativefixture",password}});
 await get("settings",bootstrap.cookie,401);
 const reg=(await call(route+"registration-options",{cookie:bootstrap.cookie,body:{}})).data.options;
 await call(route+"register-passkey",{cookie:bootstrap.cookie,body:makeRegistration(reg)});
 const opts=(await call(route+"assertion-options",{cookie:bootstrap.cookie,body:{}})).data.options;
 await call(route+"verify-passkey",{cookie:bootstrap.cookie,body:makeAssertion(opts)});
 const code=(await call(route+"activation-code",{cookie:bootstrap.cookie})).data.code;
 const activated=await call(route+"activate",{cookie:bootstrap.cookie,body:{code}});
 const a=activated.cookie,uid=sqlite.prepare("SELECT id FROM user WHERE username='nativefixture'").get().id;
 const state=(await get("settings",a)).data;
 assert.equal(state.account.nativeVerified,true);assert.equal(state.account.backupEmailVerified,false);assert.equal(state.password.proof,"passkey");assert.deepEqual(state.phone,{linked:false,verificationAvailable:false});
 await get("settings","",401);
 await call(settings+"name",{cookie:a,origin:"https://evil.invalid",body:{name:"Bad"},expected:403});
 await post("name",a,{name:"Native Updated",userId:"other"},400);
 await post("name",a,{name:"<script>alert(1)</script>"},400);
 assert.deepEqual((await post("name",a,{name:"Native Updated"})).data,{ok:true,name:"Native Updated"});
 assert.equal((await get("settings",a)).data.account.name,"Native Updated");
 assert.equal(sqlite.prepare("SELECT id FROM user WHERE username='nativefixture'").get().id,uid);
 await post("phone/link",a,{number:"+15555550100"},503);
 await post("phone/unlink",a,{},503);
 // Create real second native signed session through passkey; revoke the linked
 // session from current trusted owner, never the current or foreign identifier.
 const returning=await call(route+"return/start",{body:{identifier:"nativefixture@Diamond.com",password}});
 const b=(await call(route+"return/verify",{cookie:returning.cookie,body:makeAssertion(returning.data.options,{counter:2})})).cookie;
 await call("/api/identity/device-subscribe",{cookie:b,origin:identity,body:subscription});
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM identity_trusted_push WHERE user_id=?").get(uid).n,1);
 const devices=(await get("settings",a)).data.devices;assert.equal(devices.length,2);
 assert.ok(devices.every(x=>x.id.length===64&&x.label&&x.createdAt&&x.expiresAt));
 const target=devices.find(x=>!x.current),current=devices.find(x=>x.current);
 await post("devices/revoke",a,{deviceId:target.id});
 await get("settings",b,401);assert.equal((await get("settings",a)).data.devices.length,1);
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM identity_trusted_push WHERE user_id=?").get(uid).n,0);
 sqlite.prepare("UPDATE identity_account_settings_attempt SET created_ms=created_ms-6000 WHERE kind='device'").run();
 await post("devices/revoke",a,{deviceId:current.id},409);
 // Another real sign-in to exercise password change session revocation.
 const returningAgain=await call(route+"return/start",{body:{identifier:"nativefixture@Diamond.com",password}});
 const c=(await call(route+"return/verify",{cookie:returningAgain.cookie,body:makeAssertion(returningAgain.data.options,{counter:3})})).cookie;
 // Real OAuth token issuance before password change, plus an unconsumed
 // authorization code; both must become unusable after the security transaction.
 const clientId="xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc",redirectUri="https://diamondsite.pages.dev/?diamond_auth_callback=1",verifier=randomBytes(32).toString("base64url");
 const authorizationPath="/api/auth/oauth2/authorize?"+new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:redirectUri,scope:"openid profile",state:"account-fixture-state",nonce:"account-fixture-nonce",code_challenge:b64(sha(verifier)),code_challenge_method:"S256"});
 async function issueCode(cookie,path=authorizationPath){
  const response=await worker.fetch(new Request(identity+path,{headers:{cookie,accept:"application/json"}}),env);
  const body=await response.clone().json().catch(()=>null),location=response.headers.get("location")||body?.url||body?.data?.url,where=new URL(location,identity);
  if(where.pathname!=="/consent")return where.searchParams.get("code");
  const keys=new Set(["sig","ba_param",...where.searchParams.getAll("ba_param")]);
  const query=new URLSearchParams([...where.searchParams].filter(([key])=>keys.has(key))).toString();
  return new URL((await call("/api/auth/oauth2/consent",{cookie,origin:identity,body:{accept:true,oauth_query:query}})).data.url).searchParams.get("code");
 }
 // A relying app may clear its own session while the trusted issuer session
 // stays valid. A new PKCE/state request must resume without a code prompt.
 const reconnectVerifier=randomBytes(32).toString("base64url");
 const reconnectPath="/api/auth/oauth2/authorize?"+new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:redirectUri,scope:"openid profile",state:"reconnect-fresh-state",nonce:"reconnect-fresh-nonce",code_challenge:b64(sha(reconnectVerifier)),code_challenge_method:"S256"});
 const priorMail=mailDeliveries,priorPush=deliveries;
 assert.ok(await issueCode(c,reconnectPath),"Existing verified issuer session must complete new RP authorization");
 assert.equal(mailDeliveries,priorMail);assert.equal(deliveries,priorPush);
 const tokenCode=await issueCode(c),pendingCode=await issueCode(c);
 const redeem=code=>worker.fetch(new Request(identity+"/api/auth/oauth2/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"authorization_code",client_id:clientId,redirect_uri:redirectUri,code,code_verifier:verifier})}),env);
 const tokenResponse=await redeem(tokenCode);assert.equal(tokenResponse.status,200);const tokens=await tokenResponse.json();
 const checkInfo=()=>worker.fetch(new Request(identity+"/api/auth/oauth2/userinfo",{headers:{authorization:"Bearer "+tokens.access_token}}),env);
 assert.equal((await checkInfo()).status,200);
 const raw=await worker.fetch(new Request(identity+"/api/auth/change-password",{method:"POST",headers:{origin:identity,cookie:a,"content-type":"application/json"},body:JSON.stringify({currentPassword:password,newPassword:nextNative,revokeOtherSessions:true})}),env);
 assert.notEqual(raw.status,200);
 const start=(await post("password/start",a,{currentPassword:password})).data;
 assert.equal(start.proof,"passkey");assert.equal(start.options.userVerification,"required");
 const payload={challengeId:start.challengeId,currentPassword:password,newPassword:nextNative};
 await post("password/confirm",a,{...payload,assertion:makeAssertion(start.options,{uv:false,counter:4})},400);
 await post("password/confirm",a,{...payload,assertion:makeAssertion(start.options,{origin:"https://evil.invalid",counter:4})},400);
 await post("password/confirm",c,{...payload,assertion:makeAssertion(start.options,{counter:4})},400);
 assert.deepEqual((await post("password/confirm",a,{...payload,assertion:makeAssertion(start.options,{counter:4})})).data,{ok:true,sessionsRevoked:true});
 await post("password/confirm",a,{...payload,assertion:makeAssertion(start.options,{counter:4})},400);
 await get("settings",c,401);await get("settings",a);
 assert.equal(await issueCode(c,reconnectPath),null,"Revoked issuer session must not issue a new authorization code");
 assert.notEqual((await checkInfo()).status,200);assert.notEqual((await redeem(pendingCode)).status,200);
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM oauthAccessToken WHERE userId=? AND revoked IS NULL").get(uid).n,0);

 await call(route+"return/start",{body:{identifier:"nativefixture@Diamond.com",password},expected:401});
 const newNative=await call(route+"return/start",{body:{identifier:"nativefixture@Diamond.com",password:nextNative}});
 const fresh=(await call(route+"return/verify",{cookie:newNative.cookie,body:makeAssertion(newNative.data.options,{counter:5})})).cookie;
 assert.equal((await get("settings",fresh)).data.account.name,"Native Updated");
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM identity_native_recovery_code WHERE user_id=? AND consumed_ms IS NULL").get(uid).n,8);
 sqlite.prepare("UPDATE identity_account_settings_attempt SET created_ms=created_ms-11000 WHERE user_id=? AND kind='start'").run(uid);
 const capped=(await post("password/start",fresh,{currentPassword:nextNative})).data;
 const reject={challengeId:capped.challengeId,currentPassword:nextNative,newPassword:password};
 for(let i=0;i<5;i++)await post("password/confirm",fresh,{...reject,assertion:makeAssertion(capped.options,{uv:false,counter:6})},400);
 await post("password/confirm",fresh,{...reject,assertion:makeAssertion(capped.options,{counter:6})},400);
 assert.equal(sqlite.prepare("SELECT attempts FROM identity_account_password_change WHERE id=?").get(capped.challengeId).attempts,5);
 assert.equal((await get("settings",fresh)).data.account.name,"Native Updated");
 // Legacy real verified account, no proof without previously trusted device.
 const legacy=await call("/api/auth/sign-up/email",{origin:identity,body:{name:"Legacy",username:"legacyfixture",email:"legacyfixture@example.invalid",password}});
 const l=legacy.cookie,luid=legacy.data.user.id;
 await get("settings",l,403);
 await call("/api/identity/email-verification/request",{cookie:l,origin:identity,body:{}});
 await call("/api/identity/email-verification/confirm",{cookie:l,origin:identity,body:{code:legacyOTP}});
 assert.equal((await get("settings",l)).data.password.proof,"trust-required");
 await post("password/start",l,{currentPassword:password},403);
 await call("/api/identity/trusted-device/enroll/request",{cookie:l,origin:identity,body:{}});
 await call("/api/identity/trusted-device/enroll/confirm",{cookie:l,origin:identity,body:{code:legacyOTP}});
 // Synthetic clock aging of trusted enrollment; no waiting or real account changes.
 sqlite.prepare("UPDATE identity_trusted_session SET created_ms=created_ms-120000 WHERE user_id=?").run(luid);
 assert.equal((await get("settings",l)).data.password.proof,"security-mail");
 await post("devices/revoke",l,{deviceId:current.id},409);
 const pending=await call("/api/identity/sign-in/start",{origin:identity,body:{identifier:"legacyfixture@Diamond.com",password}});
 const signInCodeRequest=(await call("/api/identity/sign-in-requests",{cookie:l,origin:identity})).data.requests[0];
 const signInCode=(await call("/api/identity/sign-in-requests/decision",{cookie:l,origin:identity,body:{id:signInCodeRequest.id,decision:"allow"}})).data.code;
 const l2=(await call("/api/identity/sign-in/confirm",{cookie:pending.cookie,origin:identity,body:{code:signInCode,trustThisDevice:true}})).cookie;
 await call("/api/identity/trusted-device/enroll/request",{cookie:l2,origin:identity,body:{},expected:403});
 sqlite.prepare("UPDATE identity_trusted_session SET created_ms=created_ms-120000 WHERE user_id=?").run(luid);
 assert.equal((await get("settings",l)).data.devices.length,2);
 // A and B both receive the same newly pending C code, never external email.
 const legacyBackupBefore=legacyOTP;
 const pendingC=await call("/api/identity/sign-in/start",{origin:identity,body:{identifier:"legacyfixture@Diamond.com",password}});
 await call("/api/identity/sign-in-requests",{cookie:pendingC.cookie,origin:identity,expected:401});
 const aCodes=(await call("/api/identity/sign-in-requests",{cookie:l,origin:identity})).data.requests;
 const bCodes=(await call("/api/identity/sign-in-requests",{cookie:l2,origin:identity})).data.requests;
 assert.deepEqual(aCodes,bCodes);assert.equal(aCodes.length,1);
 const legacyC=await call("/api/identity/sign-in/confirm",{cookie:pendingC.cookie,origin:identity,body:{code:(await call("/api/identity/sign-in-requests/decision",{cookie:l,origin:identity,body:{id:aCodes[0].id,decision:"allow"}})).data.code}});
 assert.deepEqual(legacyC.data,{ok:true});
 const cState=(await call("/api/identity/trusted-device",{cookie:legacyC.cookie,origin:identity})).data;
 assert.equal(cState.enrolled,false);assert.equal(cState.enrollmentMethod,"existing-trusted");assert.equal(cState.hasTrustedDevices,true);
 await call("/api/identity/sign-in-requests",{cookie:legacyC.cookie,origin:identity,expected:403});
 await call("/api/identity/trusted-device/enroll/request",{cookie:legacyC.cookie,origin:identity,body:{},expected:403});
 assert.equal(legacyOTP,legacyBackupBefore);
 const managed='devices';
 const allLegacy=(await get(managed,l)).data;
 const bLegacy=(await get(managed,l2)).data.devices.find(d=>d.current);
 const cLegacy=(await get(managed,legacyC.cookie)).data.devices.find(d=>d.current);
 const nativeHandle=(await get(managed,a)).data.devices.find(d=>d.current).id;
 assert.equal(allLegacy.devices.length,3);assert.equal(allLegacy.managementAvailable,true);
 assert.ok(bLegacy.trusted&&!bLegacy.locked);assert.ok(!cLegacy.trusted&&!cLegacy.locked);
 await post(managed+'/lock',l,{deviceId:nativeHandle,currentPassword:password},400);
 await post(managed+'/lock',legacyC.cookie,{deviceId:bLegacy.id,currentPassword:password},403);
 assert.deepEqual((await post(managed+'/lock',l,{deviceId:bLegacy.id,currentPassword:password})).data,{ok:true});
 await call('/api/auth/get-session',{origin:identity,cookie:l2,expected:423});
 await call('/api/identity/sign-in-requests',{origin:identity,cookie:l2,expected:401});
 await post(managed+'/unlock',l2,{deviceId:bLegacy.id,currentPassword:password},401);
 sqlite.prepare("UPDATE identity_managed_device_attempt SET created_ms=created_ms-6000").run();
 assert.deepEqual((await post(managed+'/unlock',l,{deviceId:bLegacy.id,currentPassword:password})).data,{ok:true});
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:l2})).data.user.id,luid);
 sqlite.prepare("UPDATE identity_managed_device_attempt SET created_ms=created_ms-6000").run();
 assert.deepEqual((await post(managed+'/remove',l,{deviceId:cLegacy.id,currentPassword:password})).data,{ok:true});
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:legacyC.cookie})).data,null);
 assert.ok((await get(managed,l)).data.devices.every(d=>d.trusted));
 assert.equal((await get(managed,l)).data.devices.length,2);

 assert.equal((await get("settings",l)).data.devices.length,2);

 const change=(await post("password/start",l,{currentPassword:password})).data;
 assert.equal(change.proof,"security-mail");assert.equal((await get("password/inbox",l)).data.messages.length,0);
 await get("password/inbox",a,403);
 const inbox=(await get("password/inbox",l2)).data.messages;
 assert.equal(inbox.length,1);assert.match(inbox[0].code,/^\d{6}$/);
 assert.equal(inbox[0].challengeId,change.challengeId);assert.equal(inbox[0].purpose,"password-change");
 const legacyChange={challengeId:change.challengeId,currentPassword:password,newPassword:nextLegacy};
 if(signInCode!==inbox[0].code)await post("password/confirm",l,{...legacyChange,code:signInCode},400);
 await post("password/confirm",l,{...legacyChange,code:inbox[0].code==="000000"?"000001":"000000"},400);
 await post("password/confirm",l2,{...legacyChange,code:inbox[0].code},400);
 assert.deepEqual((await post("password/confirm",l,{...legacyChange,code:inbox[0].code})).data,{ok:true,sessionsRevoked:true});
 await get("settings",l2,401);await get("settings",l);await post("password/confirm",l,{...legacyChange,code:inbox[0].code},400);
 await call("/api/identity/sign-in/start",{origin:identity,body:{identifier:"legacyfixture@Diamond.com",password},expected:401});
 const legacyNew=await call("/api/identity/sign-in/start",{origin:identity,body:{identifier:"legacyfixture@Diamond.com",password:nextLegacy}});
 const legacyNewCodeRequest=(await call("/api/identity/sign-in-requests",{origin:identity,cookie:l})).data.requests[0];
 const legacyNewCode=(await call("/api/identity/sign-in-requests/decision",{origin:identity,cookie:l,body:{id:legacyNewCodeRequest.id,decision:"allow"}})).data.code;
 const legacyFresh=await call("/api/identity/sign-in/confirm",{origin:identity,cookie:legacyNew.cookie,body:{code:legacyNewCode}});
 assert.equal((await get("settings",legacyFresh.cookie)).data.account.backupEmailVerified,true);
 // Disable rollout fails closed without leaking state.
 const limit=env.DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER;env.DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER=undefined;await get("settings",a,503);env.DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER={limit:async()=>({success:false})};await get("settings",a,429);env.DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER=limit;
 env.DIAMOND_ACCOUNT_SETTINGS_ENABLED="0";await get("settings",a,503);
 assert.deepEqual(sqlite.prepare("PRAGMA foreign_key_check").all(),[]);
 console.log("PASS actual signed native & legacy sessions; WebAuthn UV and separate trusted Security Mail password proofs, name persistence, direct password path/replay denied, other sessions revoked, recovery preserved, no SMS claims");
}finally{globalThis.fetch=oldFetch;sqlite?.close();await rm(dir,{recursive:true,force:true});}
