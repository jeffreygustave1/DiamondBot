import assert from 'node:assert/strict';
import {randomBytes,createHash,generateKeyPairSync,sign,verify,createPublicKey,createECDH,hkdfSync,createDecipheriv} from 'node:crypto';
import {mkdtemp,readFile,writeFile,readdir,rm,symlink,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {encodeCBOR} from '@levischuck/tiny-cbor';
const root=resolve(new URL('..',import.meta.url).pathname),dir=await mkdtemp(join(tmpdir(),'diamond-native-first-'));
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
function wrap(native){const brand=new WeakSet();const stmt=(sql,values=[])=>{const s=native.prepare(sql),w={bind(...a){return stmt(sql,a)},first(){return s.get(...values)??null},all(){return {results:s.all(...values)}},run(){return {meta:{changes:Number(s.run(...values).changes)}}}};brand.add(w);return w};return {native,prepare:stmt,batch(stmts){assert.ok(stmts.every(s=>brand.has(s)));native.exec('BEGIN IMMEDIATE');try{const result=stmts.map(s=>s.run());native.exec('COMMIT');return result}catch(error){native.exec('ROLLBACK');throw error}}};}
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
 const env={DB:wrap(sqlite),APP_ORIGIN:identity,BETTER_AUTH_SECRET:randomBytes(48).toString('hex'),DIAMOND_NATIVE_FIRST_ENABLED:'1',DIAMOND_FULL_ID_REQUIRED:'1',DIAMOND_NATIVE_ONBOARDING_ENABLED:'1',DIAMOND_EMAIL_VERIFICATION_ENABLED:'1',DIAMOND_OTP_SECRET:randomBytes(32).toString('hex'),BREVO_API_KEY:randomBytes(32).toString('hex'),BREVO_VERIFICATION_FROM:'verify@fixture.invalid',DIAMOND_NATIVE_FIRST_SECRET:randomBytes(32).toString('hex'),DIAMOND_NATIVE_FIRST_RATE_LIMITER:{limit:async()=>({success:true})},DIAMOND_TRUSTED_SIGNIN_ENABLED:'1',DIAMOND_TRUSTED_PUSH_ENABLED:'1',DIAMOND_TRUSTED_PUSH_VAPID_PRIVATE_JWK:JSON.stringify(vapidJwk),DIAMOND_TRUSTED_PUSH_VAPID_SUBJECT:cloud,DIAMOND_TRUSTED_SIGNIN_SECRET:randomBytes(32).toString('hex'),DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER:{limit:async()=>({success:true})}};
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
 const call=async(path,{cookie='',body,method=body===undefined?'GET':'POST',expected=200,origin=cloud,extra={}}={})=>{
  const response=await worker.fetch(new Request(identity+path,{method,headers:{origin,cookie,'cf-connecting-ip':'192.0.2.10',...(body===undefined?{}:{'content-type':'application/json'}),...extra},...(body===undefined?{}:{body:JSON.stringify(body)})}),env,{waitUntil(task){tasks.push(task)}});
  await Promise.all(tasks.splice(0));
  const content=await response.text();assert.equal(response.status,expected,path+': '+content.slice(0,300));const data=JSON.parse(content);const cookies=response.headers.getSetCookie();return {data,cookies,cookie:cookies.map(x=>x.split(';')[0]).join('; ')};
 };
 const route='/api/identity/native-first/';
 const clientId='xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc',redirectUri='https://diamondsite.pages.dev/?diamond_auth_callback=1',verifier=randomBytes(32).toString('base64url');
 const authorizationPath='/api/auth/oauth2/authorize?'+new URLSearchParams({response_type:'code',client_id:clientId,redirect_uri:redirectUri,scope:'openid profile',state:'native-fixture-state',nonce:'native-fixture-nonce',code_challenge:b64(sha(verifier)),code_challenge_method:'S256'});
 async function authorization(cookie=''){
  const response=await worker.fetch(new Request(identity+authorizationPath,{headers:{cookie,accept:'application/json'}}),env);
  const body=await response.clone().json().catch(()=>null);
  return response.headers.get('location')||body?.url||body?.data?.url;
 }
 assert.equal((await call('/api/identity/native-first-capability')).data.nativeFirstEnabled,true);
 // Direct registration using internal namespace forbidden.
 await call('/api/auth/sign-up/email',{origin:identity,body:{name:'Bad',username:'baduser',email:'bad@identity.diamond.invalid',password},expected:400});
 const bootstrap=await call(route+'start',{body:{name:'Native fixture',username:'nativefixture',password}});
 assert.equal(bootstrap.data.signedIn,true);assert.equal(bootstrap.data.provisional,true);assert.equal(bootstrap.data.securityNoticeReady,true);assert.equal(bootstrap.data.activationMethod,'device');assert.equal(bootstrap.data.username,'nativefixture');assert.equal(bootstrap.data.name,'Native fixture');
 assert.equal(bootstrap.cookies.length,1);assert.match(bootstrap.cookies[0],/^__Host-diamond-native-bootstrap=[a-f0-9]{64}; Max-Age=900; Path=\/; Secure; HttpOnly; SameSite=Strict$/);
 let cookie=bootstrap.cookie;const row=sqlite.prepare("SELECT id,email,emailVerified FROM user WHERE username='nativefixture'").get();
 assert.equal(row.emailVerified,0);assert.match(row.email,/@identity\.diamond\.invalid$/);
 const session=sqlite.prepare('SELECT id,token FROM session WHERE userId=?').get(row.id);
 assert.ok(session.token);assert.ok(!bootstrap.cookie.includes(session.token));
 const setupStatus=await call(route+'status',{cookie});
 assert.equal(setupStatus.data.authenticated,true);assert.equal(setupStatus.data.provisional,true);assert.equal(setupStatus.data.username,'nativefixture');assert.equal(setupStatus.data.activationMethod,'device');
 const welcome=(await call(route+'security-notice',{cookie})).data.message;
 assert.equal(welcome.subject,'Secure your DIAMOND account');assert.equal(welcome.isRead,false);assert.equal(welcome.completed,false);
 assert.ok(!('code' in welcome));assert.match(welcome.body,/No outside email/);
 await call(route+'security-notice',{expected:401});
 await call(route+'security-notice',{cookie,origin:'https://evil.invalid',expected:403});
 await call(route+'security-notice',{cookie,method:'PATCH',body:{isRead:true}});
 assert.equal((await call(route+'security-notice',{cookie})).data.message.isRead,true);
 await call(route+'activate',{cookie,body:{},expected:400});
 const rejectedBare=(await call('/api/identity/sign-in/start',{origin:identity,body:{identifier:'nativefixture',password},expected:400})).data;
 assert.equal(rejectedBare.code,'FULL_DIAMOND_ID_REQUIRED');
 const rejectedResume=(await call(route+'resume',{body:{identifier:'nativefixture',password},expected:400})).data;
 assert.equal(rejectedResume.code,'FULL_DIAMOND_ID_REQUIRED');
 for(const suffix of ["@diamond.com","@DIAMOND.COM","@Diamond.Com","@dIaMoNd.CoM"]){
  const wrong=await call(route+'resume',{body:{identifier:'nativefixture'+suffix,password},expected:400});assert.equal(wrong.data.code,'FULL_DIAMOND_ID_REQUIRED');assert.equal(wrong.cookie,'');
 }
 const pendingSignin=await call('/api/identity/sign-in/start',{origin:identity,body:{identifier:'nativefixture@Diamond.com',password},expected:403});
 assert.equal(pendingSignin.data.code,'NATIVE_SETUP_REQUIRED');
 // Cancel and resume same immutable account with the original password.
 const cancelled=await call(route+'cancel',{cookie,body:{}});
 assert.equal(cancelled.data.cancelled,true);assert.match(cancelled.cookies[0],/Max-Age=0/);
 await call(route+'registration-options',{cookie,body:{},expected:401});
 await call(route+'start',{body:{name:'Attacker',username:'nativefixture',password:password+'wrong'},expected:400});
 const resumed=await call(route+'resume',{body:{identifier:'nativefixture@Diamond.com',password}});
 assert.equal(resumed.data.needsDeviceProof,true);assert.equal(sqlite.prepare("SELECT id FROM user WHERE username='nativefixture'").get().id,row.id);
 cookie=resumed.cookie;
 await call('/api/auth/sign-in/username',{origin:identity,body:{username:'nativefixture@Diamond.com',password},expected:403});
 assert.equal((await call('/api/auth/get-session',{cookie,origin:identity})).data,null);
 const unauthLocation=await authorization(cookie);
 assert.equal(new URL(unauthLocation,identity).pathname,'/sign-in');
 await call(route+'activation-code',{cookie,expected:409});
 await call(route+'activation-code',{expected:401});
 const registration=(await call(route+'registration-options',{cookie,body:{}})).data.options;
 assert.equal(registration.rp.id,'diamondcloud.pages.dev');assert.equal(registration.authenticatorSelection.userVerification,'required');
 await call(route+'register-passkey',{cookie,body:makeRegistration(registration,{uv:false}),expected:400});
 await call(route+'register-passkey',{cookie,body:makeRegistration(registration,{origin:'https://evil.invalid'}),expected:400});
 await call(route+'register-passkey',{cookie,body:makeRegistration(registration,{rp:'evil.invalid'}),expected:400});
 await call(route+'register-passkey',{cookie,body:makeRegistration(registration,{crossOrigin:true}),expected:400});
 await call(route+'register-passkey',{cookie,body:makeRegistration(registration)});
 await call(route+'register-passkey',{cookie,body:makeRegistration(registration),expected:400});
 // An expired bootstrap is resumable, preserving registered credential and
 // requiring a fresh assertion rather than password-only replacement.
 // Simulate real bootstrap session expiration/cascade, not a fabricated credential.
 sqlite.prepare('DELETE FROM session WHERE userId=?').run(row.id);
 assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM identity_native_first WHERE user_id=?').get(row.id).n,0);
 assert.equal(sqlite.prepare('SELECT credential_id FROM identity_native_onboarding_notice WHERE user_id=?').get(row.id).credential_id,credentialB64);
 await call(route+'assertion-options',{cookie,body:{},expected:401});
 env.DIAMOND_NATIVE_ONBOARDING_ENABLED='0';
 const resumedProof=await call(route+'resume',{body:{identifier:'nativefixture@Diamond.com',password}});
 assert.equal(resumedProof.data.requiresAssertion,true);assert.equal(resumedProof.data.activationMethod,'device');env.DIAMOND_NATIVE_ONBOARDING_ENABLED='1';assert.equal(sqlite.prepare('SELECT credential_id FROM identity_native_first WHERE user_id=?').get(row.id).credential_id,credentialB64);
 cookie=resumedProof.cookie;
 await call(route+'registration-options',{cookie,body:{},expected:409});
 await call(route+'activation-code',{cookie,expected:409});
 const assertion=(await call(route+'assertion-options',{cookie,body:{}})).data.options;
 assert.equal(assertion.userVerification,'required');
 await call(route+'verify-passkey',{cookie,body:makeAssertion(assertion,{uv:false}),expected:400});
 await call(route+'verify-passkey',{cookie,body:makeAssertion(assertion,{key:generateKeyPairSync('ec',{namedCurve:'prime256v1'}).privateKey}),expected:400});
 await call(route+'verify-passkey',{cookie,body:makeAssertion(assertion,{origin:'https://evil.invalid'}),expected:400});
 await call(route+'verify-passkey',{cookie,body:makeAssertion(assertion,{rp:'evil.invalid'}),expected:400});
 const proved=await call(route+'verify-passkey',{cookie,body:makeAssertion(assertion)});
 assert.equal(proved.data.activationAvailable,true);assert.ok(!Object.hasOwn(proved.data,'code'));
 await call(route+'verify-passkey',{cookie,body:makeAssertion(assertion),expected:400});
 await call(route+'activation-code',{expected:401});
 await call(route+'activation-code',{cookie,origin:'https://evil.invalid',expected:403});
 await call(route+'activation-code',{cookie,expected:409});
 await call(route+'activate',{cookie,body:{code:'123456'},expected:400});
 await call(route+'activate',{body:{},expected:401});
 const activated=await call(route+'activate',{cookie,body:{}});
 assert.equal(activated.data.ok,true);assert.equal(activated.data.deviceVerified,true);assert.equal(activated.data.backupEmailVerified,false);assert.equal(activated.data.signInAvailable,true);
 assert.equal(activated.data.recoveryCodes.length,8);assert.ok(activated.data.recoveryCodes.every(c=>/^[a-f0-9]{6}(?:-[a-f0-9]{6}){3}$/.test(c)));
 assert.equal(activated.cookies.length,2);assert.ok(activated.cookie.includes('better-auth.session_token='));
 const nativeSession=activated.cookie;
 const completeNotice=(await call(route+'security-notice',{cookie:nativeSession})).data.message;
 assert.equal(completeNotice.id,welcome.id);assert.equal(completeNotice.completed,true);assert.equal(completeNotice.isRead,true);
 assert.equal((await call(route+'status',{cookie:nativeSession})).data.provisional,false);
 assert.equal((await call('/api/auth/get-session',{cookie:nativeSession,origin:identity})).data.user.id,row.id);
 const trusted=await call('/api/identity/trusted-device',{cookie:nativeSession,origin:identity});
 assert.equal(trusted.data.enrolled,true);assert.equal(trusted.data.eligible,true);assert.equal(trusted.data.enrollmentMethod,'passkey');assert.equal(trusted.data.push.enabled,true);
 await call('/api/identity/device-subscribe',{cookie:nativeSession,origin:identity,body:subscription});
 assert.equal((await call('/api/identity/trusted-device',{cookie:nativeSession,origin:identity})).data.push.enrolled,true);
 const consentLocation=await authorization(nativeSession),consentUrl=new URL(consentLocation,identity);
 assert.equal(consentUrl.pathname,'/consent');
 const signedKeys=new Set(['sig','ba_param',...consentUrl.searchParams.getAll('ba_param')]);
 const signedQuery=new URLSearchParams([...consentUrl.searchParams].filter(([key])=>signedKeys.has(key))).toString();
 const consent=await call('/api/auth/oauth2/consent',{cookie:nativeSession,origin:identity,body:{accept:true,oauth_query:signedQuery}});
 const callback=new URL(consent.data.url);assert.equal(callback.origin,'https://diamondsite.pages.dev');assert.equal(callback.searchParams.get('state'),'native-fixture-state');
 const tokenBody=new URLSearchParams({grant_type:'authorization_code',client_id:clientId,redirect_uri:redirectUri,code:callback.searchParams.get('code'),code_verifier:verifier});
 const tokenResponse=await worker.fetch(new Request(identity+'/api/auth/oauth2/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:tokenBody}),env);
 assert.equal(tokenResponse.status,200);const tokens=await tokenResponse.json();
 const [joseHeader,joseClaims,joseSignature]=tokens.id_token.split('.');
 const jwtHeader=JSON.parse(Buffer.from(joseHeader,'base64url')),claims=JSON.parse(Buffer.from(joseClaims,'base64url'));
 assert.equal(claims.sub,row.id);assert.equal(claims.aud,clientId);assert.equal(claims['https://diamondbot.pages.dev/claims/diamond_device_verified'],true);assert.equal(claims['https://diamondbot.pages.dev/claims/diamond_account_verified'],true);assert.ok(!('email' in claims));assert.ok(!('email_verified' in claims));
 const jwksResponse=await worker.fetch(new Request(identity+'/api/auth/jwks'),env),jwks=await jwksResponse.json();
 const jwk=jwks.keys.find(x=>x.kid===jwtHeader.kid);assert.ok(jwk);assert.ok(verify(null,Buffer.from(joseHeader+'.'+joseClaims),createPublicKey({key:jwk,format:'jwk'}),Buffer.from(joseSignature,'base64url')));
 const infoResponse=await worker.fetch(new Request(identity+'/api/auth/oauth2/userinfo',{headers:{authorization:'Bearer '+tokens.access_token}}),env);
 assert.equal(infoResponse.status,200);const info=await infoResponse.json();assert.equal(info['https://diamondbot.pages.dev/claims/diamond_device_verified'],true);assert.equal(info['https://diamondbot.pages.dev/claims/diamond_account_verified'],true);assert.ok(!('email' in info));

 assert.equal(sqlite.prepare('SELECT emailVerified FROM user WHERE id=?').get(row.id).emailVerified,0);
 assert.equal(sqlite.prepare('SELECT credential_id FROM identity_native_account WHERE user_id=?').get(row.id).credential_id,credentialB64);
 assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM session WHERE userId=?').get(row.id).n,1);
 await call(route+'activate',{cookie,body:{},expected:401});
 await call('/api/auth/sign-in/username',{origin:identity,body:{username:'nativefixture@Diamond.com',password},expected:403});
 const pending=await call('/api/identity/sign-in/start',{origin:identity,body:{identifier:'nativefixture@Diamond.com',password}});
 assert.equal(pending.data.challengeRequired,true);assert.equal(pending.data.nativePasskeyAvailable,true);assert.equal(deliveries,1);
 assert.equal((await call('/api/identity/trusted-device',{cookie:nativeSession,origin:identity})).data.signInPending,true);
 const request=(await call('/api/identity/sign-in-requests',{origin:identity,cookie:nativeSession})).data.requests[0];
 const returned=await call('/api/identity/sign-in/confirm',{origin:identity,cookie:pending.cookie,body:{code:(await call("/api/identity/sign-in-requests/decision",{origin:identity,cookie:nativeSession,body:{id:request.id,decision:"allow"}})).data.code}});
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:returned.cookie})).data.user.id,row.id);
 sqlite.prepare("UPDATE session SET expiresAt=? WHERE id IN (SELECT session_id FROM identity_trusted_session WHERE user_id=?)").run(new Date(Date.now()-1000).toISOString(),row.id);
 const noDevice=await call('/api/identity/sign-in/start',{origin:identity,body:{identifier:'nativefixture@Diamond.com',password},expected:403});assert.equal(noDevice.data.code,'NATIVE_PASSKEY_REQUIRED');
 assert.equal((await call(route+'return/start',{body:{identifier:'nativefixture',password},expected:400})).data.code,'FULL_DIAMOND_ID_REQUIRED');
 for(const suffix of ["@diamond.com","@DIAMOND.COM","@Diamond.Com","@dIaMoNd.CoM"]){
  const wrong=await call(route+'return/start',{body:{identifier:'nativefixture'+suffix,password},expected:400});assert.equal(wrong.data.code,'FULL_DIAMOND_ID_REQUIRED');assert.equal(wrong.cookie,'');
 }
 const passkeyStart=await call(route+'return/start',{body:{identifier:'NATIVEFIXTURE@Diamond.com',password}});
 const returnedByPasskey=await call(route+'return/verify',{cookie:passkeyStart.cookie,body:makeAssertion(passkeyStart.data.options,{counter:2})});
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:returnedByPasskey.cookie})).data.user.id,row.id);
 // Offline recovery is independently password + one-time code + new passkey
 // proof; no session until explicit complete, old sessions/credential revoked.
 const recoveryCode=activated.data.recoveryCodes[0];
 assert.ok(!JSON.stringify(sqlite.prepare('SELECT * FROM identity_native_recovery_code').all()).includes(recoveryCode));
 assert.equal((await call(route+'recovery/start',{body:{identifier:'nativefixture',password,recoveryCode},expected:400})).data.code,'FULL_DIAMOND_ID_REQUIRED');
 for(const suffix of ["@diamond.com","@DIAMOND.COM","@Diamond.Com","@dIaMoNd.CoM"]){
  const wrong=await call(route+'recovery/start',{body:{identifier:'nativefixture'+suffix,password,recoveryCode},expected:400});assert.equal(wrong.data.code,'FULL_DIAMOND_ID_REQUIRED');assert.equal(wrong.cookie,'');
 }
 const recovery=await call(route+'recovery/start',{body:{identifier:'nativefixture@Diamond.com',password,recoveryCode}});
 assert.ok(recovery.cookie.includes('__Host-diamond-native-recovery='));
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:recovery.cookie})).data,null);
 await call(route+'recovery/complete',{cookie:recovery.cookie,body:{},expected:400});
 await call(route+'recovery/start',{body:{identifier:'nativefixture@Diamond.com',password,recoveryCode},expected:400});
 const newPair=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),newJwk=newPair.publicKey.export({format:'jwk'}),newId=randomBytes(32);
 const newPub=encodeCBOR(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(newJwk.x,'base64url')],[-3,Buffer.from(newJwk.y,'base64url')]]));
 const recoverRegistration=(await call(route+'recovery/registration-options',{cookie:recovery.cookie,body:{}})).data.options;
 await call(route+'recovery/register-passkey',{cookie:recovery.cookie,body:makeRegistration(recoverRegistration),expected:400});
 await call(route+'recovery/register-passkey',{cookie:recovery.cookie,body:makeRegistration(recoverRegistration,{id:newId,pub:newPub})});
 const recoverAssertion=(await call(route+'recovery/assertion-options',{cookie:recovery.cookie,body:{}})).data.options;
 await call(route+'recovery/verify-passkey',{cookie:recovery.cookie,body:makeAssertion(recoverAssertion,{id:newId,key:newPair.privateKey,uv:false}),expected:400});
 const recoveryProof=await call(route+'recovery/verify-passkey',{cookie:recovery.cookie,body:makeAssertion(recoverAssertion,{id:newId,key:newPair.privateKey})});
 assert.equal(recoveryProof.data.recoveryApproved,true);assert.equal(recoveryProof.cookies.length,0);
 const replacement=await call(route+'recovery/complete',{cookie:recovery.cookie,body:{}});
 assert.equal(replacement.data.deviceVerified,true);assert.equal(replacement.data.recoveryCodes.length,8);
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:nativeSession})).data,null);
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:returned.cookie})).data,null);
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:returnedByPasskey.cookie})).data,null);
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:replacement.cookie})).data.user.id,row.id);
 assert.equal(sqlite.prepare('SELECT credential_id FROM identity_native_account WHERE user_id=?').get(row.id).credential_id,b64(newId));
 const revokedTokens=sqlite.prepare('SELECT COUNT(*) AS n FROM oauthAccessToken WHERE userId=? AND revoked IS NOT NULL').get(row.id).n;
 assert.ok(revokedTokens>0);assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM identity_trusted_push WHERE user_id=?').get(row.id).n,0);
 const revokedInfo=await worker.fetch(new Request(identity+'/api/auth/oauth2/userinfo',{headers:{authorization:'Bearer '+tokens.access_token}}),env);
 assert.notEqual(revokedInfo.status,200);
 await call(route+'recovery/complete',{cookie:recovery.cookie,body:{},expected:400});
 await call(route+'recovery/start',{body:{identifier:'nativefixture@Diamond.com',password,recoveryCode},expected:400});
 assert.throws(()=>sqlite.prepare('INSERT INTO session(id,userId,expiresAt,token,createdAt,updatedAt) VALUES(?,?,?,?,?,?)').run('forged',row.id,new Date(Date.now()+60000).toISOString(),'forged',new Date().toISOString(),new Date().toISOString()),/native device proof required/);
 // Cannot resume an activated account (existing correct password is not a signup bypass).
 await call(route+'start',{body:{name:'Native fixture',username:'nativefixture',password},expected:400});
 // Separate normal account cannot be claimed by native onboarding.
 assert.equal(mailDeliveries,0,'native never sends external email');
 const legacy=await call('/api/auth/sign-up/email',{origin:identity,body:{name:'Legacy Fixture',username:'legacyfixture',email:'legacyfixture@example.invalid',password}});
 await call(route+'start',{body:{name:'Unrelated',username:'legacyfixture',password},expected:400});
 assert.equal(sqlite.prepare("SELECT id FROM user WHERE username='legacyfixture'").get().id,legacy.data.user.id);
 async function legacyClaims(cookie,expected){
  let url=new URL(await authorization(cookie),identity);
  if(url.pathname==='/consent'){
   const keys=new Set(['sig','ba_param',...url.searchParams.getAll('ba_param')]);
   const query=new URLSearchParams([...url.searchParams].filter(([key])=>keys.has(key))).toString();
   url=new URL((await call('/api/auth/oauth2/consent',{origin:identity,cookie,body:{accept:true,oauth_query:query}})).data.url);
  }
  const tokenResult=await worker.fetch(new Request(identity+'/api/auth/oauth2/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',client_id:clientId,redirect_uri:redirectUri,code:url.searchParams.get('code'),code_verifier:verifier})}),env);
  assert.equal(tokenResult.status,200);const pair=await tokenResult.json();
  const [h,c,s]=pair.id_token.split('.'),header=JSON.parse(Buffer.from(h,'base64url')),claims=JSON.parse(Buffer.from(c,'base64url'));
  const key=jwks.keys.find(x=>x.kid===header.kid);assert.ok(key&&verify(null,Buffer.from(h+'.'+c),createPublicKey({key,format:'jwk'}),Buffer.from(s,'base64url')));
  assert.equal(claims['https://diamondbot.pages.dev/claims/diamond_account_verified'],expected);assert.equal(claims['https://diamondbot.pages.dev/claims/diamond_device_verified'],false);assert.ok(!('email' in claims)&&!('email_verified' in claims));
  const userInfo=await worker.fetch(new Request(identity+'/api/auth/oauth2/userinfo',{headers:{authorization:'Bearer '+pair.access_token}}),env);
  assert.equal(userInfo.status,200);const info=await userInfo.json();assert.equal(info['https://diamondbot.pages.dev/claims/diamond_account_verified'],expected);assert.equal(info['https://diamondbot.pages.dev/claims/diamond_device_verified'],false);
 }
 await legacyClaims(legacy.cookie,false);
 await call('/api/identity/email-verification/request',{cookie:legacy.cookie,origin:identity,body:{}});
 assert.equal(mailDeliveries,1);assert.match(legacyOTP,/^\d{6}$/);
 await call('/api/identity/email-verification/confirm',{cookie:legacy.cookie,origin:identity,body:{code:legacyOTP}});
 await legacyClaims(legacy.cookie,true);
 // Two v2 provisional accounts each see only their own real persisted notice.
 const secondProvisional=await call(route+'start',{body:{name:'Second provisional',username:'secondprovisional',password},extra:{'cf-connecting-ip':'192.0.2.99'}});
 const secondNotice=(await call(route+'security-notice',{cookie:secondProvisional.cookie})).data.message;
 assert.notEqual(secondNotice.id,welcome.id);assert.equal(secondNotice.isRead,false);
 await call(route+'security-notice?owner='+row.id,{cookie:secondProvisional.cookie,expected:400});
 await call(route+'security-notice',{cookie:secondProvisional.cookie,method:'PATCH',body:{isRead:true}});
 assert.equal((await call(route+'security-notice',{cookie:secondProvisional.cookie})).data.message.isRead,true);
 assert.equal((await call(route+'security-notice',{cookie:replacement.cookie})).data.message.id,welcome.id);
 await call('/api/auth/get-session',{cookie:secondProvisional.cookie,origin:identity});
 // An existing v1 in-flight row (actual password account and bootstrap,
 // no additive notice marker) still uses the old code after actual proof.
 env.DIAMOND_NATIVE_ONBOARDING_ENABLED='0';
 const oldFlow=await call(route+'start',{body:{name:'Old flow fixture',username:'oldfixture',password},extra:{'cf-connecting-ip':'192.0.2.88'}});
 const oldId=sqlite.prepare("SELECT id FROM user WHERE username='oldfixture'").get().id;
 assert.equal(oldFlow.data.activationMethod,'mail-code');assert.equal(oldFlow.data.securityNoticeReady,false);
 // Old rollout mode remains a real existing code flow even after v2 starts.
 await call(route+'security-notice',{cookie:oldFlow.cookie,expected:404});
 assert.equal((await call(route+'security-notice',{cookie:replacement.cookie})).data.message.id,welcome.id);
 env.DIAMOND_NATIVE_ONBOARDING_ENABLED='1';
 assert.equal((await call(route+'status',{cookie:oldFlow.cookie})).data.activationMethod,'mail-code');
 const oldReg=(await call(route+'registration-options',{cookie:oldFlow.cookie,body:{}})).data.options;
 const oldPair=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),oldJwk=oldPair.publicKey.export({format:'jwk'}),oldCred=randomBytes(32);
 const oldPub=encodeCBOR(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(oldJwk.x,'base64url')],[-3,Buffer.from(oldJwk.y,'base64url')]]));
 await call(route+'register-passkey',{cookie:oldFlow.cookie,body:makeRegistration(oldReg,{id:oldCred,pub:oldPub})});
 const oldAssert=(await call(route+'assertion-options',{cookie:oldFlow.cookie,body:{}})).data.options;
 assert.equal((await call(route+'verify-passkey',{cookie:oldFlow.cookie,body:makeAssertion(oldAssert,{id:oldCred,key:oldPair.privateKey})})).data.activationMethod,'mail-code');
 const oldCode=(await call(route+'activation-code',{cookie:oldFlow.cookie})).data.code;
 assert.match(oldCode,/^\d{6}$/);await call(route+'activate',{cookie:oldFlow.cookie,body:{},expected:400});
 assert.equal((await call(route+'activate',{cookie:oldFlow.cookie,body:{code:oldCode}})).data.deviceVerified,true);
 // The identifier and network budgets reject before creating another account.
 const capDay=new Date().toISOString().slice(0,10);
 sqlite.prepare("UPDATE identity_native_start_budget SET count=5 WHERE day=? AND bucket NOT IN ('global','resume-global') AND count>=2").run(capDay);
 const capped=await call(route+'start',{body:{name:'Native fixture',username:'nativefixture',password},expected:429,extra:{'cf-connecting-ip':'192.0.2.88'}});
 assert.equal(capped.data.error,'TRY_LATER');
 const dayNow=new Date().toISOString().slice(0,10);
 sqlite.prepare("UPDATE identity_native_start_budget SET count=10 WHERE day=? AND bucket<>'global' AND count>=5").run(dayNow);
 await call(route+'start',{body:{name:'Network Blocked',username:'networkblocked',password},expected:429});
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM user WHERE username='networkblocked'").get().n,0);
 // Global durable daily cap applies before new account creation.
 const day=new Date().toISOString().slice(0,10);
 sqlite.prepare("UPDATE identity_native_start_budget SET count=100 WHERE bucket='global' AND day=?").run(day);
 await call(route+'start',{body:{name:'Blocked',username:'blockedfixture',password},expected:429,extra:{'cf-connecting-ip':'192.0.2.88'}});
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM user WHERE username='blockedfixture'").get().n,0);
 env.DIAMOND_NATIVE_FIRST_ENABLED='0';
 assert.equal((await call('/api/identity/native-first-capability')).data.nativeFirstEnabled,false);
 await call('/api/auth/get-session',{origin:identity,cookie:replacement.cookie,expected:403});
 env.DIAMOND_NATIVE_FIRST_ENABLED='1';
 console.log('PASS: actual Better Auth new account and scoped bootstrap cookie; real P-256 WebAuthn registration and signed assertion enforced Cloud RP/origin/UV/signature; new provisional signed-in owner notice, no initial code, actual proof activates; old in-flight code compatible; replay denied; durable native proof not email verification, real native member session, signed OAuth native-device claim, returning MFA/passkey, offline recovery replacement, generic encrypted native push, no real provider.');
}finally{globalThis.fetch=oldFetch;sqlite?.close();await rm(dir,{recursive:true,force:true});}
