import assert from 'node:assert/strict';
import {randomBytes,createHash,createECDH,hkdfSync,createDecipheriv} from 'node:crypto';
import {mkdtemp,readFile,writeFile,readdir,rm,symlink,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
const root=resolve(new URL('..',import.meta.url).pathname),dir=await mkdtemp(join(tmpdir(),'diamond-trusted-signin-'));
const origin='https://diamondcloud.fixture.invalid',password=randomBytes(24).toString('hex'),codes=new Map(),nativeFetch=globalThis.fetch;
let sqlite;
function wrap(native){
 const brand=new WeakSet();
 const stmt=(sql,values=[])=>{const s=native.prepare(sql),w={bind(...a){return stmt(sql,a)},first(){return s.get(...values)??null},all(){return {results:s.all(...values)}},run(){return {meta:{changes:Number(s.run(...values).changes)}}}};brand.add(w);return w};
 return {native,prepare:stmt,batch(stmts){assert.ok(stmts.every(s=>brand.has(s)));native.exec('BEGIN IMMEDIATE');try{const r=stmts.map(s=>s.run());native.exec('COMMIT');return r}catch(e){native.exec('ROLLBACK');throw e}}};
}
try{
 await symlink(join(root,'node_modules'),join(dir,'node_modules'),'dir');await mkdir(join(dir,'src'));
 for(const file of await readdir(join(root,'worker/src')))await writeFile(join(dir,'src',file),await readFile(join(root,'worker/src',file)));
 const entry=join(dir,'src/index.ts'),source=await readFile(entry,'utf8');
 await writeFile(entry,source.replace('database: env.DB,','database: env.DB.native,'));
 const bundle=join(dir,'worker.mjs');execFileSync(join(root,'node_modules/.bin/esbuild'),[entry,'--bundle','--platform=node','--format=esm','--packages=external','--outfile='+bundle],{stdio:'ignore'});
 const {default:worker}=await import(bundle);
 sqlite=new DatabaseSync(join(dir,'identity.sqlite'));sqlite.exec('PRAGMA foreign_keys=ON');
 for(const file of (await readdir(join(root,'worker/migrations'))).filter(x=>x.endsWith('.sql')).sort())sqlite.exec(await readFile(join(root,'worker/migrations',file),'utf8'));
 const vapid=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const privateJwk=await crypto.subtle.exportKey('jwk',vapid.privateKey);
 const ecdh=createECDH('prime256v1'),browserPublic=ecdh.generateKeys(),browserAuth=randomBytes(16);
 const endpoint='https://web.push.apple.com/SYNTHETIC-ONLY-TRUSTED';
 const subscription={endpoint,expirationTime:null,keys:{p256dh:browserPublic.toString('base64url'),auth:browserAuth.toString('base64url')}};
 let pushCalls=0;const queued=[];
 const env={DB:wrap(sqlite),APP_ORIGIN:origin,BETTER_AUTH_SECRET:randomBytes(48).toString('hex'),DIAMOND_OTP_SECRET:randomBytes(32).toString('hex'),DIAMOND_TRUSTED_SIGNIN_SECRET:randomBytes(32).toString('hex'),DIAMOND_TRUSTED_SIGNIN_ENABLED:'1',DIAMOND_FULL_ID_REQUIRED:'1',DIAMOND_BACKUP_SIGNIN_ENABLED:'1',DIAMOND_OAUTH_REQUIRE_VERIFIED:'1',DIAMOND_TRUSTED_PUSH_ENABLED:'1',DIAMOND_TRUSTED_PUSH_VAPID_PRIVATE_JWK:JSON.stringify(privateJwk),DIAMOND_TRUSTED_PUSH_VAPID_SUBJECT:origin,DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER:{limit:async()=>({success:true})},DIAMOND_EMAIL_VERIFICATION_ENABLED:'1',BREVO_API_KEY:randomBytes(32).toString('hex'),BREVO_VERIFICATION_FROM:'verify@fixture.invalid'};
 globalThis.fetch=async(input,init)=>{
  if(String(input)===endpoint){
   pushCalls++;assert.equal(init.method,'POST');assert.equal(init.redirect,'manual');assert.equal(init.credentials,'omit');
   const payload=Buffer.from(init.body),salt=payload.subarray(0,16),server=payload.subarray(21,86),cipher=payload.subarray(86);
   const ikm=hkdfSync('sha256',ecdh.computeSecret(server),browserAuth,Buffer.concat([Buffer.from('WebPush: info\0'),browserPublic,server]),32);
   const key=hkdfSync('sha256',ikm,salt,Buffer.from('Content-Encoding: aes128gcm\0'),16);
   const nonce=hkdfSync('sha256',ikm,salt,Buffer.from('Content-Encoding: nonce\0'),12);
   const d=createDecipheriv('aes-128-gcm',key,nonce);d.setAuthTag(cipher.subarray(-16));
   const plain=Buffer.concat([d.update(cipher.subarray(0,-16)),d.final()]);
   assert.equal(plain.at(-1),2);assert.equal(plain.subarray(0,-1).toString(),'DIAMOND sign-in request. Open Cloud to review');
   return new Response(null,{status:201});
  }
  assert.equal(String(input),'https://api.brevo.com/v3/smtp/email');
  assert.equal(init.redirect,'manual');const data=JSON.parse(init.body),email=data.to[0].email;assert.match(email,/@example.invalid$/);codes.set(email,/(?:verification|backup sign-in) code is (\d{6})\./.exec(data.textContent)[1]);return Response.json({messageId:'synthetic-only'},{status:201});
 };
 const call=async(path,{cookie='',body,expected=200,headers={},cf}={})=>{
  const request=new Request(origin+path,{method:body===undefined?'GET':'POST',headers:{origin,cookie,'cf-connecting-ip':'192.0.2.20',...(body===undefined?{}:{'content-type':'application/json'}),...headers},...(body===undefined?{}:{body:JSON.stringify(body)})});
  if(cf)Object.defineProperty(request,"cf",{value:cf});
  const r=await worker.fetch(request,env,{waitUntil(task){queued.push(task);}});
  await Promise.all(queued.splice(0));
  const text=await r.text();assert.equal(r.status,expected,path+': '+text.slice(0,300));let data;try{data=JSON.parse(text)}catch{data=text}
  return {data,cookies:r.headers.getSetCookie(),cookie:r.headers.getSetCookie().map(c=>c.split(';')[0]).join('; ')};
 };
 async function signup(name){
  const email=name+'@example.invalid';
  const signed=await call('/api/auth/sign-up/email',{body:{name,username:name,email,password}});
  const cookie=signed.cookie,userId=signed.data.user.id;
  await call('/api/identity/sign-in-requests',{cookie,expected:401});
  await call('/api/identity/email-verification/request',{cookie,body:{}});
  const otp=codes.get(email);await call('/api/identity/email-verification/confirm',{cookie,body:{code:otp}});
  assert.equal(sqlite.prepare('SELECT emailVerified FROM user WHERE id=?').get(userId).emailVerified,1);
  return {email,name,cookie,userId};
 }
 // A real provider authorization request must not issue an OAuth code
 // from an unverified bootstrap signup, even when signed oauth_query is supplied.
 const clientId='xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc',redirectUri='https://diamondsite.pages.dev/?diamond_auth_callback=1';
 const challenge=createHash('sha256').update(randomBytes(32)).digest('base64url');
 const oauthPath='/api/auth/oauth2/authorize?'+new URLSearchParams({response_type:'code',client_id:clientId,redirect_uri:redirectUri,scope:'openid profile',state:'fixture-state',code_challenge:challenge,code_challenge_method:'S256'});
 async function authorization(cookie=''){
  const r=await worker.fetch(new Request(origin+oauthPath,{headers:{cookie,accept:'application/json'}}),env);
  const response=await r.clone().json().catch(()=>null);
  const location=r.headers.get('location')||response?.url||response?.data?.url;
  return {r,response,location};
 }
 const authStart=await authorization();
 assert.ok(authStart.location,'OAuth asks for sign-in');
 const signupQuery=new URL(authStart.location,origin).search;
 assert.ok(signupQuery.includes('sig='));
 const bootstrap=await call('/api/auth/sign-up/email',{body:{name:'oauth-fixture',username:'oauth-fixture',email:'oauth-fixture@example.invalid',password,oauth_query:signupQuery.slice(1)}});
 assert.ok(bootstrap.cookie);
 assert.ok(!JSON.stringify(bootstrap.data).includes('diamond_auth_callback=1&code='));
 const bootstrapResult=await authorization(bootstrap.cookie);
 assert.equal(bootstrapResult.r.status,403);
 await call('/api/auth/oauth2/continue',{cookie:bootstrap.cookie,body:{created:true,oauth_query:signupQuery.slice(1)},expected:403});
 const alice=await signup('fixture-alice'),bob=await signup('fixture-bob');
 env.DIAMOND_FULL_ID_REQUIRED='0';
 assert.equal((await call('/api/auth/sign-in/username',{body:{username:alice.name,password}})).data.user.id,alice.userId);
 env.DIAMOND_FULL_ID_REQUIRED='1';
 const rejected=(await call('/api/auth/sign-in/username',{body:{username:alice.name,password},expected:400})).data;
 assert.equal(rejected.code,'FULL_DIAMOND_ID_REQUIRED');
 assert.equal((await call('/api/auth/sign-in/email',{body:{email:alice.name,password},expected:400})).data.code,'FULL_DIAMOND_ID_REQUIRED');
 for(const suffix of ["@diamond.com","@DIAMOND.COM","@Diamond.Com","@dIaMoNd.CoM"]){
  for(const [path,field] of [['/api/auth/sign-in/username','username'],['/api/auth/sign-in/email','email']]){
   const wrong=await call(path,{body:{[field]:alice.name+suffix,password},expected:400});assert.equal(wrong.data.code,'FULL_DIAMOND_ID_REQUIRED');assert.equal(wrong.cookie,'');
  }
 }
 const directEmail=(await call('/api/auth/sign-in/email',{body:{email:alice.email,password}})).data;
 assert.equal(directEmail.user.id,alice.userId);
 const directFull=(await call('/api/auth/sign-in/email',{body:{email:alice.name.toUpperCase()+'@Diamond.com',password}})).data;
 assert.equal(directFull.user.id,alice.userId);
 const old=(await call('/api/auth/sign-in/username',{body:{username:alice.name.toUpperCase()+"@Diamond.com",password}})).cookie;
 await call('/api/identity/trusted-device',{cookie:alice.cookie});
 await call('/api/identity/sign-in-requests',{cookie:alice.cookie,expected:403});
 await call('/api/identity/trusted-device/enroll/request',{cookie:alice.cookie,body:{}});
 const enroll=codes.get(alice.email);
 await call('/api/identity/trusted-device/enroll/confirm',{cookie:old,body:{code:enroll},expected:400});
 await call('/api/identity/trusted-device/enroll/confirm',{cookie:alice.cookie,body:{code:enroll}});
 assert.equal((await call('/api/identity/trusted-device',{cookie:alice.cookie})).data.enrolled,true);
 const pushStatus=(await call('/api/identity/trusted-device',{cookie:alice.cookie})).data.push;
 assert.equal(pushStatus.enabled,true);assert.equal(pushStatus.enrolled,false);assert.ok(pushStatus.vapidPublicKey);assert.ok(!JSON.stringify(pushStatus).includes(privateJwk.d));
 await call('/api/identity/device-subscribe',{cookie:bob.cookie,body:subscription,expected:403});
 await call('/api/identity/device-subscribe',{cookie:alice.cookie,body:{...subscription,userId:bob.userId},expected:400});
 await call('/api/identity/device-subscribe',{cookie:alice.cookie,body:{...subscription,endpoint:'https://127.0.0.1/steal'},expected:400});
 await call('/api/identity/device-subscribe',{cookie:alice.cookie,body:subscription,headers:{origin:'https://evil.invalid'},expected:403});
 assert.equal((await call('/api/identity/device-subscribe',{cookie:alice.cookie,body:subscription})).data.enrolled,true);
 assert.equal((await call('/api/identity/trusted-device',{cookie:alice.cookie})).data.push.enrolled,true);
 assert.equal(pushCalls,0);
 const oldSession=await call('/api/auth/get-session?disableCookieCache=true',{cookie:old});
 assert.equal(oldSession.data,null);
 await call('/api/auth/sign-in/username',{body:{username:alice.name+"@Diamond.com",password},expected:403});
 await call('/api/auth/sign-in/email',{body:{email:alice.email,password},expected:403});
 assert.equal((await call('/api/identity/sign-in/start',{body:{identifier:alice.name,password},expected:400})).data.code,'FULL_DIAMOND_ID_REQUIRED');
 for(const suffix of ["@diamond.com","@DIAMOND.COM","@Diamond.Com","@dIaMoNd.CoM"]){
  for(const path of ['/api/identity/sign-in/start','/api/identity/sign-in/backup/start','/api/identity/trusted-device/recovery/start']){
   const wrong=await call(path,{body:{identifier:alice.name+suffix,password},expected:400});assert.equal(wrong.data.code,'FULL_DIAMOND_ID_REQUIRED');assert.equal(wrong.cookie,'');
  }
 }
 await call('/api/identity/sign-in/start',{body:{identifier:alice.name+"@Diamond.com",password:'wrong password'},expected:401});
 const pending=await call('/api/identity/sign-in/start',{cf:{country:'US',region:'Texas',city:'Private city',latitude:'29.00',longitude:'-95.00'},headers:{'x-diamond-location':'Forged'},body:{identifier:alice.name+'@Diamond.com',password}});
 assert.equal(pushCalls,1);
 assert.equal(pending.data.challengeRequired,true);assert.ok(!pending.data.token);
 assert.match(pending.cookies.join('; '),/__Host-diamond-pending-signin=[a-f0-9]+.*HttpOnly/i);
 assert.match(pending.cookies.join('; '),/Secure/i);
 assert.equal((await call('/api/auth/get-session?disableCookieCache=true',{cookie:pending.cookie})).data,null);
 await call('/api/identity/sign-in-requests',{cookie:pending.cookie,expected:401});
 await call('/api/identity/sign-in-requests',{cookie:bob.cookie,expected:403});
 assert.equal((await call('/api/identity/trusted-device',{cookie:alice.cookie})).data.signInPending,true);
 await call('/api/identity/sign-in-requests',{cookie:alice.cookie,headers:{origin:'https://evil.invalid'},expected:403});
 await call('/api/identity/sign-in-requests',{cookie:alice.cookie,headers:{'sec-fetch-site':'same-site'},expected:403});
 await call('/api/identity/sign-in/confirm',{cookie:pending.cookie,body:{code:'000000'},headers:{origin:'https://evil.invalid'},expected:403});
 const requests=(await call('/api/identity/sign-in-requests',{cookie:alice.cookie})).data.requests;
 assert.equal(requests.length,1);assert.equal(requests[0].state,'pending');assert.equal('code' in requests[0],false);
 assert.deepEqual(requests[0].location,{country:'US',region:'Texas'});
 assert.doesNotMatch(JSON.stringify(requests),/Private city|29\.00|Forged/);
 const requestId=requests[0].id,decisionPath='/api/identity/sign-in-requests/decision';
 await call(decisionPath,{cookie:pending.cookie,body:{id:requestId,decision:'allow'},expected:401});
 await call(decisionPath,{cookie:bob.cookie,body:{id:requestId,decision:'deny'},expected:403});
 await call(decisionPath,{cookie:alice.cookie,headers:{origin:'https://evil.invalid'},body:{id:requestId,decision:'allow'},expected:403});
 await call(decisionPath,{cookie:alice.cookie,body:{id:requestId,decision:'allow',code:'000000'},expected:400});
 const allow=await call(decisionPath,{cookie:alice.cookie,body:{id:requestId,decision:'allow'}});
 const code=allow.data.code;assert.match(code,/^\d{6}$/);assert.equal(allow.data.id,requestId);assert.equal(allow.cookie,'');
 const approvedRequests=(await call('/api/identity/sign-in-requests',{cookie:alice.cookie})).data.requests;
 assert.equal(approvedRequests[0].state,'approved');assert.equal('code' in approvedRequests[0],false);
 assert.equal((await call(decisionPath,{cookie:alice.cookie,body:{id:requestId,decision:'allow'}})).data.code,code);
 await call('/api/identity/sign-in/confirm',{body:{code},expected:400});
 await call('/api/identity/sign-in/confirm',{cookie:pending.cookie,body:{code:code==='000000'?'000001':'000000'},expected:400});
 const done=await call('/api/identity/sign-in/confirm',{cookie:pending.cookie,body:{code}});
 assert.deepEqual(done.data,{ok:true});assert.ok(!done.data.token);
 const pendingOAuth=await authorization(pending.cookie);
 assert.ok(pendingOAuth.location&&new URL(pendingOAuth.location,origin).pathname==='/sign-in');
 const active=await call('/api/auth/get-session?disableCookieCache=true',{cookie:done.cookie});
 assert.equal(active.data.user.id,alice.userId);
 // External verified email stays case-insensitive and authenticates the same
 // existing account via the genuine, non-destructive backup challenge.
 const backup=await call('/api/identity/sign-in/backup/start',{body:{identifier:alice.email.toUpperCase(),password}});
 assert.equal(backup.data.accepted,true);assert.match(backup.cookie,/__Host-diamond-pending-backup-signin=/);
 const backupDone=await call('/api/identity/sign-in/backup/confirm',{cookie:backup.cookie,body:{code:codes.get(alice.email)}});
 assert.equal((await call('/api/auth/get-session?disableCookieCache=true',{cookie:backupDone.cookie})).data.user.id,alice.userId);
 assert.equal((await call('/api/identity/trusted-device',{cookie:backupDone.cookie})).data.enrolled,false);
 assert.equal((await call('/api/identity/trusted-device',{cookie:alice.cookie})).data.enrolled,true);

 const finishedOAuth=await authorization(done.cookie);
 assert.ok(finishedOAuth.location&&new URL(finishedOAuth.location,origin).pathname==='/consent');
 const consentQuery=new URL(finishedOAuth.location,origin).searchParams;
 const signedKeys=new Set(['sig','ba_param',...consentQuery.getAll('ba_param')]);
 const signedQuery=new URLSearchParams([...consentQuery].filter(([key])=>signedKeys.has(key))).toString();
 const consent=await call('/api/auth/oauth2/consent',{cookie:done.cookie,body:{accept:true,oauth_query:signedQuery}});
 const callback=new URL(consent.data.url);
 assert.equal(callback.origin,'https://diamondsite.pages.dev');assert.equal(callback.searchParams.get('state'),'fixture-state');assert.ok(callback.searchParams.get('code'));


 await call('/api/identity/sign-in-requests',{cookie:done.cookie,expected:403});
 await call('/api/identity/sign-in/confirm',{cookie:pending.cookie,body:{code},expected:400});
 assert.equal((await call('/api/identity/sign-in-requests',{cookie:alice.cookie})).data.requests.length,0);
 const pendingD=await call('/api/identity/sign-in/start',{body:{identifier:alice.name+'@Diamond.com',password}});
 const pendingE=await call('/api/identity/sign-in/start',{body:{identifier:alice.name+'@Diamond.com',password}});
 const queue=(await call('/api/identity/sign-in-requests',{cookie:alice.cookie})).data.requests;
 assert.equal(queue.length,2);assert.ok(queue.every(r=>r.state==='pending'&&(!('code' in r))));
 // Associate precisely by pending cookie: the pair cannot share a challenge or code.
 const rows=sqlite.prepare("SELECT id,token_hash FROM identity_pending_signin WHERE user_id=? AND state='pending'").all(alice.userId);
 const hmacKey=await crypto.subtle.importKey('raw',new TextEncoder().encode(env.DIAMOND_TRUSTED_SIGNIN_SECRET),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const hash=async cookie=>Buffer.from(await crypto.subtle.sign('HMAC',hmacKey,new TextEncoder().encode(JSON.stringify(['pending-token',cookie.split('=')[1]])))).toString('hex');
 const dHash=await hash(pendingD.cookie),eHash=await hash(pendingE.cookie);
 const dId=rows.find(r=>r.token_hash===dHash)?.id,eId=rows.find(r=>r.token_hash===eHash)?.id;
 assert.ok(dId&&eId&&dId!==eId);
 const dCode=(await call(decisionPath,{cookie:alice.cookie,body:{id:dId,decision:'allow'}})).data.code;
 assert.deepEqual((await call(decisionPath,{cookie:alice.cookie,body:{id:dId,decision:'deny'}})).data,{ok:true,decision:'deny'});
 await call(decisionPath,{cookie:alice.cookie,body:{id:dId,decision:'allow'},expected:400});
 await call('/api/identity/sign-in/confirm',{cookie:pendingD.cookie,body:{code:dCode},expected:400});
 const remain=(await call('/api/identity/sign-in-requests',{cookie:alice.cookie})).data.requests;
 assert.deepEqual(remain.map(r=>r.id),[eId]);
 await call(decisionPath,{cookie:alice.cookie,body:{id:eId,decision:'deny'}});
 sqlite.exec('DELETE FROM identity_signin_budget');
 
 assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM identity_session_grant').get().n,0);
 // Direct DB-level insert cannot race the auth hook after opt-in.
 assert.throws(()=>sqlite.prepare('INSERT INTO session(id,userId,expiresAt,token,createdAt,updatedAt) VALUES(?,?,?,?,?,?)').run('forged',alice.userId,new Date(Date.now()+60000).toISOString(),'forged',new Date().toISOString(),new Date().toISOString()),/trusted device proof required/);
 // Missing/untrusted device cannot read even with successful password.
 const deadSession=sqlite.prepare('SELECT session_id AS id FROM identity_trusted_session WHERE user_id=?').get(alice.userId).id;
 sqlite.prepare('UPDATE session SET expiresAt=? WHERE id=?').run(new Date(Date.now()-1000).toISOString(),deadSession);
 await call('/api/identity/sign-in/start',{body:{identifier:alice.name+"@Diamond.com",password},expected:403});
 // Loss recovery requires password, independently delivered existing verified
 // backup code, and explicit completion; confirm does not authenticate.
 const recovery=await call('/api/identity/trusted-device/recovery/start',{body:{identifier:alice.name+"@Diamond.com",password}});
 assert.equal(recovery.data.accepted,true);assert.match(recovery.cookie,/__Host-diamond-pending-recovery=/);
 const recoveryCode=codes.get(alice.email);
 await call('/api/identity/trusted-device/recovery/complete',{cookie:recovery.cookie,body:{},expected:400});
 await call('/api/identity/trusted-device/recovery/confirm',{body:{code:recoveryCode},expected:400});
 await call('/api/identity/trusted-device/recovery/confirm',{cookie:recovery.cookie,body:{code:recoveryCode==='000000'?'000001':'000000'},expected:400});
 const approved=await call('/api/identity/trusted-device/recovery/confirm',{cookie:recovery.cookie,body:{code:recoveryCode}});
 assert.equal(approved.data.recoveryApproved,true);assert.equal(approved.cookies.length,0);
 assert.equal((await call('/api/auth/get-session?disableCookieCache=true',{cookie:recovery.cookie})).data,null);
 const replacement=await call('/api/identity/trusted-device/recovery/complete',{cookie:recovery.cookie,body:{}});
 assert.deepEqual(replacement.data,{ok:true,enrolled:true});
 const restored=await call('/api/auth/get-session?disableCookieCache=true',{cookie:replacement.cookie});
 assert.equal(restored.data.user.id,alice.userId);assert.equal((await call('/api/identity/trusted-device',{cookie:replacement.cookie})).data.enrolled,true);
 assert.equal((await call('/api/auth/get-session?disableCookieCache=true',{cookie:done.cookie})).data,null);
 assert.equal((await call('/api/auth/get-session?disableCookieCache=true',{cookie:alice.cookie})).data,null);
 assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM identity_trusted_push').get().n,0);
 assert.equal((await call('/api/identity/device-subscribe',{cookie:replacement.cookie,body:subscription})).data.enrolled,true);
 assert.equal((await call('/api/identity/device-unsubscribe',{cookie:replacement.cookie,body:{}})).data.enrolled,false);
 assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM identity_trusted_push').get().n,0);
 assert.equal(pushCalls,1);
 await call('/api/identity/trusted-device/recovery/confirm',{cookie:recovery.cookie,body:{code:recoveryCode},expected:400});
 await call('/api/identity/trusted-device/recovery/complete',{cookie:recovery.cookie,body:{},expected:400});
 assert.equal(sqlite.prepare('SELECT epoch FROM identity_signin_policy WHERE user_id=?').get(alice.userId).epoch,1);
 const day=new Date().toISOString().slice(0,10);
 assert.equal(sqlite.prepare('SELECT reserved_count FROM identity_email_budget WHERE day=?').get(day).reserved_count,5);
 sqlite.prepare('UPDATE identity_email_budget SET reserved_count=200 WHERE day=?').run(day);
 const prior=codes.get(bob.email);
 await call('/api/identity/trusted-device/enroll/request',{cookie:bob.cookie,body:{},expected:429});
 assert.equal(codes.get(bob.email),prior);
 assert.equal((await call('/api/identity/sign-in-capability')).data.trustedSignInEnabled,true);
 const originalLimiter=env.DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER;
 env.DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER={limit:async()=>({success:false})};
 await call('/api/identity/sign-in/start',{body:{identifier:alice.name+"@Diamond.com",password},expected:429});
 await call('/api/auth/diamond-sign-in/recovery/start',{body:{identifier:alice.name+"@Diamond.com",password},expected:429});
 env.DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER=null;
 await call('/api/identity/sign-in-capability',{expected:503});
 await call('/api/identity/sign-in/start',{body:{identifier:alice.name+"@Diamond.com",password},expected:503});
 env.DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER=originalLimiter;
 env.DIAMOND_TRUSTED_SIGNIN_ENABLED='0';
 assert.equal((await call('/api/identity/sign-in-capability')).data.trustedSignInEnabled,false);
 env.DIAMOND_TRUSTED_SIGNIN_ENABLED='1';
 console.log('PASS: generic encrypted push from genuine trusted session, real Better Auth signup + backup verify + independent device enrollment + pending login + trusted-only code + fresh session + no bearer + revocation + replay protection.');
}finally{globalThis.fetch=nativeFetch;sqlite?.close();await rm(dir,{recursive:true,force:true});}
