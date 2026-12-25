import assert from 'node:assert/strict';
import {randomBytes,createHash,generateKeyPairSync,sign,verify,createPublicKey} from 'node:crypto';
import {mkdtemp,readFile,writeFile,readdir,rm,symlink,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {encodeCBOR} from '@levischuck/tiny-cbor';
const root=resolve(new URL('..',import.meta.url).pathname),dir=await mkdtemp(join(tmpdir(),'diamond-qr-fixture-')),cloud='https://diamondcloud.pages.dev',identity='https://diamondbot.fixture.invalid',password=randomBytes(24).toString('hex');
const originalFetch=globalThis.fetch;let sqlite;
const b64=x=>Buffer.from(x).toString('base64url'),sha=x=>createHash('sha256').update(x).digest();
function passkey(){
 const pair=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),jwk=pair.publicKey.export({format:'jwk'}),id=randomBytes(32),pub=encodeCBOR(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]]));
 return {
  register(options){const client=Buffer.from(JSON.stringify({type:'webauthn.create',challenge:options.challenge,origin:cloud,crossOrigin:false})),size=Buffer.alloc(2);size.writeUInt16BE(id.length);const data=Buffer.concat([sha('diamondcloud.pages.dev'),Buffer.from([0x45]),Buffer.alloc(4),Buffer.alloc(16),size,id,Buffer.from(pub)]);return {id:b64(id),rawId:b64(id),type:'public-key',response:{clientDataJSON:b64(client),attestationObject:b64(encodeCBOR(new Map([['fmt','none'],['attStmt',new Map()],['authData',data]])))},clientExtensionResults:{}};},
  assertion(options,{counter=1,uv=true,origin=cloud,rp='diamondcloud.pages.dev',otherKey=false}={}){const client=Buffer.from(JSON.stringify({type:'webauthn.get',challenge:options.challenge,origin,crossOrigin:false})),count=Buffer.alloc(4);count.writeUInt32BE(counter);const data=Buffer.concat([sha(rp),Buffer.from([uv?0x05:0x01]),count]);return {id:b64(id),rawId:b64(id),type:'public-key',response:{clientDataJSON:b64(client),authenticatorData:b64(data),signature:b64(sign('sha256',Buffer.concat([data,sha(client)]),otherKey?generateKeyPairSync('ec',{namedCurve:'prime256v1'}).privateKey:pair.privateKey)),userHandle:null},clientExtensionResults:{}};}
 };
}
function wrap(native,counter){
 const brand=new WeakSet();const stmt=(sql,values=[])=>{const w={bind(...a){return stmt(sql,a)},first(){counter.n++;return native.prepare(sql).get(...values)??null},all(){counter.n++;return {results:native.prepare(sql).all(...values)}},run(){counter.n++;return {meta:{changes:Number(native.prepare(sql).run(...values).changes)}}}};brand.add(w);return w};
 return {native,prepare:stmt,batch(stmts){assert.ok(stmts.every(s=>brand.has(s)));native.exec('BEGIN IMMEDIATE');try{const r=stmts.map(s=>s.run());native.exec('COMMIT');return r}catch(e){native.exec('ROLLBACK');throw e}}};
}
try{
 await symlink(join(root,'node_modules'),join(dir,'node_modules'),'dir');await mkdir(join(dir,'src'));
 for(const f of await readdir(join(root,'worker/src')))await writeFile(join(dir,'src',f),await readFile(join(root,'worker/src',f)));
 const entry=join(dir,'src/index.ts'),src=await readFile(entry,'utf8');await writeFile(entry,src.replace('database: env.DB,','database: env.DB.native,'));
 const bundle=join(dir,'worker.mjs');execFileSync(join(root,'node_modules/.bin/esbuild'),[entry,'--bundle','--platform=node','--format=esm','--packages=external','--outfile='+bundle],{stdio:'ignore'});
 const {default:worker}=await import(bundle);sqlite=new DatabaseSync(join(dir,'identity.sqlite'));sqlite.exec('PRAGMA foreign_keys=ON');
 for(const f of (await readdir(join(root,'worker/migrations'))).filter(x=>x.endsWith('.sql')).sort())sqlite.exec(await readFile(join(root,'worker/migrations',f),'utf8'));
 const hits={n:0},limiter={limit:async()=>({success:true})};
 const env={DB:wrap(sqlite,hits),APP_ORIGIN:identity,BETTER_AUTH_SECRET:randomBytes(48).toString('hex'),DIAMOND_NATIVE_FIRST_ENABLED:'1',DIAMOND_FULL_ID_REQUIRED:'1',DIAMOND_NATIVE_ONBOARDING_ENABLED:'1',DIAMOND_NATIVE_FIRST_SECRET:randomBytes(32).toString('hex'),DIAMOND_NATIVE_FIRST_RATE_LIMITER:limiter,DIAMOND_TRUSTED_SIGNIN_ENABLED:'1',DIAMOND_TRUSTED_SIGNIN_SECRET:randomBytes(32).toString('hex'),DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER:limiter,DIAMOND_QR_SIGNIN_ENABLED:'1',DIAMOND_QR_SIGNIN_SECRET:randomBytes(32).toString('hex'),DIAMOND_QR_EDGE_LIMITER:limiter,DIAMOND_LEGACY_QR_ENROLLMENT_ENABLED:'1',DIAMOND_LEGACY_QR_SECRET:randomBytes(32).toString('hex'),DIAMOND_LEGACY_QR_EDGE_LIMITER:limiter,DIAMOND_EMAIL_VERIFICATION_ENABLED:'1',DIAMOND_OTP_SECRET:randomBytes(32).toString('hex'),BREVO_API_KEY:randomBytes(32).toString('hex'),BREVO_VERIFICATION_FROM:'verify@fixture.invalid'};
 const deliveries=[];
 globalThis.fetch=async(input,init)=>{
  assert.equal(String(input),'https://api.brevo.com/v3/smtp/email');assert.equal(init.redirect,'manual');
  const payload=JSON.parse(init.body);assert.equal(payload.to[0].email,'legacy-owner@example.invalid');
  const found=/code is (\d{6})\./.exec(payload.textContent);assert.ok(found);
  deliveries.push({code:found[1],subject:payload.subject,text:payload.textContent});
  return Response.json({messageId:'synthetic-only-'+deliveries.length},{status:201});
 };
 const call=async(path,{cookie='',body,method=body===undefined?'GET':'POST',origin=cloud,expected=200,extra={}}={})=>{
  const response=await worker.fetch(new Request(identity+path,{method,headers:{origin,cookie,'cf-connecting-ip':'192.0.2.66','user-agent':'Mozilla Windows NT fixture',...(body===undefined?{}:{'content-type':'application/json'}),...extra},...(body===undefined?{}:{body:JSON.stringify(body)})}),env,{waitUntil(){}});
  const text=await response.text();assert.equal(response.status,expected,path+': '+text.slice(0,300));const cookies=response.headers.getSetCookie();return {data:JSON.parse(text),cookies,cookie:cookies.map(x=>x.split(';')[0]).join('; ')};
 };
 const native='/api/identity/native-first/',qr='/api/identity/qr/',q=(path,options)=>call(qr+path,options);
 async function account(username){
  const k=passkey(),boot=await call(native+'start',{body:{name:username,username,password}});
  const reg=(await call(native+'registration-options',{cookie:boot.cookie,body:{}})).data.options;
  await call(native+'register-passkey',{cookie:boot.cookie,body:k.register(reg)});
  const opt=(await call(native+'assertion-options',{cookie:boot.cookie,body:{}})).data.options;
  await call(native+'verify-passkey',{cookie:boot.cookie,body:k.assertion(opt)});
  const signed=await call(native+'activate',{cookie:boot.cookie,body:{}});
  const uid=sqlite.prepare('SELECT id FROM user WHERE username=?').get(username).id;
  return {k,cookie:signed.cookie,uid};
 }
 const legacy='/api/identity/legacy-qr/',l=(path,options)=>call(legacy+path,options);
 assert.equal((await l('capability')).data.legacyQrEnabled,true);
 env.DIAMOND_LEGACY_QR_ENROLLMENT_ENABLED='0';assert.equal((await l('capability')).data.legacyQrEnabled,false);await l('status',{expected:503});env.DIAMOND_LEGACY_QR_ENROLLMENT_ENABLED='1';
 const n=hits.n;env.DIAMOND_LEGACY_QR_EDGE_LIMITER={limit:async()=>({success:false})};await l('status',{expected:429});assert.equal(hits.n,n);env.DIAMOND_LEGACY_QR_EDGE_LIMITER=limiter;
 const signed=await call('/api/auth/sign-up/email',{origin:identity,body:{name:'Legacy owner fixture',username:'legacy-owner',email:'legacy-owner@example.invalid',password}});
 const uid=signed.data.user.id,cookie=signed.cookie;
 assert.equal((await l('status',{cookie})).data.eligible,false);
 await l('enroll/start',{cookie,body:{password},expected:403});
 await call('/api/identity/email-verification/request',{origin:identity,cookie,body:{}});
 await call('/api/identity/email-verification/confirm',{origin:identity,cookie,body:{code:deliveries[0].code}});
 const before=sqlite.prepare('SELECT email,emailVerified,username FROM user WHERE id=?').get(uid);
 assert.equal(before.emailVerified,1);
 const eligible=(await l('status',{cookie})).data;
 assert.equal(eligible.eligible,true);assert.equal(eligible.needsTrustedDevice,true);assert.equal(eligible.enrolled,false);
 await l('enroll/start',{cookie,body:{password},expected:403});
 // Existing DIAMOND trusted-device enrollment remains separate.
 await call('/api/identity/trusted-device/enroll/request',{origin:identity,cookie,body:{}});
 await call('/api/identity/trusted-device/enroll/confirm',{origin:identity,cookie,body:{code:deliveries[1].code}});
 assert.equal((await l('status',{cookie})).data.needsTrustedDevice,false);
 const requester=await q('start',{body:{}});
 await q('inspect?request='+requester.data.requestId,{cookie,expected:403});
 await l('registration-options',{cookie,body:{},expected:400});
 await l('enroll/start',{cookie,body:{password:'wrong password'},expected:401});
 await l('enroll/start',{cookie,body:{password,email:'attacker@example.invalid'},expected:400});
 const started=await l('enroll/start',{cookie,body:{password}});
 assert.equal(started.data.accepted,true);assert.equal(deliveries.length,3);
 assert.equal(deliveries[2].subject,'Authorize your DIAMOND QR passkey');assert.match(deliveries[2].text,/QR passkey enrollment code/);
 assert.equal(sqlite.prepare('SELECT reserved_count FROM identity_email_budget WHERE day=?').get(new Date().toISOString().slice(0,10)).reserved_count,3);
 assert.equal((await l('status',{cookie})).data.stage,'sent');
 await l('enroll/confirm',{cookie,body:{code:deliveries[2].code==='000000'?'000001':'000000'},expected:400});
 await l('enroll/confirm',{body:{code:deliveries[2].code},expected:401});
 await l('enroll/confirm',{cookie,origin:'https://evil.invalid',body:{code:deliveries[2].code},expected:403});
 await l('enroll/confirm',{cookie,body:{code:deliveries[2].code}});
 assert.equal((await l('status',{cookie})).data.stage,'proved');
 await l('enroll/confirm',{cookie,body:{code:deliveries[2].code},expected:400});
 const k=passkey(),reg=(await l('registration-options',{cookie,body:{}})).data.options;
 assert.equal(reg.authenticatorSelection.userVerification,'required');assert.equal(reg.rp.id,'diamondcloud.pages.dev');
 await l('register-passkey',{cookie,body:k.register(reg)});
 assert.equal((await l('status',{cookie})).data.stage,'registered');
 const opt=(await l('assertion-options',{cookie,body:{}})).data.options;
 await l('verify-passkey',{cookie,body:k.assertion(opt,{uv:false}),expected:400});
 await l('verify-passkey',{cookie,body:k.assertion(opt,{origin:'https://evil.invalid'}),expected:400});
 await l('verify-passkey',{cookie,body:k.assertion(opt,{otherKey:true}),expected:400});
 const enrolled=await l('verify-passkey',{cookie,body:k.assertion(opt)});
 assert.deepEqual(enrolled.data,{ok:true,enrolled:true});assert.equal(enrolled.cookies.length,0);
 assert.equal((await l('status',{cookie})).data.enrolled,true);
 assert.deepEqual({...sqlite.prepare('SELECT email,emailVerified,username FROM user WHERE id=?').get(uid)},{...before});
 assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM identity_native_account WHERE user_id=?').get(uid).n,0);
 // Returning QR approval does not need external delivery once enrolled.
 env.DIAMOND_EMAIL_VERIFICATION_ENABLED='0';
 assert.equal((await l('status',{cookie})).data.enrolled,true);
 // Same QR flow now permits this separately verified legacy passkey.
 const inspected=(await q('inspect?request='+requester.data.requestId,{cookie})).data;
 const fields={requestId:requester.data.requestId,matchingNumber:inspected.matchingNumber};
 const approve=(await q('approve/options',{cookie,body:fields})).data.options;
 await q('approve/confirm',{cookie,body:{...fields,credential:k.assertion(approve,{counter:2})}});
 const redeemed=await q('redeem',{cookie:requester.cookie,body:{}});
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:redeemed.cookie})).data.user.id,uid);
 assert.equal((await l('status',{cookie:redeemed.cookie})).data.needsTrustedDevice,true);
 // Signed OAuth still identifies this as verified legacy, NOT native-device identity.
 const verifier=randomBytes(32).toString('base64url'),clientId='xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc',redirectUri='https://diamondsite.pages.dev/?diamond_auth_callback=1';
 const path='/api/auth/oauth2/authorize?'+new URLSearchParams({response_type:'code',client_id:clientId,redirect_uri:redirectUri,scope:'openid profile',state:'legacy-qr-fixture',code_challenge:b64(sha(verifier)),code_challenge_method:'S256'});
 const ar=await worker.fetch(new Request(identity+path,{headers:{cookie:redeemed.cookie,accept:'application/json'}}),env);
 const loc=ar.headers.get('location')||(await ar.json()).url,consentUrl=new URL(loc,identity);assert.equal(consentUrl.pathname,'/consent');
 const keys=new Set(['sig','ba_param',...consentUrl.searchParams.getAll('ba_param')]);
 const consent=await call('/api/auth/oauth2/consent',{origin:identity,cookie:redeemed.cookie,body:{accept:true,oauth_query:new URLSearchParams([...consentUrl.searchParams].filter(([k])=>keys.has(k))).toString()}});
 const cb=new URL(consent.data.url);
 const tokenResponse=await worker.fetch(new Request(identity+'/api/auth/oauth2/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',client_id:clientId,redirect_uri:redirectUri,code:cb.searchParams.get('code'),code_verifier:verifier})}),env);
 assert.equal(tokenResponse.status,200);const tokens=await tokenResponse.json(),[h,c,s]=tokens.id_token.split('.');
 const header=JSON.parse(Buffer.from(h,'base64url')),claims=JSON.parse(Buffer.from(c,'base64url'));
 const jwks=await (await worker.fetch(new Request(identity+'/api/auth/jwks'),env)).json(),jwk=jwks.keys.find(k=>k.kid===header.kid);
 assert.ok(verify(null,Buffer.from(h+'.'+c),createPublicKey({key:jwk,format:'jwk'}),Buffer.from(s,'base64url')));
 assert.equal(claims.sub,uid);assert.equal(claims['https://diamondbot.pages.dev/claims/diamond_account_verified'],true);
 assert.equal(claims['https://diamondbot.pages.dev/claims/diamond_device_verified'],false);assert.ok(!('email' in claims));
 await q('inspect?request='+requester.data.requestId,{cookie:redeemed.cookie,expected:403});
 // Returning Mail OTP remains the existing policy.
 const pending=await call('/api/identity/sign-in/start',{origin:identity,body:{identifier:'legacy-owner@Diamond.com',password}});
 const codeRequest=(await call('/api/identity/sign-in-requests',{origin:identity,cookie})).data.requests[0];
 const ordinary=await call('/api/identity/sign-in/confirm',{origin:identity,cookie:pending.cookie,body:{code:(await call("/api/identity/sign-in-requests/decision",{origin:identity,cookie:cookie,body:{id:codeRequest.id,decision:"allow"}})).data.code}});
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:ordinary.cookie})).data.user.id,uid);
 // Revocation prevents an already approved request from redeeming.
 const stale=await q('start',{body:{}});
 const staleFields={requestId:stale.data.requestId,matchingNumber:stale.data.matchingNumber};
 const staleOpt=(await q('approve/options',{cookie,body:staleFields})).data.options;
 await q('approve/confirm',{cookie,body:{...staleFields,credential:k.assertion(staleOpt,{counter:3})}});
 env.DIAMOND_EMAIL_VERIFICATION_ENABLED='1';
 // Actual existing lost-device recovery changes epoch and invalidates legacy passkey/approval.
 const recover=await call('/api/identity/trusted-device/recovery/start',{origin:identity,body:{identifier:'legacy-owner@Diamond.com',password}});
 await call('/api/identity/trusted-device/recovery/confirm',{origin:identity,cookie:recover.cookie,body:{code:deliveries[3].code}});
 const replacement=await call('/api/identity/trusted-device/recovery/complete',{origin:identity,cookie:recover.cookie,body:{}});
 const replacedStatus=(await l('status',{cookie:replacement.cookie})).data;
 assert.equal(replacedStatus.needsTrustedDevice,false);assert.equal(replacedStatus.enrolled,false);
 await q('redeem',{cookie:stale.cookie,body:{},expected:403});
 // Re-enrollment requires a new purpose-specific proof, then explicit revoke.
 await l('enroll/start',{cookie:replacement.cookie,body:{password}});
 await l('enroll/confirm',{cookie:replacement.cookie,body:{code:deliveries[4].code}});
 const k2=passkey(),reg2=(await l('registration-options',{cookie:replacement.cookie,body:{}})).data.options;
 await l('register-passkey',{cookie:replacement.cookie,body:k2.register(reg2)});
 const opt2=(await l('assertion-options',{cookie:replacement.cookie,body:{}})).data.options;
 await l('verify-passkey',{cookie:replacement.cookie,body:k2.assertion(opt2)});
 const afterRecovery=await q('start',{body:{}});
 const newFields={requestId:afterRecovery.data.requestId,matchingNumber:afterRecovery.data.matchingNumber};
 const newOptions=(await q('approve/options',{cookie:replacement.cookie,body:newFields})).data.options;
 await q('approve/confirm',{cookie:replacement.cookie,body:{...newFields,credential:k2.assertion(newOptions,{counter:2})}});
 await l('revoke',{cookie:replacement.cookie,body:{password:'wrong'},expected:401});
 assert.equal((await l('revoke',{cookie:replacement.cookie,body:{password}})).data.enrolled,false);
 assert.equal((await l('status',{cookie:replacement.cookie})).data.enrolled,false);
 await q('redeem',{cookie:afterRecovery.cookie,body:{},expected:409});
 assert.equal(deliveries.length,5);

 console.log('PASS: genuine verified legacy account, existing trusted session, current password and separately delivered purpose-specific proof, real signed UV legacy passkey, QR ordinary session, returning Mail code, revocation and no native/email claim mutation; no external provider.');
}finally{globalThis.fetch=originalFetch;sqlite?.close();await rm(dir,{recursive:true,force:true});}
