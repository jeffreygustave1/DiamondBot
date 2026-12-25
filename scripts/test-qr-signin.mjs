import assert from 'node:assert/strict';
import {randomBytes,createHash,generateKeyPairSync,sign} from 'node:crypto';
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
let managedRemoveCascadeCount=0;
function wrap(native,counter){
 const brand=new WeakSet();const stmt=(sql,values=[])=>{const w={bind(...a){return stmt(sql,a)},first(){counter.n++;return native.prepare(sql).get(...values)??null},all(){counter.n++;return {results:native.prepare(sql).all(...values)}},run(){counter.n++;const managedDelete=sql.startsWith('DELETE FROM session WHERE id=? AND userId=? AND EXISTS(SELECT 1 FROM identity_managed_device_attempt');
  const before=managedDelete?native.prepare('SELECT total_changes() AS n').get().n:0;
  const result=native.prepare(sql).run(...values);
  const changes=managedDelete?native.prepare('SELECT total_changes() AS n').get().n-before:Number(result.changes);
  if(managedDelete&&changes>1)managedRemoveCascadeCount++;
  return {meta:{changes}}}};brand.add(w);return w};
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
 const env={DB:wrap(sqlite,hits),APP_ORIGIN:identity,BETTER_AUTH_SECRET:randomBytes(48).toString('hex'),DIAMOND_NATIVE_FIRST_ENABLED:'1',DIAMOND_NATIVE_ONBOARDING_ENABLED:'1',DIAMOND_NATIVE_FIRST_SECRET:randomBytes(32).toString('hex'),DIAMOND_NATIVE_FIRST_RATE_LIMITER:limiter,DIAMOND_TRUSTED_SIGNIN_ENABLED:'1',DIAMOND_TRUSTED_SIGNIN_SECRET:randomBytes(32).toString('hex'),DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER:limiter,DIAMOND_QR_SIGNIN_ENABLED:'1',DIAMOND_FULL_ID_REQUIRED:'1',DIAMOND_MANAGED_DEVICES_ENABLED:'1',DIAMOND_MANAGED_DEVICE_SECRET:randomBytes(32).toString('hex'),DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER:limiter,DIAMOND_QR_SIGNIN_SECRET:randomBytes(32).toString('hex'),DIAMOND_QR_EDGE_LIMITER:limiter};
 globalThis.fetch=async()=>{throw Error('No external network in QR fixture');};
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
 assert.equal((await call('/api/identity/qr-capability')).data.qrEnabled,true);
 env.DIAMOND_QR_SIGNIN_ENABLED='0';assert.equal((await call('/api/identity/qr-capability')).data.qrEnabled,false);await q('start',{body:{},expected:503});env.DIAMOND_QR_SIGNIN_ENABLED='1';
 const prior=hits.n;env.DIAMOND_QR_EDGE_LIMITER={limit:async()=>({success:false})};await q('start',{body:{},expected:429});assert.equal(hits.n,prior);env.DIAMOND_QR_EDGE_LIMITER=limiter;
 const alice=await account('qr-alice'),bob=await account('qr-bob');
 const unverified=await call('/api/auth/sign-up/email',{origin:identity,body:{name:'Unverified',username:'qr-unverified',email:'qr-unverified@example.invalid',password}});
 await q('start',{body:{redirect:'https://evil.invalid'},expected:400});
 const request=await q('start',{body:{}});
 assert.match(request.data.requestId,/^[A-Za-z0-9_-]{43}$/);assert.match(request.data.matchingNumber,/^\d{4}$/);
 assert.equal(Object.keys(request.data).sort().join(','),'expiresAt,matchingNumber,requestId');
 assert.equal(request.cookies.length,1);assert.match(request.cookies[0],/^__Host-diamond-qr-requester=[a-f0-9]{64}; Max-Age=300; Path=\/; HttpOnly; Secure; SameSite=Strict$/);
 const rawToken=request.cookie.split('=')[1],reqId=request.data.requestId,number=request.data.matchingNumber,fields={requestId:reqId,matchingNumber:number};
 assert.ok(!JSON.stringify(request.data).includes(rawToken));assert.ok(!JSON.stringify(sqlite.prepare('SELECT * FROM identity_qr_request').all()).includes(rawToken));
 assert.equal((await q('status',{cookie:request.cookie})).data.state,'pending');
 await q('status',{cookie:request.cookie,expected:429});
 await q('redeem',{cookie:request.cookie,body:{},expected:409});
 await q('inspect?request='+reqId,{expected:401});
 await q('inspect?request='+reqId,{cookie:unverified.cookie,expected:403});
 const inspect=(await q('inspect?request='+reqId,{cookie:alice.cookie})).data;
 assert.equal(inspect.matchingNumber,number);assert.equal(inspect.requestDevice,'Windows');
 await q('approve/options',{cookie:alice.cookie,body:{...fields,matchingNumber:number==='0000'?'0001':'0000'},expected:400});
 const options=(await q('approve/options',{cookie:alice.cookie,body:fields})).data.options;
 assert.equal(options.rpId,'diamondcloud.pages.dev');assert.equal(options.userVerification,'required');
 await q('approve/options',{cookie:bob.cookie,body:fields,expected:409});
 await q('approve/confirm',{cookie:bob.cookie,body:{...fields,credential:alice.k.assertion(options,{counter:2})},expected:400});
 await q('approve/confirm',{cookie:alice.cookie,body:{...fields,credential:alice.k.assertion(options,{counter:2,uv:false})},expected:400});
 await q('approve/confirm',{cookie:alice.cookie,body:{...fields,credential:alice.k.assertion(options,{counter:2,otherKey:true})},expected:400});
 await q('approve/confirm',{cookie:alice.cookie,body:{...fields,credential:alice.k.assertion(options,{counter:2,origin:'https://evil.invalid'})},expected:400});
 const verified=await q('approve/confirm',{cookie:alice.cookie,body:{...fields,credential:alice.k.assertion(options,{counter:2})}});
 assert.deepEqual(verified.data,{ok:true,state:'approved'});assert.equal(verified.cookies.length,0);
 await q('approve/confirm',{cookie:alice.cookie,body:{...fields,credential:alice.k.assertion(options,{counter:2})},expected:409});
 await q('redeem',{body:{},expected:401});
 await q('redeem',{cookie:'__Host-diamond-qr-requester='+randomBytes(32).toString('hex'),body:{},expected:401});
 await new Promise(r=>setTimeout(r,2100));
 const approved=(await q('status',{cookie:request.cookie})).data;assert.equal(approved.state,'approved');assert.ok(!JSON.stringify(approved).includes(alice.uid));
 const redeemed=await q('redeem',{cookie:request.cookie,body:{}});
 assert.deepEqual(redeemed.data,{ok:true});assert.equal(redeemed.cookies.length,2);assert.ok(redeemed.cookie.includes('__Secure-better-auth.session_token='));assert.match(redeemed.cookies[1],/Max-Age=0/);
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:redeemed.cookie})).data.user.id,alice.uid);
 const requesterTrust=(await call('/api/identity/trusted-device',{origin:identity,cookie:redeemed.cookie})).data;
 assert.equal(requesterTrust.enrolled,false);
 await q('inspect?request='+reqId,{cookie:redeemed.cookie,expected:403});
 await q('redeem',{cookie:request.cookie,body:{},expected:409});
 // Actual OAuth continuation from the new ordinary member session; no raw
 // callback or destination is accepted/stored by the QR endpoints.
 const verifier=randomBytes(32).toString('base64url'),clientId='xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc',redirectUri='https://diamondsite.pages.dev/?diamond_auth_callback=1';
 const path='/api/auth/oauth2/authorize?'+new URLSearchParams({response_type:'code',client_id:clientId,redirect_uri:redirectUri,scope:'openid profile',state:'qr-fixture-state',code_challenge:b64(sha(verifier)),code_challenge_method:'S256'});
 const authResponse=await worker.fetch(new Request(identity+path,{headers:{cookie:redeemed.cookie,accept:'application/json'}}),env);
 const consentLocation=authResponse.headers.get('location')||(await authResponse.json()).url;
 const consentUrl=new URL(consentLocation,identity);assert.equal(consentUrl.pathname,'/consent');
 const keys=new Set(['sig','ba_param',...consentUrl.searchParams.getAll('ba_param')]);
 const consent=await call('/api/auth/oauth2/consent',{origin:identity,cookie:redeemed.cookie,body:{accept:true,oauth_query:new URLSearchParams([...consentUrl.searchParams].filter(([k])=>keys.has(k))).toString()}});
 const callback=new URL(consent.data.url);assert.equal(callback.origin,'https://diamondsite.pages.dev');assert.equal(callback.searchParams.get('state'),'qr-fixture-state');assert.ok(callback.searchParams.get('code'));
 // Explicit deny and cancel, no account or token issued.
 const denied=await q('start',{body:{}});
 await q('deny',{cookie:bob.cookie,body:{requestId:denied.data.requestId,matchingNumber:denied.data.matchingNumber}});
 assert.equal((await q('status',{cookie:denied.cookie})).data.state,'denied');
 await q('redeem',{cookie:denied.cookie,body:{},expected:409});
 const cancelled=await q('start',{body:{}});
 await q('cancel',{cookie:cancelled.cookie,body:{}});
 await q('redeem',{cookie:cancelled.cookie,body:{},expected:409});
 const expired=await q('start',{body:{}});
 sqlite.prepare('UPDATE identity_qr_request SET expires_ms=? WHERE request_id=?').run(Date.now()-1000,expired.data.requestId);
 assert.equal((await q('status',{cookie:expired.cookie})).data.state,'expired');
 await q('inspect?request='+expired.data.requestId,{cookie:alice.cookie,expected:409});
 await q('redeem',{cookie:expired.cookie,body:{},expected:409});
 // Approved request loses authority if approving session is revoked.
 const stale=await q('start',{body:{}});
 const staleFields={requestId:stale.data.requestId,matchingNumber:stale.data.matchingNumber};
 const staleOptions=(await q('approve/options',{cookie:alice.cookie,body:staleFields})).data.options;
 await q('approve/confirm',{cookie:alice.cookie,body:{...staleFields,credential:alice.k.assertion(staleOptions,{counter:3})}});
 await call('/api/auth/sign-out',{origin:identity,cookie:alice.cookie,body:{}});
 await q('redeem',{cookie:stale.cookie,body:{},expected:403});
 // Genuine native A approves B with optional trust; trust is additive,
 // and both devices may view C's Mail challenge. No backup contact exists.
 let counter=2;
 const trustViaQr=async()=>{
  const r=await q('start',{body:{}}),fields={requestId:r.data.requestId,matchingNumber:r.data.matchingNumber};
  const opt=(await q('approve/options',{cookie:bob.cookie,body:fields})).data.options;
  await q('approve/confirm',{cookie:bob.cookie,body:{...fields,credential:bob.k.assertion(opt,{counter:counter++})}});
  return q('redeem',{cookie:r.cookie,body:{trustThisDevice:true}});
 };
 const nativeB=await trustViaQr();assert.deepEqual(nativeB.data,{ok:true,enrolled:true});
 const nativeC=await call('/api/identity/sign-in/start',{origin:identity,body:{identifier:'qr-bob@Diamond.com',password}});
 await call('/api/identity/sign-in-requests',{origin:identity,cookie:nativeC.cookie,expected:401});
 const aRequests=(await call('/api/identity/sign-in-requests',{origin:identity,cookie:bob.cookie})).data.requests,bRequests=(await call('/api/identity/sign-in-requests',{origin:identity,cookie:nativeB.cookie})).data.requests;
 assert.deepEqual(aRequests,bRequests);assert.equal(aRequests.length,1);
 const nativeCSigned=await call('/api/identity/sign-in/confirm',{origin:identity,cookie:nativeC.cookie,body:{code:(await call("/api/identity/sign-in-requests/decision",{cookie:bob.cookie,origin:identity,body:{id:aRequests[0].id,decision:"allow"}})).data.code,trustThisDevice:true}});
 assert.deepEqual(nativeCSigned.data,{ok:true,enrolled:true});
 for(let i=0;i<7;i++)assert.deepEqual((await trustViaQr()).data,{ok:true,enrolled:true});
 const ownerTrusted=()=>sqlite.prepare('SELECT COUNT(*) AS n FROM identity_trusted_session WHERE user_id=?').get(bob.uid).n;
 assert.equal(ownerTrusted(),10);
 const capped=await trustViaQr();assert.deepEqual(capped.data,{ok:true,enrolled:false,trustLimitReached:true});
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:capped.cookie})).data.user.id,bob.uid);
 await call('/api/identity/sign-in-requests',{origin:identity,cookie:capped.cookie,expected:403});
 const cappedMail=await call('/api/identity/sign-in/start',{origin:identity,body:{identifier:'qr-bob@Diamond.com',password}});
 const cappedCodeRequest=(await call("/api/identity/sign-in-requests",{origin:identity,cookie:bob.cookie})).data.requests[0];
 const cappedCode=(await call("/api/identity/sign-in-requests/decision",{origin:identity,cookie:bob.cookie,body:{id:cappedCodeRequest.id,decision:"allow"}})).data.code;
 const cappedSigned=await call('/api/identity/sign-in/confirm',{origin:identity,cookie:cappedMail.cookie,body:{code:cappedCode,trustThisDevice:true}});
 assert.deepEqual(cappedSigned.data,{ok:true,enrolled:false,trustLimitReached:true});
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:cappedSigned.cookie})).data.user.id,bob.uid);
 const returnPasskey=await call(native+'return/start',{body:{identifier:'qr-bob@Diamond.com',password}});
 const capPasskey=await call(native+'return/verify',{cookie:returnPasskey.cookie,body:bob.k.assertion(returnPasskey.data.options,{counter:counter++})});
 assert.deepEqual(capPasskey.data,{ok:true,deviceVerified:true,enrolled:false,trustLimitReached:true});
 assert.equal(ownerTrusted(),10);
 assert.equal((await call('/api/identity/trusted-device',{origin:identity,cookie:bob.cookie})).data.enrolled,true);
 assert.equal((await call('/api/identity/trusted-device',{origin:identity,cookie:nativeB.cookie})).data.enrolled,true);
 // Genuine managed-device lock targets the exact signed session; labels
 // and encrypted handles disclose neither raw session IDs, token nor IP.
 const managed='/api/identity/account/devices';
 sqlite.prepare("UPDATE identity_trusted_session SET created_ms=created_ms-120000 WHERE user_id=?").run(bob.uid);
 const listing=async(cookie=bob.cookie)=>call(managed,{origin:identity,cookie});
 const listed=(await listing()).data;
 assert.equal(listed.managementAvailable,true);assert.equal(listed.lockAvailable,true);
 assert.ok(listed.devices.some(d=>!d.trusted));assert.ok(listed.devices.some(d=>d.trusted&&d.current));assert.equal(listed.nextCursor,null);
 const bSelf=(await listing(nativeB.cookie)).data.devices.find(d=>d.current);
 const aSelf=listed.devices.find(d=>d.current);
 assert.ok(bSelf.trusted&&!bSelf.locked);assert.equal(bSelf.label,'Windows computer');assert.ok(!JSON.stringify(listed).includes(bob.uid));assert.ok(!JSON.stringify(listed).includes('192.0.2.66'));
 const doDevice=(action,deviceId,currentPassword=password,cookie=bob.cookie,expected=200)=>call(managed+'/'+action,{origin:identity,cookie,body:{deviceId,currentPassword},expected});
 await doDevice('lock',aSelf.id,password,bob.cookie,409);
 await doDevice('lock',bSelf.id,password,capped.cookie,403);
 await doDevice('lock',bSelf.id,'wrong',bob.cookie,401);
 sqlite.prepare("UPDATE identity_managed_device_attempt SET created_ms=created_ms-6000").run();
 // OAuth access token and a separate unredeemed authorization code are
 // actually issued from B before locking B.
 async function oauthB(){
  const v=randomBytes(32).toString('base64url');
  const url='/api/auth/oauth2/authorize?'+new URLSearchParams({response_type:'code',client_id:clientId,redirect_uri:redirectUri,scope:'openid profile',state:'lock-fixture-state',code_challenge:b64(sha(v)),code_challenge_method:'S256'});
  const res=await worker.fetch(new Request(identity+url,{headers:{cookie:nativeB.cookie,accept:'application/json'}}),env);
  const loc=res.headers.get('location')||(await res.json()).url;
  const target=new URL(loc,identity);
  if(target.pathname==='/consent'){
   const keys=new Set(['sig','ba_param',...target.searchParams.getAll('ba_param')]);
   const c=await call('/api/auth/oauth2/consent',{origin:identity,cookie:nativeB.cookie,body:{accept:true,oauth_query:new URLSearchParams([...target.searchParams].filter(([k])=>keys.has(k))).toString()}});
   return {code:new URL(c.data.url).searchParams.get('code'),v};
  }
  return {code:target.searchParams.get('code'),v};
 }
 const exchange=async({code,v})=>worker.fetch(new Request(identity+'/api/auth/oauth2/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',client_id:clientId,redirect_uri:redirectUri,code,code_verifier:v})}),env);
 const issuedB=await exchange(await oauthB());assert.equal(issuedB.status,200);
 const accessB=(await issuedB.json()).access_token;
 const pendingAuthorization=await oauthB();assert.ok(pendingAuthorization.code);
 async function infoB(){return worker.fetch(new Request(identity+'/api/auth/oauth2/userinfo',{headers:{authorization:'Bearer '+accessB}}),env);}
 assert.equal((await infoB()).status,200);
 const pendingQr=await q('start',{body:{}}),pendingQrFields={requestId:pendingQr.data.requestId,matchingNumber:pendingQr.data.matchingNumber};
 const bOpt=(await q('approve/options',{cookie:nativeB.cookie,body:pendingQrFields})).data.options;
 await q('approve/confirm',{cookie:nativeB.cookie,body:{...pendingQrFields,credential:bob.k.assertion(bOpt,{counter:counter++})}});
 const pendingMail=await call('/api/identity/sign-in/start',{origin:identity,body:{identifier:'qr-bob@Diamond.com',password}});
 const pendingMailCodeRequest=(await call("/api/identity/sign-in-requests",{origin:identity,cookie:nativeB.cookie})).data.requests[0];
 const pendingMailCode=(await call("/api/identity/sign-in-requests/decision",{origin:identity,cookie:nativeB.cookie,body:{id:pendingMailCodeRequest.id,decision:"allow"}})).data.code;
 const trustBefore=ownerTrusted();
 assert.deepEqual((await doDevice('lock',bSelf.id)).data,{ok:true});
 assert.equal(ownerTrusted(),trustBefore);
 assert.equal((await listing()).data.devices.filter(d=>d.locked&&d.trusted).length,1);
 await call('/api/auth/get-session',{origin:identity,cookie:nativeB.cookie,expected:423});
 await call('/api/identity/sign-in-requests',{origin:identity,cookie:nativeB.cookie,expected:401});
 await q('inspect?request='+pendingQr.data.requestId,{cookie:nativeB.cookie,expected:401});
 await q('redeem',{cookie:pendingQr.cookie,body:{},expected:409});
 await call('/api/identity/sign-in/confirm',{origin:identity,cookie:pendingMail.cookie,body:{code:pendingMailCode},expected:400});
 assert.notEqual((await infoB()).status,200);
 assert.notEqual((await exchange(pendingAuthorization)).status,200);
 await call(managed,{origin:identity,cookie:nativeB.cookie,expected:401});
 await doDevice('unlock',bSelf.id,password,nativeB.cookie,401);
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:bob.cookie})).data.user.id,bob.uid);
 // Restore the retained cookie only from A's password-confirmed trusted session.
 sqlite.prepare("UPDATE identity_managed_device_attempt SET created_ms=created_ms-6000").run();
 assert.deepEqual((await doDevice('unlock',bSelf.id)).data,{ok:true});
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:nativeB.cookie})).data.user.id,bob.uid);
 assert.equal((await call('/api/identity/trusted-device',{origin:identity,cookie:nativeB.cookie})).data.enrolled,true);
 assert.notEqual((await infoB()).status,200,'unlock cannot resurrect previously revoked access token');
 assert.equal((await listing()).data.devices.filter(d=>d.locked).length,0);
 sqlite.prepare("UPDATE identity_managed_device_attempt SET created_ms=created_ms-6000").run();
 assert.deepEqual((await doDevice('remove',bSelf.id)).data,{ok:true});
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:nativeB.cookie})).data,null);
 assert.equal(ownerTrusted(),trustBefore-1);
 assert.ok(managedRemoveCascadeCount>0,'D1-like delete metadata included cascaded trusted-session deletion');
 assert.equal((await call('/api/auth/get-session',{origin:identity,cookie:bob.cookie})).data.user.id,bob.uid);
 const day=new Date().toISOString().slice(0,10);
 // A household already exhausted under the prior ten-start limit can use
 // the remaining twenty starts without refunding or clearing its daily count.
 const network=sqlite.prepare("SELECT scope FROM identity_qr_budget WHERE day=? AND ceiling=30").get(day).scope;
 sqlite.prepare("UPDATE identity_qr_budget SET count=10,ceiling=10 WHERE scope=? AND day=?").run(network,day);
 const globalBefore=sqlite.prepare("SELECT count,ceiling FROM identity_qr_budget WHERE scope='qr-global-start' AND day=?").get(day);
 for(let n=11;n<=30;n++){
  await q("start",{body:{}});
  assert.deepEqual({...sqlite.prepare("SELECT count,ceiling FROM identity_qr_budget WHERE scope=? AND day=?").get(network,day)},{count:n,ceiling:30});
 }
 await q("start",{body:{},expected:429});
 assert.deepEqual({...sqlite.prepare("SELECT count,ceiling FROM identity_qr_budget WHERE scope=? AND day=?").get(network,day)},{count:30,ceiling:30});
 assert.deepEqual({...sqlite.prepare("SELECT count,ceiling FROM identity_qr_budget WHERE scope='qr-global-start' AND day=?").get(day)},{count:globalBefore.count+20,ceiling:100});
 // Other households still share the unchanged global ceiling.
 sqlite.prepare("UPDATE identity_qr_budget SET count=99 WHERE scope='qr-global-start' AND day=?").run(day);
 await q("start",{body:{},extra:{"cf-connecting-ip":"192.0.2.67"}});
 assert.equal(sqlite.prepare("SELECT count FROM identity_qr_budget WHERE scope='qr-global-start' AND day=?").get(day).count,100);
 await q("start",{body:{},expected:429,extra:{"cf-connecting-ip":"192.0.2.68"}});
 sqlite.prepare("UPDATE identity_qr_budget SET count=ceiling WHERE scope='qr-global-start' AND day=?").run(day);
 const count=sqlite.prepare('SELECT COUNT(*) AS n FROM identity_qr_request').get().n;
 await q('start',{body:{},expected:429});assert.equal(sqlite.prepare('SELECT COUNT(*) AS n FROM identity_qr_request').get().n,count);
 console.log('PASS: genuine native trusted devices, opaque QR reference and separate requester proof, matching number, signed UV approval, one-use ordinary signed session, safe OAuth continuation, deny/cancel/expiry/revocation and quotas; no external provider.');
}finally{globalThis.fetch=originalFetch;sqlite?.close();await rm(dir,{recursive:true,force:true});}

