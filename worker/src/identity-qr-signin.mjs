import {generateAuthenticationOptions,verifyAuthenticationResponse} from '@simplewebauthn/server';
import {createAuthEndpoint,APIError} from 'better-auth/api';
import {setSessionCookie} from 'better-auth/cookies';
import {z} from 'zod';
import {isIP} from 'node:net';
const CLOUD='https://diamondcloud.pages.dev',RP='diamondcloud.pages.dev',COOKIE='__Host-diamond-qr-requester';
const TTL=300000,CHALLENGE_TTL=120000,headers={'cache-control':'no-store','x-content-type-options':'nosniff'};
const cookieOptions={secure:true,httpOnly:true,sameSite:'strict',path:'/'};
const json=(body,status=200)=>Response.json(body,{status,headers});
const fail=(code,status=400)=>{throw Object.assign(new Error(code),{qrCode:code,qrStatus:status});};
const b64=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const unb64=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
const rand=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
const REF=/^[A-Za-z0-9_-]{43}$/;
const equal=(a,b)=>{if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0;};
export const qrSecretReady=s=>typeof s==='string'&&/^[0-9a-f]{64}$/i.test(s);
function networkKey(ip){
 const version=isIP(ip);if(version===4)return 'ipv4:'+ip;if(version!==6)return null;
 const lower=ip.toLowerCase();if(lower.startsWith('::ffff:')&&isIP(lower.slice(7))===4)return 'ipv4:'+lower.slice(7);if(lower.includes('.'))return null;
 const halves=lower.split('::'),left=halves[0]?halves[0].split(':'):[],right=halves.length===2&&halves[1]?halves[1].split(':'):[];
 const groups=halves.length===2?[...left,...Array(8-left.length-right.length).fill('0'),...right]:left;
 return groups.length===8?'ipv6:'+groups.slice(0,4).map(x=>parseInt(x,16).toString(16)).join(':'):null;
}
const validOrigin=request=>request.headers.get('origin')===CLOUD&&!['cross-site','same-site'].includes(request.headers.get('sec-fetch-site'));
const allowedRead=request=>!['cross-site','same-site'].includes(request.headers.get('sec-fetch-site'))&&(!request.headers.get('origin')||request.headers.get('origin')===CLOUD);
const coarseDevice=ua=>{if(/iphone|ipad|ipod/i.test(ua))return 'iPhone/iPad';if(/android/i.test(ua))return 'Android';if(/windows/i.test(ua))return 'Windows';if(/macintosh|mac os/i.test(ua))return 'Mac';if(/linux/i.test(ua))return 'Linux';return 'Other browser';};
function cookieFrom(request){const all=(request.headers.get('cookie')??'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(COOKIE+'='));return all.length===1?all[0].slice(COOKIE.length+1):null;}
const cookieResponse=(body,token,age)=>Response.json(body,{headers:{...headers,'set-cookie':COOKIE+'='+token+'; Max-Age='+age+'; Path=/; HttpOnly; Secure; SameSite=Strict'}});
async function readBody(request,limit=24000){
 if(request.headers.get('content-type')!=='application/json'||!request.body)fail('INVALID_REQUEST');
 const length=request.headers.get('content-length');if(length&&(!/^\d+$/.test(length)||Number(length)>limit))fail('INVALID_REQUEST');
 const reader=request.body.getReader(),parts=[];let total=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>limit){await reader.cancel();fail('INVALID_REQUEST');}parts.push(value);}}finally{reader.releaseLock();}
 try{const bytes=new Uint8Array(total);let at=0;for(const p of parts){bytes.set(p,at);at+=p.byteLength;}const parsed=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))fail('INVALID_REQUEST');return parsed;}catch{fail('INVALID_REQUEST');}
}
function crossOriginCredential(response){try{const data=JSON.parse(new TextDecoder().decode(unb64(response.response.clientDataJSON)));return data.crossOrigin===true||typeof data.topOrigin!=='undefined';}catch{return true;}}
function mapped(error){if(error?.qrStatus)return json({error:error.qrCode},error.qrStatus);if(/qr_daily_budget/.test(String(error?.message)))return json({error:'TRY_LATER'},429);return json({error:'QR_UNAVAILABLE'},503);}
const errorStatus={400:'BAD_REQUEST',401:'UNAUTHORIZED',403:'FORBIDDEN',404:'NOT_FOUND',409:'CONFLICT',429:'TOO_MANY_REQUESTS',503:'SERVICE_UNAVAILABLE'};
export function createQrSignIn({db,enabled=false,secret,nativeVerified=async()=>false,legacyCredentialFor=async()=>null,issueQrSession,now=()=>Date.now()}){
 const configured=enabled&&qrSecretReady(secret)&&typeof issueQrSession==='function';
 let key;
 async function mac(...parts){
  key??=crypto.subtle.importKey('raw',Uint8Array.from(secret.match(/.{2}/g),x=>parseInt(x,16)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',await key,new TextEncoder().encode(JSON.stringify(parts)))),x=>x.toString(16).padStart(2,'0')).join('');
 }
 const numberFor=async ref=>String(BigInt('0x'+await mac('qr-matching-number',ref))%10000n).padStart(4,'0');
 const day=()=>new Date(now()).toISOString().slice(0,10);
 const budget=(scope,ceiling)=>db.prepare('INSERT INTO identity_qr_budget(scope,day,count,ceiling) VALUES(?,?,1,?) ON CONFLICT(scope,day) DO UPDATE SET count=count+1').bind(scope,day(),ceiling);
 // Existing network buckets at the previous cap retain every counted attempt.
 // Only the exact old network ceiling is upgraded within the start transaction.
 const startNetworkBudget=scope=>db.prepare("INSERT INTO identity_qr_budget(scope,day,count,ceiling) VALUES(?,?,1,30) ON CONFLICT(scope,day) DO UPDATE SET count=count+1,ceiling=CASE WHEN ceiling=10 THEN 30 ELSE ceiling END").bind(scope,day());
 const requestBudget=()=>budget('qr-global-actions',5000).run();
 async function requester(request){
  const token=cookieFrom(request);if(!/^[a-f0-9]{64}$/.test(token??''))fail('QR_REQUESTER_REQUIRED',401);
  const hash=await mac('qr-requester-token',token);
  const row=await db.prepare('SELECT * FROM identity_qr_request WHERE requester_hash=?').bind(hash).first();
  if(!row)fail('QR_REQUESTER_REQUIRED',401);return {row,hash};
 }
 async function byRef(ref){
  if(!REF.test(ref??''))fail('INVALID_REQUEST');
  const row=await db.prepare('SELECT * FROM identity_qr_request WHERE request_id=?').bind(ref).first();
  if(!row)fail('QR_NOT_FOUND',404);return row;
 }
 function requireLive(row,t=now()){
  if(row.expires_ms<=t)fail('QR_EXPIRED',409);
  if(row.state==='consumed'||row.state==='cancelled')fail('QR_ALREADY_USED',409);
  if(row.state==='denied')fail('QR_DENIED',409);
 }
 async function trustedOwner(getSession){
  const session=await getSession(),uid=session?.user?.id,sid=session?.session?.id;
  if(typeof uid!=='string'||typeof sid!=='string'||session.session.userId!==uid)fail('AUTHENTICATION_REQUIRED',401);
  const native=await nativeVerified(uid),legacy=!native&&session.user.emailVerified===true?await legacyCredentialFor(uid):null;
  if(!native&&!legacy)fail('TRUSTED_DEVICE_REQUIRED',403);
  const kind=native?'native':'legacy';
  const join=native?'JOIN identity_native_account n ON n.user_id=t.user_id':'JOIN identity_legacy_qr_passkey n ON n.user_id=t.user_id AND n.policy_epoch=p.epoch JOIN user u ON u.id=t.user_id AND u.emailVerified=1';
  const row=await db.prepare("SELECT t.session_id,p.epoch,n.credential_id,n.credential_key,n.credential_counter FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id JOIN identity_signin_policy p ON p.user_id=t.user_id "+join+" WHERE t.user_id=? AND t.session_id=? AND datetime(s.expiresAt)>datetime(?)").bind(uid,sid,new Date(now()).toISOString()).first();
  if(!row)fail('TRUSTED_DEVICE_REQUIRED',403);return {uid,sid,kind,...row};
 }
 async function requireMatch(fields,row){
  if(typeof fields.matchingNumber!=='string'||!/^\d{4}$/.test(fields.matchingNumber)||!equal(fields.matchingNumber,await numberFor(row.request_id)))fail('INVALID_REQUEST');
 }
 const credentialTable=kind=>kind==='legacy'?'identity_legacy_qr_passkey':'identity_native_account';
 const liveTrustSql=kind=>"EXISTS(SELECT 1 FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id JOIN identity_signin_policy p ON p.user_id=t.user_id "+(kind==='legacy'?'JOIN identity_legacy_qr_passkey n ON n.user_id=t.user_id AND n.policy_epoch=p.epoch JOIN user u ON u.id=t.user_id AND u.emailVerified=1':'JOIN identity_native_account n ON n.user_id=t.user_id')+" WHERE t.user_id=? AND t.session_id=? AND p.epoch=? AND n.credential_id=? AND datetime(s.expiresAt)>datetime(?))";
 const liveTrustArgs=(owner,t)=>[owner.uid,owner.sid,owner.epoch,owner.credential_id,new Date(t).toISOString()];
 async function handle(request,getSession){
  if(!configured)return json({error:'QR_UNAVAILABLE'},503);
  const url=new URL(request.url),action=url.pathname.split('/').at(-1),method=request.method,t=now();
  try{
   if(method==='GET'){
    if(!allowedRead(request))fail('FORBIDDEN',403);
    await requestBudget();
    if(action==='status'){
     if(url.search)fail('INVALID_REQUEST');const {row,hash}=await requester(request);
     if(row.expires_ms<=t)return json({state:'expired',matchingNumber:await numberFor(row.request_id),expiresAt:row.expires_ms});
     if(row.state==='consumed'||row.state==='cancelled')fail('QR_ALREADY_USED',409);
     const polled=await db.prepare("UPDATE identity_qr_request SET last_poll_ms=?,poll_count=poll_count+1 WHERE request_id=? AND requester_hash=? AND expires_ms>? AND poll_count<60 AND (last_poll_ms IS NULL OR last_poll_ms<=?)").bind(t,row.request_id,hash,t,t-2000).run();
     if(polled.meta?.changes!==1)fail('TRY_LATER',429);
     const latest=await byRef(row.request_id);
     return json({state:latest.state,matchingNumber:await numberFor(latest.request_id),expiresAt:latest.expires_ms});
    }
    if(action==='inspect'){
     if([...url.searchParams.keys()].length!==1||!url.searchParams.has('request'))fail('INVALID_REQUEST');
     await trustedOwner(getSession);const row=await byRef(url.searchParams.get('request'));
     requireLive(row,t);
     return json({requestId:row.request_id,matchingNumber:await numberFor(row.request_id),expiresAt:row.expires_ms,state:row.state,requestDevice:row.request_device});
    }
    fail('NOT_FOUND',404);
   }
   if(method!=='POST'||!validOrigin(request)||url.search)fail('FORBIDDEN',403);
   const fields=await readBody(request);
   await requestBudget();
   if(action==='start'){
    if(Object.keys(fields).length)fail('INVALID_REQUEST');
    const ip=request.headers.get('cf-connecting-ip');const network=ip&&ip.length<=64?networkKey(ip):null;if(!network)fail('QR_UNAVAILABLE',503);
    await db.batch([budget('qr-global-start',100),startNetworkBudget(await mac('qr-start-network',network))]);
    // Reference/token hashes for expired requests retained at most until a
    // bounded later start cleanup. No day-of budget refunds.
    await db.batch([
     db.prepare('DELETE FROM identity_qr_request WHERE request_id IN (SELECT request_id FROM identity_qr_request WHERE expires_ms<? LIMIT 100)').bind(t-86400000),
     db.prepare('DELETE FROM identity_qr_budget WHERE rowid IN (SELECT rowid FROM identity_qr_budget WHERE day<? LIMIT 100)').bind(new Date(t-8*86400000).toISOString().slice(0,10))
    ]);
    const ref=b64(crypto.getRandomValues(new Uint8Array(32))),token=rand(),hash=await mac('qr-requester-token',token);
    const existing=cookieFrom(request);
    const stmts=[];
    if(/^[a-f0-9]{64}$/.test(existing??''))stmts.push(db.prepare("UPDATE identity_qr_request SET state='cancelled' WHERE requester_hash=? AND state IN ('pending','approved')").bind(await mac('qr-requester-token',existing)));
    stmts.push(db.prepare("INSERT INTO identity_qr_request(request_id,requester_hash,request_device,created_ms,expires_ms,state) VALUES(?,?,?,?,?,'pending')").bind(ref,hash,coarseDevice(request.headers.get('user-agent')??''),t,t+TTL));
    await db.batch(stmts);
    return cookieResponse({requestId:ref,matchingNumber:await numberFor(ref),expiresAt:t+TTL},token,300);
   }
   if(action==='cancel'){
    if(Object.keys(fields).length)fail('INVALID_REQUEST');const {row,hash}=await requester(request);
    await db.prepare("UPDATE identity_qr_request SET state='cancelled',challenge=NULL,challenge_expires_ms=NULL WHERE request_id=? AND requester_hash=? AND state IN ('pending','approved')").bind(row.request_id,hash).run();
    return cookieResponse({ok:true},'',0);
   }
   const owner=await trustedOwner(getSession);
   if(action==='options'||action==='confirm'||action==='deny'){
    const keys=action==='confirm'?['credential','matchingNumber','requestId']:['matchingNumber','requestId'];
    if(Object.keys(fields).sort().join(',')!==keys.join(','))fail('INVALID_REQUEST');
    const row=await byRef(fields.requestId);requireLive(row,t);await requireMatch(fields,row);
    if(action==='deny'){
     if(row.state==='approved'&&row.approver_session_id!==owner.sid)fail('QR_ALREADY_USED',409);
     const denied=await db.prepare("UPDATE identity_qr_request SET state='denied',challenge=NULL,challenge_expires_ms=NULL WHERE request_id=? AND expires_ms>? AND (state='pending' OR state='approved' AND approver_user_id=? AND approver_session_id=?)").bind(row.request_id,t,owner.uid,owner.sid).run();
     if(denied.meta?.changes!==1)fail('QR_ALREADY_USED',409);
     return json({ok:true,state:'denied'});
    }
    if(row.state!=='pending')fail('QR_ALREADY_USED',409);
    if(action==='options'){
     const options=await generateAuthenticationOptions({rpID:RP,allowCredentials:[{id:owner.credential_id}],userVerification:'required'});
     const expiresAt=Math.min(row.expires_ms,t+CHALLENGE_TTL);
     const result=await db.batch([
      budget(await mac('qr-approval-options',owner.uid),20),
      db.prepare("UPDATE identity_qr_request SET approver_user_id=?,approver_session_id=?,approver_credential_id=?,policy_epoch=?,challenge=?,challenge_expires_ms=?,option_count=option_count+1,assertion_attempts=0 WHERE request_id=? AND state='pending' AND expires_ms>? AND option_count<3 AND (approver_session_id IS NULL OR approver_session_id=? OR challenge_expires_ms<=?) AND "+liveTrustSql(owner.kind)).bind(owner.uid,owner.sid,owner.credential_id,owner.epoch,options.challenge,expiresAt,row.request_id,t,owner.sid,t,...liveTrustArgs(owner,t))
     ]);
     if(result[1].meta?.changes!==1)fail('QR_ALREADY_USED',409);
     return json({options,expiresAt});
    }
    if(row.approver_user_id!==owner.uid||row.approver_session_id!==owner.sid||row.approver_credential_id!==owner.credential_id||row.policy_epoch!==owner.epoch||!row.challenge||row.challenge_expires_ms<=t||row.assertion_attempts>=5||fields.credential?.id!==owner.credential_id||crossOriginCredential(fields.credential))fail('INVALID_DEVICE_PROOF');
    let result;try{result=await verifyAuthenticationResponse({response:fields.credential,expectedChallenge:row.challenge,expectedOrigin:CLOUD,expectedRPID:RP,requireUserVerification:true,credential:{id:owner.credential_id,publicKey:unb64(owner.credential_key),counter:owner.credential_counter}});}catch{}
    if(!result?.verified||!result.authenticationInfo?.userVerified){
     await db.prepare("UPDATE identity_qr_request SET assertion_attempts=assertion_attempts+1 WHERE request_id=? AND state='pending' AND challenge=? AND approver_session_id=? AND assertion_attempts<5").bind(row.request_id,row.challenge,owner.sid).run();fail('INVALID_DEVICE_PROOF');
    }
    const nonce=rand();
    const changed=await db.batch([
     db.prepare("UPDATE identity_qr_request SET state='approved',approval_nonce=?,approved_ms=?,challenge=NULL,challenge_expires_ms=NULL WHERE request_id=? AND state='pending' AND challenge=? AND challenge_expires_ms>? AND expires_ms>? AND assertion_attempts<5 AND approver_user_id=? AND approver_session_id=? AND policy_epoch=? AND "+liveTrustSql(owner.kind)+" AND EXISTS(SELECT 1 FROM "+credentialTable(owner.kind)+" WHERE user_id=? AND credential_id=? AND credential_counter=?)").bind(nonce,t,row.request_id,row.challenge,t,t,owner.uid,owner.sid,owner.epoch,...liveTrustArgs(owner,t),owner.uid,owner.credential_id,owner.credential_counter),
     db.prepare("UPDATE "+credentialTable(owner.kind)+" SET credential_counter=? WHERE user_id=? AND credential_id=? AND credential_counter=? AND EXISTS(SELECT 1 FROM identity_qr_request WHERE request_id=? AND state='approved' AND approval_nonce=?)").bind(result.authenticationInfo.newCounter,owner.uid,owner.credential_id,owner.credential_counter,row.request_id,nonce)
    ]);
    if(changed.some(x=>x.meta?.changes!==1))fail('INVALID_DEVICE_PROOF');
    return json({ok:true,state:'approved'});
   }
   fail('NOT_FOUND',404);
  }catch(error){return mapped(error);}
 }
 const plugin={id:'diamond-qr-signin',endpoints:{
  diamondQrRedeem:createAuthEndpoint('/diamond-qr/redeem',{method:'POST',body:z.object({trustThisDevice:z.boolean().optional()}).strict()},async ctx=>{
   const reject=(code,status=400)=>{throw new APIError(errorStatus[status]??'BAD_REQUEST',{code,message:code});};
   if(!configured)reject('QR_UNAVAILABLE',503);
   if(!validOrigin(ctx.request)||ctx.request.headers.get('content-type')!=='application/json')reject('FORBIDDEN',403);
   ctx.setHeader('cache-control','no-store');
   let row,hash,t=now();
   try{await requestBudget();({row,hash}=await requester(ctx.request));requireLive(row,t);}catch(error){reject(error.qrCode??(/qr_daily_budget/.test(String(error?.message))?'TRY_LATER':'QR_UNAVAILABLE'),error.qrStatus??(/qr_daily_budget/.test(String(error?.message))?429:503));}
   if(row.state!=='approved')reject('QR_NOT_APPROVED',409);
   const owner={uid:row.approver_user_id,sid:row.approver_session_id,epoch:row.policy_epoch,credential_id:row.approver_credential_id};
   if(!owner.uid||!owner.sid)reject('TRUSTED_DEVICE_REQUIRED',403);
   if(await nativeVerified(owner.uid))owner.kind='native';
   else {const legacy=await legacyCredentialFor(owner.uid);if(!legacy||legacy.credential_id!==owner.credential_id||legacy.policy_epoch!==owner.epoch)reject('TRUSTED_DEVICE_REQUIRED',403);owner.kind='legacy';}
   // Atomic requester-cookie proof, still-approved same account/epoch/live
   // trusted approver, one-use transition. No session before this succeeds.
   const consumed=await db.prepare("UPDATE identity_qr_request SET state='consumed',consumed_ms=? WHERE request_id=? AND requester_hash=? AND state='approved' AND expires_ms>? AND approver_user_id=? AND approver_session_id=? AND policy_epoch=? AND "+liveTrustSql(owner.kind)).bind(t,row.request_id,hash,t,owner.uid,owner.sid,owner.epoch,...liveTrustArgs(owner,t)).run();
   if(consumed.meta?.changes!==1)reject('QR_NOT_APPROVED',409);
   const user=await ctx.context.adapter.findOne({model:'user',where:[{field:'id',value:owner.uid}]});
   if(!user)reject('QR_UNAVAILABLE',503);
   const issued=await issueQrSession(ctx,user.id,owner.epoch,owner.kind,ctx.body.trustThisDevice===true);
   if(!issued)reject('QR_UNAVAILABLE',503);
   await setSessionCookie(ctx,{session:issued.session,user});
   ctx.setCookie(COOKIE,'',{...cookieOptions,maxAge:0});
   return ctx.json({ok:true,...issued.trustResult});
  })
 }};
 return {handle,plugin};
}

