import {generateRegistrationOptions,verifyRegistrationResponse,generateAuthenticationOptions,verifyAuthenticationResponse} from '@simplewebauthn/server';
const CLOUD='https://diamondcloud.pages.dev',RP='diamondcloud.pages.dev',TTL=600000,PROOF_TTL=300000,CHALLENGE_TTL=120000;
const headers={'cache-control':'no-store','x-content-type-options':'nosniff'};
const json=(body,status=200)=>Response.json(body,{status,headers});
const fail=(code,status=400)=>{throw Object.assign(new Error(code),{legacyQrCode:code,legacyQrStatus:status});};
const utf8=new TextEncoder(),b64=v=>btoa(String.fromCharCode(...v)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const unb64=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
const rand=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
const equal=(a,b)=>{if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0;};
function code(){const a=new Uint32Array(1),limit=4294000000;do{crypto.getRandomValues(a)}while(a[0]>=limit);return String(a[0]%1000000).padStart(6,'0');}
const emailOk=e=>typeof e==='string'&&e.length<255&&/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)&&!/@(?:diamond\.com|identity\.diamond\.invalid)$/i.test(e);
export const legacyQrSecretReady=s=>typeof s==='string'&&/^[a-f0-9]{64}$/i.test(s);
const safeRead=req=>!['cross-site','same-site'].includes(req.headers.get('sec-fetch-site'))&&(!req.headers.get('origin')||req.headers.get('origin')===CLOUD);
const safeWrite=req=>req.headers.get('origin')===CLOUD&&safeRead(req)&&req.headers.get('content-type')==='application/json';
const exact=(body,keys)=>Object.keys(body).sort().join(',')===keys.sort().join(',');
async function readBody(request,limit=24000){
 if(!request.body)fail('INVALID_REQUEST');
 const length=request.headers.get('content-length');if(length&&(!/^\d+$/.test(length)||Number(length)>limit))fail('INVALID_REQUEST');
 const reader=request.body.getReader(),parts=[];let total=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>limit){await reader.cancel();fail('INVALID_REQUEST');}parts.push(value);}}finally{reader.releaseLock();}
 try{const bytes=new Uint8Array(total);let offset=0;for(const p of parts){bytes.set(p,offset);offset+=p.byteLength;}const body=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));if(!body||typeof body!=='object'||Array.isArray(body))fail('INVALID_REQUEST');return body;}catch{fail('INVALID_REQUEST');}
}
const crossOriginCredential=response=>{try{const data=JSON.parse(new TextDecoder().decode(unb64(response.response.clientDataJSON)));return data.crossOrigin===true||typeof data.topOrigin!=='undefined';}catch{return true;}};
export function createLegacyQrSender({apiKey,from,fetcher=fetch}={}){
 if(typeof apiKey!=='string'||apiKey.length<20||!emailOk(from))return null;
 return async ({email,code,requestId})=>{
  if(!emailOk(email)||!/^\d{6}$/.test(code)||!/^[a-f0-9-]{36}$/i.test(requestId))return false;
  try{
   const result=await fetcher('https://api.brevo.com/v3/smtp/email',{method:'POST',redirect:'manual',signal:AbortSignal.timeout(10000),headers:{'api-key':apiKey,'content-type':'application/json',accept:'application/json'},body:JSON.stringify({sender:{email:from,name:'DIAMOND Identity'},to:[{email}],subject:'Authorize your DIAMOND QR passkey',textContent:'Your DIAMOND QR passkey enrollment code is '+code+'. Only enter it when you are intentionally creating or replacing a QR sign-in passkey in DIAMOND Cloud. It expires in 10 minutes. Never share this code. If you did not request it, ignore this email.',headers:{IdempotencyKey:requestId},tags:['diamond-qr-passkey-enrollment']})});
   if(result.status!==201)return false;
   const data=await result.json();return typeof data?.messageId==='string'&&data.messageId.length>0;
  }catch{return false;}
 };
}
export function createLegacyQr({db,enabled=false,secret,send,now=()=>Date.now()}){
 const configured=enabled&&legacyQrSecretReady(secret);
 let key;
 async function mac(...parts){key??=crypto.subtle.importKey('raw',Uint8Array.from(secret.match(/.{2}/g),x=>parseInt(x,16)),{name:'HMAC',hash:'SHA-256'},false,['sign']);return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',await key,utf8.encode(JSON.stringify(parts)))),b=>b.toString(16).padStart(2,'0')).join('');}
 const day=()=>new Date(now()).toISOString().slice(0,10);
 const verifiedLegacy=async uid=>{
  if(!configured)return false;
  const user=await db.prepare('SELECT id,email,emailVerified FROM user WHERE id=?').bind(uid).first();return !!user&&emailOk(user.email)&&(user.emailVerified===1||user.emailVerified===true);
 };
 async function credentialFor(uid){
  if(!configured||!await verifiedLegacy(uid))return null;
  return await db.prepare('SELECT q.credential_id,q.credential_key,q.credential_counter,q.policy_epoch FROM identity_legacy_qr_passkey q JOIN identity_signin_policy p ON p.user_id=q.user_id AND p.epoch=q.policy_epoch WHERE q.user_id=?').bind(uid).first();
 }
 const liveTrust="EXISTS(SELECT 1 FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id JOIN identity_signin_policy p ON p.user_id=t.user_id JOIN user u ON u.id=t.user_id AND u.emailVerified=1 WHERE t.user_id=? AND t.session_id=? AND p.epoch=? AND u.email=? AND datetime(s.expiresAt)>datetime(?))";
 const trustArgs=(owner,t)=>[owner.uid,owner.sid,owner.epoch,owner.email,new Date(t).toISOString()];
 async function ownerOf(auth){
  const session=await auth.api.getSession({headers:auth.request.headers,query:{disableCookieCache:true}});
  const uid=session?.user?.id,sid=session?.session?.id,email=session?.user?.email;
  if(typeof uid!=='string'||typeof sid!=='string'||session?.session?.userId!==uid)fail('AUTHENTICATION_REQUIRED',401);
  if(!emailOk(email)||session.user.emailVerified!==true||!await verifiedLegacy(uid))return {uid,sid,email,eligible:false,trusted:false};
  const trust=await db.prepare('SELECT p.epoch FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id JOIN identity_signin_policy p ON p.user_id=t.user_id WHERE t.user_id=? AND t.session_id=? AND datetime(s.expiresAt)>datetime(?)').bind(uid,sid,new Date(now()).toISOString()).first();
  return {uid,sid,email,username:session.user.username,name:session.user.name,eligible:true,trusted:!!trust,epoch:trust?.epoch};
 }
 async function passwordProof(auth,owner,password){
  if(typeof password!=='string'||password.length<1||password.length>128)fail('INVALID_REQUEST');
  const ctx=await auth.$context,account=await ctx.internalAdapter.findCredentialAccount(owner.uid);
  if(!account?.password){await ctx.password.hash(password);fail('INVALID_CREDENTIALS',401);}
  if(!await ctx.password.verify({hash:account.password,password}))fail('INVALID_CREDENTIALS',401);
  return mac('legacy-qr-password-stamp',account.password);
 }
 async function enrollmentOf(auth,owner,state){
  const row=await db.prepare('SELECT * FROM identity_legacy_qr_enrollment WHERE session_id=? AND user_id=? AND email=? AND policy_epoch=? AND state=? AND expires_ms>? AND attempts<5').bind(owner.sid,owner.uid,owner.email,owner.epoch,state,now()).first();
  if(!row)fail('INVALID_OR_EXPIRED_PROOF');
  const ctx=await auth.$context,account=await ctx.internalAdapter.findCredentialAccount(owner.uid);
  if(!account?.password||!equal(row.password_stamp,await mac('legacy-qr-password-stamp',account.password)))fail('INVALID_OR_EXPIRED_PROOF');
  return row;
 }
 async function handle(request,auth){
  if(!configured)return json({error:'LEGACY_QR_UNAVAILABLE'},503);
  const url=new URL(request.url),action=url.pathname.split('/').at(-1),t=now();
  try{
   if(url.search)fail('INVALID_REQUEST');
   if(request.method==='GET'?!safeRead(request):request.method!=='POST'||!safeWrite(request))fail('FORBIDDEN',403);
   const owner=await ownerOf({api:auth.api,request});
   await db.batch([
    db.prepare("INSERT INTO identity_qr_budget(scope,day,count,ceiling) VALUES('qr-global-actions',?,1,5000) ON CONFLICT(scope,day) DO UPDATE SET count=count+1").bind(day()),
    db.prepare("INSERT INTO identity_qr_budget(scope,day,count,ceiling) VALUES(?,?,1,100) ON CONFLICT(scope,day) DO UPDATE SET count=count+1").bind(await mac('legacy-qr-action',owner.uid),day())
   ]);
   if(request.method==='GET'&&action==='status'){
    const current=owner.trusted?await credentialFor(owner.uid):null;
    const pending=owner.trusted?await db.prepare("SELECT state,expires_ms FROM identity_legacy_qr_enrollment WHERE session_id=? AND user_id=? AND policy_epoch=? AND state IN ('sent','proved','registered') AND attempts<5 AND expires_ms>?").bind(owner.sid,owner.uid,owner.epoch,t).first():null;
    return json({eligible:owner.eligible,needsTrustedDevice:owner.eligible&&!owner.trusted,enrolled:!!current,pending:!!pending,stage:pending?.state??(current?'complete':'idle'),expiresAt:pending?.expires_ms??null});
   }
   if(!owner.eligible||!owner.trusted)fail('TRUSTED_DEVICE_REQUIRED',403);
   if(request.method!=='POST')fail('NOT_FOUND',404);
   const fields=await readBody(request);
   if(action==='start'){
    if(typeof send!=='function')fail('DELIVERY_UNAVAILABLE',503);
    if(!exact(fields,['password']))fail('INVALID_REQUEST');
    const stamp=await passwordProof(auth,owner,fields.password),id=crypto.randomUUID(),secretCode=code(),hash=await mac('legacy-qr-email-code',id,owner.uid,owner.sid,owner.email,secretCode),d=day(),scope=await mac('legacy-qr-email-account',owner.uid);
    const result=await db.batch([
     db.prepare('INSERT OR IGNORE INTO identity_email_budget(day,reserved_count) VALUES(?,0)').bind(d),
     db.prepare("INSERT OR IGNORE INTO identity_legacy_qr_email_budget(scope,day,count,ceiling) VALUES('global',?,0,50)").bind(d),
     db.prepare('INSERT OR IGNORE INTO identity_legacy_qr_email_budget(scope,day,count,ceiling) VALUES(?,?,0,3)').bind(scope,d),
     db.prepare("INSERT INTO identity_legacy_qr_enrollment(session_id,user_id,email,policy_epoch,password_stamp,request_id,code_hash,created_ms,expires_ms,state) SELECT ?,?,?,?,?,?,?,?,?,'reserved' WHERE (SELECT reserved_count FROM identity_email_budget WHERE day=?)<200 AND (SELECT count FROM identity_legacy_qr_email_budget WHERE scope='global' AND day=?)<50 AND (SELECT count FROM identity_legacy_qr_email_budget WHERE scope=? AND day=?)<3 AND "+liveTrust+" ON CONFLICT(session_id) DO UPDATE SET email=excluded.email,policy_epoch=excluded.policy_epoch,password_stamp=excluded.password_stamp,request_id=excluded.request_id,code_hash=excluded.code_hash,created_ms=excluded.created_ms,expires_ms=excluded.expires_ms,state='reserved',attempts=0,challenge=NULL,challenge_kind=NULL,challenge_expires_ms=NULL,option_count=0,credential_id=NULL,credential_key=NULL,credential_counter=NULL,consumed_nonce=NULL WHERE identity_legacy_qr_enrollment.created_ms<=?").bind(owner.sid,owner.uid,owner.email,owner.epoch,stamp,id,hash,t,t+TTL,d,d,scope,d,...trustArgs(owner,t),t-60000),
     db.prepare("UPDATE identity_email_budget SET reserved_count=reserved_count+1 WHERE day=? AND EXISTS(SELECT 1 FROM identity_legacy_qr_enrollment WHERE session_id=? AND request_id=? AND state='reserved')").bind(d,owner.sid,id),
     db.prepare("UPDATE identity_legacy_qr_email_budget SET count=count+1 WHERE scope='global' AND day=? AND EXISTS(SELECT 1 FROM identity_legacy_qr_enrollment WHERE session_id=? AND request_id=? AND state='reserved')").bind(d,owner.sid,id),
     db.prepare("UPDATE identity_legacy_qr_email_budget SET count=count+1 WHERE scope=? AND day=? AND EXISTS(SELECT 1 FROM identity_legacy_qr_enrollment WHERE session_id=? AND request_id=? AND state='reserved')").bind(scope,d,owner.sid,id)
    ]);
    if(result.slice(3).some(x=>x.meta?.changes!==1))fail('TRY_LATER',429);
    const accepted=await send({email:owner.email,code:secretCode,requestId:id});
    const changed=await db.prepare("UPDATE identity_legacy_qr_enrollment SET state=? WHERE session_id=? AND request_id=? AND state='reserved'").bind(accepted?'sent':'failed',owner.sid,id).run();
    if(!accepted||changed.meta?.changes!==1)fail('DELIVERY_UNAVAILABLE',503);
    return json({accepted:true,expiresAt:t+TTL});
   }
   if(action==='confirm'){
    if(!exact(fields,['code'])||typeof fields.code!=='string'||!/^\d{6}$/.test(fields.code))fail('INVALID_REQUEST');
    const row=await enrollmentOf(auth,owner,'sent');
    const hash=await mac('legacy-qr-email-code',row.request_id,owner.uid,owner.sid,owner.email,fields.code);
    if(!equal(hash,row.code_hash)){
     await db.prepare("UPDATE identity_legacy_qr_enrollment SET attempts=attempts+1 WHERE session_id=? AND request_id=? AND state='sent' AND attempts<5 AND expires_ms>?").bind(owner.sid,row.request_id,t).run();fail('INVALID_OR_EXPIRED_CODE');
    }
    const expiresAt=Math.min(row.expires_ms,t+PROOF_TTL);
    const result=await db.prepare("UPDATE identity_legacy_qr_enrollment SET state='proved',expires_ms=?,code_hash='',attempts=0 WHERE session_id=? AND request_id=? AND state='sent' AND attempts<5 AND expires_ms>? AND code_hash=? AND "+liveTrust).bind(expiresAt,owner.sid,row.request_id,t,hash,...trustArgs(owner,t)).run();
    if(result.meta?.changes!==1)fail('INVALID_OR_EXPIRED_CODE');return json({ok:true,requiresPasskey:true,expiresAt});
   }
   if(action==='registration-options'){
    if(!exact(fields,[]))fail('INVALID_REQUEST');const row=await enrollmentOf(auth,owner,'proved');
    if(row.option_count>=5)fail('TRY_LATER',429);
    const previous=await db.prepare('SELECT credential_id FROM identity_legacy_qr_passkey WHERE user_id=?').bind(owner.uid).first();
    const options=await generateRegistrationOptions({rpName:'DIAMOND Cloud',rpID:RP,userID:utf8.encode(owner.uid),userName:owner.username,userDisplayName:owner.name||owner.username,attestationType:'none',supportedAlgorithmIDs:[-7],authenticatorSelection:{residentKey:'required',userVerification:'required'},excludeCredentials:previous?[{id:previous.credential_id}]:[]});
    const changed=await db.prepare("UPDATE identity_legacy_qr_enrollment SET challenge=?,challenge_kind='registration',challenge_expires_ms=?,option_count=option_count+1 WHERE session_id=? AND request_id=? AND state='proved' AND option_count<5 AND expires_ms>?").bind(options.challenge,Math.min(t+CHALLENGE_TTL,row.expires_ms),owner.sid,row.request_id,t).run();
    if(changed.meta?.changes!==1)fail('INVALID_OR_EXPIRED_PROOF');return json({options});
   }
   if(action==='register-passkey'){
    const row=await enrollmentOf(auth,owner,'proved');
    if(row.challenge_kind!=='registration'||!row.challenge||row.challenge_expires_ms<=t||crossOriginCredential(fields))fail('INVALID_DEVICE_PROOF');
    let result;try{result=await verifyRegistrationResponse({response:fields,expectedChallenge:row.challenge,expectedOrigin:CLOUD,expectedRPID:RP,requireUserVerification:true,requireUserPresence:true,supportedAlgorithmIDs:[-7]});}catch{}
    if(!result?.verified||!result.registrationInfo?.userVerified){await db.prepare("UPDATE identity_legacy_qr_enrollment SET attempts=attempts+1 WHERE session_id=? AND request_id=? AND state='proved' AND challenge=? AND attempts<5").bind(owner.sid,row.request_id,row.challenge).run();fail('INVALID_DEVICE_PROOF');}
    const cred=result.registrationInfo.credential;
    if(await db.prepare('SELECT 1 AS ok FROM identity_native_account WHERE credential_id=? UNION ALL SELECT 1 FROM identity_legacy_qr_passkey WHERE credential_id=? LIMIT 1').bind(cred.id,cred.id).first())fail('INVALID_DEVICE_PROOF');
    const changed=await db.prepare("UPDATE identity_legacy_qr_enrollment SET state='registered',credential_id=?,credential_key=?,credential_counter=?,challenge=NULL,challenge_kind=NULL,challenge_expires_ms=NULL,option_count=0,attempts=0 WHERE session_id=? AND request_id=? AND state='proved' AND challenge=? AND challenge_expires_ms>? AND expires_ms>?").bind(cred.id,b64(cred.publicKey),cred.counter,owner.sid,row.request_id,row.challenge,t,t).run();
    if(changed.meta?.changes!==1)fail('INVALID_DEVICE_PROOF');return json({ok:true,requiresAssertion:true});
   }
   if(action==='assertion-options'){
    if(!exact(fields,[]))fail('INVALID_REQUEST');const row=await enrollmentOf(auth,owner,'registered');
    if(row.option_count>=5)fail('TRY_LATER',429);
    const options=await generateAuthenticationOptions({rpID:RP,allowCredentials:[{id:row.credential_id}],userVerification:'required'});
    const changed=await db.prepare("UPDATE identity_legacy_qr_enrollment SET challenge=?,challenge_kind='assertion',challenge_expires_ms=?,option_count=option_count+1 WHERE session_id=? AND request_id=? AND state='registered' AND option_count<5 AND expires_ms>?").bind(options.challenge,Math.min(row.expires_ms,t+CHALLENGE_TTL),owner.sid,row.request_id,t).run();
    if(changed.meta?.changes!==1)fail('INVALID_OR_EXPIRED_PROOF');return json({options});
   }
   if(action==='verify-passkey'){
    const row=await enrollmentOf(auth,owner,'registered');
    if(row.challenge_kind!=='assertion'||!row.challenge||row.challenge_expires_ms<=t||fields.id!==row.credential_id||crossOriginCredential(fields))fail('INVALID_DEVICE_PROOF');
    let result;try{result=await verifyAuthenticationResponse({response:fields,expectedChallenge:row.challenge,expectedOrigin:CLOUD,expectedRPID:RP,requireUserVerification:true,credential:{id:row.credential_id,publicKey:unb64(row.credential_key),counter:row.credential_counter}});}catch{}
    if(!result?.verified||!result.authenticationInfo?.userVerified){await db.prepare("UPDATE identity_legacy_qr_enrollment SET attempts=attempts+1 WHERE session_id=? AND request_id=? AND state='registered' AND challenge=? AND attempts<5").bind(owner.sid,row.request_id,row.challenge).run();fail('INVALID_DEVICE_PROOF');}
    const nonce=rand();
    const changes=await db.batch([
     db.prepare("UPDATE identity_legacy_qr_enrollment SET state='consumed',consumed_nonce=?,challenge=NULL,challenge_kind=NULL,challenge_expires_ms=NULL,credential_counter=? WHERE session_id=? AND request_id=? AND state='registered' AND challenge=? AND challenge_expires_ms>? AND expires_ms>? AND attempts<5 AND "+liveTrust).bind(nonce,result.authenticationInfo.newCounter,owner.sid,row.request_id,row.challenge,t,t,...trustArgs(owner,t)),
     db.prepare("INSERT INTO identity_legacy_qr_passkey(user_id,credential_id,credential_key,credential_counter,policy_epoch,enrolled_ms) SELECT user_id,credential_id,credential_key,credential_counter,policy_epoch,? FROM identity_legacy_qr_enrollment WHERE session_id=? AND request_id=? AND state='consumed' AND consumed_nonce=? ON CONFLICT(user_id) DO UPDATE SET credential_id=excluded.credential_id,credential_key=excluded.credential_key,credential_counter=excluded.credential_counter,policy_epoch=excluded.policy_epoch,enrolled_ms=excluded.enrolled_ms").bind(t,owner.sid,row.request_id,nonce),
     db.prepare("UPDATE identity_qr_request SET state='cancelled',challenge=NULL,challenge_expires_ms=NULL WHERE approver_user_id=? AND state IN ('pending','approved') AND EXISTS(SELECT 1 FROM identity_legacy_qr_enrollment WHERE session_id=? AND request_id=? AND state='consumed' AND consumed_nonce=?)").bind(owner.uid,owner.sid,row.request_id,nonce)
    ]);
    if(changes.slice(0,2).some(x=>x.meta?.changes!==1))fail('INVALID_DEVICE_PROOF');return json({ok:true,enrolled:true});
   }
   if(action==='revoke'){
    if(!exact(fields,['password']))fail('INVALID_REQUEST');await passwordProof(auth,owner,fields.password);
    await db.batch([db.prepare("UPDATE identity_qr_request SET state='cancelled',challenge=NULL,challenge_expires_ms=NULL WHERE approver_user_id=? AND state IN ('pending','approved') AND "+liveTrust).bind(owner.uid,...trustArgs(owner,t)),db.prepare('DELETE FROM identity_legacy_qr_passkey WHERE user_id=? AND '+liveTrust).bind(owner.uid,...trustArgs(owner,t)),db.prepare('DELETE FROM identity_legacy_qr_enrollment WHERE user_id=? AND '+liveTrust).bind(owner.uid,...trustArgs(owner,t))]);
    return json({ok:true,enrolled:false});
   }
   fail('NOT_FOUND',404);
  }catch(error){if(error?.legacyQrStatus)return json({error:error.legacyQrCode},error.legacyQrStatus);if(/qr_daily_budget|legacy_qr_daily_budget/.test(String(error?.message)))return json({error:'TRY_LATER'},429);return json({error:'LEGACY_QR_UNAVAILABLE'},503);}
 }
 return {handle,credentialFor,configured};
}

