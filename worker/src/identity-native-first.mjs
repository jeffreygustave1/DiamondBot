import { parsePublicSignInIdentifier, publicIdentifierMessage } from './identity-signin-identifier.mjs';
import { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';
import { createAuthEndpoint, APIError } from 'better-auth/api';
import { setSessionCookie } from 'better-auth/cookies';
import { z } from 'zod';
import { isIP } from 'node:net';
const CLOUD='https://diamondcloud.pages.dev', RP='diamondcloud.pages.dev', COOKIE='__Host-diamond-native-bootstrap', RETURN_COOKIE='__Host-diamond-native-return', RECOVERY_COOKIE='__Host-diamond-native-recovery';
const ONBOARD_SUBJECT='Secure your DIAMOND account';
const ONBOARD_BODY='Welcome to DIAMOND. You are signed in with limited access. Secure your account by creating a passkey and confirming it with your device PIN, fingerprint or face recognition. Once secured, future DIAMOND sign-ins use a six-digit code in DIAMOND Mail or your enrolled passkey. No outside email is required.';
const TTL=15*60000, CHALLENGE_TTL=120000, ACTIVATION_TTL=300000;
const sessionCookieOptions={path:'/',secure:true,httpOnly:true,sameSite:'strict'};
const headers={'cache-control':'no-store','x-content-type-options':'nosniff'};
const json=(body,status=200)=>Response.json(body,{status,headers});
const rand=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
const b64=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const unb64=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),x=>x.charCodeAt(0));
const eq=(a,b)=>{if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let x=0;for(let i=0;i<a.length;i++)x|=a.charCodeAt(i)^b.charCodeAt(i);return x===0;};
async function mac(secret,...parts){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(parts)))),b=>b.toString(16).padStart(2,'0')).join('');}
const codeFor=async(secret,id,uid,sid)=>String(BigInt('0x'+await mac(secret,'native-activate-v1',id,uid,sid))%1000000n).padStart(6,'0');
export const nativePlaceholder=email=>typeof email==='string'&&/@identity\.diamond\.invalid$/i.test(email);
function cookieFrom(req){const pairs=(req.headers.get('cookie')??'').split(';').map(x=>x.trim());const matching=pairs.filter(x=>x.startsWith(COOKIE+'='));return matching.length===1?matching[0].slice(COOKIE.length+1):null;}
function cookieResponse(body,token,maxAge=TTL/1000){return Response.json(body,{headers:{...headers,'set-cookie':COOKIE+'='+token+'; Max-Age='+maxAge+'; Path=/; Secure; HttpOnly; SameSite=Strict'}});}
async function bodyOf(request,limit=24000){
 if(!request.body||request.headers.get('content-type')!=='application/json')throw Error();
 const length=request.headers.get('content-length');if(length&&(!/^\d+$/.test(length)||Number(length)>limit))throw Error();
 const reader=request.body.getReader(),chunks=[];let total=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>limit){await reader.cancel();throw Error();}chunks.push(value);}}finally{reader.releaseLock();}
 const bytes=new Uint8Array(total);let at=0;for(const chunk of chunks){bytes.set(chunk,at);at+=chunk.byteLength;}
 const body=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));if(!body||Array.isArray(body)||typeof body!=='object')throw Error();return body;
}
const empty=body=>Object.keys(body).length===0;
const crossOriginCredential=response=>{
 try{const client=JSON.parse(new TextDecoder().decode(unb64(response.response.clientDataJSON)));return client.crossOrigin===true||typeof client.topOrigin!=='undefined';}catch{return true;}
};
function networkKey(ip){
 const version=isIP(ip);
 if(version===4)return 'ipv4:'+ip;
 if(version!==6)return null;
 const lower=ip.toLowerCase();
 // Normalize IPv4-mapped addresses to the same IPv4 budget.
 if(lower.startsWith('::ffff:')&&isIP(lower.slice(7))===4)return 'ipv4:'+lower.slice(7);
 if(lower.includes('.'))return null;
 const halves=lower.split('::'),left=halves[0]?halves[0].split(':'):[],right=halves.length===2&&halves[1]?halves[1].split(':'):[];
 const groups=halves.length===2?[...left,...Array(8-left.length-right.length).fill('0'),...right]:left;
 if(groups.length!==8)return null;
 // Temporary IPv6 interface IDs share one /64 budget.
 return 'ipv6:'+groups.slice(0,4).map(h=>parseInt(h,16).toString(16)).join(':');
}
export function createNativeFirst({db,enabled=false,onboardingEnabled=false,secret,authOrigin,resolveEmailAlias=async()=>null,fullIdRequired=false,now=()=>Date.now()}){
 const configured=enabled&&typeof secret==='string'&&secret.length>=32;
 let permitEmail=null,permitNativeUser=null,permitNativePurpose=null,permitNativeEpoch=null,permitNativeCredential=null;
 // Only internal native signup may create an account in the reserved namespace.
 const checkUserCreate=user=>{
  if(nativePlaceholder(user.email)&&(!configured||user.email!==permitEmail))throw new APIError('BAD_REQUEST',{code:'RESERVED_IDENTITY_EMAIL',message:'RESERVED_IDENTITY_EMAIL'});
 };
 const nativeVerified=async uid=>configured&&!!await db.prepare('SELECT 1 AS ok FROM identity_native_account WHERE user_id=?').bind(uid).first();
 const beforeSession=async session=>{
  // When disabled, the DB trigger still blocks accidentally reenabled standard sign-in.
  // Skip additional production reads until the candidate is deliberately enabled.
  if(!configured)return false;
  const user=await db.prepare('SELECT email FROM user WHERE id=?').bind(session.userId).first();
  if(!nativePlaceholder(user?.email))return false;
  if(permitNativeUser===session.userId&&await nativeVerified(session.userId)){
   const p=await db.prepare('SELECT epoch FROM identity_signin_policy WHERE user_id=?').bind(session.userId).first();
   const native=await db.prepare('SELECT credential_id FROM identity_native_account WHERE user_id=?').bind(session.userId).first();
   if(!p||p.epoch!==permitNativeEpoch||native?.credential_id!==permitNativeCredential)throw new APIError('FORBIDDEN',{code:'NATIVE_DEVICE_PROOF_REQUIRED',message:'NATIVE_DEVICE_PROOF_REQUIRED'});
   const purpose=permitNativePurpose;permitNativeUser=null;permitNativePurpose=null;permitNativeEpoch=null;permitNativeCredential=null;
   await db.batch([
    db.prepare('INSERT INTO identity_native_bootstrap_grant(token,user_id,expires_ms,purpose) VALUES(?,?,?,?)').bind(session.token,session.userId,now()+30000,purpose),
    db.prepare('INSERT INTO identity_session_grant(token,user_id,expires_ms,purpose,policy_epoch) VALUES(?,?,?,?,?)').bind(session.token,session.userId,now()+30000,purpose==='passkey'?'signin':'recover',p.epoch)
   ]);
   return true;
  }
  // Genuine existing Cloud Mail MFA hook grants a returning native session;
  // database trigger requires that exact token and matching policy epoch.
  if(await nativeVerified(session.userId))return false;
  if(permitEmail!==user.email)throw new APIError('FORBIDDEN',{code:'NATIVE_DEVICE_PROOF_REQUIRED',message:'NATIVE_DEVICE_PROOF_REQUIRED'});
  permitEmail=null;
  await db.prepare("INSERT INTO identity_native_bootstrap_grant(token,user_id,expires_ms,purpose) VALUES(?,?,?,'bootstrap')").bind(session.token,session.userId,now()+30000).run();
  return true;
 };
 async function rate(bucket,max){
  const window=Math.floor(now()/60000);
  const result=await db.prepare('INSERT INTO identity_native_rate(bucket,window,count) VALUES(?,?,1) ON CONFLICT(bucket,window) DO UPDATE SET count=count+1 WHERE count<?').bind(bucket,window,max).run();
  return result.meta?.changes===1;
 }
 async function reserveStart(identifier,ip,resume=false){
  const day=new Date(now()).toISOString().slice(0,10);
  // No account reservation until all global/network/identifier budgets are
  // durably reserved. Failed or rejected attempts consume budget safely.
  if(typeof ip!=='string'||!ip||ip.length>64)return false;
  const normalizedNetwork=networkKey(ip);if(!normalizedNetwork)return false;
  const scope=resume?'resume':'signup';const network=await mac(secret,'native-start-network',scope,normalizedNetwork),name=await mac(secret,'native-start-identifier',scope,identifier);
  const results=await db.batch([
   db.prepare('INSERT INTO identity_native_start_budget(bucket,day,count) VALUES(?,?,1) ON CONFLICT(bucket,day) DO UPDATE SET count=count+1 WHERE count<?').bind(resume?'resume-global':'global',day,resume?300:100),
   db.prepare('INSERT INTO identity_native_start_budget(bucket,day,count) VALUES(?,?,1) ON CONFLICT(bucket,day) DO UPDATE SET count=count+1 WHERE count<?').bind(network,day,resume?40:10),
   db.prepare('INSERT INTO identity_native_start_budget(bucket,day,count) VALUES(?,?,1) ON CONFLICT(bucket,day) DO UPDATE SET count=count+1 WHERE count<?').bind(name,day,resume?12:5)
  ]);
  return results.every(x=>x.meta?.changes===1);
 }
 const safeOrigin=request=>request.headers.get('origin')===CLOUD&&!['cross-site','same-site'].includes(request.headers.get('sec-fetch-site'));
 const getBootstrap=async request=>{
  const token=cookieFrom(request);
  if(!/^[a-f0-9]{64}$/.test(token??''))return null;
  const hash=await mac(secret,'native-bootstrap-v1',token);
  return await db.prepare("SELECT n.*,u.username,u.name,u.email FROM identity_native_first n JOIN session s ON s.id=n.session_id AND s.userId=n.user_id JOIN user u ON u.id=n.user_id WHERE n.token_hash=? AND n.expires_ms>? AND datetime(s.expiresAt)>datetime(?) AND u.emailVerified=0 AND lower(u.email) LIKE '%@identity.diamond.invalid'").bind(hash,now(),new Date(now()).toISOString()).first();
 };
 const noticeFor=uid=>db.prepare('SELECT * FROM identity_native_onboarding_notice WHERE user_id=?').bind(uid).first();
 async function noticeOwner(request,auth){
  const provisional=await getBootstrap(request);
  if(provisional)return {uid:provisional.user_id,provisional:true,username:provisional.username,name:provisional.name,setupState:provisional.state,expiresAt:provisional.expires_ms};
  const session=await auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}});
  if(!session?.user?.id||session.session?.userId!==session.user.id||!nativePlaceholder(session.user.email)||!await nativeVerified(session.user.id))return null;
  return {uid:session.user.id,provisional:false,username:session.user.username,name:session.user.name,setupState:'activated',expiresAt:new Date(session.session.expiresAt).getTime()};
 }
 function noticeShape(notice){return {id:notice.notice_id,subject:notice.subject,body:notice.body,createdAt:new Date(notice.created_ms).toISOString(),isRead:notice.read_ms!=null,completed:notice.completed_ms!=null,kind:'native-account-onboarding',source:'DIAMOND Identity'};}
 async function getActivationResponse(row){
  if(await noticeFor(row.user_id))return json({error:'FIRST_SETUP_CODE_NOT_REQUIRED'},409);
  if(row.state!=='proven'||!row.activation_id||row.activation_expires_ms<=now()||row.activation_attempts>=5)return json({error:'DEVICE_PROOF_REQUIRED'},403);
  const code=await codeFor(secret,row.activation_id,row.user_id,row.session_id);
  return json({id:row.activation_id,code,expiresAt:row.activation_expires_ms,source:'DIAMOND Identity',kind:'native-account-activation'});
 }
 async function handle(request,auth){
  const url=new URL(request.url),path=url.pathname;
  if(!configured)return json({error:'NATIVE_SIGNUP_UNAVAILABLE'},503);
  if((path.endsWith('/status')||path.endsWith('/security-notice'))&&(request.method==='GET'||request.method==='PATCH')){
   if(url.search)return json({error:'INVALID_REQUEST'},400);
   if(['cross-site','same-site'].includes(request.headers.get('sec-fetch-site'))||request.headers.get('origin')&&request.headers.get('origin')!==CLOUD)return json({error:'FORBIDDEN'},403);
   const owner=await noticeOwner(request,auth);
   if(!owner)return json({error:'NATIVE_BOOTSTRAP_REQUIRED'},401);
   const notice=await noticeFor(owner.uid);
   if(path.endsWith('/status')){
    if(request.method!=='GET')return json({error:'METHOD_NOT_ALLOWED'},405);
    return json({authenticated:true,provisional:owner.provisional,username:owner.username,name:owner.name,setupState:owner.setupState,expiresAt:owner.expiresAt,activationMethod:notice?'device':'mail-code',securityNoticeReady:!!notice});
   }
   if(!notice)return json({error:'NOT_FOUND'},404);
   if(request.method==='PATCH'){
    if(!safeOrigin(request))return json({error:'FORBIDDEN'},403);
    let update;try{update=await bodyOf(request,256);}catch{return json({error:'INVALID_REQUEST'},400);}
    if(Object.keys(update).join(',')!=='isRead'||typeof update.isRead!=='boolean')return json({error:'INVALID_REQUEST'},400);
    await db.prepare('UPDATE identity_native_onboarding_notice SET read_ms=? WHERE user_id=?').bind(update.isRead?now():null,owner.uid).run();
    return json({message:noticeShape(await noticeFor(owner.uid))});
   }
   return json({message:noticeShape(notice)});
  }
  if(path.endsWith('/activation-code')&&request.method==='GET'){
   if(['cross-site','same-site'].includes(request.headers.get('sec-fetch-site'))||request.headers.get('origin')&&request.headers.get('origin')!==CLOUD)return json({error:'FORBIDDEN'},403);
   const row=await getBootstrap(request);return row?getActivationResponse(row):json({error:'NATIVE_BOOTSTRAP_REQUIRED'},401);
  }
  if(request.method!=='POST'||!safeOrigin(request))return json({error:'FORBIDDEN'},403);
  let fields;try{fields=await bodyOf(request);}catch{return json({error:'INVALID_REQUEST'},400);}
  const t=now();
  if(path.endsWith('/start')||path.endsWith('/resume')){
   const resume=path.endsWith('/resume');
   if(resume?Object.keys(fields).sort().join(',')!=='identifier,password'||typeof fields.identifier!=='string'||fields.identifier.length>254:Object.keys(fields).sort().join(',')!=='name,password,username'||typeof fields.name!=='string'||!fields.name.trim()||fields.name.length>100||typeof fields.username!=='string')return json({error:'INVALID_REQUEST'},400);
   let username;
   if(resume){
    const parsed=parsePublicSignInIdentifier(fields.identifier,{allowExternal:false,requireFull:fullIdRequired});
    if(parsed.error)return json({error:parsed.error,code:parsed.error,message:publicIdentifierMessage(parsed.error)},400);
    username=parsed.username;
   }else username=fields.username.toLowerCase();
   if(!/^[a-z0-9._-]{3,32}$/.test(username)||typeof fields.password!=='string'||fields.password.length<12||fields.password.length>128)return json({error:'INVALID_REQUEST'},400);
   if(!await rate(resume?'native-resume-global':'native-signup-global',resume?40:20)||!await reserveStart(username,request.headers.get('cf-connecting-ip'),resume))return json({error:'TRY_LATER'},429);
   const context=await auth.$context;
   const existing=await context.adapter.findOne({model:'user',where:[{field:'username',value:username}]});
   let email,loginPath,input;
   if(existing){
    // Resume only the exact existing *unactivated native* account with its
    // original password. No legacy claim or activation reset.
    if(!nativePlaceholder(existing.email)||existing.emailVerified||await nativeVerified(existing.id))return json({error:'NATIVE_SIGNUP_REJECTED'},400);
    const credential=await context.internalAdapter.findCredentialAccount(existing.id);
    if(!credential?.password||!await context.password.verify({hash:credential.password,password:fields.password}))return json({error:'NATIVE_SIGNUP_REJECTED'},400);
    email=existing.email;loginPath='/api/auth/sign-in/username';input={username,password:fields.password};
   }else{
    if(resume)return json({error:'NATIVE_SIGNUP_REJECTED'},400);
    email='native-'+rand()+'@identity.diamond.invalid';
    // Mark the new-flow choice durably before account creation. If a request
    // fails after creating the user but before recording the notice, a retry
    // can still resume the same v2 account without inventing a legacy OTP.
    if(onboardingEnabled)await db.prepare('INSERT INTO identity_native_onboarding_intent(email,created_ms) VALUES(?,?)').bind(email,t).run();
    loginPath='/api/auth/sign-up/email';input={name:fields.name.trim(),username,email,password:fields.password};
   }
   permitEmail=email;
   const url=new URL(loginPath,authOrigin);
   // Actual Better Auth creates/resumes password-backed account & private
   // bootstrap session; no caller email or OAuth callback, no bearer leaves.
   const signed=await auth.handler(new Request(url,{method:'POST',headers:{'content-type':'application/json',origin:authOrigin},body:JSON.stringify(input)}));
   permitEmail=null;
   if(!signed.ok)return json({error:'NATIVE_SIGNUP_REJECTED'},signed.status===429?429:400);
   const account=await signed.json(),userId=account?.user?.id,token=account?.token;
   if(typeof userId!=='string'||typeof token!=='string'||account.user.email!==email||account.user.emailVerified!==false||existing&&existing.id!==userId)return json({error:'NATIVE_SIGNUP_UNAVAILABLE'},503);
   const session=await db.prepare('SELECT id FROM session WHERE token=? AND userId=?').bind(token,userId).first();
   if(!session)return json({error:'NATIVE_SIGNUP_UNAVAILABLE'},503);
   const bootstrap=rand(),hash=await mac(secret,'native-bootstrap-v1',bootstrap);
   // Invalidate even the private Better Auth signup bearer. Rotation keeps
   // the immutable subject and any already registered passkey; a fresh
   // assertion is required if the previous flow had already proven a key.
   const inserted=await db.batch([
    db.prepare("UPDATE session SET token=? WHERE id=? AND userId=? AND token=? AND NOT EXISTS(SELECT 1 FROM identity_native_account WHERE user_id=?)").bind(rand(),session.id,userId,token,userId),
    db.prepare("INSERT INTO identity_native_onboarding_notice(user_id,notice_id,created_ms,subject,body) SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM identity_native_onboarding_intent WHERE email=?) AND NOT EXISTS(SELECT 1 FROM identity_native_account WHERE user_id=?) ON CONFLICT(user_id) DO NOTHING").bind(userId,crypto.randomUUID(),t,ONBOARD_SUBJECT,ONBOARD_BODY,email,userId),
    db.prepare("DELETE FROM identity_native_onboarding_intent WHERE email=? AND EXISTS(SELECT 1 FROM identity_native_onboarding_notice WHERE user_id=?)").bind(email,userId),
    db.prepare("INSERT INTO identity_native_first(user_id,session_id,token_hash,created_ms,expires_ms,state,credential_id,credential_key,credential_counter) SELECT ?,?,?,?,?,CASE WHEN (SELECT credential_id FROM identity_native_onboarding_notice WHERE user_id=?) IS NOT NULL THEN 'registered' ELSE 'created' END,(SELECT credential_id FROM identity_native_onboarding_notice WHERE user_id=?),(SELECT credential_key FROM identity_native_onboarding_notice WHERE user_id=?),(SELECT credential_counter FROM identity_native_onboarding_notice WHERE user_id=?) WHERE NOT EXISTS(SELECT 1 FROM identity_native_account WHERE user_id=?) ON CONFLICT(user_id) DO UPDATE SET session_id=excluded.session_id,token_hash=excluded.token_hash,expires_ms=excluded.expires_ms,state=CASE WHEN COALESCE(identity_native_first.credential_id,excluded.credential_id) IS NULL THEN 'created' ELSE 'registered' END,credential_id=COALESCE(identity_native_first.credential_id,excluded.credential_id),credential_key=COALESCE(identity_native_first.credential_key,excluded.credential_key),credential_counter=COALESCE(identity_native_first.credential_counter,excluded.credential_counter),challenge=NULL,challenge_kind=NULL,challenge_expires_ms=NULL,attempts=0,activation_id=NULL,activation_expires_ms=NULL,activation_attempts=0 WHERE NOT EXISTS(SELECT 1 FROM identity_native_account WHERE user_id=excluded.user_id)").bind(userId,session.id,hash,t,t+TTL,userId,userId,userId,userId,userId),
    db.prepare("DELETE FROM session WHERE userId=? AND id<>? AND EXISTS(SELECT 1 FROM identity_native_first WHERE user_id=? AND session_id=? AND token_hash=?) AND NOT EXISTS(SELECT 1 FROM identity_native_account WHERE user_id=?)").bind(userId,session.id,userId,session.id,hash,userId)
   ]);
   if(inserted[0].meta?.changes!==1||inserted[3].meta?.changes!==1)return json({error:'NATIVE_SIGNUP_UNAVAILABLE'},503);
   const resumed=await db.prepare('SELECT state FROM identity_native_first WHERE user_id=? AND token_hash=?').bind(userId,hash).first();
   const notice=await noticeFor(userId);
   return cookieResponse({ok:true,signedIn:true,provisional:true,username:account.user.username||username,name:account.user.name,securityNoticeReady:!!notice,activationMethod:notice?'device':'mail-code',needsDeviceProof:true,...(resumed?.state==='registered'?{requiresAssertion:true}:{}),expiresAt:t+TTL},bootstrap);
  }
  const row=await getBootstrap(request);
  if(!row)return json({error:'NATIVE_BOOTSTRAP_REQUIRED'},401);
  if(path.endsWith('/cancel')){
   if(!empty(fields))return json({error:'INVALID_REQUEST'},400);
   await db.prepare("UPDATE identity_native_first SET expires_ms=?,challenge=NULL,challenge_kind=NULL,challenge_expires_ms=NULL,activation_id=NULL,activation_expires_ms=NULL WHERE user_id=? AND session_id=? AND state<>'activated'").bind(t,row.user_id,row.session_id).run();
   return cookieResponse({ok:true,cancelled:true},'',0);
  }
  if(path.endsWith('/registration-options')){
   if(!empty(fields)||row.state!=='created'||row.attempts>=5)return json({error:'INVALID_STATE'},409);
   const options=await generateRegistrationOptions({rpName:'DIAMOND Cloud',rpID:RP,userID:new TextEncoder().encode(row.user_id),userName:row.username,userDisplayName:row.name,attestationType:'none',supportedAlgorithmIDs:[-7],authenticatorSelection:{residentKey:'required',userVerification:'required'}});
   const changed=await db.prepare("UPDATE identity_native_first SET challenge=?,challenge_kind='registration',challenge_expires_ms=?,attempts=attempts+1 WHERE user_id=? AND session_id=? AND state='created' AND attempts<5 AND expires_ms>?").bind(options.challenge,Math.min(t+CHALLENGE_TTL,row.expires_ms),row.user_id,row.session_id,t).run();
   return changed.meta?.changes===1?json({options}):json({error:'INVALID_STATE'},409);
  }
  if(path.endsWith('/register-passkey')){
   if(row.state!=='created'||row.challenge_kind!=='registration'||row.challenge_expires_ms<=t||!row.challenge||crossOriginCredential(fields))return json({error:'INVALID_DEVICE_PROOF'},400);
   let result;try{result=await verifyRegistrationResponse({response:fields,expectedChallenge:row.challenge,expectedOrigin:CLOUD,expectedRPID:RP,requireUserVerification:true,requireUserPresence:true,supportedAlgorithmIDs:[-7]});}catch{return json({error:'INVALID_DEVICE_PROOF'},400);}
   if(!result.verified||!result.registrationInfo?.userVerified)return json({error:'INVALID_DEVICE_PROOF'},400);
   const credential=result.registrationInfo.credential;
   try{
    if(await db.prepare('SELECT 1 AS ok FROM identity_native_account WHERE credential_id=?').bind(credential.id).first())return json({error:'INVALID_DEVICE_PROOF'},400);
    const changed=await db.batch([
     db.prepare("UPDATE identity_native_first SET state='registered',credential_id=?,credential_key=?,credential_counter=?,challenge=NULL,challenge_kind=NULL,challenge_expires_ms=NULL,attempts=0 WHERE user_id=? AND session_id=? AND state='created' AND challenge=? AND challenge_expires_ms>? AND expires_ms>?").bind(credential.id,b64(credential.publicKey),credential.counter,row.user_id,row.session_id,row.challenge,t,t),
     db.prepare("UPDATE identity_native_onboarding_notice SET credential_id=?,credential_key=?,credential_counter=? WHERE user_id=? AND completed_ms IS NULL AND EXISTS(SELECT 1 FROM identity_native_first WHERE user_id=? AND session_id=? AND state='registered' AND credential_id=?)").bind(credential.id,b64(credential.publicKey),credential.counter,row.user_id,row.user_id,row.session_id,credential.id)
    ]);
    return changed[0].meta?.changes===1?json({ok:true,requiresAssertion:true}):json({error:'INVALID_DEVICE_PROOF'},400);
   }catch{return json({error:'INVALID_DEVICE_PROOF'},400);}
  }
  if(path.endsWith('/assertion-options')){
   if(!empty(fields)||row.state!=='registered'||row.attempts>=5)return json({error:'INVALID_STATE'},409);
   const options=await generateAuthenticationOptions({rpID:RP,allowCredentials:[{id:row.credential_id}],userVerification:'required'});
   const changed=await db.prepare("UPDATE identity_native_first SET challenge=?,challenge_kind='assertion',challenge_expires_ms=?,attempts=attempts+1 WHERE user_id=? AND session_id=? AND state='registered' AND attempts<5 AND expires_ms>?").bind(options.challenge,Math.min(t+CHALLENGE_TTL,row.expires_ms),row.user_id,row.session_id,t).run();
   return changed.meta?.changes===1?json({options}):json({error:'INVALID_STATE'},409);
  }
  if(path.endsWith('/verify-passkey')){
   if(row.state!=='registered'||row.challenge_kind!=='assertion'||row.challenge_expires_ms<=t||!row.challenge||fields.id!==row.credential_id||crossOriginCredential(fields))return json({error:'INVALID_DEVICE_PROOF'},400);
   // A real assertion proves possession of the key established in registration.
   let result;try{result=await verifyAuthenticationResponse({response:fields,expectedChallenge:row.challenge,expectedOrigin:CLOUD,expectedRPID:RP,requireUserVerification:true,credential:{id:row.credential_id,publicKey:unb64(row.credential_key),counter:row.credential_counter}});}catch{return json({error:'INVALID_DEVICE_PROOF'},400);}
   if(!result.verified||!result.authenticationInfo?.userVerified)return json({error:'INVALID_DEVICE_PROOF'},400);
   const notice=await noticeFor(row.user_id),activationId=notice?null:crypto.randomUUID(),expiresAt=Math.min(t+ACTIVATION_TTL,row.expires_ms);
   const changed=await db.batch([
    db.prepare("UPDATE identity_native_first SET state='proven',credential_counter=?,proven_ms=?,activation_id=?,activation_expires_ms=?,challenge=NULL,challenge_kind=NULL,challenge_expires_ms=NULL,attempts=0 WHERE user_id=? AND session_id=? AND state='registered' AND challenge=? AND challenge_expires_ms>? AND expires_ms>?").bind(result.authenticationInfo.newCounter,t,activationId,expiresAt,row.user_id,row.session_id,row.challenge,t,t),
    db.prepare("UPDATE identity_native_onboarding_notice SET credential_counter=? WHERE user_id=? AND completed_ms IS NULL AND EXISTS(SELECT 1 FROM identity_native_first WHERE user_id=? AND session_id=? AND state='proven' AND proven_ms=?)").bind(result.authenticationInfo.newCounter,row.user_id,row.user_id,row.session_id,t)
   ]);
   return changed[0].meta?.changes===1?json({ok:true,activationAvailable:true,activationMethod:notice?'device':'mail-code',expiresAt}):json({error:'INVALID_DEVICE_PROOF'},400);
  }
  return json({error:'NOT_FOUND'},404);
 }
 const fail=(code,status='BAD_REQUEST')=>{throw new APIError(status,{code,message:code});};
 const safeEndpoint=ctx=>{if(!configured)fail('NATIVE_SIGNUP_UNAVAILABLE','SERVICE_UNAVAILABLE');if(!safeOrigin(ctx.request)||ctx.request.headers.get('content-type')!=='application/json')fail('FORBIDDEN','FORBIDDEN');ctx.setHeader('cache-control','no-store');};
 async function credentials(ctx,identifier,password){
  const parsed=parsePublicSignInIdentifier(identifier,{requireFull:fullIdRequired});
  if(parsed.error)throw new APIError('BAD_REQUEST',{code:parsed.error,message:publicIdentifierMessage(parsed.error)});
  const ident=parsed.kind==='diamond'?parsed.username:parsed.email;
  if(!await rate('native-credential-global',100)||!await rate(await mac(secret,'native-credential-rate',ident),8))fail('TRY_LATER','TOO_MANY_REQUESTS');
  await db.prepare('DELETE FROM identity_native_rate WHERE rowid IN (SELECT rowid FROM identity_native_rate WHERE window<? LIMIT 200)').bind(Math.floor(now()/60000)-10).run();
  let user=await ctx.context.adapter.findOne({model:'user',where:[{field:'username',value:ident}]});
  let aliasHash=null;
  if(!user&&ident.includes('@')){const alias=await resolveEmailAlias(ident);if(alias){aliasHash=alias.lookupHash;user=await ctx.context.adapter.findOne({model:'user',where:[{field:'id',value:alias.userId}]});}}
  if(user&&!await rate(await mac(secret,'native-credential-account',user.id),8))fail('TRY_LATER','TOO_MANY_REQUESTS');
  const account=user?await ctx.context.internalAdapter.findCredentialAccount(user.id):null;
  if(!account?.password){await ctx.context.password.hash(password);fail('INVALID_CREDENTIALS','UNAUTHORIZED');}
  if(!await ctx.context.password.verify({hash:account.password,password})||!nativePlaceholder(user.email)||!await nativeVerified(user.id))fail('INVALID_CREDENTIALS','UNAUTHORIZED');
  return {user,account,aliasHash};
 }
 async function recoveryCodes(uid,t){
  // High entropy printable codes, returned once only. HMAC prevents offline
  // testing from a database-only disclosure. All codes are single use.
  const codes=Array.from({length:8},()=>rand().slice(0,24).match(/.{1,6}/g).join('-'));
  const statements=await Promise.all(codes.map(async code=>db.prepare('INSERT INTO identity_native_recovery_code(user_id,code_hash,created_ms) VALUES(?,?,?)').bind(uid,await mac(secret,'native-offline-recovery',uid,code),t)));
  return {codes,statements};
 }
 async function issue(ctx,user,purpose,epoch,credentialId){
  permitNativeUser=user.id;permitNativePurpose=purpose;permitNativeEpoch=epoch;permitNativeCredential=credentialId;
  const session=await ctx.context.internalAdapter.createSession(user.id,false);
  if(!session)fail('NATIVE_SIGNUP_UNAVAILABLE','SERVICE_UNAVAILABLE');
  await setSessionCookie(ctx,{session,user});
  return session;
 }
 async function scopedRecovery(ctx,state){
  safeEndpoint(ctx);const token=ctx.getCookie(RECOVERY_COOKIE),t=now();
  if(!/^[a-f0-9]{64}$/.test(token??''))fail('INVALID_RECOVERY_PROOF');
  const hash=await mac(secret,'native-recovery-token',token);
  const row=await db.prepare('SELECT * FROM identity_native_recovery WHERE token_hash=? AND state=? AND expires_ms>?').bind(hash,state,t).first();
  if(!row)fail('INVALID_RECOVERY_PROOF');
  const policy=await db.prepare('SELECT epoch FROM identity_signin_policy WHERE user_id=?').bind(row.user_id).first(),native=await db.prepare('SELECT * FROM identity_native_account WHERE user_id=?').bind(row.user_id).first(),account=await ctx.context.internalAdapter.findCredentialAccount(row.user_id);
  if(!native||policy?.epoch!==row.policy_epoch||!account?.password||!eq(row.password_stamp,await mac(secret,'native-password-stamp',account.password)))fail('INVALID_RECOVERY_PROOF');
  return {row,native,t,hash};
 }
 const plugin={id:'diamond-native-first',endpoints:{
  diamondNativeActivate:createAuthEndpoint('/diamond-native/activate',{method:'POST',body:z.object({code:z.string().regex(/^\d{6}$/).optional()}).strict()},async ctx=>{
   safeEndpoint(ctx);
   const row=await getBootstrap(ctx.request),t=now();
   if(!row)fail('NATIVE_BOOTSTRAP_REQUIRED','UNAUTHORIZED');
   if(row.state!=='proven'||row.activation_attempts>=5||row.activation_expires_ms<=t)fail('INVALID_OR_EXPIRED_CODE');
   const notice=await noticeFor(row.user_id);
   if(notice){
    // V2 first sign-in is explicitly secured after actual UV proof only.
    // No initial six-digit secret exists, and a GET/URL can never activate.
    if(ctx.body.code!==undefined||notice.completed_ms!=null||row.activation_id!==null||notice.credential_id!==row.credential_id||notice.credential_counter!==row.credential_counter||!row.proven_ms)fail('INVALID_DEVICE_PROOF');
   }else{
    // Preserve actual old in-flight activation requests created before v2.
    if(!row.activation_id)fail('INVALID_OR_EXPIRED_CODE');
    const expected=await codeFor(secret,row.activation_id,row.user_id,row.session_id);
    if(!eq(ctx.body.code,expected)){
     await db.prepare("UPDATE identity_native_first SET activation_attempts=activation_attempts+1 WHERE user_id=? AND session_id=? AND state='proven' AND activation_attempts<5 AND activation_expires_ms>?").bind(row.user_id,row.session_id,t).run();fail('INVALID_OR_EXPIRED_CODE');
    }
   }
   const nonce=rand(),recovery=await recoveryCodes(row.user_id,t);
   // Reserve activation and persist device+recovery proof atomically. Codes
   // only displayed after genuine session creation. No email verification.
   const statements=[
     db.prepare("UPDATE identity_native_first SET state='activated',challenge=? WHERE user_id=? AND session_id=? AND state='proven' AND activation_attempts<5 AND activation_expires_ms>?").bind(nonce,row.user_id,row.session_id,t),
     db.prepare("INSERT INTO identity_native_account(user_id,credential_id,credential_key,credential_counter,verified_device_ms,activated_ms) SELECT user_id,credential_id,credential_key,credential_counter,proven_ms,? FROM identity_native_first WHERE user_id=? AND session_id=? AND state='activated' AND challenge=?").bind(t,row.user_id,row.session_id,nonce),
     db.prepare("INSERT INTO identity_signin_policy(user_id,enrolled_ms) SELECT user_id,? FROM identity_native_first WHERE user_id=? AND session_id=? AND state='activated' AND challenge=?").bind(t,row.user_id,row.session_id,nonce),
   ];
   if(notice)statements.push(db.prepare("UPDATE identity_native_onboarding_notice SET completed_ms=?,read_ms=COALESCE(read_ms,?),credential_key=NULL WHERE user_id=? AND completed_ms IS NULL AND EXISTS(SELECT 1 FROM identity_native_first WHERE user_id=? AND session_id=? AND state='activated' AND challenge=?)").bind(t,t,row.user_id,row.user_id,row.session_id,nonce));
   // Conditional inserts bind exact activation nonce (no concurrent code leak).
   for(const code of recovery.codes)statements.push(db.prepare("INSERT INTO identity_native_recovery_code(user_id,code_hash,created_ms) SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM identity_native_first WHERE user_id=? AND session_id=? AND state='activated' AND challenge=?)").bind(row.user_id,await mac(secret,'native-offline-recovery',row.user_id,code),t,row.user_id,row.session_id,nonce));
   const result=await db.batch(statements);
   if(result.some(x=>x.meta?.changes!==1))fail('INVALID_OR_EXPIRED_CODE');
   const user=await ctx.context.adapter.findOne({model:'user',where:[{field:'id',value:row.user_id}]});
   if(!user||user.emailVerified)fail('INVALID_OR_EXPIRED_CODE');
   await issue(ctx,user,'activate',0,row.credential_id);
   ctx.setCookie(COOKIE,'',{...sessionCookieOptions,maxAge:0});
   return ctx.json({ok:true,deviceVerified:true,backupEmailVerified:false,signInAvailable:true,recoveryCodes:recovery.codes});
  }),
  diamondNativeReturnStart:createAuthEndpoint('/diamond-native/return/start',{method:'POST',body:z.object({identifier:z.string().min(3).max(254),password:z.string().min(1).max(128)}).strict()},async ctx=>{
   safeEndpoint(ctx);const {user,account,aliasHash}=await credentials(ctx,ctx.body.identifier,ctx.body.password),t=now();
   const native=await db.prepare('SELECT credential_id FROM identity_native_account WHERE user_id=?').bind(user.id).first(),policy=await db.prepare('SELECT epoch FROM identity_signin_policy WHERE user_id=?').bind(user.id).first();
   const options=await generateAuthenticationOptions({rpID:RP,allowCredentials:[{id:native.credential_id}],userVerification:'required'});
   const id=crypto.randomUUID(),token=rand(),hash=await mac(secret,'native-return-token',token),stamp=await mac(secret,'native-password-stamp',account.password),expiresAt=t+ACTIVATION_TTL;
   const r=await db.prepare("INSERT INTO identity_native_return(id,user_id,token_hash,password_stamp,policy_epoch,challenge,expires_ms,state) SELECT ?,?,?,?,?,?,?,'pending' WHERE (SELECT COUNT(*) FROM identity_native_return WHERE user_id=? AND state='pending' AND expires_ms>?)<3 AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?)"+(aliasHash?" AND EXISTS(SELECT 1 FROM identity_verified_email_alias WHERE user_id=? AND lookup_hash=?)":"")).bind(id,user.id,hash,stamp,policy.epoch,options.challenge,expiresAt,user.id,t,user.id,policy.epoch,...(aliasHash?[user.id,aliasHash]:[])).run();
   if(r.meta?.changes!==1)fail('TRY_LATER','TOO_MANY_REQUESTS');
   ctx.setCookie(RETURN_COOKIE,token,{...sessionCookieOptions,maxAge:300});
   return ctx.json({options,expiresAt});
  }),
  diamondNativeReturnVerify:createAuthEndpoint('/diamond-native/return/verify',{method:'POST',body:z.record(z.string(),z.unknown())},async ctx=>{
   safeEndpoint(ctx);const token=ctx.getCookie(RETURN_COOKIE),t=now();
   if(!/^[a-f0-9]{64}$/.test(token??''))fail('INVALID_DEVICE_PROOF');
   const hash=await mac(secret,'native-return-token',token),row=await db.prepare("SELECT * FROM identity_native_return WHERE token_hash=? AND state='pending' AND attempts<5 AND expires_ms>?").bind(hash,t).first();
   if(!row)fail('INVALID_DEVICE_PROOF');
   const native=await db.prepare('SELECT * FROM identity_native_account WHERE user_id=?').bind(row.user_id).first(),policy=await db.prepare('SELECT epoch FROM identity_signin_policy WHERE user_id=?').bind(row.user_id).first(),account=await ctx.context.internalAdapter.findCredentialAccount(row.user_id);
   if(!native||policy?.epoch!==row.policy_epoch||!account?.password||!eq(row.password_stamp,await mac(secret,'native-password-stamp',account.password))||ctx.body.id!==native.credential_id||crossOriginCredential(ctx.body))fail('INVALID_DEVICE_PROOF');
   let result;try{result=await verifyAuthenticationResponse({response:ctx.body,expectedChallenge:row.challenge,expectedOrigin:CLOUD,expectedRPID:RP,requireUserVerification:true,credential:{id:native.credential_id,publicKey:unb64(native.credential_key),counter:native.credential_counter}});}catch{}
   if(!result?.verified||!result.authenticationInfo?.userVerified){await db.prepare("UPDATE identity_native_return SET attempts=attempts+1 WHERE id=? AND state='pending' AND attempts<5 AND expires_ms>?").bind(row.id,t).run();fail('INVALID_DEVICE_PROOF');}
   const nonce=rand();
   const changed=await db.batch([
    db.prepare("UPDATE identity_native_return SET state='consumed',challenge=? WHERE id=? AND token_hash=? AND state='pending' AND attempts<5 AND expires_ms>? AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?)").bind(nonce,row.id,hash,t,row.user_id,row.policy_epoch),
    db.prepare("UPDATE identity_native_account SET credential_counter=? WHERE user_id=? AND credential_id=? AND credential_counter=? AND EXISTS(SELECT 1 FROM identity_native_return WHERE id=? AND state='consumed' AND challenge=?)").bind(result.authenticationInfo.newCounter,row.user_id,native.credential_id,native.credential_counter,row.id,nonce)
   ]);
   if(changed.some(x=>x.meta?.changes!==1))fail('INVALID_DEVICE_PROOF');
   const user=await ctx.context.adapter.findOne({model:'user',where:[{field:'id',value:row.user_id}]});
   const signed=await issue(ctx,user,'passkey',row.policy_epoch,native.credential_id);ctx.setCookie(RETURN_COOKIE,'',{...sessionCookieOptions,maxAge:0});
   const trust=await db.prepare('SELECT 1 AS ok FROM identity_trusted_session WHERE session_id=? AND user_id=?').bind(signed.id,user.id).first();
   return ctx.json({ok:true,deviceVerified:true,...(trust?{}:{enrolled:false,trustLimitReached:true})});
  }),
  diamondNativeRecoveryStart:createAuthEndpoint('/diamond-native/recovery/start',{method:'POST',body:z.object({identifier:z.string().min(3).max(254),password:z.string().min(1).max(128),recoveryCode:z.string().regex(/^[a-f0-9]{6}(?:-[a-f0-9]{6}){3}$/i)}).strict()},async ctx=>{
   safeEndpoint(ctx);const {user,account,aliasHash}=await credentials(ctx,ctx.body.identifier,ctx.body.password),t=now();
   const policy=await db.prepare('SELECT epoch FROM identity_signin_policy WHERE user_id=?').bind(user.id).first();
   const recoveryHash=await mac(secret,'native-offline-recovery',user.id,ctx.body.recoveryCode.toLowerCase());
   const id=crypto.randomUUID(),token=rand(),hash=await mac(secret,'native-recovery-token',token),stamp=await mac(secret,'native-password-stamp',account.password),expiresAt=t+TTL;
   // Reserve exactly one offline code in the transaction. A failed/lost
   // recovery ceremony burns that code, never restores a previously presented code.
   const result=await db.batch([
    db.prepare("UPDATE identity_native_recovery_code SET consumed_ms=?,consumed_id=? WHERE user_id=? AND code_hash=? AND consumed_ms IS NULL AND NOT EXISTS(SELECT 1 FROM identity_native_recovery WHERE user_id=? AND state<>'consumed' AND expires_ms>?) AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?)"+(aliasHash?" AND EXISTS(SELECT 1 FROM identity_verified_email_alias WHERE user_id=? AND lookup_hash=?)":"")).bind(t,id,user.id,recoveryHash,user.id,t,user.id,policy.epoch,...(aliasHash?[user.id,aliasHash]:[])),
    db.prepare("INSERT INTO identity_native_recovery(id,user_id,token_hash,password_stamp,policy_epoch,expires_ms,state) SELECT ?,?,?,?,?,?,'created' WHERE EXISTS(SELECT 1 FROM identity_native_recovery_code WHERE user_id=? AND code_hash=? AND consumed_id=?)").bind(id,user.id,hash,stamp,policy.epoch,expiresAt,user.id,recoveryHash,id)
   ]);
   if(result.some(x=>x.meta?.changes!==1))fail('INVALID_RECOVERY_PROOF');
   ctx.setCookie(RECOVERY_COOKIE,token,{...sessionCookieOptions,maxAge:900});
   return ctx.json({ok:true,needsDeviceProof:true,expiresAt});
  }),
  diamondNativeRecoveryRegistrationOptions:createAuthEndpoint('/diamond-native/recovery/registration-options',{method:'POST',body:z.object({}).strict()},async ctx=>{
   const {row,native,t}=await scopedRecovery(ctx,'created');
   if(row.attempts>=5)fail('TRY_LATER','TOO_MANY_REQUESTS');
   const user=await ctx.context.adapter.findOne({model:'user',where:[{field:'id',value:row.user_id}]});
   const options=await generateRegistrationOptions({rpName:'DIAMOND Cloud',rpID:RP,userID:new TextEncoder().encode(row.user_id),userName:user.username,userDisplayName:user.name,attestationType:'none',supportedAlgorithmIDs:[-7],excludeCredentials:[{id:native.credential_id}],authenticatorSelection:{residentKey:'required',userVerification:'required'}});
   const changed=await db.prepare("UPDATE identity_native_recovery SET challenge=?,challenge_kind='registration',challenge_expires_ms=?,attempts=attempts+1 WHERE id=? AND state='created' AND attempts<5 AND expires_ms>?").bind(options.challenge,Math.min(t+CHALLENGE_TTL,row.expires_ms),row.id,t).run();
   if(changed.meta?.changes!==1)fail('INVALID_RECOVERY_PROOF');return ctx.json({options});
  }),
  diamondNativeRecoveryRegister:createAuthEndpoint('/diamond-native/recovery/register-passkey',{method:'POST',body:z.record(z.string(),z.unknown())},async ctx=>{
   const {row,native,t}=await scopedRecovery(ctx,'created');
   if(row.challenge_kind!=='registration'||row.challenge_expires_ms<=t||!row.challenge||crossOriginCredential(ctx.body)||ctx.body.id===native.credential_id)fail('INVALID_DEVICE_PROOF');
   let result;try{result=await verifyRegistrationResponse({response:ctx.body,expectedChallenge:row.challenge,expectedOrigin:CLOUD,expectedRPID:RP,requireUserVerification:true,requireUserPresence:true,supportedAlgorithmIDs:[-7]});}catch{}
   if(!result?.verified||!result.registrationInfo?.userVerified)fail('INVALID_DEVICE_PROOF');
   const cred=result.registrationInfo.credential;
   if(await db.prepare('SELECT 1 AS ok FROM identity_native_account WHERE credential_id=?').bind(cred.id).first())fail('INVALID_DEVICE_PROOF');
   const changed=await db.prepare("UPDATE identity_native_recovery SET state='registered',credential_id=?,credential_key=?,credential_counter=?,challenge=NULL,challenge_kind=NULL,challenge_expires_ms=NULL,attempts=0 WHERE id=? AND state='created' AND challenge=? AND challenge_expires_ms>? AND expires_ms>?").bind(cred.id,b64(cred.publicKey),cred.counter,row.id,row.challenge,t,t).run();
   if(changed.meta?.changes!==1)fail('INVALID_DEVICE_PROOF');return ctx.json({ok:true,requiresAssertion:true});
  }),
  diamondNativeRecoveryAssertionOptions:createAuthEndpoint('/diamond-native/recovery/assertion-options',{method:'POST',body:z.object({}).strict()},async ctx=>{
   const {row,t}=await scopedRecovery(ctx,'registered');
   if(row.attempts>=5)fail('TRY_LATER','TOO_MANY_REQUESTS');
   const options=await generateAuthenticationOptions({rpID:RP,allowCredentials:[{id:row.credential_id}],userVerification:'required'});
   const changed=await db.prepare("UPDATE identity_native_recovery SET challenge=?,challenge_kind='assertion',challenge_expires_ms=?,attempts=attempts+1 WHERE id=? AND state='registered' AND attempts<5 AND expires_ms>?").bind(options.challenge,Math.min(t+CHALLENGE_TTL,row.expires_ms),row.id,t).run();
   if(changed.meta?.changes!==1)fail('INVALID_RECOVERY_PROOF');return ctx.json({options});
  }),
  diamondNativeRecoveryVerify:createAuthEndpoint('/diamond-native/recovery/verify-passkey',{method:'POST',body:z.record(z.string(),z.unknown())},async ctx=>{
   const {row,t}=await scopedRecovery(ctx,'registered');
   if(row.challenge_kind!=='assertion'||row.challenge_expires_ms<=t||!row.challenge||ctx.body.id!==row.credential_id||crossOriginCredential(ctx.body))fail('INVALID_DEVICE_PROOF');
   let result;try{result=await verifyAuthenticationResponse({response:ctx.body,expectedChallenge:row.challenge,expectedOrigin:CLOUD,expectedRPID:RP,requireUserVerification:true,credential:{id:row.credential_id,publicKey:unb64(row.credential_key),counter:row.credential_counter}});}catch{}
   if(!result?.verified||!result.authenticationInfo?.userVerified)fail('INVALID_DEVICE_PROOF');
   const changed=await db.prepare("UPDATE identity_native_recovery SET state='proven',credential_counter=?,challenge=NULL,challenge_kind=NULL,challenge_expires_ms=NULL,expires_ms=? WHERE id=? AND state='registered' AND challenge=? AND challenge_expires_ms>? AND expires_ms>?").bind(result.authenticationInfo.newCounter,Math.min(row.expires_ms,t+120000),row.id,row.challenge,t,t).run();
   if(changed.meta?.changes!==1)fail('INVALID_DEVICE_PROOF');return ctx.json({ok:true,recoveryApproved:true,expiresAt:Math.min(row.expires_ms,t+120000)});
  }),
  diamondNativeRecoveryComplete:createAuthEndpoint('/diamond-native/recovery/complete',{method:'POST',body:z.object({}).strict()},async ctx=>{
   const {row,native,t,hash}=await scopedRecovery(ctx,'proven');
   const nonce=rand(),recovery=await recoveryCodes(row.user_id,t);
   const condition="EXISTS(SELECT 1 FROM identity_native_recovery WHERE id=? AND state='consumed' AND challenge=?)";
   const stmts=[
    db.prepare("UPDATE identity_native_recovery SET state='consumed',challenge=? WHERE id=? AND token_hash=? AND state='proven' AND expires_ms>? AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?)").bind(nonce,row.id,hash,t,row.user_id,row.policy_epoch),
    db.prepare("UPDATE identity_native_account SET credential_id=?,credential_key=?,credential_counter=?,verified_device_ms=? WHERE user_id=? AND credential_id=? AND "+condition).bind(row.credential_id,row.credential_key,row.credential_counter,t,row.user_id,native.credential_id,row.id,nonce),
    db.prepare("UPDATE identity_signin_policy SET epoch=epoch+1 WHERE user_id=? AND epoch=? AND "+condition).bind(row.user_id,row.policy_epoch,row.id,nonce),
    db.prepare("DELETE FROM session WHERE userId=? AND "+condition).bind(row.user_id,row.id,nonce),
    db.prepare("UPDATE oauthAccessToken SET revoked=? WHERE userId=? AND "+condition).bind(new Date(t).toISOString(),row.user_id,row.id,nonce),
    db.prepare("UPDATE oauthRefreshToken SET revoked=? WHERE userId=? AND "+condition).bind(new Date(t).toISOString(),row.user_id,row.id,nonce),
    db.prepare("DELETE FROM identity_pending_signin WHERE user_id=? AND "+condition).bind(row.user_id,row.id,nonce),
    db.prepare("DELETE FROM identity_session_grant WHERE user_id=? AND "+condition).bind(row.user_id,row.id,nonce),
    db.prepare("DELETE FROM identity_native_recovery_code WHERE user_id=? AND "+condition).bind(row.user_id,row.id,nonce)
   ];
   for(const code of recovery.codes)stmts.push(db.prepare("INSERT INTO identity_native_recovery_code(user_id,code_hash,created_ms) SELECT ?,?,? WHERE "+condition).bind(row.user_id,await mac(secret,'native-offline-recovery',row.user_id,code),t,row.id,nonce));
   const changed=await db.batch(stmts);
   if(changed.slice(0,3).some(x=>x.meta?.changes!==1)||changed.slice(9).some(x=>x.meta?.changes!==1))fail('INVALID_RECOVERY_PROOF');
   const user=await ctx.context.adapter.findOne({model:'user',where:[{field:'id',value:row.user_id}]});
   await issue(ctx,user,'recover',row.policy_epoch+1,row.credential_id);
   ctx.setCookie(RECOVERY_COOKIE,'',{...sessionCookieOptions,maxAge:0});
   return ctx.json({ok:true,deviceVerified:true,enrolled:true,recoveryCodes:recovery.codes});
  })
 }};
 return {handle,checkUserCreate,beforeSession,nativeVerified,plugin};
}
