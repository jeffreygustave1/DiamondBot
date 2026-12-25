import { createAuthEndpoint, APIError } from 'better-auth/api';
import { setSessionCookie } from 'better-auth/cookies';
import { z } from 'zod';
import { parsePublicSignInIdentifier, publicIdentifierMessage } from './identity-signin-identifier.mjs';
const TTL=300000, ENROLL_TTL=600000, COOKIE='__Host-diamond-pending-signin', RECOVERY_COOKIE='__Host-diamond-pending-recovery', BACKUP_COOKIE='__Host-diamond-pending-backup-signin';
const json=(x,status=200)=>Response.json(x,{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff'}});
const fail=(code,status='BAD_REQUEST')=>{throw new APIError(status,{message:code,code});};
// Only coarse edge-supplied network geography; never store IP, city, GPS,
// coordinates, or a client-controlled header. Network/VPN location can differ.
export function coarseSignInLocation(cf){
 const country=typeof cf?.country==='string'&&/^[A-Z]{2}$/.test(cf.country)&&!['XX','T1'].includes(cf.country)?cf.country:'';
 const region=country&&typeof cf?.region==='string'&&cf.region.length<=64&&/^[\p{L}\p{M}][\p{L}\p{M} .’'’-]*$/u.test(cf.region)?cf.region:'';
 return {country,region};
}
const validId=x=>typeof x==='string'&&x.length>0&&x.length<=128;
const hex=bytes=>Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
const rand=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
const equal=(a,b)=>{if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let x=0;for(let i=0;i<a.length;i++)x|=a.charCodeAt(i)^b.charCodeAt(i);return x===0;};
async function mac(secret,...parts){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(parts))));}
async function codeFor(secret,id,userId){const digest=await mac(secret,'signin-code-v1',id,userId);return String(BigInt('0x'+digest)%1000000n).padStart(6,'0');}
function randomCode(){const a=new Uint32Array(1),limit=4294000000;do{crypto.getRandomValues(a)}while(a[0]>=limit);return String(a[0]%1000000).padStart(6,'0');}
const same=(r,origin)=>r?.headers.get('origin')===origin&&r?.headers.get('content-type')==='application/json';
const validEmail=e=>typeof e==='string'&&e.length<=254&&/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)&&!/@(?:diamond\.com|identity\.diamond\.invalid)$/i.test(e);
const isVerified=u=>u?.emailVerified===true||u?.emailVerified===1;
async function readBody(request,limit){
 const size=request.headers.get('content-length');if(size&&(!/^\d+$/.test(size)||Number(size)>limit))throw Error();
 if(!request.body)throw Error();
 const reader=request.body.getReader(),chunks=[];let total=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>limit){await reader.cancel();throw Error();}chunks.push(value);}}finally{reader.releaseLock();}
 const bytes=new Uint8Array(total);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}
 const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));if(!value||typeof value!=='object'||Array.isArray(value))throw Error();return value;
}
const cookieOptions={secure:true,httpOnly:true,sameSite:'strict',path:'/',maxAge:300};
// Explicit sign-in fallback: purpose-separate delivery, no recipient from caller.
export function createBrevoBackupSigninSender({apiKey,from,fetcher=fetch}={}){
 if(typeof apiKey!=='string'||apiKey.length<20||!validEmail(from))return null;
 return async({email,code,requestId})=>{
  if(!validEmail(email)||!/^\d{6}$/.test(code)||!/^[-a-f0-9]{36}$/i.test(requestId))return false;
  try{
   const r=await fetcher('https://api.brevo.com/v3/smtp/email',{method:'POST',redirect:'manual',signal:AbortSignal.timeout(10000),headers:{'api-key':apiKey,'content-type':'application/json',accept:'application/json'},body:JSON.stringify({sender:{email:from,name:'DIAMOND Identity'},to:[{email}],subject:'DIAMOND backup sign-in code',textContent:'Your DIAMOND backup sign-in code is '+code+'. It expires in 5 minutes. This signs in only and does not trust this device or remove any trusted devices. Never share this code. If you did not request it, ignore this email.',headers:{IdempotencyKey:requestId},tags:['diamond-backup-signin']})});
   if(r.status!==201)return false;const data=await r.json();return typeof data?.messageId==='string'&&data.messageId.length>0;
  }catch{return false;}
 };
}
const backupContactGuard="((?='primary' AND EXISTS(SELECT 1 FROM user WHERE id=? AND email=? AND emailVerified=1)) OR (?='alias' AND EXISTS(SELECT 1 FROM identity_verified_email_alias WHERE user_id=? AND email_normalized=? AND lookup_hash=?)))";
const backupArgs=(uid,contact)=>[contact.kind,uid,contact.email,contact.kind,uid,contact.email,contact.aliasHash];
export function createTrustedSignIn({db,origin,enabled,secret,send,backupSend,push,queue,nativeVerified=async()=>false,resolveEmailAlias=async()=>null,fullIdRequired=false,legacyQrVerified=async()=>false,networkLocation={},now=()=>Date.now()}){
 const verified=async u=>isVerified(u)||!!(u?.id&&await nativeVerified(u.id));
 const configured=enabled&&typeof secret==='string'&&secret.length>=32;
 let permittedUser=null,permittedPurpose='signin',permittedEpoch=null; // only this request's actual successful challenge can grant session creation.
 const policy=async id=>await db.prepare('SELECT user_id,epoch FROM identity_signin_policy WHERE user_id=?').bind(id).first();
 const trusted=async (uid,sid)=>await db.prepare('SELECT t.session_id FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id WHERE t.user_id=? AND t.session_id=? AND datetime(s.expiresAt)>datetime(?)').bind(uid,sid,new Date(now()).toISOString()).first();
 const anyTrusted=async uid=>await db.prepare('SELECT t.session_id FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id WHERE t.user_id=? AND datetime(s.expiresAt)>datetime(?) LIMIT 1').bind(uid,new Date(now()).toISOString()).first();
 // Only called after a real, one-use internal Mail or QR proof issued this
 // exact session. The D1 statement serializes the cap + owner/epoch checks.
 const addProvenTrust=async (uid,sid,epoch)=>{
  const t=now(),stamp=new Date(t).toISOString();
  const result=await db.prepare("INSERT OR IGNORE INTO identity_trusted_session(session_id,user_id,created_ms) SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?) AND EXISTS(SELECT 1 FROM session WHERE id=? AND userId=? AND datetime(expiresAt)>datetime(?)) AND (SELECT COUNT(*) FROM identity_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id WHERE t.user_id=? AND datetime(s.expiresAt)>datetime(?))<10").bind(sid,uid,t,uid,epoch,sid,uid,stamp,uid,stamp).run();
  if(result.meta?.changes===1||await trusted(uid,sid))return {enrolled:true};
  const count=await db.prepare("SELECT COUNT(*) AS n FROM identity_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id WHERE t.user_id=? AND datetime(s.expiresAt)>datetime(?)").bind(uid,stamp).first();
  return {enrolled:false,...(count?.n>=10?{trustLimitReached:true}:{})};
 };
 const beforeSession=async (session)=>{
  if(!enabled)return;
  if(!configured)fail('SIGN_IN_UNAVAILABLE','SERVICE_UNAVAILABLE');
  const activePolicy=await policy(session.userId);
  if(activePolicy){
   if(permittedUser!==session.userId||permittedEpoch!==activePolicy.epoch)fail('TRUSTED_DEVICE_CODE_REQUIRED','FORBIDDEN');
   permittedUser=null;
   await db.prepare('INSERT INTO identity_session_grant(token,user_id,expires_ms,purpose,policy_epoch) VALUES(?,?,?,?,?)').bind(session.token,session.userId,now()+30000,permittedPurpose,permittedEpoch).run();
  }
 };
 const budget=async (bucket,max)=>{
  const window=Math.floor(now()/60000);
  const res=await db.prepare('INSERT INTO identity_signin_budget(bucket,window,count) VALUES(?,?,1) ON CONFLICT(bucket,window) DO UPDATE SET count=count+1 WHERE count<?').bind(bucket,window,max).run();
  return res.meta?.changes===1;
 };
 const safeRequest=ctx=>{
  if(!configured)fail('SIGN_IN_UNAVAILABLE','SERVICE_UNAVAILABLE');
  if(!same(ctx.request,origin))fail('FORBIDDEN','FORBIDDEN');
  ctx.setHeader('Cache-Control','no-store');
 };
 const credentialFor=async(ctx,identifier,password,allowAlias=false)=>{
   const parsed=parsePublicSignInIdentifier(identifier,{requireFull:fullIdRequired});
   if(parsed.error)throw new APIError('BAD_REQUEST',{code:parsed.error,message:publicIdentifierMessage(parsed.error)});
   const ident=parsed.kind==='diamond'?parsed.username:parsed.email;
   const rateKey=await mac(secret,'rate-identifier',ident);
   if(!await budget('global',200)||!await budget(rateKey,8))fail('TRY_LATER','TOO_MANY_REQUESTS');
   let user=await ctx.context.adapter.findOne({model:'user',where:[{field:ident.includes('@')?'email':'username',value:ident}]});
   let aliasHash=null;
   if(!user&&allowAlias&&ident.includes('@')){const alias=await resolveEmailAlias(ident);if(alias){aliasHash=alias.lookupHash;user=await ctx.context.adapter.findOne({model:'user',where:[{field:'id',value:alias.userId}]});}}
   if(user&&!await budget(await mac(secret,'credential-account-rate',user.id),8))fail('TRY_LATER','TOO_MANY_REQUESTS');
   const account=user?await ctx.context.internalAdapter.findCredentialAccount(user.id):null;
   if(!account?.password){await ctx.context.password.hash(password);fail('INVALID_CREDENTIALS','UNAUTHORIZED');}
   if(!await ctx.context.password.verify({hash:account.password,password}))fail('INVALID_CREDENTIALS','UNAUTHORIZED');
   return {user,account,aliasHash};
 };
 const recoveryRow=async(ctx,state)=>{
   const token=ctx.getCookie(RECOVERY_COOKIE);
   if(typeof token!=='string'||!/^[0-9a-f]{64}$/.test(token))fail('INVALID_OR_EXPIRED_CODE');
   const hash=await mac(secret,'recovery-token',token),t=now();
   const row=await db.prepare('SELECT * FROM identity_device_recovery WHERE token_hash=? AND state=? AND attempts<5 AND expires_ms>?').bind(hash,state,t).first();
   if(!row)fail('INVALID_OR_EXPIRED_CODE');
   const user=await ctx.context.adapter.findOne({model:'user',where:[{field:'id',value:row.user_id}]});
   const account=await ctx.context.internalAdapter.findCredentialAccount(row.user_id);
   if(!isVerified(user)||user.email!==row.email||!account?.password||!equal(row.password_stamp,await mac(secret,'password-stamp',account.password))||(await policy(row.user_id))?.epoch!==row.policy_epoch)fail('INVALID_OR_EXPIRED_CODE');
   return {row,user,hash,t};
 };
 const getBackupContact=async(user,aliasHash)=>{
   if(!aliasHash&&isVerified(user)&&validEmail(user.email))return {kind:'primary',email:user.email,aliasHash:null};
   const row=await db.prepare('SELECT email_normalized,lookup_hash FROM identity_verified_email_alias WHERE user_id=?').bind(user.id).first();
   if(!row||!validEmail(row.email_normalized)||aliasHash&&aliasHash!==row.lookup_hash)return null;
   const checked=await resolveEmailAlias(row.email_normalized);
   return checked?.userId===user.id&&checked.lookupHash===row.lookup_hash?{kind:'alias',email:row.email_normalized,aliasHash:row.lookup_hash}:null;
 };
 const backupHash=(id,uid,contact,code)=>mac(secret,'backup-signin-code-v1',id,uid,contact.kind,contact.email,contact.aliasHash,code);
 const plugin={id:'diamond-trusted-signin',endpoints:{
  diamondBackupSigninStart:createAuthEndpoint('/diamond-sign-in/backup/start',{method:'POST',body:z.object({identifier:z.string().min(3).max(254),password:z.string().min(1).max(128)}).strict()},async ctx=>{
   safeRequest(ctx);if(typeof backupSend!=='function')fail('BACKUP_SIGN_IN_UNAVAILABLE','SERVICE_UNAVAILABLE');
   await db.prepare('DELETE FROM identity_signin_budget WHERE rowid IN (SELECT rowid FROM identity_signin_budget WHERE window<? LIMIT 200)').bind(Math.floor(now()/60000)-10).run();
   const {user,account,aliasHash}=await credentialFor(ctx,ctx.body.identifier,ctx.body.password,true);
   const activePolicy=await policy(user.id);
   if(!await verified(user)||!activePolicy)fail('BACKUP_SIGN_IN_UNAVAILABLE','FORBIDDEN');
   const contact=await getBackupContact(user,aliasHash);
   if(!contact)fail('BACKUP_SIGN_IN_UNAVAILABLE','FORBIDDEN');
   if(!await budget(await mac(secret,'backup-signin-rate',user.id),2))fail('TRY_LATER','TOO_MANY_REQUESTS');
   const id=crypto.randomUUID(),token=rand(),tokenHash=await mac(secret,'backup-signin-token',token),stamp=await mac(secret,'password-stamp',account.password),code=randomCode(),t=now(),day=new Date(t).toISOString().slice(0,10);
   const codeHash=await backupHash(id,user.id,contact,code);
   await db.prepare('DELETE FROM identity_backup_signin WHERE rowid IN (SELECT rowid FROM identity_backup_signin WHERE day<? LIMIT 100)').bind(new Date(t-8*86400000).toISOString().slice(0,10)).run();
   const result=await db.batch([
    db.prepare('INSERT OR IGNORE INTO identity_email_budget(day,reserved_count) VALUES(?,0)').bind(day),
    db.prepare("INSERT INTO identity_backup_signin(id,user_id,token_hash,password_stamp,policy_epoch,contact_kind,email,alias_hash,code_hash,created_ms,expires_ms,day,state) SELECT ?,?,?,?,?,?,?,?,?,?,?,?,'reserved' WHERE (SELECT reserved_count FROM identity_email_budget WHERE day=?)<200 AND (SELECT COUNT(*) FROM identity_backup_signin WHERE day=?)<100 AND (SELECT COUNT(*) FROM identity_backup_signin WHERE user_id=? AND day=?)<3 AND NOT EXISTS(SELECT 1 FROM identity_backup_signin WHERE user_id=? AND day=? AND created_ms>?) AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?) AND EXISTS(SELECT 1 FROM account WHERE id=? AND userId=? AND password=?) AND "+backupContactGuard).bind(id,user.id,tokenHash,stamp,activePolicy.epoch,contact.kind,contact.email,contact.aliasHash,codeHash,t,t+TTL,day,day,day,user.id,day,user.id,day,t-60000,user.id,activePolicy.epoch,account.id,user.id,account.password,...backupArgs(user.id,contact)),
    db.prepare("UPDATE identity_email_budget SET reserved_count=reserved_count+1 WHERE day=? AND EXISTS(SELECT 1 FROM identity_backup_signin WHERE id=? AND state='reserved')").bind(day,id)
   ]);
   if(result.slice(1).some(x=>x.meta?.changes!==1))fail('TRY_LATER','TOO_MANY_REQUESTS');
   const sent=await backupSend({email:contact.email,code,requestId:id});
   const saved=await db.prepare("UPDATE identity_backup_signin SET state=? WHERE id=? AND state='reserved'").bind(sent?'sent':'failed',id).run();
   if(!sent||saved.meta?.changes!==1)fail('DELIVERY_UNAVAILABLE','SERVICE_UNAVAILABLE');
   ctx.setCookie(BACKUP_COOKIE,token,cookieOptions);
   return ctx.json({accepted:true,expiresAt:t+TTL});
  }),
  diamondBackupSigninConfirm:createAuthEndpoint('/diamond-sign-in/backup/confirm',{method:'POST',body:z.object({code:z.string().regex(/^\d{6}$/)}).strict()},async ctx=>{
   safeRequest(ctx);if(typeof backupSend!=='function')fail('BACKUP_SIGN_IN_UNAVAILABLE','SERVICE_UNAVAILABLE');
   const token=ctx.getCookie(BACKUP_COOKIE);
   if(typeof token!=='string'||!/^[a-f0-9]{64}$/.test(token))fail('INVALID_OR_EXPIRED_CODE');
   const hash=await mac(secret,'backup-signin-token',token),t=now();
   const row=await db.prepare("SELECT * FROM identity_backup_signin WHERE token_hash=? AND state='sent' AND attempts<5 AND expires_ms>?").bind(hash,t).first();
   if(!row)fail('INVALID_OR_EXPIRED_CODE');
   const contact={kind:row.contact_kind,email:row.email,aliasHash:row.alias_hash};
   const submitted=await backupHash(row.id,row.user_id,contact,ctx.body.code);
   if(!equal(submitted,row.code_hash)){
    await db.prepare("UPDATE identity_backup_signin SET attempts=attempts+1 WHERE id=? AND state='sent' AND attempts<5 AND expires_ms>?").bind(row.id,t).run();fail('INVALID_OR_EXPIRED_CODE');
   }
   const user=await ctx.context.adapter.findOne({model:'user',where:[{field:'id',value:row.user_id}]});
   const account=await ctx.context.internalAdapter.findCredentialAccount(row.user_id);
   if(!await verified(user)||!account?.password||!equal(row.password_stamp,await mac(secret,'password-stamp',account.password))||(await policy(row.user_id))?.epoch!==row.policy_epoch)fail('INVALID_OR_EXPIRED_CODE');
   const current=await getBackupContact(user,contact.aliasHash);
   if(!current||current.kind!==contact.kind||current.email!==contact.email||current.aliasHash!==contact.aliasHash)fail('INVALID_OR_EXPIRED_CODE');
   const consumed=await db.prepare("UPDATE identity_backup_signin SET state='consumed' WHERE id=? AND token_hash=? AND state='sent' AND attempts<5 AND expires_ms>? AND code_hash=? AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?) AND EXISTS(SELECT 1 FROM account WHERE id=? AND userId=? AND password=?) AND "+backupContactGuard).bind(row.id,hash,t,submitted,row.user_id,row.policy_epoch,account.id,row.user_id,account.password,...backupArgs(row.user_id,contact)).run();
   if(consumed.meta?.changes!==1)fail('INVALID_OR_EXPIRED_CODE');
   // Ordinary authenticated session only; deliberately no trust/recovery grant.
   permittedUser=row.user_id;permittedEpoch=row.policy_epoch;permittedPurpose='signin';
   const session=await ctx.context.internalAdapter.createSession(row.user_id,false);
   if(!session)fail('BACKUP_SIGN_IN_UNAVAILABLE','SERVICE_UNAVAILABLE');
   await setSessionCookie(ctx,{session,user});ctx.setCookie(BACKUP_COOKIE,'',{...cookieOptions,maxAge:0});
   return ctx.json({ok:true});
  }),

  diamondTrustedStart:createAuthEndpoint('/diamond-sign-in/start',{method:'POST',body:z.object({identifier:z.string().min(3).max(254),password:z.string().min(1).max(128)})},async ctx=>{
   safeRequest(ctx);
   await db.prepare('DELETE FROM identity_signin_budget WHERE rowid IN (SELECT rowid FROM identity_signin_budget WHERE window<? LIMIT 200)').bind(Math.floor(now()/60000)-10).run();
   await db.prepare('DELETE FROM identity_session_grant WHERE expires_ms<=?').bind(now()).run();
   const {user,account,aliasHash}=await credentialFor(ctx,ctx.body.identifier,ctx.body.password,true);
   const activePolicy=await policy(user.id);
   if(typeof user.email==='string'&&/@identity\.diamond\.invalid$/i.test(user.email)&&!await nativeVerified(user.id))fail('NATIVE_SETUP_REQUIRED','FORBIDDEN');
   if(!await verified(user)||!activePolicy)fail('STANDARD_SIGN_IN_REQUIRED','FORBIDDEN');
   const nativePasskeyAvailable=!!await nativeVerified(user.id);
   if(!await anyTrusted(user.id))fail(nativePasskeyAvailable?'NATIVE_PASSKEY_REQUIRED':'TRUSTED_DEVICE_RECOVERY_REQUIRED','FORBIDDEN');
   if(!await budget(await mac(secret,'rate-account',user.id),3))fail('TRY_LATER','TOO_MANY_REQUESTS');
   const id=crypto.randomUUID(),token=rand(),tokenHash=await mac(secret,'pending-token',token),stamp=await mac(secret,'password-stamp',account.password),t=now();
   const inserted=await db.batch([
    db.prepare("DELETE FROM identity_pending_signin WHERE user_id=? AND expires_ms<=?").bind(user.id,t),
    db.prepare("INSERT INTO identity_pending_signin(id,user_id,token_hash,password_stamp,policy_epoch,created_ms,expires_ms,state,location_country,location_region) SELECT ?,?,?,?,?,?,?,'pending',?,? WHERE (SELECT COUNT(*) FROM identity_pending_signin WHERE user_id=? AND state IN ('pending','approved') AND attempts<5 AND expires_ms>?)<5 AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?)"+(aliasHash?" AND EXISTS(SELECT 1 FROM identity_verified_email_alias WHERE user_id=? AND lookup_hash=?)":"")).bind(id,user.id,tokenHash,stamp,activePolicy.epoch,t,t+TTL,networkLocation.country||'',networkLocation.region||'',user.id,t,user.id,activePolicy.epoch,...(aliasHash?[user.id,aliasHash]:[]))
   ]);
   if(inserted[1].meta?.changes!==1)fail('TRY_LATER','TOO_MANY_REQUESTS');
   ctx.setCookie(COOKIE,token,cookieOptions);
   // Generic opt-in notification only. Delivery failure never blocks login or
   // changes challenge state. No OTP, cookie, destination or password passed.
   if(push){
     const task=Promise.resolve().then(()=>push.notify({userId:user.id,challengeId:id})).catch(()=>null);
     if(typeof queue==='function'){try{queue(task);}catch{await task;}}else await task;
   }
   return ctx.json({challengeRequired:true,expiresAt:t+TTL,...(nativePasskeyAvailable?{nativePasskeyAvailable:true}:{})});
  }),
  diamondTrustedConfirm:createAuthEndpoint('/diamond-sign-in/confirm',{method:'POST',body:z.object({code:z.string().regex(/^\d{6}$/),trustThisDevice:z.boolean().optional()}).strict()},async ctx=>{
   safeRequest(ctx);
   const token=ctx.getCookie(COOKIE);
   if(typeof token!=='string'||!/^[0-9a-f]{64}$/.test(token))fail('INVALID_OR_EXPIRED_CODE');
   const hash=await mac(secret,'pending-token',token),t=now();
   const row=await db.prepare("SELECT * FROM identity_pending_signin WHERE token_hash=? AND state='approved' AND attempts<5 AND expires_ms>?").bind(hash,t).first();
   if(!row||!validId(row.approved_session_id)||!await trusted(row.user_id,row.approved_session_id))fail('INVALID_OR_EXPIRED_CODE');
   const expected=await codeFor(secret,row.id,row.user_id);
   if(!equal(expected,ctx.body.code)){
    await db.prepare("UPDATE identity_pending_signin SET attempts=attempts+1 WHERE id=? AND state='approved' AND attempts<5 AND expires_ms>?").bind(row.id,t).run();
    fail('INVALID_OR_EXPIRED_CODE');
   }
   const user=await ctx.context.adapter.findOne({model:'user',where:[{field:'id',value:row.user_id}]});
   const account=await ctx.context.internalAdapter.findCredentialAccount(row.user_id);
   if(!await verified(user)||!account?.password||!equal(row.password_stamp,await mac(secret,'password-stamp',account.password))||(await policy(row.user_id))?.epoch!==row.policy_epoch||!await anyTrusted(row.user_id))fail('INVALID_OR_EXPIRED_CODE');
   const result=await db.prepare("UPDATE identity_pending_signin SET state='consumed' WHERE id=? AND token_hash=? AND state='approved' AND attempts<5 AND expires_ms>? AND approved_session_id=? AND EXISTS(SELECT 1 FROM identity_active_trusted_session a JOIN session s ON s.id=a.session_id AND s.userId=a.user_id WHERE a.session_id=? AND a.user_id=? AND datetime(s.expiresAt)>datetime(?))").bind(row.id,hash,t,row.approved_session_id,row.approved_session_id,row.user_id,new Date(t).toISOString()).run();
   if(result.meta?.changes!==1)fail('INVALID_OR_EXPIRED_CODE');
   permittedUser=row.user_id;permittedEpoch=row.policy_epoch;
   const session=await ctx.context.internalAdapter.createSession(row.user_id,false);
   if(!session)fail('SIGN_IN_UNAVAILABLE','SERVICE_UNAVAILABLE');
   const trustResult=ctx.body.trustThisDevice?await addProvenTrust(row.user_id,session.id,row.policy_epoch):{};
   await setSessionCookie(ctx,{session,user});
   ctx.setCookie(COOKIE,'',{...cookieOptions,maxAge:0});
   return ctx.json({ok:true,...trustResult}); // no session token in JSON
  }),
  diamondDeviceRecoveryStart:createAuthEndpoint('/diamond-sign-in/recovery/start',{method:'POST',body:z.object({identifier:z.string().min(3).max(254),password:z.string().min(1).max(128)})},async ctx=>{
   safeRequest(ctx);
   if(typeof send!=='function')fail('RECOVERY_UNAVAILABLE','SERVICE_UNAVAILABLE');
   const {user,account}=await credentialFor(ctx,ctx.body.identifier,ctx.body.password);
   const activePolicy=await policy(user.id);
   if(!isVerified(user)||!validEmail(user.email)||!activePolicy)fail('RECOVERY_UNAVAILABLE','FORBIDDEN');
   if(!await budget(await mac(secret,'recovery-account',user.id),2))fail('TRY_LATER','TOO_MANY_REQUESTS');
   const id=crypto.randomUUID(),token=rand(),hash=await mac(secret,'recovery-token',token),stamp=await mac(secret,'password-stamp',account.password),code=randomCode(),t=now(),day=new Date(t).toISOString().slice(0,10);
   const codeHash=await mac(secret,'recovery-code',id,user.id,user.email,code);
   const reserved=await db.batch([
    db.prepare('INSERT OR IGNORE INTO identity_email_budget(day,reserved_count) VALUES(?,0)').bind(day),
    db.prepare('INSERT OR IGNORE INTO identity_device_recovery_budget(day,count) VALUES(?,0)').bind(day),
    db.prepare('INSERT OR IGNORE INTO identity_device_recovery_account_budget(user_id,day,count) VALUES(?,?,0)').bind(user.id,day),
    db.prepare("INSERT INTO identity_device_recovery(id,user_id,token_hash,password_stamp,policy_epoch,email,code_hash,created_ms,expires_ms,state) SELECT ?,?,?,?,?,?,?,?,?,'reserved' WHERE (SELECT reserved_count FROM identity_email_budget WHERE day=?)<200 AND (SELECT count FROM identity_device_recovery_budget WHERE day=?)<100 AND (SELECT count FROM identity_device_recovery_account_budget WHERE user_id=? AND day=?)<3 AND NOT EXISTS(SELECT 1 FROM identity_device_recovery WHERE user_id=? AND created_ms>?)").bind(id,user.id,hash,stamp,activePolicy.epoch,user.email,codeHash,t,t+ENROLL_TTL,day,day,user.id,day,user.id,t-60000),
    db.prepare("UPDATE identity_email_budget SET reserved_count=reserved_count+1 WHERE day=? AND EXISTS(SELECT 1 FROM identity_device_recovery WHERE id=? AND state='reserved')").bind(day,id),
    db.prepare("UPDATE identity_device_recovery_budget SET count=count+1 WHERE day=? AND EXISTS(SELECT 1 FROM identity_device_recovery WHERE id=? AND state='reserved')").bind(day,id),
    db.prepare("UPDATE identity_device_recovery_account_budget SET count=count+1 WHERE user_id=? AND day=? AND EXISTS(SELECT 1 FROM identity_device_recovery WHERE id=? AND state='reserved')").bind(user.id,day,id)
   ]);
   if(reserved.slice(3).some(x=>x.meta?.changes!==1))fail('TRY_LATER','TOO_MANY_REQUESTS');
   const sent=await send({email:user.email,code,requestId:id});
   const result=await db.prepare("UPDATE identity_device_recovery SET state=? WHERE id=? AND state='reserved'").bind(sent?'sent':'failed',id).run();
   if(!sent||result.meta?.changes!==1)fail('RECOVERY_UNAVAILABLE','SERVICE_UNAVAILABLE');
   ctx.setCookie(RECOVERY_COOKIE,token,{...cookieOptions,maxAge:600});
   return ctx.json({accepted:true,expiresAt:t+ENROLL_TTL});
  }),
  diamondDeviceRecoveryConfirm:createAuthEndpoint('/diamond-sign-in/recovery/confirm',{method:'POST',body:z.object({code:z.string().regex(/^\d{6}$/)})},async ctx=>{
   safeRequest(ctx);
   const {row,hash,t}=await recoveryRow(ctx,'sent');
   const submitted=await mac(secret,'recovery-code',row.id,row.user_id,row.email,ctx.body.code);
   if(!equal(submitted,row.code_hash)){
    await db.prepare("UPDATE identity_device_recovery SET attempts=attempts+1 WHERE id=? AND token_hash=? AND state='sent' AND attempts<5 AND expires_ms>?").bind(row.id,hash,t).run();
    fail('INVALID_OR_EXPIRED_CODE');
   }
   const expiresAt=Math.min(row.expires_ms,t+120000);
   const changed=await db.prepare("UPDATE identity_device_recovery SET approved_ms=?,expires_ms=?,state='approved' WHERE id=? AND token_hash=? AND state='sent' AND attempts<5 AND expires_ms>? AND code_hash=?").bind(t,expiresAt,row.id,hash,t,submitted).run();
   if(changed.meta?.changes!==1)fail('INVALID_OR_EXPIRED_CODE');
   return ctx.json({recoveryApproved:true,expiresAt}); // no authenticated session
  }),
  diamondDeviceRecoveryComplete:createAuthEndpoint('/diamond-sign-in/recovery/complete',{method:'POST',body:z.object({}).strict()},async ctx=>{
   safeRequest(ctx);
   const {row,user,hash,t}=await recoveryRow(ctx,'approved');
   const changed=await db.prepare("UPDATE identity_device_recovery SET state='consumed' WHERE id=? AND token_hash=? AND state='approved' AND attempts<5 AND expires_ms>?").bind(row.id,hash,t).run();
   if(changed.meta?.changes!==1)fail('INVALID_OR_EXPIRED_CODE');
   permittedUser=row.user_id;permittedPurpose='recover';permittedEpoch=row.policy_epoch;
   const session=await ctx.context.internalAdapter.createSession(row.user_id,false);
   if(!session||!await trusted(row.user_id,session.id))fail('RECOVERY_UNAVAILABLE','SERVICE_UNAVAILABLE');
   await setSessionCookie(ctx,{session,user});
   ctx.setCookie(RECOVERY_COOKIE,'',{...cookieOptions,maxAge:0});
   return ctx.json({ok:true,enrolled:true});
  })
 }};
 async function handle(request,getSession){
  const pathname=new URL(request.url).pathname;
  if(!configured)return json({error:'VERIFICATION_UNAVAILABLE'},503);
  if(['cross-site','same-site'].includes(request.headers.get('sec-fetch-site')) || request.headers.get('origin')&&request.headers.get('origin')!==origin)return json({error:'FORBIDDEN'},403);
  const session=await getSession(),uid=session?.user?.id,sid=session?.session?.id;
  if(!validId(uid)||!validId(sid)||session.session.userId!==uid||!await verified(session.user))return json({error:'VERIFIED_SESSION_REQUIRED'},401);
  if(pathname==='/api/identity/trusted-device'&&request.method==='GET'){
   const pending=await db.prepare("SELECT 1 AS ok FROM identity_device_enrollment WHERE session_id=? AND user_id=? AND state='sent' AND attempts<5 AND expires_ms>?").bind(sid,uid,now()).first();
   const enrolled=!!await trusted(uid,sid);
   const signInPending=enrolled&&!!await db.prepare("SELECT 1 AS ok FROM identity_pending_signin WHERE user_id=? AND state IN ('pending','approved') AND attempts<5 AND expires_ms>? AND (state='pending' OR approved_session_id=?) LIMIT 1").bind(uid,now(),sid).first();
   const pushStatus=enrolled&&push?await push.status({userId:uid,sessionId:sid}):{enabled:false,enrolled:false,vapidPublicKey:''};
   const native=!!await nativeVerified(uid);
   const hasPolicy=!!await policy(uid),hasTrustedDevices=enrolled||!!await anyTrusted(uid);
   return json({eligible:native?enrolled:validEmail(session.user.email),pending:!hasPolicy&&!native&&!!pending,enrolled,signInPending,push:pushStatus,hasTrustedDevices,enrollmentMethod:native?'passkey':hasPolicy?'existing-trusted':'first-email'});
  }
  if(pathname==='/api/identity/sign-in-requests'&&request.method==='GET'){
   // Same-origin fetch, no cross-origin JSON or cache exposure.
   if(['cross-site','same-site'].includes(request.headers.get('sec-fetch-site'))||request.headers.get('origin')&&request.headers.get('origin')!==origin)return json({error:'FORBIDDEN'},403);
   if(!await trusted(uid,sid))return json({error:'TRUSTED_DEVICE_REQUIRED'},403);
   const t=now(),results=await db.prepare("SELECT id,created_ms,expires_ms,state,approved_session_id,location_country,location_region FROM identity_pending_signin WHERE user_id=? AND state IN ('pending','approved') AND attempts<5 AND expires_ms>? ORDER BY created_ms DESC LIMIT 5").bind(uid,t).all();
   // Do not return a code by reading an inbox. Only a positive act on the
   // same previously trusted device may disclose the challenge-bound OTP.
   const requests=(results.results??[]).map(r=>({id:r.id,state:r.state==='pending'?'pending':r.approved_session_id===sid?'approved':'approved-elsewhere',createdAt:r.created_ms,expiresAt:r.expires_ms,location:{country:r.location_country,region:r.location_region}}));
   return json({requests,serverTime:t});
  }
  if(request.method!=='POST'||!same(request,origin))return json({error:'FORBIDDEN'},403);
  if(pathname==='/api/identity/sign-in-requests/decision'){
   if(!await trusted(uid,sid))return json({error:'TRUSTED_DEVICE_REQUIRED'},403);
   let body;try{body=await readBody(request,256);}catch{return json({error:'INVALID_REQUEST'},400);}
   if(Object.keys(body).length!==2||typeof body.id!=='string'||!/^[-a-f0-9]{36}$/i.test(body.id)||!['allow','deny'].includes(body.decision))return json({error:'INVALID_REQUEST'},400);
   const t=now(),stamp=new Date(t).toISOString();
   const active="EXISTS(SELECT 1 FROM identity_active_trusted_session a JOIN session s ON s.id=a.session_id AND s.userId=a.user_id WHERE a.session_id=? AND a.user_id=? AND datetime(s.expiresAt)>datetime(?))";
   const currentPolicy="EXISTS(SELECT 1 FROM identity_signin_policy p WHERE p.user_id=identity_pending_signin.user_id AND p.epoch=identity_pending_signin.policy_epoch)";
   if(body.decision==='deny'){
    const denied=await db.prepare("UPDATE identity_pending_signin SET state='denied',approved_session_id=NULL,approved_ms=NULL WHERE id=? AND user_id=? AND state IN ('pending','approved') AND attempts<5 AND expires_ms>? AND "+active+" AND "+currentPolicy).bind(body.id,uid,t,sid,uid,stamp).run();
    return denied.meta?.changes===1?json({ok:true,decision:'deny'}):json({error:'INVALID_OR_EXPIRED_CODE'},400);
   }
   // Idempotent only for this exact approving session. A second trusted
   // device cannot retrieve a different device's approved code.
   const result=await db.prepare("UPDATE identity_pending_signin SET state='approved',approved_session_id=?,approved_ms=COALESCE(approved_ms,?) WHERE id=? AND user_id=? AND (state='pending' OR (state='approved' AND approved_session_id=?)) AND attempts<5 AND expires_ms>? AND "+active+" AND "+currentPolicy).bind(sid,t,body.id,uid,sid,t,sid,uid,stamp).run();
   if(result.meta?.changes!==1)return json({error:'INVALID_OR_EXPIRED_CODE'},400);
   const row=await db.prepare("SELECT id,expires_ms FROM identity_pending_signin WHERE id=? AND user_id=? AND state='approved' AND approved_session_id=? AND attempts<5 AND expires_ms>? AND "+active+" AND "+currentPolicy).bind(body.id,uid,sid,now(),sid,uid,new Date(now()).toISOString()).first();
   if(!row)return json({error:'INVALID_OR_EXPIRED_CODE'},400);
   return json({ok:true,decision:'allow',id:row.id,code:await codeFor(secret,row.id,uid),expiresAt:row.expires_ms});
  }
  if(pathname==='/api/identity/device-subscribe'||pathname==='/api/identity/device-unsubscribe'){
   if(!push||!await trusted(uid,sid))return json({error:'TRUSTED_DEVICE_REQUIRED'},403);
   let payload;try{payload=await readBody(request,4096);}catch{return json({error:'INVALID_REQUEST'},400);}
   if(pathname.endsWith('/device-unsubscribe')){
    if(Object.keys(payload).length)return json({error:'INVALID_REQUEST'},400);
    const result=await push.unsubscribe({userId:uid,sessionId:sid});
    return result.ok?json(result):json({error:'PUSH_UNAVAILABLE'},503);
   }
   if(!await push.status({userId:uid,sessionId:sid}).then(s=>s.enabled))return json({error:'PUSH_UNAVAILABLE'},503);
   if(Object.keys(payload).some(key=>!['endpoint','expirationTime','keys'].includes(key))||typeof payload.keys!=='object'||!payload.keys||Object.keys(payload.keys).some(key=>!['p256dh','auth'].includes(key)))return json({error:'INVALID_SUBSCRIPTION'},400);
   const result=await push.subscribe({userId:uid,sessionId:sid,subscription:payload});
   return result.ok?json(result):json({error:'INVALID_SUBSCRIPTION'},400);
  }
  // Backup delivery is only for initial enrollment. Once a policy exists,
  // another device must authenticate through existing trusted Mail/QR, or
  // explicitly pursue lost-device recovery (which revokes intentionally).
  if(await policy(uid))return json({error:'EXISTING_TRUST_REQUIRED'},403);
  const created=new Date(session.session.createdAt).getTime(),t=now();
  if(!validEmail(session.user.email)||!Number.isFinite(created)||created>t||t-created>15*60000||typeof send!=='function')return json({error:'FRESH_VERIFIED_SESSION_REQUIRED'},403);
  let body;try{body=await readBody(request,256);}catch{return json({error:'INVALID_REQUEST'},400);}
  const email=session.user.email,day=new Date(t).toISOString().slice(0,10);
  if(pathname==='/api/identity/trusted-device/enroll/request'){
   if(Object.keys(body).length)return json({error:'INVALID_REQUEST'},400);
   if(!await budget(await mac(secret,'enroll-account',uid),3))return json({error:'TRY_LATER'},429);
   const id=crypto.randomUUID(),code=randomCode(),hash=await mac(secret,'enroll-code',id,uid,sid,email,code);
   const updates=await db.batch([
    db.prepare('INSERT OR IGNORE INTO identity_email_budget(day,reserved_count) VALUES(?,0)').bind(day),
    db.prepare('INSERT OR IGNORE INTO identity_device_budget(day,count) VALUES(?,0)').bind(day),
    db.prepare("INSERT INTO identity_device_enrollment(session_id,user_id,challenge_id,email,code_hash,created_ms,expires_ms,attempts,state,day,daily_count) SELECT ?,?,?,?,?,?,?,0,'reserved',?,1 WHERE (SELECT reserved_count FROM identity_email_budget WHERE day=?)<200 AND (SELECT count FROM identity_device_budget WHERE day=?)<100 AND NOT EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=?) ON CONFLICT(session_id) DO UPDATE SET challenge_id=excluded.challenge_id,email=excluded.email,code_hash=excluded.code_hash,created_ms=excluded.created_ms,expires_ms=excluded.expires_ms,attempts=0,state='reserved',day=excluded.day,daily_count=CASE WHEN identity_device_enrollment.day=excluded.day THEN identity_device_enrollment.daily_count+1 ELSE 1 END WHERE identity_device_enrollment.created_ms<=? AND (identity_device_enrollment.day<>excluded.day OR identity_device_enrollment.daily_count<3) AND (SELECT reserved_count FROM identity_email_budget WHERE day=excluded.day)<200 AND (SELECT count FROM identity_device_budget WHERE day=excluded.day)<100").bind(sid,uid,id,email,hash,t,t+ENROLL_TTL,day,day,day,uid,t-60000),
    db.prepare("UPDATE identity_email_budget SET reserved_count=reserved_count+1 WHERE day=? AND EXISTS(SELECT 1 FROM identity_device_enrollment WHERE session_id=? AND challenge_id=? AND state='reserved')").bind(day,sid,id),
    db.prepare("UPDATE identity_device_budget SET count=count+1 WHERE day=? AND EXISTS(SELECT 1 FROM identity_device_enrollment WHERE session_id=? AND challenge_id=? AND state='reserved')").bind(day,sid,id)
   ]);
   if(updates.slice(2).some(x=>x.meta?.changes!==1))return json({error:'TRY_LATER'},429);
   const sent=await send({email,code,requestId:id});
   const result=await db.prepare("UPDATE identity_device_enrollment SET state=? WHERE session_id=? AND challenge_id=? AND state='reserved'").bind(sent?'sent':'failed',sid,id).run();
   if(!sent||result.meta?.changes!==1)return json({error:'DELIVERY_UNAVAILABLE'},503);
   return json({ok:true,expiresAt:t+ENROLL_TTL});
  }
  if(pathname!=='/api/identity/trusted-device/enroll/confirm'||Object.keys(body).length!==1||typeof body.code!=='string'||!/^\d{6}$/.test(body.code))return json({error:'INVALID_REQUEST'},400);
  const row=await db.prepare("SELECT challenge_id,code_hash FROM identity_device_enrollment WHERE session_id=? AND user_id=? AND email=? AND state='sent' AND attempts<5 AND expires_ms>?").bind(sid,uid,email,t).first();
  if(!row)return json({error:'INVALID_OR_EXPIRED_CODE'},400);
  const submitted=await mac(secret,'enroll-code',row.challenge_id,uid,sid,email,body.code);
  if(!equal(row.code_hash,submitted)){
   await db.prepare("UPDATE identity_device_enrollment SET attempts=attempts+1 WHERE session_id=? AND challenge_id=? AND state='sent' AND attempts<5 AND expires_ms>?").bind(sid,row.challenge_id,t).run();
   return json({error:'INVALID_OR_EXPIRED_CODE'},400);
  }
  // Match and consume same-session proof; enrollment and policy atomic.
  const nonce=rand();
  const result=await db.batch([
   db.prepare("UPDATE identity_device_enrollment SET state='consumed',consumed_nonce=? WHERE session_id=? AND user_id=? AND challenge_id=? AND email=? AND state='sent' AND attempts<5 AND expires_ms>? AND code_hash=? AND NOT EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=?)").bind(nonce,sid,uid,row.challenge_id,email,t,submitted,uid),
   db.prepare("INSERT OR IGNORE INTO identity_trusted_session(session_id,user_id,created_ms) SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM identity_device_enrollment WHERE session_id=? AND consumed_nonce=?)").bind(sid,uid,t,sid,nonce),
   db.prepare("INSERT OR IGNORE INTO identity_signin_policy(user_id,enrolled_ms) SELECT ?,? WHERE EXISTS(SELECT 1 FROM identity_device_enrollment WHERE session_id=? AND consumed_nonce=?)").bind(uid,t,sid,nonce),
   db.prepare("DELETE FROM session WHERE userId=? AND id<>? AND NOT EXISTS(SELECT 1 FROM identity_trusted_session WHERE session_id=session.id) AND EXISTS(SELECT 1 FROM identity_device_enrollment WHERE session_id=? AND consumed_nonce=?)").bind(uid,sid,sid,nonce)
  ]);
  if(result[0].meta?.changes!==1)return json({error:'INVALID_OR_EXPIRED_CODE'},400);
  return json({ok:true,enrolled:true});
 }
 // Called only by the verified QR redemption endpoint after atomic proof
 // consumption. Trust is additive only where the requester explicitly opts in.
 async function issueQrSession(ctx,uid,epoch,kind='native',trustThisDevice=false){
  if(!configured||(await policy(uid))?.epoch!==epoch||!(kind==='native'?await nativeVerified(uid):kind==='legacy'?await legacyQrVerified(uid):false))return null;
  permittedUser=uid;permittedPurpose='signin';permittedEpoch=epoch;
  const session=await ctx.context.internalAdapter.createSession(uid,false);
  return session?{session,trustResult:trustThisDevice?await addProvenTrust(uid,session.id,epoch):{}}:null;
 }
 return {plugin,beforeSession,handle,issueQrSession};
}
