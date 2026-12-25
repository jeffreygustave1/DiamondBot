import { generateAuthenticationOptions, verifyAuthenticationResponse } from "@simplewebauthn/server";
const CLOUD="https://diamondcloud.pages.dev",RP="diamondcloud.pages.dev",PREFIX="/api/identity/account/";
const headers={"cache-control":"private, no-store","x-content-type-options":"nosniff","cross-origin-resource-policy":"same-origin","vary":"Cookie"};
const json=(body,status=200)=>Response.json(body,{status,headers});
const err=(error,status=400)=>json({error},status);
const validID=x=>typeof x==="string"&&x.length>0&&x.length<=200&&!/[\x00-\x1f\x7f]/.test(x);
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");
const unb64=s=>Uint8Array.from(atob(s.replaceAll("-","+").replaceAll("_","/")),x=>x.charCodeAt(0));
const eql=(a,b)=>typeof a==="string"&&typeof b==="string"&&a.length===b.length&&a.split("").reduce((n,c,i)=>n|(c.charCodeAt(0)^b.charCodeAt(i)),0)===0;
const dayOf=t=>new Date(t).toISOString().slice(0,10);
const iso=t=>new Date(t).toISOString();
const validName=s=>typeof s==="string"&&s.length>=1&&s.length<=100&&s.trim()===s&&s.normalize("NFC")===s&&!/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(s)&&!/^[\s\p{Cf}]*$/u.test(s)&&!/[<>]/.test(s);
const validPassword=s=>typeof s==="string"&&s.length>=1&&s.length<=128;
const validNewPassword=s=>validPassword(s)&&s.length>=12;
const verifiedBackup=u=>[1,true].includes(u.emailVerified)&&typeof u.email==="string"&&!/@(?:identity\.diamond\.invalid|diamond\.com)$/i.test(u.email);
const LIVE="SELECT 1 FROM session WHERE id=? AND userId=? AND datetime(expiresAt)>datetime(?)";
const TRUST="SELECT 1 FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id WHERE t.user_id=? AND t.session_id=? AND datetime(s.expiresAt)>datetime(?)";
async function mac(secret,...parts){const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);return hex(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(JSON.stringify(parts))));}
async function codeFor(secret,row){return String(BigInt("0x"+await mac(secret,"account-password-change-mail-v1",row.id,row.user_id,row.session_id,row.password_stamp,row.policy_epoch))%1000000n).padStart(6,"0");}
async function bodyOf(request){
 const max=24000,len=request.headers.get("content-length");
 if(!request.body||len&&(!/^\d+$/.test(len)||Number(len)>max))throw Error();
 const reader=request.body.getReader(),bytes=new Uint8Array(max);let n=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;if(n+value.byteLength>max){await reader.cancel();throw Error();}bytes.set(value,n);n+=value.byteLength;}}finally{reader.releaseLock();}
 const out=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes.subarray(0,n)));
 if(!out||typeof out!=="object"||Array.isArray(out))throw Error();return out;
}
const fields=(x,...keys)=>Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
async function reserve(db,uid,kind,t){
 const limits={name:[10,1000,5000],device:[10,1000,5000],start:[5,200,10000],confirm:[25,1000,0]},[owner,global,spacing]=limits[kind],day=dayOf(t),id=crypto.randomUUID();
 // Bounded housekeeping; old reservations only, never today's quota.
 try{if(kind==="start")await db.prepare("DELETE FROM identity_account_settings_attempt WHERE id IN (SELECT id FROM identity_account_settings_attempt WHERE day<? LIMIT 100)").bind(dayOf(t-8*86400000)).run();}catch{}
 const result=await db.prepare("INSERT INTO identity_account_settings_attempt(id,user_id,kind,day,created_ms) SELECT ?,?,?,?,? WHERE (SELECT COUNT(*) FROM identity_account_settings_attempt WHERE kind=? AND day=?)<? AND (SELECT COUNT(*) FROM identity_account_settings_attempt WHERE user_id=? AND kind=? AND day=?)<? AND NOT EXISTS(SELECT 1 FROM identity_account_settings_attempt WHERE user_id=? AND kind=? AND day>=? AND created_ms>?)").bind(id,uid,kind,day,t,kind,day,global,uid,kind,day,owner,uid,kind,dayOf(t-spacing),t-spacing).run();
 return result.meta?.changes===1?id:null;
}
const failAssertion=response=>{try{const c=JSON.parse(new TextDecoder().decode(unb64(response.response.clientDataJSON)));return c.crossOrigin===true||typeof c.topOrigin!=="undefined";}catch{return true;}};
export async function handleAccountSettings(request,{origin,db,getSession,password,nativeVerified,enabled=false,secret,now=()=>Date.now()}){
 const url=new URL(request.url),action=url.pathname.slice(PREFIX.length);
 if(!url.pathname.startsWith(PREFIX)||url.search)return err("INVALID_REQUEST");
 if(request.headers.has("sec-fetch-site")&&request.headers.get("sec-fetch-site")!=="same-origin")return err("FORBIDDEN",403);
 if(request.method==="GET"){
  if(request.headers.has("origin")&&request.headers.get("origin")!==origin)return err("FORBIDDEN",403);
  if(!["settings","password/inbox"].includes(action))return err("METHOD_NOT_ALLOWED",405);
 }else if(request.method!=="POST")return err("METHOD_NOT_ALLOWED",405);
 else if(request.headers.get("origin")!==origin||request.headers.get("content-type")!=="application/json")return err("FORBIDDEN",403);
 if(!enabled||typeof secret!=="string"||secret.length<32)return err("SETTINGS_UNAVAILABLE",503);
 try{
  const session=await getSession(),uid=session?.user?.id,sid=session?.session?.id,t=now(),stamp=iso(t);
  if(!validID(uid)||!validID(sid)||session.session.userId!==uid||!await db.prepare(LIVE).bind(sid,uid,stamp).first())return err("SIGN_IN_REQUIRED",401);
  const user=await db.prepare("SELECT id,name,username,email,emailVerified FROM user WHERE id=?").bind(uid).first();
  if(!user)return err("SIGN_IN_REQUIRED",401);
  const native=await nativeVerified(uid),backup=verifiedBackup(user);
  if(!native&&!backup)return err("VERIFIED_ACCOUNT_REQUIRED",403);
  const enrolled=await db.prepare("SELECT t.created_ms FROM identity_active_trusted_session t WHERE t.user_id=? AND t.session_id=? AND EXISTS("+TRUST+")").bind(uid,sid,uid,sid,stamp).first();
  const trusted=!!enrolled,preexisting=trusted&&enrolled.created_ms<=t-60000;
  const policy=await db.prepare("SELECT epoch FROM identity_signin_policy WHERE user_id=?").bind(uid).first();
  const epoch=policy?.epoch??-1;
  const nativeKey=native?await db.prepare("SELECT credential_id,credential_key,credential_counter FROM identity_native_account WHERE user_id=?").bind(uid).first():null;
  const proof=nativeKey&&policy?"passkey":backup&&preexisting&&policy?"security-mail":"trust-required";
  const credential=async()=>await db.prepare("SELECT id,password FROM account WHERE userId=? AND providerId='credential'").bind(uid).first();
  if(action==="settings"&&request.method==="GET"){
   const data=(await db.prepare("SELECT t.session_id,t.created_ms,s.expiresAt FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id WHERE t.user_id=? AND datetime(s.expiresAt)>datetime(?) ORDER BY t.created_ms DESC LIMIT 20").bind(uid,stamp).all()).results||[];
   const devices=await Promise.all(data.map(async r=>({id:await mac(secret,"account-device-id-v1",uid,r.session_id),current:r.session_id===sid,label:r.session_id===sid?"Current device":"Trusted device",createdAt:iso(r.created_ms),expiresAt:r.expiresAt})));
   return json({account:{name:user.name,diamondId:user.username??null,nativeVerified:!!native,backupEmailVerified:backup,...(backup?{backupEmail:user.email}:{})},devices,password:{changeAvailable:proof!=="trust-required",proof},phone:{linked:false,verificationAvailable:false}});
  }
  if(action==="password/inbox"&&request.method==="GET"){
   if(!preexisting||!backup||native)return err("TRUSTED_DEVICE_REQUIRED",403);
   const rows=(await db.prepare("SELECT c.* FROM identity_account_password_change c JOIN session s ON s.id=c.session_id AND s.userId=c.user_id WHERE c.user_id=? AND c.proof='security-mail' AND c.state='pending' AND c.expires_ms>? AND c.attempts<5 AND c.policy_epoch=? AND datetime(s.expiresAt)>datetime(?) AND c.created_ms>=? AND (c.session_id<>? OR NOT EXISTS(SELECT 1 FROM identity_active_trusted_session other JOIN session os ON os.id=other.session_id AND os.userId=other.user_id WHERE other.user_id=c.user_id AND other.session_id<>c.session_id AND other.created_ms<=c.created_ms-60000 AND datetime(os.expiresAt)>datetime(?))) ORDER BY c.created_ms DESC LIMIT 3").bind(uid,t,epoch,stamp,enrolled.created_ms+60000,sid,stamp).all()).results||[];
   const account=await credential();if(!account?.password)return json({messages:[]});
   const current=await mac(secret,"account-password-stamp-v1",account.password);
   const messages=[];
   for(const row of rows.filter(r=>eql(r.password_stamp,current))){
    if(row.inbox_session_id&&row.inbox_session_id!==sid)continue;
    if(!row.inbox_session_id){
     const seen=await db.prepare("UPDATE identity_account_password_change SET inbox_session_id=? WHERE id=? AND user_id=? AND state='pending' AND expires_ms>? AND inbox_session_id IS NULL AND EXISTS("+TRUST+")").bind(sid,row.id,uid,t,uid,sid,stamp).run();
     if(seen.meta?.changes!==1)continue;
    }
    messages.push({challengeId:row.id,code:await codeFor(secret,row),expiresAt:row.expires_ms,purpose:"password-change"});
   }
   return json({messages});
  }
  if(request.method!=="POST")return err("METHOD_NOT_ALLOWED",405);
  let body;try{body=await bodyOf(request);}catch{return err("INVALID_REQUEST");}
  if(action==="name"){
   if(!fields(body,"name")||!validName(body.name))return err("INVALID_NAME");
   if(!await reserve(db,uid,"name",t))return err("TRY_LATER",429);
   const r=await db.prepare("UPDATE user SET name=?,updatedAt=? WHERE id=? AND EXISTS("+LIVE+")").bind(body.name,stamp,uid,sid,uid,stamp).run();
   return r.meta?.changes===1?json({ok:true,name:body.name}):err("SIGN_IN_REQUIRED",401);
  }
  if(action==="devices/revoke"){
   if(!fields(body,"deviceId")||typeof body.deviceId!=="string"||!/^[a-f0-9]{64}$/.test(body.deviceId))return err("INVALID_DEVICE");
   // Keep the actual currently trusted session; no link removal can strand the owner.
   if(!trusted||!policy)return err("TRUSTED_DEVICE_REQUIRED",403);
   const actionId=await reserve(db,uid,"device",t);if(!actionId)return err("TRY_LATER",429);
   const rows=(await db.prepare("SELECT t.session_id FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id WHERE t.user_id=? AND datetime(s.expiresAt)>datetime(?) LIMIT 20").bind(uid,stamp).all()).results||[];
   let target=null;for(const r of rows)if(eql(body.deviceId,await mac(secret,"account-device-id-v1",uid,r.session_id)))target=r.session_id;
   if(!target||target===sid)return err("KEEP_CURRENT_DEVICE",409);
   // Revoke only the owned target; advance policy epoch to invalidate outstanding
   // sign-in/recovery grants, keep the existing credential and current session intact.
   const guard="EXISTS("+TRUST+") AND EXISTS("+TRUST+") AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?)";
   const args=[uid,sid,stamp,uid,target,stamp,uid,epoch];
   const nonce=crypto.randomUUID(),condition="EXISTS(SELECT 1 FROM identity_account_settings_attempt WHERE id=? AND user_id=? AND applied_nonce=?)",claimed=[actionId,uid,nonce];
   const results=await db.batch([
    db.prepare("UPDATE identity_account_settings_attempt SET applied_nonce=? WHERE id=? AND user_id=? AND kind='device' AND applied_nonce IS NULL AND "+guard).bind(nonce,actionId,uid,...args),
    db.prepare("UPDATE oauthAccessToken SET revoked=? WHERE userId=? AND sessionId=? AND "+condition).bind(stamp,uid,target,...claimed),
    db.prepare("UPDATE oauthRefreshToken SET revoked=?,rotationReplayResponse=NULL,rotationReplayExpiresAt=NULL WHERE userId=? AND sessionId=? AND "+condition).bind(stamp,uid,target,...claimed),
    db.prepare("DELETE FROM identity_pending_signin WHERE user_id=? AND "+condition).bind(uid,...claimed),
    db.prepare("DELETE FROM identity_session_grant WHERE user_id=? AND "+condition).bind(uid,...claimed),
    db.prepare("UPDATE identity_device_recovery SET state='revoked' WHERE user_id=? AND state IN ('reserved','sent','approved') AND "+condition).bind(uid,...claimed),
    db.prepare("UPDATE identity_account_password_change SET state='revoked' WHERE user_id=? AND state='pending' AND "+condition).bind(uid,...claimed),
    db.prepare("DELETE FROM session WHERE id=? AND userId=? AND "+condition).bind(target,uid,...claimed),
    db.prepare("UPDATE identity_signin_policy SET epoch=epoch+1 WHERE user_id=? AND epoch=? AND "+condition).bind(uid,epoch,...claimed)
   ]);
   return results[0]?.meta?.changes===1&&results[7]?.meta?.changes===1&&results[8]?.meta?.changes===1?json({ok:true}):err("DEVICE_UNAVAILABLE",409);
  }
  if(action==="phone/link"||action==="phone/unlink")return err("PHONE_VERIFICATION_UNAVAILABLE",503);
  if(proof==="trust-required")return err("TRUSTED_DEVICE_REQUIRED",403);
  if(!password||typeof password.verify!=="function"||typeof password.hash!=="function")return err("SETTINGS_UNAVAILABLE",503);
  if(action==="password/start"){
   if(!fields(body,"currentPassword")||!validPassword(body.currentPassword))return err("INVALID_REQUEST");
   if(!await reserve(db,uid,"start",t))return err("TRY_LATER",429);
   const account=await credential();
   if(!account?.password||!await password.verify({hash:account.password,password:body.currentPassword}))return err("INVALID_CREDENTIAL",401);
   try{await db.prepare("DELETE FROM identity_account_password_change WHERE id IN (SELECT id FROM identity_account_password_change WHERE user_id=? AND expires_ms<? LIMIT 20)").bind(uid,t-86400000).run();}catch{}
   const options=proof==="passkey"?await generateAuthenticationOptions({rpID:RP,userVerification:"required",allowCredentials:[{id:nativeKey.credential_id}]}):null;
   const id=crypto.randomUUID(),expiresAt=t+120000,pwdStamp=await mac(secret,"account-password-stamp-v1",account.password);
   const r=await db.prepare("INSERT INTO identity_account_password_change(id,user_id,session_id,proof,challenge,password_stamp,policy_epoch,created_ms,expires_ms,state) SELECT ?,?,?,?,?,?,?,?,?,'pending' WHERE EXISTS("+LIVE+") AND EXISTS(SELECT 1 FROM account WHERE id=? AND userId=? AND password=?) AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?) AND (SELECT COUNT(*) FROM identity_account_password_change WHERE user_id=? AND state='pending' AND expires_ms>?)<3").bind(id,uid,sid,proof,options?.challenge??null,pwdStamp,epoch,t,expiresAt,sid,uid,stamp,account.id,uid,account.password,uid,epoch,uid,t).run();
   if(r.meta?.changes!==1)return err("TRY_LATER",429);
   return json({proof,challengeId:id,expiresAt,...(options?{options}:{})});
  }
  if(action!=="password/confirm")return err("NOT_FOUND",404);
  const methodField=proof==="passkey"?"assertion":"code";
  if(!fields(body,"challengeId","currentPassword","newPassword",methodField)||typeof body.challengeId!=="string"||!/^[a-f0-9-]{36}$/.test(body.challengeId)||!validPassword(body.currentPassword)||!validNewPassword(body.newPassword)||body.currentPassword===body.newPassword)return err("INVALID_REQUEST");
  if(!await reserve(db,uid,"confirm",t))return err("TRY_LATER",429);
  // Consume one of five attempts before doing expensive password/passkey operations.
  const claimed=await db.prepare("UPDATE identity_account_password_change SET attempts=attempts+1 WHERE id=? AND user_id=? AND session_id=? AND proof=? AND policy_epoch=? AND state='pending' AND expires_ms>? AND attempts<5 AND EXISTS("+LIVE+")").bind(body.challengeId,uid,sid,proof,epoch,t,sid,uid,stamp).run();
  if(claimed.meta?.changes!==1)return err("INVALID_OR_EXPIRED_PROOF");
  const row=await db.prepare("SELECT * FROM identity_account_password_change WHERE id=? AND user_id=? AND session_id=? AND state='pending'").bind(body.challengeId,uid,sid).first();
  const account=await credential();
  if(!row||!account?.password||!eql(row.password_stamp,await mac(secret,"account-password-stamp-v1",account.password))||!await password.verify({hash:account.password,password:body.currentPassword}))return err("INVALID_OR_EXPIRED_PROOF");
  let counter=null;
  if(proof==="security-mail"){
   if(!preexisting||!backup||!row.inbox_session_id||!await db.prepare(TRUST).bind(uid,row.inbox_session_id,stamp).first()||typeof body.code!=="string"||!/^\d{6}$/.test(body.code)||!eql(body.code,await codeFor(secret,row)))return err("INVALID_OR_EXPIRED_PROOF");
  }else{
   if(!body.assertion||body.assertion.id!==nativeKey.credential_id||failAssertion(body.assertion))return err("INVALID_OR_EXPIRED_PROOF");
   let result;try{result=await verifyAuthenticationResponse({response:body.assertion,expectedChallenge:row.challenge,expectedOrigin:CLOUD,expectedRPID:RP,requireUserVerification:true,credential:{id:nativeKey.credential_id,publicKey:unb64(nativeKey.credential_key),counter:nativeKey.credential_counter}});}catch{}
   if(!result?.verified||!result.authenticationInfo?.userVerified)return err("INVALID_OR_EXPIRED_PROOF");
   counter=result.authenticationInfo.newCounter;
  }
  const hash=await password.hash(body.newPassword),n=now(),updated=iso(n),nonce=crypto.randomUUID();
  const ownerGate=proof==="security-mail"?" AND EXISTS("+TRUST+") AND EXISTS("+TRUST+") AND inbox_session_id=?":" AND EXISTS(SELECT 1 FROM identity_native_account WHERE user_id=? AND credential_id=? AND credential_key=? AND credential_counter=?)";
  const ownerArgs=proof==="security-mail"?[uid,sid,updated,uid,row.inbox_session_id,updated,row.inbox_session_id]:[uid,nativeKey.credential_id,nativeKey.credential_key,nativeKey.credential_counter];
  const condition="EXISTS(SELECT 1 FROM identity_account_password_change WHERE id=? AND user_id=? AND session_id=? AND state='consumed' AND consumed_nonce=?)";
  const args=[row.id,uid,sid,nonce];
  // One atomic D1 batch checks exact previous hash, fresh session, policy epoch,
  // trusted security-mail session or unchanged passkey credential/counter, then
  // updates the Better Auth password hash with its own cryptographic implementation.
  const statements=[
   db.prepare("UPDATE identity_account_password_change SET state='consumed',consumed_nonce=? WHERE id=? AND user_id=? AND session_id=? AND state='pending' AND expires_ms>? AND attempts BETWEEN 1 AND 5 AND password_stamp=? AND policy_epoch=? AND EXISTS("+LIVE+") AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?) AND EXISTS(SELECT 1 FROM account WHERE id=? AND userId=? AND password=?)"+ownerGate).bind(nonce,row.id,uid,sid,n,row.password_stamp,epoch,sid,uid,updated,uid,epoch,account.id,uid,account.password,...ownerArgs),
   db.prepare("UPDATE account SET password=?,updatedAt=? WHERE id=? AND userId=? AND password=? AND "+condition).bind(hash,updated,account.id,uid,account.password,...args)
  ];
  if(proof==="passkey")statements.push(db.prepare("UPDATE identity_native_account SET credential_counter=?,verified_device_ms=? WHERE user_id=? AND credential_id=? AND credential_counter=? AND "+condition).bind(counter,n,uid,nativeKey.credential_id,nativeKey.credential_counter,...args),db.prepare("INSERT OR IGNORE INTO identity_trusted_session(session_id,user_id,created_ms) SELECT ?,?,? WHERE "+condition).bind(sid,uid,n,...args));
  statements.push(
   db.prepare("UPDATE identity_signin_policy SET epoch=epoch+1 WHERE user_id=? AND epoch=? AND "+condition).bind(uid,epoch,...args),
   db.prepare("UPDATE oauthAccessToken SET revoked=? WHERE userId=? AND "+condition).bind(updated,uid,...args),
   db.prepare("UPDATE oauthRefreshToken SET revoked=?,rotationReplayResponse=NULL,rotationReplayExpiresAt=NULL WHERE userId=? AND "+condition).bind(updated,uid,...args),
   db.prepare("DELETE FROM verification WHERE value=? AND "+condition).bind(uid,...args),
   db.prepare("DELETE FROM verification WHERE CASE WHEN json_valid(value) THEN json_extract(value,'$.type') END='authorization_code' AND CASE WHEN json_valid(value) THEN json_extract(value,'$.userId') END=? AND "+condition).bind(uid,...args),
   db.prepare("DELETE FROM identity_pending_signin WHERE user_id=? AND "+condition).bind(uid,...args),
   db.prepare("DELETE FROM identity_session_grant WHERE user_id=? AND "+condition).bind(uid,...args),
   db.prepare("UPDATE identity_device_recovery SET state='revoked' WHERE user_id=? AND state IN ('reserved','sent','approved') AND "+condition).bind(uid,...args),
   db.prepare("DELETE FROM identity_native_return WHERE user_id=? AND "+condition).bind(uid,...args),
   db.prepare("DELETE FROM identity_native_recovery WHERE user_id=? AND "+condition).bind(uid,...args),
   db.prepare("DELETE FROM identity_device_enrollment WHERE user_id=? AND "+condition).bind(uid,...args),
   db.prepare("UPDATE identity_account_password_change SET state='revoked' WHERE user_id=? AND id<>? AND state='pending' AND "+condition).bind(uid,row.id,...args),
   db.prepare("DELETE FROM session WHERE userId=? AND id<>? AND "+condition).bind(uid,sid,...args)
  );
  const changed=await db.batch(statements);
  if(changed[0]?.meta?.changes!==1||changed[1]?.meta?.changes!==1)return err("INVALID_OR_EXPIRED_PROOF");
  return json({ok:true,sessionsRevoked:true});
 }catch{return err("SETTINGS_UNAVAILABLE",503);}
}
