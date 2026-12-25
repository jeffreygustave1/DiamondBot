// ISOLATED SECURITY REFERENCE ONLY. No route imports this module.
// The production adapter must supply server-verified account/OAuth state,
// WebAuthn verification, transactional durable storage and rate limits.
const LIFE=180_000, MAX_CODE_ERRORS=5, MAX_PENDING=1;
const RP_ID="diamondbot.pages.dev", ORIGIN="https://diamondbot.pages.dev";
const nowOf=clock=>clock();
const token=(length=32)=>{const bytes=crypto.getRandomValues(new Uint8Array(length));return btoa(String.fromCharCode(...bytes)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"")};
const numberMatch=()=>{const n=new Uint32Array(1),limit=4294000000;do{crypto.getRandomValues(n)}while(n[0]>=limit);return String(n[0]%1000000).padStart(6,"0")};
const failure=()=>new Error("Request cannot be verified.");
const isKey=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{16,128}$/.test(v);
const requireVerified=ctx=>{if(!ctx||ctx.accountVerified!==true||ctx.serverVerifiedSession!==true||!isKey(ctx.accountId)||!isKey(ctx.sessionBinding))throw failure()};
const requireRecent=(ctx,now)=>{
 requireVerified(ctx);if(ctx.primaryReauthenticated!==true||!Number.isFinite(ctx.reauthenticatedAt)||now-ctx.reauthenticatedAt<0||now-ctx.reauthenticatedAt>300000)throw failure();
};
export function createReference({clock=Date.now,verifyRegistration,verifyAssertion}={}){
 if(typeof verifyRegistration!=="function"||typeof verifyAssertion!=="function")throw Error("Explicit server-verifier adapters required.");
 // Memory-only fixtures, deliberately not a production persistence layer.
 const devices=new Map(),attempts=new Map(),enrollments=new Map(),rate=new Map();
 const active=(a,now)=>a&&a.expiresAt>now&&(a.status==="pending"||a.status==="approved");
 const contextFor=(ctx,a,now)=>{requireVerified(ctx);if(!a||a.accountId!==ctx.accountId)throw failure()};
 function rateLimit(key,now,max=5,window=600000){
   const e=rate.get(key);if(e&&now-e.started<window){if(e.count>=max)throw failure();e.count++;}else rate.set(key,{started:now,count:1});
 }
 function enrolled(deviceId,ctx){const d=devices.get(deviceId);if(!d||d.revoked||d.accountId!==ctx.accountId)throw failure();return d;}
 function safeLabel(v){return typeof v==="string"?v.replace(/[^\p{L}\p{N} ._()-]/gu," ").trim().slice(0,80):""}
 function getAttempt(id){if(!isKey(id))throw failure();return attempts.get(id)}
 function enrollOptions(context){
   const now=nowOf(clock);requireRecent(context,now);if(context.sessionKind!=="member")throw failure();rateLimit("enroll:"+context.accountId,now,3);
   const enrollmentId=token(),challenge=token();
   enrollments.set(enrollmentId,{accountId:context.accountId,sessionBinding:context.sessionBinding,challenge,expiresAt:now+LIFE,used:false});
   return {enrollmentId,challenge,expectedOrigin:ORIGIN,expectedRpId:RP_ID,userVerification:"required",expiresAt:now+LIFE};
 }
 async function enroll(context,enrollmentId,response){
   const now=nowOf(clock),e=enrollments.get(enrollmentId);requireRecent(context,now);if(context.sessionKind!=="member")throw failure();
   if(!e||e.used||e.expiresAt<=now||e.accountId!==context.accountId||e.sessionBinding!==context.sessionBinding)throw failure();
   // Production MUST use independently reviewed WebAuthn verifier; not client result flags.
   const v=await verifyRegistration({response,expectedChallenge:e.challenge,expectedOrigin:ORIGIN,expectedRPID:RP_ID,requireUserVerification:true});
   if(e.used||e.expiresAt<=nowOf(clock)||v?.verified!==true||v.userVerified!==true||v.backupEligible!==false||!isKey(v.credentialId)||!v.publicKey)throw failure();
   if([...devices.values()].some(d=>d.credentialId===v.credentialId))throw failure();
   e.used=true;const deviceId=token();devices.set(deviceId,{deviceId,accountId:context.accountId,credentialId:v.credentialId,publicKey:v.publicKey,revoked:false});
   return {deviceId};
 }
 function startAttempt(context,oauth){
   const now=nowOf(clock);requireRecent(context,now);if(context.sessionKind!=="pending-login")throw failure();
   // Only server-validated registered client and PKCE pending authorization state.
   if(!oauth||oauth.registeredClient!==true||oauth.pkceS256!==true||!isKey(oauth.pendingRef)||typeof oauth.clientId!=="string"||oauth.clientId.length>128||typeof oauth.clientName!=="string"||oauth.clientName.length>100)throw failure();
   if(![...devices.values()].some(d=>d.accountId===context.accountId&&!d.revoked))throw failure();
   rateLimit("attempt:"+context.accountId,now,5);
   if([...attempts.values()].filter(a=>a.accountId===context.accountId&&active(a,now)).length>=MAX_PENDING)throw failure();
   const attemptId=token(),displayCode=numberMatch(),expiresAt=now+LIFE;
   attempts.set(attemptId,{attemptId,accountId:context.accountId,desktopBinding:context.sessionBinding,pendingRef:oauth.pendingRef,clientId:oauth.clientId,clientName:oauth.clientName,requestDeviceLabel:safeLabel(oauth.requestDeviceLabel)||"Another device",displayCode,expiresAt,status:"pending",errors:0,approval:null,approvedDevice:null});
   return {attemptId,displayCode,expiresAt,pollAfterSeconds:3,stage:"pending"};
 }
 function pending(context,deviceId){
   const now=nowOf(clock);requireVerified(context);if(context.sessionKind!=="member")throw failure();enrolled(deviceId,context);
   rateLimit("pending:"+context.accountId,now,20);
   return [...attempts.values()].filter(a=>a.accountId===context.accountId&&a.status==="pending"&&a.expiresAt>now).slice(0,1).map(a=>({attemptId:a.attemptId,clientName:a.clientName,requestDeviceLabel:a.requestDeviceLabel,origin:ORIGIN,expiresAt:a.expiresAt}));
 }
 function approvalOptions(context,{attemptId,displayCode,deviceId}){
   const now=nowOf(clock),a=getAttempt(attemptId);contextFor(context,a,now);if(context.sessionKind!=="member")throw failure();const d=enrolled(deviceId,context);
   if(a.status!=="pending"||a.expiresAt<=now||a.errors>=MAX_CODE_ERRORS||a.desktopBinding===context.sessionBinding)throw failure();
   rateLimit("match:"+context.accountId,now,10);
   if(typeof displayCode!=="string"||!/^[0-9]{6}$/.test(displayCode)||a.displayCode!==displayCode){
     a.errors++;if(a.errors>=MAX_CODE_ERRORS)a.status="denied";throw failure();
   }
   // New one-time challenge only after explicit code match on enrolled mobile.
   const challenge=token();a.approval={challenge,deviceId,mobileBinding:context.sessionBinding,expiresAt:Math.min(a.expiresAt,now+60000)};
   return {attemptId,displayCode:a.displayCode,clientName:a.clientName,requestDeviceLabel:a.requestDeviceLabel,origin:ORIGIN,expiresAt:a.approval.expiresAt,stage:"awaiting-user-verification",credentialRequestOptions:{challenge,rpId:RP_ID,allowCredentials:[{id:d.credentialId,type:"public-key"}],userVerification:"required",timeout:60000}};
 }
 async function approve(context,{attemptId,deviceId,assertion}){
   const now=nowOf(clock),a=getAttempt(attemptId);contextFor(context,a,now);if(context.sessionKind!=="member")throw failure();const d=enrolled(deviceId,context),p=a.approval;
   if(a.status!=="pending"||!p||p.deviceId!==deviceId||p.mobileBinding!==context.sessionBinding||p.expiresAt<=now||a.expiresAt<=now)throw failure();
   const verified=await verifyAssertion({assertion,credentialId:d.credentialId,publicKey:d.publicKey,expectedChallenge:p.challenge,expectedOrigin:ORIGIN,expectedRPID:RP_ID,requireUserVerification:true});
   // Atomic compare-and-set in this synchronous fixture; durable adapter must
   // do conditional transaction/CAS across processes, including device state.
   const after=nowOf(clock);if(verified?.verified!==true||verified.userVerified!==true||verified.credentialId!==d.credentialId||d.revoked||a.status!=="pending"||a.approval!==p||p.expiresAt<=after||a.expiresAt<=after)throw failure();
   a.status="approved";a.approvedDevice=deviceId;a.approval=null;return {stage:"approved"};
 }
 function deny(context,{attemptId,deviceId}){
   const now=nowOf(clock),a=getAttempt(attemptId);contextFor(context,a,now);if(context.sessionKind!=="member")throw failure();enrolled(deviceId,context);
   if(a.status!=="pending"||a.expiresAt<=now)throw failure();
   a.status="denied";a.approval=null;return {stage:"denied"};
 }
 function status(context,attemptId){
   const now=nowOf(clock),a=getAttempt(attemptId);contextFor(context,a,now);
   if(context.sessionKind!=="pending-login"||a.desktopBinding!==context.sessionBinding)throw failure();
   return {stage:a.expiresAt<=now&&a.status!=="consumed"?"expired":a.status};
 }
 function complete(context,attemptId){
   const now=nowOf(clock),a=getAttempt(attemptId);contextFor(context,a,now);
   requireRecent(context,now);if(context.sessionKind!=="pending-login"||a.desktopBinding!==context.sessionBinding||a.status!=="approved"||a.expiresAt<=now||!a.approvedDevice)throw failure();
   enrolled(a.approvedDevice,context);a.status="consumed";
   // SERVER-ONLY continuation reference. Never return it to a browser,
   // never mint/exchange a token here. Existing PKCE grant path must consume.
   return {stage:"consumed",pendingRef:a.pendingRef,clientId:a.clientId};
 }
 function revoke(context,deviceId){
   const now=nowOf(clock);requireRecent(context,now);if(context.sessionKind!=="member")throw failure();const d=enrolled(deviceId,context);d.revoked=true;
   for(const a of attempts.values())if(a.accountId===context.accountId&&(a.approvedDevice===deviceId||a.approval?.deviceId===deviceId)&&active(a,now)){a.status="denied";a.approval=null}
   return {revoked:true};
 }
 return Object.freeze({enrollOptions,enroll,startAttempt,pending,approvalOptions,approve,deny,status,complete,revoke});
}
