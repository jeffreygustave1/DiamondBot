import test from "node:test";
import assert from "node:assert/strict";
import {createReference} from "./reference.mjs";
const now=1700000000000;
const accountId="account_0123456789abcdef";
const desktop={accountId,sessionBinding:"desktop_0123456789abcdef",serverVerifiedSession:true,accountVerified:true,primaryReauthenticated:true,reauthenticatedAt:now,sessionKind:"pending-login"};
const mobile={...desktop,sessionBinding:"mobile_0123456789abcdef",sessionKind:"member"};
const oauth={registeredClient:true,pkceS256:true,pendingRef:"pending_0123456789abcdef",clientId:"diamondsite",clientName:"DiamondSite",requestDeviceLabel:"Windows laptop"};
const credentialId="credential_0123456789abcdef";
const encode=(challenge,origin,rpId)=>new TextEncoder().encode(JSON.stringify([challenge,origin,rpId]));
async function fixture({backupEligible=false}={}){
 let timestamp=now;const pair=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
 const sign=(challenge,origin="https://diamondbot.pages.dev",rpId="diamondbot.pages.dev")=>crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},pair.privateKey,encode(challenge,origin,rpId));
 // Synthetic ECDSA challenge fixture. Not an implementation of the WebAuthn
 // ceremony or authenticator-data parser; actual verifier remains unintegrated.
 const verify=(publicKey,sig,challenge,origin,rpId)=>crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},publicKey,sig,encode(challenge,origin,rpId));
 const ref=createReference({clock:()=>timestamp,verifyRegistration:async({response,expectedChallenge,expectedOrigin,expectedRPID,requireUserVerification})=>({verified:requireUserVerification&&await verify(pair.publicKey,response.signature,expectedChallenge,expectedOrigin,expectedRPID),userVerified:true,backupEligible,credentialId,publicKey:pair.publicKey}),verifyAssertion:async({assertion,publicKey,credentialId,expectedChallenge,expectedOrigin,expectedRPID,requireUserVerification})=>({verified:requireUserVerification&&await verify(publicKey,assertion.signature,expectedChallenge,expectedOrigin,expectedRPID),userVerified:true,credentialId})});
 async function enroll(){const e=ref.enrollOptions(mobile);return ref.enroll(mobile,e.enrollmentId,{signature:await sign(e.challenge)})}
 return {ref,sign,enroll,advance:n=>timestamp+=n};
}
test("only verified recent account and member enrollment with non-backup credential",async()=>{
 const f=await fixture();assert.throws(()=>f.ref.enrollOptions({...mobile,accountVerified:false}));assert.throws(()=>f.ref.enrollOptions(desktop));assert.throws(()=>f.ref.startAttempt(desktop,oauth));
 const bad=await fixture({backupEligible:true});await assert.rejects(bad.enroll());
 const {deviceId}=await f.enroll();assert.ok(deviceId.length>30);
 assert.throws(()=>f.ref.startAttempt(mobile,oauth));assert.throws(()=>f.ref.startAttempt(desktop,{...oauth,pkceS256:false}));assert.throws(()=>f.ref.startAttempt(desktop,{...oauth,registeredClient:false}));
});
test("number matches but only correct UV signature and original browser may finish",async()=>{
 const f=await fixture();const {deviceId}=await f.enroll();const a=f.ref.startAttempt(desktop,oauth);
 assert.equal(f.ref.pending(mobile,deviceId).length,1);assert.equal(f.ref.pending(mobile,deviceId)[0].attemptId,a.attemptId);assert.equal(f.ref.pending(mobile,deviceId)[0].displayCode,undefined);assert.match(a.displayCode,/^[0-9]{6}$/);assert.equal(a.stage,"pending");assert.throws(()=>f.ref.complete(desktop,a.attemptId));assert.throws(()=>f.ref.startAttempt(desktop,oauth));
 assert.throws(()=>f.ref.approvalOptions({...mobile,accountId:"other_0123456789abcdef"},{...a,deviceId}));
 assert.throws(()=>f.ref.approvalOptions(desktop,{...a,deviceId}));assert.throws(()=>f.ref.approvalOptions(mobile,{...a,displayCode:a.displayCode==="000000"?"111111":"000000",deviceId}));
 const p=f.ref.approvalOptions(mobile,{...a,deviceId});assert.equal(p.clientName,"DiamondSite");assert.equal(p.requestDeviceLabel,"Windows laptop");
 const challenge=p.credentialRequestOptions.challenge;
 await assert.rejects(f.ref.approve(mobile,{attemptId:a.attemptId,deviceId,assertion:{signature:await f.sign(challenge,"https://impostor.example")}}));
 await assert.rejects(f.ref.approve({...mobile,sessionBinding:"changed_0123456789abcdef"},{attemptId:a.attemptId,deviceId,assertion:{signature:await f.sign(challenge)}}));
 const assertion={signature:await f.sign(challenge)};
 const attempts=await Promise.allSettled([f.ref.approve(mobile,{attemptId:a.attemptId,deviceId,assertion}),f.ref.approve(mobile,{attemptId:a.attemptId,deviceId,assertion})]);
 assert.equal(attempts.filter(x=>x.status==="fulfilled").length,1);
 assert.throws(()=>f.ref.status(mobile,a.attemptId));
 assert.equal(f.ref.status(desktop,a.attemptId).stage,"approved");
 assert.throws(()=>f.ref.complete({...desktop,sessionBinding:"another_0123456789abcdef"},a.attemptId));
 assert.equal(f.ref.complete(desktop,a.attemptId).pendingRef,oauth.pendingRef);
 assert.throws(()=>f.ref.complete(desktop,a.attemptId));
});
test("deny, timeout, revoke and repeated code mismatch fail closed",async()=>{
 for(const action of ["deny","expire","revoke","guess"]){
  const f=await fixture();const {deviceId}=await f.enroll();const a=f.ref.startAttempt(desktop,oauth);
  if(action==="guess"){for(let i=0;i<5;i++)assert.throws(()=>f.ref.approvalOptions(mobile,{attemptId:a.attemptId,displayCode:a.displayCode==="000000"?"111111":"000000",deviceId}));assert.equal(f.ref.status(desktop,a.attemptId).stage,"denied");}
  else{
   const p=f.ref.approvalOptions(mobile,{...a,deviceId});const assertion={signature:await f.sign(p.credentialRequestOptions.challenge)};
   if(action==="deny")f.ref.deny(mobile,{attemptId:a.attemptId,deviceId});
   if(action==="expire")f.advance(180001);
   if(action==="revoke"){await f.ref.approve(mobile,{attemptId:a.attemptId,deviceId,assertion});f.ref.revoke(mobile,deviceId);}
   await assert.rejects(f.ref.approve(mobile,{attemptId:a.attemptId,deviceId,assertion}));
  }
  assert.throws(()=>f.ref.complete(desktop,a.attemptId));
 }
});
