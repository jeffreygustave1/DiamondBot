import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {chromium} from "playwright";
const base="https://127.0.0.1:18791",rp="https://cloud-rp.example.invalid",callback=rp+"/callback",clientId="cloud-canary-client-00000000000000001";
const random=()=>randomBytes(32).toString("base64url"),username="browser-canary-"+randomBytes(4).toString("hex"),password=random(),email=username+"@example.invalid";
const browser=await chromium.launch({headless:true,env:{...process.env,HOME:process.env.CLOUD_FIXTURE_BROWSER_HOME}});
try{
 const page=await browser.newPage();let callbackURL=null,foreign=[];
 await page.route("**/*",async route=>{
  const u=new URL(route.request().url());
  if(u.origin===rp&&u.pathname==="/callback"){callbackURL=u;return route.fulfill({status:200,contentType:"text/html",body:"<h1>Synthetic RP callback received</h1>"});}
  if(u.origin!==base){foreign.push(u.origin);return route.abort();}
  // Local-only browser fixture shell. All authentication and signature/token
  // operations use the real isolated issuer, never mocked responses.
  if(["/fixture-setup","/sign-in","/consent"].includes(u.pathname))return route.fulfill({status:200,contentType:"text/html",body:"<main><h1>DIAMONDCloud Identity browser fixture</h1><label>DIAMOND ID <input id='username' autocomplete='username'></label><label>Password <input id='password' type='password'></label><button id='submit'>Continue</button><p id='status'></p></main>"});
  return route.continue();
 });
 await page.goto(base+"/fixture-setup");
 const signup=await page.evaluate(async({username,password,email})=>{const r=await fetch("/api/auth/sign-up/email",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({name:"Synthetic browser member",username,displayUsername:username,password,email})});return {status:r.status,id:(await r.json()).user?.id};},{username,password,email});assert.equal(signup.status,200);assert.ok(signup.id);
 assert.equal(await page.evaluate(async()=>(await fetch("/api/auth/sign-out",{method:"POST"})).status),200);
 const verifier=random(),nonce=random(),state=random(),params=new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:callback,scope:"openid profile",state,nonce,code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256"});
 await page.goto(base+"/api/auth/oauth2/authorize?"+params);assert.equal(new URL(page.url()).pathname,"/sign-in");
 // Redirect chains can bypass Playwright route fulfillment on the second URL;
 // explicitly reopen the same issuer-signed login destination (no mutation).
 await page.goto(page.url());assert.equal(await page.locator("#username").count(),1,"Actual browser fixture form mounted");
 // The original signed URL is stored by server; do not put it in localStorage.
 const pending=await page.evaluate(async()=>{const r=await fetch("/api/identity/canary/pending",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({oauthQuery:location.search.slice(1)})});return r.status;});assert.equal(pending,200);
 const pendingCookie=(await page.context().cookies()).find(c=>c.name==="cloud_fixture_pending");assert.ok(pendingCookie?.httpOnly);assert.equal(pendingCookie.secure,true);assert.equal(pendingCookie.sameSite,"Strict");assert.equal(await page.evaluate(()=>document.cookie.includes("cloud_fixture_pending")),false);
 assert.equal(await page.evaluate(async()=>(await fetch("/api/identity/canary/resume",{method:"POST",headers:{"content-type":"application/json"},body:"{}"})).status),401);
 await page.fill("#username",username);await page.fill("#password",password);
 await page.evaluate(()=>{document.querySelector("#submit").onclick=async()=>{
   const username=document.querySelector("#username").value,password=document.querySelector("#password").value;
   const signin=await fetch("/api/auth/sign-in/username",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({username,password})});
   if(!signin.ok){document.querySelector("#status").textContent="signin denied";return;}
   const resume=await fetch("/api/identity/canary/resume",{method:"POST",headers:{"content-type":"application/json"},body:"{}"});
   if(!resume.ok){document.querySelector("#status").textContent="resume denied";return;}
   const next=await resume.json();if(typeof next.resume!=="string"||!next.resume.startsWith("/api/auth/oauth2/authorize?"))throw Error("Unexpected resume");
   location.assign(next.resume);
 };});
 await page.click("#submit");await page.waitForURL(url=>url.pathname==="/consent",{timeout:10000});
 const consent=await page.evaluate(async()=>{
  const info=await fetch("/api/identity/consent-info"+location.search);if(!info.ok)return {status:info.status};const profile=await info.json();
  const params=new URLSearchParams(location.search),keys=new Set(["sig","ba_param",...params.getAll("ba_param")]),oauth_query=new URLSearchParams([...params].filter(([k])=>keys.has(k))).toString();
  const decision=await fetch("/api/auth/oauth2/consent",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({accept:true,oauth_query})});
  return {status:decision.status,client:profile.clientName,...await decision.json()};
 });
 assert.equal(consent.status,200);assert.equal(consent.client,"Synthetic Cloud RP");const next=new URL(consent.url);assert.equal(next.origin,rp);assert.equal(next.pathname,"/callback");await page.goto(next.toString());assert.ok(callbackURL);assert.equal(callbackURL.searchParams.get("state"),state);assert.ok(callbackURL.searchParams.get("code"));
 const response=await fetch(base+"/api/auth/oauth2/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"authorization_code",client_id:clientId,redirect_uri:callback,code:callbackURL.searchParams.get("code"),code_verifier:verifier})});assert.equal(response.status,200);
 const token=await response.json(),claims=JSON.parse(Buffer.from(token.id_token.split(".")[1],"base64url"));assert.equal(claims.sub,signup.id);assert.equal(claims.iss,base+"/api/auth");assert.equal(claims.aud,clientId);assert.equal(claims.nonce,nonce);
 assert.deepEqual(foreign,[]);console.log("PASS actual Chromium issuer login continuation, HttpOnly pending cookie, registered callback, and token for original account (reserved RP intercepted).");
}finally{await browser.close();}
