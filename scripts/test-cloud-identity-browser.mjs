import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {chromium} from "playwright";
import {readFileSync} from "node:fs";
const base="https://127.0.0.1:18791",rp="https://cloud-rp.example.invalid",callback=rp+"/callback",clientId="cloud-canary-client-00000000000000001";
const random=()=>randomBytes(32).toString("base64url"),username="browser-canary-"+randomBytes(4).toString("hex"),password=random(),email=username+"@example.invalid";
const browser=await chromium.launch({headless:true,env:{...process.env,HOME:process.env.CLOUD_FIXTURE_BROWSER_HOME}});
try{
 const page=await browser.newPage();let callbackURL=null,foreign=[];
 await page.route("**/*",async route=>{
  const u=new URL(route.request().url());
  if(u.origin===rp&&u.pathname==="/callback"){callbackURL=u;return route.fulfill({status:200,contentType:"text/html",body:"<h1>Synthetic RP callback received</h1>"});}
  if(u.origin!==base){foreign.push(u.origin);return route.abort();}
  if(u.pathname==="/fixture-setup")return route.fulfill({status:200,contentType:"text/html",body:"<h1>Fixture account setup only</h1>"});
  // Serve the actual Vite-built Cloud Identity application, not a test login form.
  if(["/sign-in","/consent"].includes(u.pathname))return route.fulfill({status:200,contentType:"text/html",body:readFileSync("dist-cloud-identity/cloud-identity.html")});
  if(/^\/identity-ui\/assets\/[A-Za-z0-9_.-]+\.(?:js|css)$/.test(u.pathname)){return route.fulfill({status:200,contentType:u.pathname.endsWith(".css")?"text/css":"text/javascript",body:readFileSync("dist-cloud-identity/"+u.pathname.slice("/identity-ui/".length))});}
  if(u.pathname==="/diamond.gif")return route.fulfill({status:200,contentType:"image/gif",body:readFileSync("public/diamond.gif")});
  return route.continue();
 });
 await page.goto(base+"/fixture-setup");
 const signup=await page.evaluate(async({username,password,email})=>{const r=await fetch("/api/auth/sign-up/email",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({name:"Synthetic browser member",username,displayUsername:username,password,email})});return {status:r.status,id:(await r.json()).user?.id};},{username,password,email});assert.equal(signup.status,200);assert.ok(signup.id);
 assert.equal(await page.evaluate(async()=>(await fetch("/api/auth/sign-out",{method:"POST"})).status),200);
 const verifier=random(),nonce=random(),state=random(),params=new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:callback,scope:"openid profile",state,nonce,code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256"});
 await page.goto(base+"/api/auth/oauth2/authorize?"+params);assert.equal(new URL(page.url()).pathname,"/sign-in");
 // Redirect chains can bypass Playwright route fulfillment on the second URL;
 // explicitly reopen the same issuer-signed login destination (no mutation).
 await page.goto(page.url());
 await page.getByRole("button",{name:/Continue with DIAMOND ID/}).waitFor({timeout:10000});
 const pendingCookie=(await page.context().cookies()).find(c=>c.name==="__Secure-cloud_identity_pending");assert.ok(pendingCookie?.httpOnly);assert.equal(pendingCookie.secure,true);assert.equal(pendingCookie.sameSite,"Strict");assert.equal(await page.evaluate(()=>document.cookie.includes("__Secure-cloud_identity_pending")),false);
 assert.equal(await page.evaluate(async()=>(await fetch("/api/identity/cloud/resume",{method:"POST",headers:{"content-type":"application/json"},body:"{}"})).status),401);
 await page.getByRole("button",{name:/Continue with DIAMOND ID/}).click();await page.getByLabel("DIAMOND ID",{exact:true}).fill(username);await page.getByLabel("Password",{exact:true}).fill(password);
 await page.getByRole("button",{name:/^Sign in/}).click();await page.waitForURL(url=>url.pathname==="/consent",{timeout:10000});
 await page.goto(page.url());await page.getByRole("button",{name:"Approve and continue"}).waitFor({timeout:10000});
 await page.getByRole("button",{name:"Approve and continue"}).click();await page.waitForURL(url=>url.origin===rp&&url.pathname==="/callback",{timeout:10000});
 assert.ok(callbackURL);assert.equal(callbackURL.searchParams.get("state"),state);assert.ok(callbackURL.searchParams.get("code"));
 const response=await fetch(base+"/api/auth/oauth2/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"authorization_code",client_id:clientId,redirect_uri:callback,code:callbackURL.searchParams.get("code"),code_verifier:verifier})});assert.equal(response.status,200);
 const token=await response.json(),claims=JSON.parse(Buffer.from(token.id_token.split(".")[1],"base64url"));assert.equal(claims.sub,signup.id);assert.equal(claims.iss,base+"/api/auth");assert.equal(claims.aud,clientId);assert.equal(claims.nonce,nonce);
 assert.deepEqual(foreign,[]);console.log("PASS actual Cloud Identity component login continuation, HttpOnly pending cookie, registered callback, and token for original account (reserved RP intercepted).");
}finally{await browser.close();}
