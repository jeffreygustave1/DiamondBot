import assert from "node:assert/strict";
import {createHash,randomBytes,createPublicKey,verify} from "node:crypto";
const base="https://127.0.0.1:18791",issuer=base+"/api/auth",rp="https://cloud-rp.example.invalid",callback=rp+"/callback",clientId="cloud-canary-client-00000000000000001";
const jar=new Map(),username="cloud-canary-"+randomBytes(5).toString("hex"),password=randomBytes(32).toString("base64url"),email=username+"@example.invalid";
const random=()=>randomBytes(32).toString("base64url");
async function req(path,{method="GET",body,authenticated=true,headers={}}={}){
 const url=new URL(path,base);assert.equal(url.origin,base,"External requests forbidden");
 const response=await fetch(url,{method,redirect:"manual",headers:{origin:base,referer:base+"/",...(authenticated?{cookie:[...jar].map(([k,v])=>k+"="+v).join("; ")}:{}),...headers,...(body!==undefined?{"content-type":"application/json"}:{})},body:body===undefined?undefined:JSON.stringify(body)});
 if(authenticated)for(const line of response.headers.getSetCookie()){const pair=line.split(";")[0];const i=pair.indexOf("=");if(i>0){const k=pair.slice(0,i),v=pair.slice(i+1);if(!v||/max-age=0/i.test(line))jar.delete(k);else jar.set(k,v);}}
 return response;
}
async function requireStatus(res,status,label){assert.equal(res.status,status,label);return res.json();}
const discovery=await requireStatus(await req("/api/auth/.well-known/openid-configuration"),200,"Discovery status");
assert.equal(discovery.issuer,issuer);assert.equal(new URL(discovery.authorization_endpoint).origin,base);assert.equal(new URL(discovery.token_endpoint).origin,base);assert.equal(new URL(discovery.jwks_uri).origin,base);assert.ok(discovery.scopes_supported.includes("openid"));assert.ok(!discovery.scopes_supported.includes("email"));
const signup=await requireStatus(await req("/api/auth/sign-up/email",{method:"POST",body:{name:"Synthetic Cloud member",email,password,username,displayUsername:username}}),200,"Fixture signup");
const stableSub=signup.user.id;assert.ok(stableSub);assert.equal(signup.user.username,username);
assert.equal((await req("/api/me")).status,200,"Issuer signup produced member session");
async function exchange(code,verifier){return fetch(issuer+"/oauth2/token",{method:"POST",redirect:"manual",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"authorization_code",client_id:clientId,redirect_uri:callback,code,code_verifier:verifier})});}
async function authorize({wrongVerifier=false,resumeFixture=false}={}){
 const verifier=random(),nonce=random(),state=random();const params=new URLSearchParams({response_type:"code",client_id:clientId,redirect_uri:callback,scope:"openid profile",state,nonce,code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256"});
 let authorizePath="/api/auth/oauth2/authorize?"+params;
 if(resumeFixture){
  const start=await req(authorizePath,{headers:{accept:"application/json"}});const startBody=start.headers.get("location")?null:await start.json().catch(()=>null);const login=new URL(start.headers.get("location")||startBody?.url||startBody?.data?.url,base);assert.equal(login.origin,base);assert.equal(login.pathname,"/sign-in");
  // Store only the actual provider-signed login redirect, not an arbitrary new URL.
  const pending=await req("/api/identity/canary/pending",{method:"POST",body:{oauthQuery:login.search.slice(1)}});assert.equal(pending.status,200,"Provider signed request preserved before credentials; signed parameter names "+[...login.searchParams.keys()].join(","));
  assert.equal((await req("/api/identity/canary/resume",{method:"POST",body:{}})).status,401,"No resume before existing member session");
  const returning=await requireStatus(await req("/api/auth/sign-in/username",{method:"POST",body:{username,password}}),200,"Returning username sign-in");assert.equal(returning.user.id,stableSub);
  const resumed=await requireStatus(await req("/api/identity/canary/resume",{method:"POST",body:{}}),200,"Consume original bound authorization");authorizePath=resumed.resume;assert.equal(new URL(authorizePath,base).searchParams.get("state"),state);assert.equal(new URL(authorizePath,base).searchParams.get("nonce"),nonce);assert.equal((await req("/api/identity/canary/resume",{method:"POST",body:{}})).status,400,"Resume replay denied");
 }
 const response=await req(authorizePath,{headers:{accept:"application/json"}});
 const parsed=response.headers.get("location")?null:await response.json().catch(()=>null);const data=response.headers.get("location")||parsed?.url||parsed?.data?.url;
 assert.ok(data,"Authorize must return redirect");let next=new URL(data,base);
 if(next.pathname==="/consent"){
  assert.equal(next.origin,base);
  const info=await requireStatus(await req("/api/identity/consent-info"+next.search),200,"Signed consent details");assert.equal(info.clientName,"Synthetic Cloud RP");assert.deepEqual(new Set(info.scopes),new Set(["openid","profile"]));
  const signedKeys=new Set(["sig","ba_param",...next.searchParams.getAll("ba_param")]);const oauth_query=new URLSearchParams([...next.searchParams].filter(([k])=>signedKeys.has(k))).toString();
  const decision=await requireStatus(await req("/api/auth/oauth2/consent",{method:"POST",body:{accept:true,oauth_query}}),200,"Explicit consent");next=new URL(decision.url,base);
 }
 assert.equal(next.origin,rp,"Unexpected redirect path: "+next.pathname+" error category: "+(next.searchParams.get("error")||"none")+" "+String(next.searchParams.get("error_description")||"").replace(/[^a-zA-Z0-9 ._:-]/g,"").slice(0,160));assert.equal(next.pathname,"/callback");assert.equal(next.searchParams.get("state"),state);const code=next.searchParams.get("code");assert.ok(code);
 if(wrongVerifier){assert.equal((await exchange(code,random())).status,400,"Wrong PKCE verifier rejected");return;}
 const token=await requireStatus(await exchange(code,verifier),200,"PKCE exchange");assert.ok(token.access_token&&token.id_token);
 const [h,p,s]=token.id_token.split(".");const header=JSON.parse(Buffer.from(h,"base64url")),claims=JSON.parse(Buffer.from(p,"base64url"));
 const jwks=await requireStatus(await req(discovery.jwks_uri),200,"JWKS");const jwk=jwks.keys.find(k=>k.kid===header.kid);assert.ok(jwk);
 const key=createPublicKey({key:jwk,format:"jwk"}),dataBytes=Buffer.from(h+"."+p),signature=Buffer.from(s,"base64url");
 if(header.alg==="EdDSA")assert.ok(verify(null,dataBytes,key,signature));
 else if(header.alg==="RS256")assert.ok(verify("sha256",dataBytes,key,signature));
 else if(header.alg==="ES256")assert.ok(verify("sha256",dataBytes,{key,dsaEncoding:"ieee-p1363"},signature));else throw Error("Unsupported signing algorithm");
 assert.equal(claims.iss,issuer);assert.equal(claims.aud,clientId);assert.equal(claims.nonce,nonce);assert.ok(claims.exp>Date.now()/1000);assert.equal(claims.sub,stableSub);
 const user=await requireStatus(await req("/api/auth/oauth2/userinfo",{authenticated:false,headers:{authorization:"Bearer "+token.access_token}}),200,"UserInfo");assert.equal(user.sub,stableSub);assert.equal(user.preferred_username,username);assert.ok(!("email" in user));
 assert.equal((await exchange(code,verifier)).status,400,"Code replay rejected");
}
await authorize();
await authorize({wrongVerifier:true});
assert.equal((await req("/api/auth/sign-out",{method:"POST"})).status,200);
assert.equal((await req("/api/me")).status,401,"Logout closes issuer session");
await authorize({resumeFixture:true});
assert.equal((await req("/api/auth/sign-out",{method:"POST"})).status,200);assert.equal((await req("/api/me")).status,401);
console.log("PASS synthetic Cloud-origin issuer: signup, signed discovery/JWKS token, exact RP callback, PKCE, nonce/audience/issuer, stable subject on returning sign-in, email privacy, code replay and logout.");
