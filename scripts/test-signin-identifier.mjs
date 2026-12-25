import test from "node:test";
import assert from "node:assert/strict";
import {parsePublicSignInIdentifier,preparePublicPasswordSignIn} from "../worker/src/identity-signin-identifier.mjs";
test("public IDs require exact-case suffix and case-insensitive handle, external email remains normal",()=>{
 assert.deepEqual(parsePublicSignInIdentifier("Jeffrey"),{error:"FULL_DIAMOND_ID_REQUIRED"});
 assert.deepEqual(parsePublicSignInIdentifier("Jeffrey",{requireFull:false}),{kind:"diamond",username:"jeffrey"});
 assert.deepEqual(parsePublicSignInIdentifier("  JEFFREY@Diamond.com  "),{kind:"diamond",username:"jeffrey"});
 for(const suffix of ["@diamond.com","@DIAMOND.COM","@Diamond.Com","@dIaMoNd.CoM","@DiAmOnD.com","@Diamond.COM"]){
  assert.deepEqual(parsePublicSignInIdentifier("JEFFREY"+suffix),{error:"FULL_DIAMOND_ID_REQUIRED"});
  assert.deepEqual(parsePublicSignInIdentifier("JEFFREY"+suffix,{allowExternal:false}),{error:"FULL_DIAMOND_ID_REQUIRED"});
  assert.deepEqual(parsePublicSignInIdentifier("JEFFREY"+suffix,{requireFull:false}),{kind:"diamond",username:"jeffrey"});
 }
 assert.deepEqual(parsePublicSignInIdentifier("Member.Name@example.net"),{kind:"email",email:"member.name@example.net"});
 assert.deepEqual(parsePublicSignInIdentifier("member@example.net",{allowExternal:false}),{error:"FULL_DIAMOND_ID_REQUIRED"});
 for(const bad of ["bad+name@diamond.com","@diamond.com","native-x@identity.diamond.invalid","x\n@y.net","no@dot","a b@x.org"])assert.equal(parsePublicSignInIdentifier(bad).error,"INVALID_SIGN_IN_IDENTIFIER");
});
test("public direct request normalizes only full address, preserves OAuth query, no automatic suffix",async()=>{
 const req=(path,body,contentType="application/json")=>new Request("https://diamondbot.pages.dev"+path,{method:"POST",headers:{origin:"https://diamondbot.pages.dev","content-type":contentType},body:JSON.stringify(body)});
 const bare=await preparePublicPasswordSignIn(req("/api/auth/sign-in/username",{username:"member",password:"synthetic"}));
 assert.equal(bare.response.status,400);assert.equal((await bare.response.json()).code,"FULL_DIAMOND_ID_REQUIRED");
 const compatibility=await preparePublicPasswordSignIn(req("/api/auth/sign-in/username",{username:"member",password:"synthetic"}),{requireFull:false});
 assert.deepEqual(await compatibility.request.json(),{username:"member",password:"synthetic"});
 const encoded=await preparePublicPasswordSignIn(req("/api/auth/sign-in/%75sername/",{username:"member",password:"synthetic"}));
 assert.equal((await encoded.response.json()).code,"FULL_DIAMOND_ID_REQUIRED");
 const full=await preparePublicPasswordSignIn(req("/api/auth/sign-in/username",{username:"MEMBER@Diamond.com",password:"synthetic",oauth_query:"signed-query",rememberMe:false}));
 assert.deepEqual(await full.request.json(),{username:"member",password:"synthetic",oauth_query:"signed-query",rememberMe:false});
 const email=await preparePublicPasswordSignIn(req("/api/auth/sign-in/email",{email:"MEMBER@example.net",password:"synthetic"}));
 assert.equal(new URL(email.request.url).pathname,"/api/auth/sign-in/email");
 assert.deepEqual(await email.request.json(),{email:"member@example.net",password:"synthetic"});
 const idInEmail=await preparePublicPasswordSignIn(req("/api/auth/sign-in/email",{email:"MEMBER@Diamond.com",password:"synthetic"}));
 assert.equal(new URL(idInEmail.request.url).pathname,"/api/auth/sign-in/username");
 assert.deepEqual(await idInEmail.request.json(),{username:"member",password:"synthetic"});
 for(const suffix of ["@diamond.com","@DIAMOND.COM","@Diamond.Com","@dIaMoNd.CoM"]){
  for(const [path,field] of [["/api/auth/sign-in/username","username"],["/api/auth/sign-in/email","email"]]){
   const rejected=await preparePublicPasswordSignIn(req(path,{[field]:"member"+suffix,password:"synthetic"}));
   assert.equal(rejected.response.status,400);assert.equal((await rejected.response.json()).code,"FULL_DIAMOND_ID_REQUIRED");
   const form=new Request("https://diamondbot.pages.dev"+path,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({[field]:"member"+suffix,password:"synthetic"})});
   assert.equal((await preparePublicPasswordSignIn(form)).response.status,400);
  }
 }
 const signup=req("/api/auth/sign-up/email",{username:"member",password:"synthetic"});assert.equal((await preparePublicPasswordSignIn(signup)).request,signup);
});
