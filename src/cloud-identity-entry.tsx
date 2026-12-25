import React,{useEffect,useState} from "react";
import {createRoot} from "react-dom/client";
import {AuthDialog} from "./components/AuthDialog";
import {OAuthConsentPage} from "./components/OAuthConsentPage";
import "./auth.css";

const cloudOrigin="https://diamondcloud.pages.dev";
const fixtureOrigin="https://127.0.0.1:18791";
function CloudIdentity(){
 const [stage,setStage]=useState<"checking"|"ready"|"unavailable"|"closed">("checking");
 const [error,setError]=useState("");
 const allowed=location.origin===cloudOrigin||location.origin===fixtureOrigin;
 const consent=location.pathname==="/consent";
 useEffect(()=>{
  if(!allowed){setStage("unavailable");return;}
  if(consent){setStage("ready");return;}
  if(location.pathname!=="/sign-in"||!location.search){setStage("unavailable");return;}
  let alive=true;
  fetch("/api/identity/cloud/pending",{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:JSON.stringify({oauthQuery:location.search.slice(1)})}).then(async r=>{
   if(!r.ok)throw Error("This identity request is unavailable or not activated.");
   if(alive)setStage("ready");
  }).catch(()=>{if(alive){setError("Start again from the website requesting DIAMOND sign-in.");setStage("unavailable");}});
  return ()=>{alive=false};
 },[allowed,consent]);
 async function resume(){
  const r=await fetch("/api/identity/cloud/resume",{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:"{}"});
  if(!r.ok)throw Error("The original sign-in request could not be verified.");
  const {resume:path}=await r.json();
  if(typeof path!=="string")throw Error("Invalid sign-in continuation.");
  const target=new URL(path,location.origin);
  if(target.origin!==location.origin||target.pathname!=="/api/auth/oauth2/authorize")throw Error("Invalid sign-in continuation.");
  location.assign(target.href);
 }
 if(stage==="ready"&&consent)return <OAuthConsentPage cloudContinuation/>;
 if(stage==="ready")return <main><AuthDialog onClose={()=>setStage("closed")} onAuthenticated={resume}/></main>;
 return <main className="oauth-consent-page"><section className="oauth-consent-card"><div className="eyebrow">DIAMONDCloud Identity</div><h1>Continue with DIAMOND</h1><p role="status">{stage==="checking"?"Verifying the sign-in request…":stage==="closed"?"Sign-in canceled. Return to the website and start again.":error||"Cloud Identity is not available for this request."}</p><a href="/">Return to DIAMONDCloud</a></section></main>;
}
createRoot(document.getElementById("root")!).render(<CloudIdentity/>);
