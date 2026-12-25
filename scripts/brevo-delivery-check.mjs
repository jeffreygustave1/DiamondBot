const key=process.env.BREVO_API_KEY,email=process.env.BREVO_VERIFICATION_FROM;
if(!key||!email)throw new Error("Missing sender configuration");
const url=new URL("https://api.brevo.com/v3/smtp/statistics/events");
url.search=new URLSearchParams({days:"1",email,tags:JSON.stringify(["diamond-sender-canary"]),limit:"10"}).toString();
let delivered=false;
for(let i=0;i<3;i++){
 const r=await fetch(url,{headers:{"api-key":key,accept:"application/json"},redirect:"error",signal:AbortSignal.timeout(10000)});
 if(!r.ok)throw new Error("Delivery event lookup HTTP "+r.status);
 const data=await r.json();
 const events=(data.events??[]).filter(e=>e.email?.toLowerCase()===email.toLowerCase()&&e.tag==="diamond-sender-canary");
 delivered=events.some(e=>e.event==="delivered");
 if(delivered){console.log("Recipient mail server confirmed delivery of the one DIAMOND canary email.");break;}
 if(events.some(e=>["hardBounce","blocked","invalid"].includes(e.event)))throw new Error("Recipient mail server rejected the canary.");
 if(i<2)await new Promise(resolve=>setTimeout(resolve,15000));
}
if(!delivered)throw new Error("Provider accepted the canary, but delivery event is not confirmed yet. Do not resend.");
