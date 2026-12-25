// A one-recipient operational canary; it does not generate or verify any account code.
const key=process.env.BREVO_API_KEY,email=process.env.BREVO_VERIFICATION_FROM;
if(typeof key!=="string"||key.length<20||typeof email!=="string"||!email.includes("@"))throw new Error("Missing restricted sender configuration");
let response;
try{
 response=await fetch("https://api.brevo.com/v3/smtp/email",{method:"POST",redirect:"error",signal:AbortSignal.timeout(15000),
  headers:{"api-key":key,"content-type":"application/json",accept:"application/json"},
  body:JSON.stringify({sender:{email,name:"DIAMOND Identity"},to:[{email}],subject:"DIAMOND verification sender test",textContent:"DIAMOND Identity is checking that its verification-email transport works. This is a test only. No account settings have changed and no action is needed.",tags:["diamond-sender-canary"]})});
}catch{throw new Error("Brevo request ended without a confirmed response. Do not resend automatically.");}
if(response.status!==201)throw new Error("Brevo rejected the delivery test: HTTP "+response.status);
let body;try{body=await response.json()}catch{throw new Error("Brevo response did not confirm message acceptance");}
if(typeof body.messageId!=="string"||!body.messageId)throw new Error("Brevo response did not confirm message acceptance");
console.log("Brevo accepted exactly one delivery-test email for the verified sender/recipient.");
