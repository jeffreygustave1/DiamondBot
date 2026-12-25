// User-selected password-only interim release. No marker is deployment proof.
export const CLOUD_ORIGIN="https://diamondcloud.pages.dev";
const oldIds=new Set(["BHmD7n2Hj6lutrs6rDHs9p8TIQTmGWx3","xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc","2zX1FarFbtg1dn5mgru4acm0cFGOSXvn","QJABHzWBTzeyHTSd4aXgZ0uLcJXSNS3h"]);
const callbacks=new Set(["https://diamondchat.pages.dev/?diamond_auth_callback=1","https://diamondsite.pages.dev/?diamond_auth_callback=1","https://diamond-lounge.pages.dev/login.html?diamond_auth_callback=1","https://diamondlux.pages.dev/?diamond_auth_callback=1"]);
export function cloudPasswordCandidate(env){
 if(env.APP_ORIGIN!==CLOUD_ORIGIN||env.CLOUD_IDENTITY_RELEASE_MODE!=="reviewed-password-only-v1"||env.CLOUD_IDENTITY_DATABASE_VERIFIED!=="isolated-restored"||env.CLOUD_IDENTITY_ACCOUNT_MAP_VERIFIED!=="reviewed")return null;
 try{const r=JSON.parse(env.CLOUD_IDENTITY_CLIENT_REGISTRY_JSON||"{}");if(!r||Array.isArray(r)||Object.keys(r).length!==1)return null;const [[clientId,callback]]=Object.entries(r);
 if(!/^[A-Za-z0-9_-]{24,128}$/.test(clientId)||oldIds.has(clientId)||!callbacks.has(callback))return null;
 return Object.freeze({clientId,callback,origin:new URL(callback).origin});
 }catch{return null;}
}
