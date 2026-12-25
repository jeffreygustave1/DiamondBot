#!/usr/bin/env node
// Operator-run only; never run in CI. This creates one empty isolated DB and
// one dark Worker. It never edits Pages, legacy issuer, production data or billing.
import {readFileSync,writeFileSync,mkdirSync,statSync,realpathSync,cpSync} from "node:fs";
import {resolve,isAbsolute} from "node:path";
import {spawnSync} from "node:child_process";
import {randomBytes} from "node:crypto";
const args=process.argv.slice(2);
if(args.length!==3||args[0]!=="--provision-disabled"||!isAbsolute(args[1])||!isAbsolute(args[2]))throw Error("Usage: node staging/cloud-identity/provision-disabled.mjs --provision-disabled /private/verified-plan.json /private/new-operation-dir");
const [_,proofPath,operationPath]=args;
const proof=JSON.parse(readFileSync(proofPath,"utf8"));
const isUInt=n=>Number.isSafeInteger(n)&&n>=0;
if(statSync(proofPath).mode&0o077||proof.plan!=="Workers Free"||proof.zeroIncrementalCost!==true||proof.reviewedByOperator!==true||
 !/^[a-f0-9]{32}$/.test(proof.accountId||"")||!Number.isFinite(Date.parse(proof.verifiedAt))||
 Date.now()-Date.parse(proof.verifiedAt)>15*60*1000||Date.parse(proof.verifiedAt)>Date.now()+60000||
 !isUInt(proof.remainingD1Reads)||proof.remainingD1Reads<5000||!isUInt(proof.remainingD1Writes)||proof.remainingD1Writes<5000||
 !isUInt(proof.remainingWorkerRequests)||proof.remainingWorkerRequests<1000||!isUInt(proof.remainingD1StorageBytes)||proof.remainingD1StorageBytes<10_000_000||
 proof.authorizedAction!=="create-one-empty-db-and-private-disabled-worker")throw Error("Fresh reviewed Workers Free proof/capacity/authorization required; no resources touched.");
const token=process.env.CLOUDFLARE_API_TOKEN;
if(!token||process.env.CLOUDFLARE_ACCOUNT_ID!==proof.accountId)throw Error("Authorized same-account API token and account ID must be supplied securely in local environment.");
const root=realpathSync(process.cwd());
if(realpathSync(resolve(root,".git"))===operationPath||operationPath.startsWith(root+"/"))throw Error("Operation directory must be outside source checkout.");
const run=(cmd,args,options={})=>{const r=spawnSync(cmd,args,{stdio:["pipe","pipe","pipe"],encoding:"utf8",maxBuffer:16*1024*1024,...options});if(r.status!==0)throw Error("Operator command failed; inspect protected operation state. Never blindly retry.");return r.stdout};
const branch=run("git",["branch","--show-current"]).trim();
if(branch!=="draft/cloud-identity-canary"||run("git",["status","--porcelain","--untracked-files=no"]).trim())throw Error("Run on clean reviewed detached source branch.");
if(proof.reviewedRevision!==run("git",["rev-parse","HEAD"]).trim())throw Error("Exact reviewed revision required.");
const name="diamondcloud-identity-canary",dbName="diamondcloud-identity-isolated";
async function api(path,method="GET",body){
 const x=await fetch("https://api.cloudflare.com/client/v4/accounts/"+proof.accountId+path,{method,headers:{authorization:"Bearer "+token,"content-type":"application/json"},body:body===undefined?undefined:JSON.stringify(body),redirect:"error",signal:AbortSignal.timeout(15000)});
 let v;try{v=await x.json()}catch{throw Error("Cloudflare API response not JSON");}if(!x.ok||v.success!==true)throw Error("Cloudflare request failed ("+x.status+"); stop, inspect private state, do not retry.");
 return v;
}
const current=await api("/d1/database?per_page=100");const existing=current.result;
if(!Array.isArray(existing)||current.result_info?.total_count!==existing.length||existing.length>=10||existing.some(x=>x.name===dbName))throw Error("Database enrollment/capacity not verified or candidate already exists.");
const workerProbe=await fetch("https://api.cloudflare.com/client/v4/accounts/"+proof.accountId+"/workers/scripts/"+name+"/settings",{headers:{authorization:"Bearer "+token},redirect:"error",signal:AbortSignal.timeout(10000)});if(workerProbe.status!==404)throw Error("Candidate Worker already exists or existence could not be verified.");
// A private fresh one-use directory is a lock and recovery receipt; no overwrite.
mkdirSync(operationPath,{mode:0o700});
const stateFile=resolve(operationPath,"receipt.json"),state={revision:proof.reviewedRevision,phase:"db-requested",name,dbName};
const record=()=>writeFileSync(stateFile,JSON.stringify(state,null,2)+"\n",{mode:0o600});
record();
const created=await api("/d1/database","POST",{name:dbName});const id=created.result?.uuid;
if(!/^[a-f0-9-]{36}$/.test(id||"")||created.result?.name!==dbName)throw Error("Unknown create outcome. Do not retry.");
state.phase="db-created";state.databaseId=id;record();
const config=resolve(operationPath,"wrangler.json");const configData={name,main:resolve(root,"worker/src/index.ts"),account_id:proof.accountId,compatibility_date:"2026-08-04",compatibility_flags:["nodejs_compat"],workers_dev:false,preview_urls:false,vars:{APP_ORIGIN:"https://diamondcloud.pages.dev"},d1_databases:[{binding:"DB",database_name:dbName,database_id:id}]};
writeFileSync(config,JSON.stringify(configData,null,2),{mode:0o600});
const bin=resolve(root,"node_modules/.bin/wrangler");
state.phase="worker-requested-disabled";record();
run(bin,["deploy","--config",config]);
state.phase="worker-created-disabled";record();
// Random distinct secret passed directly through stdin to provider vault;
// never printed or written to disk. Existing legacy secret is untouched.
run(bin,["secret","put","BETTER_AUTH_SECRET","--config",config],{input:randomBytes(32).toString("hex")+"\n"});
state.phase="disabled-worker-secret-provisioned";record();
// Verify metadata only (no invocation of private worker or account migration).
const observed=await api("/workers/scripts/"+name+"/settings");
if(!observed.result?.bindings?.some(x=>x.name==="DB"&&x.type==="d1"&&(x.id===id||x.database_id===id))||!observed.result?.bindings?.some(x=>x.name==="BETTER_AUTH_SECRET"&&x.type==="secret_text"))throw Error("Binding verification ambiguous. Stop and inspect.");
const exposure=await api("/workers/scripts/"+name+"/subdomain");if(exposure.result?.enabled!==false||exposure.result?.previews_enabled!==false)throw Error("Worker public exposure status ambiguous; stop with application guard disabled.");
state.phase="metadata-verified-disabled";record();
console.log("Created and verified one isolated EMPTY database and one dark disabled Worker. No Pages binding, route, signup, registry, migration or account copy performed.");
