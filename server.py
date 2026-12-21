from copy import deepcopy
import uuid
from typing import Any
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import security_core as core
app=FastAPI(title="Context-Aware Security Policy Compiler API",version="1.0")
app.add_middleware(CORSMiddleware,allow_origins=["*"],allow_credentials=False,allow_methods=["*"],allow_headers=["*"])
core.init_state()
class CompileRequest(BaseModel):
 text:str=Field(min_length=1,max_length=5000); mode:str="template"; model:str="qwen3:8b"
class PolicyRequest(BaseModel): policy:dict[str,Any]
class AccessRequest(BaseModel): policy_id:str; resource:str; action:str="access"
class ContextRequest(BaseModel): attribute:str; value:Any
def s():return core.st.session_state
def ctx():return {k:v for k,v in s().context.items() if not str(k).startswith("_")}
@app.get("/api/health")
def health():return {"status":"ok","app":core.APP_TITLE,"version":core.APP_VERSION,"note":"Research prototype; simulated enforcement"}
@app.get("/api/dashboard")
def dashboard():
 active=[p for p in s().policies if p.get("status")=="ACTIVE"];sessions=s().active_sessions
 return {"metrics":{"policies":len(s().policies),"active_policies":len(active),"active_sessions":sum(x.get("enforced_state")=="ACTIVE" for x in sessions),"enforcement_failures":sum(e.get("status")=="ENFORCEMENT_FAILURE" for e in s().events)},"context":ctx(),"events":s().events[:20],"policies":s().policies,"sessions":sessions,"audit":s().audit[-100:]}
@app.get("/api/policies")
def policies():return {"items":s().policies}
@app.post("/api/compiler")
def compile_policy(r:CompileRequest):
 pid="P-"+uuid.uuid4().hex[:6].upper()
 if r.mode=="ai":p,errors,interp=core.compile_policy_with_llm(r.text,pid,r.model)
 else:p,errors=core.extract_policy(r.text,pid);interp=None
 return {"policy":p,"errors":errors,"interpretation":interp}
@app.post("/api/policies")
def save_policy(r:PolicyRequest):
 try:core.add_policy(deepcopy(r.policy))
 except Exception as e:raise HTTPException(400,str(e))
 return {"saved":True,"items":s().policies}
@app.post("/api/policies/{pid}/activate")
def activate(pid:str):
 ok,msg=core.activate_policy(pid)
 if not ok:raise HTTPException(400,msg)
 return {"activated":True,"message":msg,"items":s().policies}
@app.post("/api/policies/{pid}/deactivate")
def deactivate(pid:str):
 p=next((p for p in s().policies if p.get("policy_id")==pid),None)
 if not p:raise HTTPException(404,"Policy not found")
 p["status"]="DRAFT"
 for sess in s().active_sessions:
  if sess.get("policy_id")==pid:core.simulate_enforcement(sess,"DENY","Policy deactivated; simulated session revoked.")
 core.audit("POLICY_DEACTIVATE","UPDATED",{"policy_id":pid})
 return {"updated":True,"items":s().policies}
@app.get("/api/context")
def get_context():return {"context":ctx(),"stale_attributes":s().context.get("_stale_attributes",[])}
@app.put("/api/context")
def update_context(r:ContextRequest):
 try:d=core.process_event(r.attribute,r.value)
 except Exception as e:raise HTTPException(400,str(e))
 return {"result":d,"context":ctx(),"events":s().events}
@app.post("/api/access")
def access(r:AccessRequest):
 p=next((p for p in s().policies if p.get("policy_id")==r.policy_id),None)
 if not p:raise HTTPException(404,"Policy not found")
 d=core.evaluate_policy(p,s().context,r.resource,r.action);sess=None
 if d.get("decision")=="ALLOW":
  sess={"session_id":"S-"+uuid.uuid4().hex[:10],"policy_id":p["policy_id"],"policy_version":p.get("version"),"resource":r.resource,"action":r.action,"decision":"ALLOW","enforced_state":"ACTIVE","created_at":core.now_iso()}
  core.bind_session_to_context(sess,s().context,p,s().context_binding_secret);s().active_sessions.append(sess)
 core.audit("ACCESS_REQUEST",d.get("decision","DENY"),{"policy_id":p["policy_id"],"decision":d,"session_id":sess.get("session_id") if sess else None})
 return {"decision":d,"session":sess}
@app.get("/api/sessions")
def sessions():return {"items":s().active_sessions}
@app.post("/api/sessions/{sid}/verify")
def verify(sid:str):
 x=next((x for x in s().active_sessions if x.get("session_id")==sid),None)
 if not x:raise HTTPException(404,"Session not found")
 p=next((p for p in s().policies if p.get("policy_id")==x.get("policy_id")),None)
 if not p:raise HTTPException(404,"Policy missing")
 d=core.verify_context_authorization(x,s().context,p,s().context_binding_secret);core.audit("SESSION_VERIFY","VALID" if d.get("valid") else "INVALID",{"session_id":sid,"result":d});return d
@app.post("/api/sessions/{sid}/reauthorize")
def reauthorize(sid:str):
 x=next((x for x in s().active_sessions if x.get("session_id")==sid),None)
 if not x:raise HTTPException(404,"Session not found")
 p=next((p for p in s().policies if p.get("policy_id")==x.get("policy_id")),None)
 if not p:raise HTTPException(404,"Policy missing")
 d=core.evaluate_policy(p,s().context,x.get("resource",""),"access")
 if d.get("decision")=="ALLOW":core.bind_session_to_context(x,s().context,p,s().context_binding_secret);x["enforced_state"]="ACTIVE";x["decision"]="ALLOW";x["last_verified_at"]=core.now_iso()
 else:core.simulate_enforcement(x,"DENY","Re-authorization failed: "+d.get("reason","Denied"))
 core.audit("SESSION_REAUTHORIZE",d.get("decision","DENY"),{"session_id":sid,"decision":d});return {"decision":d,"session":x}
@app.post("/api/sessions/{sid}/revoke")
def revoke(sid:str):
 x=next((x for x in s().active_sessions if x.get("session_id")==sid),None)
 if not x:raise HTTPException(404,"Session not found")
 core.simulate_enforcement(x,"DENY","Manual simulated revocation");core.audit("SESSION_REVOKE","REVOKED",{"session_id":sid});return {"revoked":True,"session":x}
@app.post("/api/counterfactual")
def counterfactual(b:dict[str,Any]):
 p=next((p for p in s().policies if p.get("policy_id")==b.get("policy_id")),None)
 if not p:raise HTTPException(404,"Policy not found")
 base=deepcopy(s().context);hyp=deepcopy(base)
 for k,v in b.get("changes",{}).items():
  if k not in core.SUPPORTED_ATTRIBUTES:raise HTTPException(400,"Unsupported attribute "+k)
  hyp[k]=v
 a=core.evaluate_policy(p,base,p["resource"],"access");c=core.evaluate_policy(p,hyp,p["resource"],"access")
 out={"artifact_type":"counterfactual authorization analysis; not formal proof","policy_id":p["policy_id"],"baseline_context":ctx(),"hypothetical_changes":b.get("changes",{}),"hypothetical_context":{k:v for k,v in hyp.items() if not k.startswith("_")},"baseline_decision":a,"counterfactual_decision":c,"decision_changed":a.get("decision")!=c.get("decision")}
 core.audit("COUNTERFACTUAL_ANALYSIS","COMPLETE",{"policy_id":p["policy_id"],"decision_changed":out["decision_changed"]});return out
@app.get("/api/audit")
def audit():return {"audit":s().audit,"events":s().events}
@app.post("/api/evaluation/tests")
def tests():return {"results":core.run_regression_tests()}
@app.post("/api/evaluation/differential")
def differential():return {"results":core.run_differential_validation()}
@app.post("/api/evaluation/benchmark")
def benchmark():
 rows,summary=core.run_controlled_benchmark();return {"rows":rows,"summary":summary}
app.mount("/",StaticFiles(directory="static",html=True),name="static")
