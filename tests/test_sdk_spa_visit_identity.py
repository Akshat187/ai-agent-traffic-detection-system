"""SPA visit identity: suppressed zero-interaction visits must not be
named as previous_visit_id (broken chain, journey_visit_count=1)."""
import os, pathlib, shutil, subprocess
import pytest
ROOT = pathlib.Path(__file__).resolve().parent.parent
HARNESS = r"""
const fs=require('fs'), vm=require('vm');
const src=fs.readFileSync(process.argv[2],'utf8');
function storage(seed){const m=new Map(Object.entries(seed||{}));return{getItem:k=>m.has(k)?m.get(k):null,setItem:(k,v)=>m.set(k,String(v)),removeItem:k=>m.delete(k),_m:m};}
function load(local,session,pathname){
  const payloads=[]; const sb={}; sb.window=sb; sb.self=sb; sb.top=sb;
  sb.console=console; sb.setTimeout=setTimeout; sb.clearTimeout=clearTimeout;
  sb.setInterval=()=>0; sb.URL=URL; sb.Blob=class{}; sb.AbortController=AbortController;
  sb.CustomEvent=class{constructor(t,o){this.type=t;this.detail=o&&o.detail;}};
  sb.performance={now:()=>Date.now()%100000};
  sb.localStorage=local; sb.sessionStorage=session;
  sb.navigator={maxTouchPoints:0,userAgent:'test',language:'en',platform:'test',hardwareConcurrency:4,webdriver:false};
  sb.location={pathname,origin:'https://example.com',href:'https://example.com'+pathname};
  sb.history={pushState(st,t,url){if(url)sb.location.pathname=new URL(url,'https://example.com').pathname;},
              replaceState(st,t,url){if(url)sb.location.pathname=new URL(url,'https://example.com').pathname;}};
  sb.addEventListener=()=>{}; sb.dispatchEvent=()=>true; sb.postMessage=()=>{};
  sb.fetch=async(u,o)=>{payloads.push(JSON.parse(o.body));return{ok:true,status:200,json:async()=>({action:'ALLOW'})};};
  sb.document={documentElement:{dataset:{}},currentScript:{src:'https://sentinel.example.com/sentinel.js',
    getAttribute:n=>n==='data-site-id'?'site_test':null},
    body:{dataset:{},appendChild:()=>{}},readyState:'complete',visibilityState:'visible',
    referrer:'',getElementsByTagName:()=>[],getElementById:()=>null,addEventListener:()=>{},
    createElement:()=>({style:{},children:[],setAttribute(){},addEventListener(){},appendChild(c){this.children.push(c);}})};
  vm.createContext(sb); vm.runInContext(src,sb);
  return {sb,payloads};
}
function assert(c,m){if(!c)throw new Error(m);}
(async()=>{
  const local=storage({ws_sentinel_consent_site_test:'granted'});
  const session=storage();
  const {sb,payloads}=load(local,session,'/');
  const id0=sb.Sentinel.getSessionId();
  assert(session.getItem('ws_prev_visit_id')===null,'prev written before persistence');
  // Zero-interaction SPA transition: / suppressed, /a must not chain to it.
  sb.history.pushState({},'','/a');
  const idA=sb.Sentinel.getSessionId(); assert(idA!==id0,'SPA transition must create visit');
  sb.Sentinel.logAction('x'); await sb.Sentinel.flush(null,false);
  assert(payloads.length===1,'only /a persisted, got '+payloads.length);
  assert(payloads[0].previous_visit_id===null,'suppressed / named as previous: '+payloads[0].previous_visit_id);
  assert(payloads[0].client_context.page_path==='/a','bound page_path');
  assert(session.getItem('ws_prev_visit_id')===idA,'prev stored only after persist');
  const journey=payloads[0].journey_id; assert(journey,'journey bound');
  // In-page state / same pathname / query+hash: not a visit.
  sb.history.pushState({tab:2},'','/a?tab=2#x');
  assert(sb.Sentinel.getSessionId()===idA,'same pathname created visit');
  // Zero-interaction /b skipped; /c chains to persisted /a.
  sb.history.pushState({},'','/b'); const idB=sb.Sentinel.getSessionId();
  sb.history.pushState({},'','/c'); const idC=sb.Sentinel.getSessionId();
  assert(idB!==idA&&idC!==idB,'each pathname transition is a visit');
  sb.Sentinel.logAction('y'); await sb.Sentinel.flush(null,false);
  const pc=payloads[payloads.length-1];
  assert(pc.session_id===idC&&pc.previous_visit_id===idA,'/c must skip suppressed /b, prev='+pc.previous_visit_id);
  assert(pc.journey_id===journey,'same journey across SPA visits');
  assert(pc.client_context.page_path==='/c','/c path bound at creation');
  // Repeated route A->...->A is a new visit chaining to /c.
  sb.history.pushState({},'','/a'); const idA2=sb.Sentinel.getSessionId();
  assert(idA2!==idA&&idA2!==idC,'repeated route must be new visit');
  sb.Sentinel.logAction('z'); await sb.Sentinel.flush(null,false);
  assert(payloads[payloads.length-1].previous_visit_id===idC,'repeated /a chains to /c');
  // Full-page load, same tab/journey: chains to last persisted visit.
  const again=load(local,session,'/full');
  again.sb.Sentinel.logAction('w'); await again.sb.Sentinel.flush(null,false);
  assert(again.payloads[0].previous_visit_id===idA2,'full-page prev = last persisted');
  assert(again.payloads[0].journey_id===journey,'full-page same journey');
  // Stale prev from another journey: not chained (boundary guard).
  session.setItem('ws_prev_visit_id','st_stale000_xxxxxxx');
  session.setItem('ws_prev_visit_journey_id','jny_other000_yyyyyyy');
  const stale=load(local,session,'/fresh');
  stale.sb.Sentinel.logAction('v'); await stale.sb.Sentinel.flush(null,false);
  assert(stale.payloads[0].previous_visit_id===null,'stale-journey prev chained');
  console.log('SPA_VISIT_IDENTITY_OK');
})().catch(e=>{console.error(e);process.exit(1);});
"""
def test_sdk_spa_visit_identity(tmp_path):
    node = shutil.which("node")
    if not node:
        if os.getenv("REQUIRE_BROWSER_JS_TEST") == "1":
            pytest.fail("REQUIRE_BROWSER_JS_TEST=1 but Node.js is not installed")
        pytest.skip("Node.js not installed in environment")
    h = tmp_path / "harness.js"; h.write_text(HARNESS)
    out = subprocess.run([node, str(h), str(ROOT/"apps/web/public/sentinel.js")],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert "SPA_VISIT_IDENTITY_OK" in out.stdout
