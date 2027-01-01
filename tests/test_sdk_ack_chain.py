"""Ack-only chain identity (PR63): a visit may be named
previous_visit_id only after backend acknowledgement (HTTP ok).
In-flight, sendBeacon-queued, failed, timed-out and 4xx-dropped
visits must never advance the chain; retries are idempotent
(same seq, same body); SPA final flush is awaited (bounded)
before the successor's first payload decides its predecessor."""
import os, pathlib, shutil, subprocess
import pytest
ROOT = pathlib.Path(__file__).resolve().parent.parent
HARNESS = r"""
const fs=require('fs'), vm=require('vm');
const src=fs.readFileSync(process.argv[2],'utf8');
function storage(seed){const m=new Map(Object.entries(seed||{}));return{getItem:k=>m.has(k)?m.get(k):null,setItem:(k,v)=>m.set(k,String(v)),removeItem:k=>m.delete(k),_m:m};}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function load(local,session,pathname,opts){
  opts=opts||{};
  const payloads=[], bodies=[], beacons=[], handlers={};
  const sb={}; sb.window=sb; sb.self=sb; sb.top=sb;
  sb.console=console; sb.setTimeout=setTimeout; sb.clearTimeout=clearTimeout;
  sb.setInterval=()=>0; sb.URL=URL;
  sb.Blob=class{constructor(parts){this.parts=parts;}};
  sb.AbortController=AbortController;
  sb.CustomEvent=class{constructor(t,o){this.type=t;this.detail=o&&o.detail;}};
  sb.performance={now:()=>Date.now()%100000};
  sb.localStorage=local; sb.sessionStorage=session;
  sb.navigator={maxTouchPoints:0,userAgent:'test',language:'en',platform:'test',
    hardwareConcurrency:4,webdriver:false,
    sendBeacon:(u,blob)=>{beacons.push(JSON.parse(blob.parts[0]));return true;}};
  sb.location={pathname,origin:'https://example.com',href:'https://example.com'+pathname};
  sb.history={pushState(st,t,url){if(url)sb.location.pathname=new URL(url,'https://example.com').pathname;},
              replaceState(st,t,url){if(url)sb.location.pathname=new URL(url,'https://example.com').pathname;}};
  sb.addEventListener=(t,f)=>{(handlers[t]=handlers[t]||[]).push(f);};
  sb.dispatchEvent=()=>true; sb.postMessage=()=>{};
  const fetchImpl=opts.fetch||(async()=>({ok:true,status:200,json:async()=>({action:'ALLOW'})}));
  sb.fetch=async(u,o)=>{bodies.push(o.body);payloads.push(JSON.parse(o.body));return fetchImpl(u,o,payloads.length);};
  const attrs={'data-site-id':'site_test','data-flush-timeout-ms':String(opts.timeoutMs||10000),
               'data-predecessor-await-ms':String(opts.predAwaitMs||3000),
               'data-presence-flush-ms':String(opts.presenceMs||2000)};
  sb.document={documentElement:{dataset:{}},currentScript:{src:'https://sentinel.example.com/sentinel.js',
    getAttribute:n=>attrs[n]||null},
    body:{dataset:{},appendChild:()=>{}},readyState:'complete',visibilityState:'visible',
    referrer:'',getElementsByTagName:()=>[],getElementById:()=>null,
    addEventListener:(t,f)=>{(handlers[t]=handlers[t]||[]).push(f);},
    createElement:()=>({style:{},children:[],setAttribute(){},addEventListener(){},appendChild(c){this.children.push(c);}})};
  vm.createContext(sb); vm.runInContext(src,sb);
  return {sb,payloads,bodies,beacons,handlers};
}
function assert(c,m){if(!c)throw new Error(m);}
const ok=async()=>({ok:true,status:200,json:async()=>({action:'ALLOW'})});
(async()=>{
  // --- A: acked SPA chain A->B->A, version, same-pathname no visit
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    const {sb,payloads}=load(local,session,'/a');
    assert(sb.Sentinel.version==='1.4.6','SDK version '+sb.Sentinel.version);
    const idA=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('a');
    sb.history.pushState({},'','/b'); const idB=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('b'); await sb.Sentinel.flush(null,false);
    // /a final acked before /b first payload -> /b chains to /a
    assert(payloads[0].session_id===idA&&payloads[0].final===true,'a final first');
    assert(payloads[1].session_id===idB&&payloads[1].previous_visit_id===idA,
      'b chains to acked a, prev='+payloads[1].previous_visit_id);
    sb.history.pushState({x:1},'','/b?q=1#h');
    assert(sb.Sentinel.getSessionId()===idB,'query/hash/same pathname created visit');
    sb.history.pushState({},'','/a'); const idA2=sb.Sentinel.getSessionId();
    assert(idA2!==idA&&idA2!==idB,'A->B->A must be new visit');
    sb.Sentinel.logAction('a2'); await sb.Sentinel.flush(null,false);
    assert(payloads[payloads.length-1].previous_visit_id===idB,'repeated a chains to acked b');
    assert(session.getItem('ws_prev_visit_id')===idA2,'stored prev = last acked');
  }
  // --- B: failed final flush -> successor does NOT chain; idempotent retry acks later
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    let calls=0;
    const {sb,payloads,bodies}=load(local,session,'/a',{predAwaitMs:150,
      fetch:async()=>{calls++;return calls===1?{ok:false,status:500,json:async()=>({})}:ok();}});
    const idA=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('a');
    sb.history.pushState({},'','/b'); const idB=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('b'); await sb.Sentinel.flush(null,false);
    const pb=payloads.find(p=>p.session_id===idB);
    assert(pb&&pb.previous_visit_id===null&&pb.chain_status==='incomplete_predecessor_unacked'&&pb.pending_previous_visit_id===idA,'failed predecessor silently skipped');
    assert(session.getItem('ws_prev_visit_id')!==idA,'failed visit stored as prev');
    await sleep(1400); // scheduled final retry (1s) succeeds
    const aBodies=bodies.filter(b=>JSON.parse(b).session_id===idA);
    assert(aBodies.length===2,'retry sent, got '+aBodies.length);
    assert(aBodies[0]===aBodies[1],'retry body must be identical (idempotent)');
    assert(JSON.parse(aBodies[1]).seq===1,'retry same seq');
    assert(session.getItem('ws_prev_visit_id')===idB,'prev stays last acked successor');
  }
  // --- C: beacon-queued (pagehide) is NOT persisted / not chained
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    const first=load(local,session,'/a');
    const idA=first.sb.Sentinel.getSessionId();
    first.sb.Sentinel.logAction('a'); await first.sb.Sentinel.flush(null,false);
    assert(session.getItem('ws_prev_visit_id')===idA,'acked a stored');
    first.sb.history.pushState({},'','/b'); const idB=first.sb.Sentinel.getSessionId();
    first.sb.Sentinel.logAction('b');
    (first.handlers['pagehide']||[]).forEach(f=>f());
    assert(first.beacons.length===1&&first.beacons[0].session_id===idB,'beacon queued b');
    assert(session.getItem('ws_prev_visit_id')===idA,'beacon-queued b advanced chain');
    const again=load(local,session,'/c');
    again.sb.Sentinel.logAction('c'); await again.sb.Sentinel.flush(null,false);
    assert(again.payloads[0].previous_visit_id===idA&&again.payloads[0].chain_status==='incomplete_predecessor_unacked'&&again.payloads[0].pending_previous_visit_id===idB,
      'beacon predecessor not honest incomplete');
  }
  // --- D: in-flight (unacked) predecessor not chained
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    let release; const gate=new Promise(r=>release=r); let calls=0;
    const {sb,payloads}=load(local,session,'/a',{predAwaitMs:150,
      fetch:async()=>{calls++;if(calls===1)await gate;return ok();}});
    const idA=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('a');
    sb.history.pushState({},'','/b'); const idB=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('b'); await sb.Sentinel.flush(null,false);
    const pb=payloads.find(p=>p.session_id===idB);
    assert(pb&&pb.previous_visit_id===null&&pb.chain_status==='incomplete_predecessor_unacked'&&pb.pending_previous_visit_id===idA,'in-flight predecessor silently skipped');
    release(); await sleep(50);
    assert(session.getItem('ws_prev_visit_id')===idB,'acked b is stored prev after a ack');
  }
  // --- E: timeout -> no advance; retry same seq/body then ack
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    let calls=0;
    const {sb,payloads,bodies}=load(local,session,'/a',{timeoutMs:30,
      fetch:(u,o)=>{calls++;if(calls===1)return new Promise((res,rej)=>{
        o.signal.addEventListener('abort',()=>rej(new Error('aborted')));});return ok();}});
    const idA=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('a'); await sb.Sentinel.flush(null,false);
    assert(session.getItem('ws_prev_visit_id')===null,'timed-out visit advanced chain');
    await sb.Sentinel.flush(null,false); // idempotent retry
    assert(bodies.length===2&&bodies[0]===bodies[1],'timeout retry identical body/seq');
    assert(session.getItem('ws_prev_visit_id')===idA,'acked retry stored as prev');
  }
  // --- F: 422 dropped chunk is not persisted / not chained
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    let calls=0;
    const {sb,payloads}=load(local,session,'/a',{predAwaitMs:150,
      fetch:async()=>{calls++;return calls===1?{ok:false,status:422,json:async()=>({})}:ok();}});
    const idA=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('a');
    sb.history.pushState({},'','/b'); const idB=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('b'); await sb.Sentinel.flush(null,false);
    const pb=payloads.find(p=>p.session_id===idB);
    assert(pb&&pb.previous_visit_id===null&&pb.chain_status==='incomplete_predecessor_unacked'&&pb.pending_previous_visit_id===idA,'422 predecessor silently skipped');
  }
  // --- G: final flush during in-flight periodic send is awaited, final marker sent
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    let release; const gate=new Promise(r=>release=r); let calls=0;
    const {sb,payloads}=load(local,session,'/a',{
      fetch:async()=>{calls++;if(calls===1)await gate;return ok();}});
    const idA=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('a');
    const periodic=sb.Sentinel.flush(null,false); // in-flight seq1
    sb.history.pushState({},'','/b'); const idB=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('b');
    const bFlush=sb.Sentinel.flush(null,false);
    await sleep(30); release();
    await periodic; await bFlush;
    const aPayloads=payloads.filter(p=>p.session_id===idA);
    assert(aPayloads.length===2&&aPayloads[1].seq===2&&aPayloads[1].final===true,
      'final marker after in-flight ack: '+JSON.stringify(aPayloads.map(p=>[p.seq,p.final])));
    const pb=payloads.find(p=>p.session_id===idB);
    assert(pb.previous_visit_id===idA,'successor chains after awaited final ack');
  }
  // --- H: zero-interaction visit persists (final empty chunk) and chains
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    const {sb,payloads}=load(local,session,'/');
    const id0=sb.Sentinel.getSessionId();
    sb.history.pushState({},'','/a'); const idA=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('a'); await sb.Sentinel.flush(null,false);
    assert(payloads.length===2&&payloads[0].session_id===id0&&payloads[0].final===true&&payloads[0].mouse_events.length===0,'zero-interaction not persisted');
    assert(payloads[0].task_actions.length===1&&payloads[0].task_actions[0].action==='page_view'&&payloads[0].task_actions[0].details.page_path==='/','zero-interaction visit must carry one page_view event: '+JSON.stringify(payloads[0].task_actions));
    assert(payloads[1].session_id===idA&&payloads[1].previous_visit_id===id0&&payloads[1].chain_status==='complete','zero-interaction successor chain');
    assert(session.getItem('ws_prev_visit_id')===idA,'zero chain stored prev');
  }
  // --- I: zero-interaction pagehide beacon queued != persisted; successor incomplete
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    const first=load(local,session,'/zero');
    const idZ=first.sb.Sentinel.getSessionId();
    (first.handlers['pagehide']||[]).forEach(f=>f());
    assert(first.beacons.length===1&&first.beacons[0].session_id===idZ&&first.beacons[0].final===true,'zero beacon not queued');
    assert(session.getItem('ws_prev_visit_id')===null,'beacon queued treated persisted');
    assert(session.getItem('ws_pending_prev_visit_id')===idZ,'pending predecessor not remembered');
    const again=load(local,session,'/next');
    again.sb.Sentinel.logAction('n'); await again.sb.Sentinel.flush(null,false);
    assert(again.payloads[0].previous_visit_id===null&&again.payloads[0].chain_status==='incomplete_predecessor_unacked'&&again.payloads[0].pending_previous_visit_id===idZ,'beacon gap silent');
  }
  // --- J: pending predecessor ack after successor timeout: incomplete stays honest, stored prev not regressed
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    let release; const gate=new Promise(r=>release=r); let calls=0;
    const {sb,payloads}=load(local,session,'/a',{predAwaitMs:100,
      fetch:async()=>{calls++;if(calls===1)await gate;return ok();}});
    const idA=sb.Sentinel.getSessionId(); // zero-interaction predecessor
    sb.history.pushState({},'','/b'); const idB=sb.Sentinel.getSessionId();
    sb.Sentinel.logAction('b'); await sb.Sentinel.flush(null,false);
    const pb=payloads.find(p=>p.session_id===idB);
    assert(pb.chain_status==='incomplete_predecessor_unacked'&&pb.pending_previous_visit_id===idA,'pending zero predecessor silent');
    release(); await sleep(50);
    assert(session.getItem('ws_prev_visit_id')===idB,'late ack regressed stored prev');
    assert(session.getItem('ws_pending_prev_visit_id')===null,'acked pending not cleared');
  }
  // --- K: final zero-interaction visit persists while tab stays open
  // (Gate 2 r1s2 replacement 4/5: last /weather visit never sent
  // because periodic flush required interaction and no exit followed)
  {
    const local=storage({ws_sentinel_consent_site_test:'granted'}), session=storage();
    const {sb,payloads}=load(local,session,'/rights',{presenceMs:50});
    const idR=sb.Sentinel.getSessionId();
    sb.history.pushState({},'','/weather'); const idW=sb.Sentinel.getSessionId();
    await sleep(300); // no interaction, no transition, no pagehide
    const pw=payloads.find(p=>p.session_id===idW);
    assert(pw,'final zero-interaction visit not persisted while open');
    assert(pw.final===false&&pw.previous_visit_id===idR&&pw.chain_status==='complete',
      'presence chunk chain/final wrong: '+JSON.stringify([pw.final,pw.previous_visit_id,pw.chain_status]));
    assert(pw.mouse_events.length===0&&pw.click_events.length===0&&
      pw.task_actions.length===1&&pw.task_actions[0].action==='page_view'&&
      pw.task_actions[0].details.page_path==='/weather',
      'final zero-interaction visit must persist with exactly one page_view stored event: '+JSON.stringify(pw.task_actions));
    assert(session.getItem('ws_prev_visit_id')===idW,'presence ack stored as prev');
    const before=payloads.length;
    await sleep(200);
    assert(payloads.length===before,'empty presence chunks must stop after ack');
  }
  console.log('SDK_ACK_CHAIN_OK');
})().catch(e=>{console.error(e);process.exit(1);});
"""
def test_sdk_ack_chain(tmp_path):
    node = shutil.which("node")
    if not node:
        if os.getenv("REQUIRE_BROWSER_JS_TEST") == "1":
            pytest.fail("REQUIRE_BROWSER_JS_TEST=1 but Node.js is not installed")
        pytest.skip("Node.js not installed in environment")
    h = tmp_path / "harness.js"; h.write_text(HARNESS)
    out = subprocess.run([node, str(h), str(ROOT/"apps/web/public/sentinel.js")],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert "SDK_ACK_CHAIN_OK" in out.stdout
