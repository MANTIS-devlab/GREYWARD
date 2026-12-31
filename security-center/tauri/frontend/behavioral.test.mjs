import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
const context={performance};context.window=context;vm.createContext(context);
vm.runInContext(readFileSync(new URL('./behavioral.js',import.meta.url),'utf8'),context);
const ui=context.GREYWARD_BEHAVIORAL;
test('unanalysed rows stay neutral and retained evidence cannot inject markup',()=>{
 assert.match(ui.badge({}),/Not assessed/);assert.doesNotMatch(ui.badge({}),/>0</);
 const markup=ui.explanation({binary:'<img src=x>',classification:'HIGH_THREAT',score:80},null);
 assert.match(markup,/&lt;img src=x&gt;/);assert.doesNotMatch(markup,/<img src=x>/);
 assert.match(markup,/80/);assert.match(markup,/not probability/);
});
test('channel queries remain bounded and network attempts do not invent firewall decisions',async()=>{
 let filters;
 const view=ui.create({request:async(_,arg)=>{filters=arg.filters;return {schema:'greyward.intelligence/v1',sensor:{state:'ACTIVE'},events:[{event_id:'one',binary:'/usr/bin/curl',score:0,classification:'NORMAL',destination:{ip:'1.1.1.1',port:443}}]};}});
 await view.read('NETWORK');assert.equal(filters.channel,'NETWORK');assert.equal(filters.limit,60);
 assert.equal(view.networkEvents,undefined); // raw kernel attempts never become firewall decision rows
});
test('failed refresh retains rows and known gaps but marks evidence historical',async()=>{
 let calls=0;
 const view=ui.create({request:async()=>{if(calls++)throw new Error('offline');return {schema:'greyward.intelligence/v1',sensor:{state:'ACTIVE',dropped:3},events:[{event_id:'one'}],incidents:[]};}});
 await view.read('SYSTEM');const failed=await view.read('SYSTEM',{force:true});
 assert.equal(failed.sensor.state,'UNAVAILABLE');assert.equal(failed.sensor.dropped,3);assert.equal(failed.events.length,1);
 assert.match(view.status(failed,'SYSTEM'),/3 reported gaps/);
});
test('filter changes never reuse observations from a different query on failure',async()=>{
 const view=ui.create({request:async(_,arg)=>{
  if(arg.filters.classification)throw new Error('offline');
  return {schema:'greyward.intelligence/v1',sensor:{state:'ACTIVE'},events:[{event_id:'normal'}]};
 }});
 await view.read('SYSTEM');
 const failed=await view.read('SYSTEM',{classification:'HIGH_THREAT'});
 assert.equal(failed.sensor.state,'UNAVAILABLE');
 assert.equal(failed.events.length,0);
});
test('legacy Intelligence workspace is removed and log inspection is the presentation boundary',()=>{
 const app=readFileSync(new URL('./app.js',import.meta.url),'utf8');
 assert.doesNotMatch(app,/GREYWARD_INTELLIGENCE|intelligence\.(markup|summary|load)|\["intelligence",/);
 assert.match(app,/behavioral\.inspection\(item.behavioral/);
 assert.match(app,/!item.observed_attempt && !networkActivityState.paused && networkActivityState.mutationAvailable/);
 assert.equal(typeof ui.create({request:async()=>({})}).markup,'undefined');
});

test('network decisions retain their labels and share one aligned header contract',()=>{
 const app=readFileSync(new URL('./app.js',import.meta.url),'utf8');
 const source=app.slice(app.indexOf('function networkActivitySource()'),app.indexOf('function networkActivityProtocols()'));
 assert.doesNotMatch(source,/networkEvents|behavioral.read/);
 assert.doesNotMatch(app,/Observed attempt|data-network-source|data-network-behavior[=\]\s]/);
 const css=readFileSync(new URL('./behavioral.css',import.meta.url),'utf8');
 assert.match(css,/grid-template-columns:var\(--activity-columns\)/);
 assert.match(ui.badge({classification:'NORMAL',score:10}),/Low concern/);
 assert.match(ui.badge({classification:'NORMAL',score:0}),/Nothing suspicious/);
 assert.match(ui.badge({classification:'SUSPICIOUS',score:40}),/Moderate/);
});

test('clear assessments use plain language while unassessed rows never get a reassuring zero',()=>{
 const clear=ui.badge({classification:'NORMAL',score:0});
 assert.match(clear,/Nothing suspicious/);assert.match(clear,/No suspicious indicators found in the assessed evidence/);
 assert.doesNotMatch(clear,/<strong>0<\/strong>/);assert.match(clear,/data-assessment="clear"/);
 const unknown=ui.badge({classification:'UNKNOWN',score:0});
 assert.match(unknown,/Not assessed/);assert.doesNotMatch(unknown,/Nothing suspicious|<strong>/);
 assert.match(ui.badge({classification:'NORMAL',score:8}),/<strong>8<small>\/100<\/small><\/strong>/);
 assert.doesNotMatch(clear,/Allowed|Blocked|Safe|guaranteed/);
});

test('malformed indices stay unassessed instead of being clamped to a reassuring zero',()=>{
 for(const score of [-1,101,NaN,Infinity,'0'])assert.match(ui.badge({classification:'NORMAL',score}),/Not assessed/);
});


test('network risk uses six readable levels with independent firewall outcomes',()=>{
 for(const [score,level,tone] of [[0,1,'low'],[1,2,'low'],[19,2,'low'],[20,3,'medium'],[49,3,'medium'],[50,4,'medium'],[69,4,'medium'],[70,5,'high'],[89,5,'high'],[90,6,'high'],[100,6,'high']]){
  const badge=ui.networkBadge({classification:'NORMAL',score});
  assert.match(badge,new RegExp(`Risk ${level}/6`));assert.match(badge,new RegExp(`data-risk="${tone}"`));
  assert.doesNotMatch(badge,/Allowed|Blocked|Nothing suspicious|\/100/);
 }
 for(const score of [null,undefined,-1,101,NaN,'0'])assert.match(ui.networkBadge({classification:'NORMAL',score}),/Risk not assessed/);
 assert.match(ui.networkBadge({classification:'UNKNOWN',score:0}),/Risk not assessed/);
});


test('network explanations separate risk, coverage and historical losses',()=>{
 const markup=ui.explanation({risk_scale:6,score:35,classification:'SUSPICIOUS',confidence:'MEDIUM',sensor_state:'ACTIVE',sensor_detail:'Current probes verified',historical_gaps:20323,context_partial:true,coverage:{reputation_provider:'Feodo',reputation:'FRESH',reputation_indicators:1},score_components:{strongest_evidence:35,independent_support:0},factors:[{code:'SERVICE_HOST_SWEEP',points:35,explanation:'16 destinations on one service in 60 seconds'}]});
 assert.match(markup,/Risk 3\/6/);assert.match(markup,/Current probes verified/);
 assert.match(markup,/not threats or current health/);assert.match(markup,/1 current indicators/);
 assert.match(markup,/Domain reputation is not evaluated/);assert.match(markup,/Partial retained window/);
 assert.match(markup,/Weight 35/);assert.match(markup,/Overlapping indicators are not added/);
 assert.doesNotMatch(markup,/proof of safety|Safe connection/);
});

test('contradictory, malformed or missing risk data never becomes the lowest risk level',()=>{
 for (const score of [0,null,undefined,-1,0.2,101,'0']) {
   assert.match(ui.networkBadge({classification:'SUSPICIOUS',score}),/Risk not assessed/);
 }
 assert.match(ui.networkBadge({classification:'NORMAL',score:0}),/1\/6/);
});

test('a late read cannot replace the current observation or poison its cache',async()=>{
 let finish, calls=0;
 const observation=id=>({schema:'greyward.intelligence/v1',sensor:{state:'ACTIVE'},events:[{event_id:id}]});
 const view=ui.create({request:async()=>++calls===1?new Promise(resolve=>{finish=resolve;}):observation('new')});
 const old=view.read('ALL');
 await view.read('ALL',{force:true});
 finish(observation('old'));
 await old;
 assert.equal(view.snapshot('ALL').events[0].event_id,'new');
 assert.equal((await view.read('ALL')).events[0].event_id,'new');
 assert.equal(calls,2);
});

test('only a recent host observation can start a review and the control sends only the id',async()=>{
 let received, click;
 const view=ui.create({request:async()=>{},onContain:id=>{received=id;}});
 const event={event_id:'behavior-'+'a'.repeat(32),binary:'/usr/bin/bash',review_available:true,occurred_at:new Date().toISOString()};
 assert.match(view.inspection(event),/data-incident-block/);
 assert.doesNotMatch(view.inspection({...event,review_available:'x'}),/data-incident-block/);
 const runtime={...event,runtime_identity:{kind:'SHARED_RUNTIME',shared:true}};
 assert.doesNotMatch(view.inspection(runtime),/data-incident-block/);
 assert.match(view.inspection({...runtime,destination:{ip:'9.9.9.9',port:443}}),/9\.9\.9\.9 · 443/);
 const hint=view.inspection({...event,runtime_identity:{kind:'SANDBOX_HINT',scope:'<fake>'}});
 assert.doesNotMatch(hint,/data-incident-block|<fake>/);
 assert.match(hint,/Deployment unverified/);
 for (const kind of ['SCRIPT_PATH','DEPLOYMENT_PATH']) {
   const markup=view.inspection({...event,runtime_identity:{kind,scope:'<scope>',revision:'d'.repeat(64)}});
   assert.doesNotMatch(markup,/data-incident-block|<scope>/);
   assert.match(markup,kind==='SCRIPT_PATH'?/System script path/:/dddddddddddd/);
 }
 assert.doesNotMatch(view.inspection({...event,occurred_at:'2000-01-01'}),/data-incident-block/);
 assert.doesNotMatch(view.inspection(event,null,{historical:true}),/data-incident-block/);
 view.bind({querySelectorAll:s=>s==='[data-incident-block]'?[{dataset:{incidentBlock:event.event_id},addEventListener:(_,fn)=>click=fn}]:[]});
 await click();
 assert.equal(received,event.event_id);
});

test('case review checks the owner receipt on demand and separates prior bytes from current files',async()=>{
 const id='behavior-'+'c'.repeat(32), path='/home/alex/Downloads/tool<img>';
 const event={event_id:id,file_link:{role:'PARENT',path}};
 let selected,click,record={state:'CLEAN',validity:'CHANGED'};
 const view=ui.create({request:async(_,q)=>{
   assert.equal(q.filters.file_event,id);
   return {events:[event],file_review:record};
 },onScan:value=>{selected=value;},onDetections:value=>{selected="review:"+value;}});
 assert.match(view.inspection(event),/data-incident-file/);
 const action={}, output={querySelector:()=>action,ownerDocument:{createElement:()=>({})},append:b=>output.review=b};
 const control={dataset:{incidentFile:id},nextElementSibling:output,addEventListener:(_,fn)=>click=fn};
 view.bind({querySelectorAll:s=>s==='[data-incident-file]'?[control]:[]});
 await click();
 assert.match(output.innerHTML,/File changed/);
 assert.doesNotMatch(output.innerHTML,/<img>|No known threats/);
 record={state:'THREAT',validity:'VALID'};
 await click();
 assert.match(output.innerHTML,/Known threat detected/);
 assert.equal(selected,undefined);
 action.onclick();
 assert.equal(selected,path);
 output.review.onclick();
 assert.equal(selected,"review:"+path);
});

test('opening a retained network case appends its timeline without replacing connection evidence', async () => {
  const id='incident-'+'a'.repeat(24);
  let click, extra='';
  const button={
    dataset:{behavioralLoad:id}, isConnected:true,
    addEventListener(name,handler){if(name==='click')click=handler;},
    insertAdjacentHTML(place,markup){assert.equal(place,'beforebegin');extra=markup;},
    remove(){this.isConnected=false;}
  };
  const view=ui.create({request:async(_,args)=>{
    assert.equal(args.filters.incident_id,id);
    return {schema:'greyward.intelligence/v1',incidents:[{id,score:75,timeline:[{title:'Process start',score:75,binary:'/bin/tool'}]}]};
  }});
  const evidence=view.inspection({incident_id:id,risk_scale:6,score:35,classification:'SUSPICIOUS'});
  assert.match(evidence,/Risk 3\/6/);
  view.bind({querySelectorAll:selector=>selector==='[data-behavioral-load]'?[button]:[]});
  await click();
  assert.equal(button.isConnected,false);
  assert.match(extra,/Process start/);
  assert.match(extra,/75\/100/);
  assert.doesNotMatch(extra,/Not assessed/);
});

test('incident navigation bypasses old filters, paging and unrelated telemetry', async () => {
  vm.runInContext(readFileSync(new URL('./security-history.js',import.meta.url),'utf8'),context);
  const id='incident-'+'b'.repeat(24);
  let query, telemetry=0;
  const behavioral=ui.create({request:async(_,args)=>{
    query=args.filters;
    return {schema:'greyward.intelligence/v1',sensor:{state:'ACTIVE'},events:[
      {incident_id:id,title:'Requested case'}, {incident_id:'different',title:'Unrelated'}
    ]};
  }});
  const history=context.GREYWARD_SECURITY_HISTORY.create({behavioral,request:async()=>{telemetry++;}});
  history.select('FILE_SECURITY');
  history.assess('HIGH_THREAT');
  history.older('stale-cursor');
  history.focusIncident(id);
  const html=history.markup(await history.read(true));
  assert.equal(telemetry,0);
  assert.equal(query.incident_id,id);
  assert.equal(query.channel,'ALL');
  assert.equal(query.offset,0);
  assert.equal(query.classification,undefined);
  assert.equal(history.filters().cursor,undefined);
  assert.match(html,/Requested case/);
  assert.doesNotMatch(html,/Unrelated/);
  assert.match(html,/Show all events/);
  assert.match(behavioral.focusedMarkup({sensor:{state:'ACTIVE'},events:[]}),/No observations retained/);
  assert.match(behavioral.focusedMarkup({sensor:{state:'UNAVAILABLE'},events:[]}),/lookup unavailable/);
});

test('the overview never turns a provider gap into a clean finding or displays invalid case links',()=>{
  const now=Date.now();
  const stamp=new Date(now).toISOString();
  const row={id:'incident-'+'a'.repeat(24),classification:'SUSPICIOUS',application:'<span>test',last_seen:stamp};
  const value={schema:'greyward.intelligence/v1',view:'incident_brief',sensor:{state:'ACTIVE'},
    generated_at:stamp,window_seconds:600,incidents:[row]};
  assert.match(ui.incidentBrief(value,now),/data-open-case="incident-a{24}"/);
  assert.match(ui.incidentBrief(value,now),/&lt;span&gt;test/);
  assert.match(ui.incidentBrief({...value,incidents:[]},now),/None recorded/);
  assert.match(ui.incidentBrief({...value,sensor:{state:'DEGRADED'}},now),/Observation incomplete/);
  for(const item of [undefined,{}, {...value,view:null}, {...value,incidents:[{...row,id:'outside'}]},
      {...value,incidents:[{...row,last_seen:'1999-01-01'}]}]){
    assert.doesNotMatch(ui.incidentBrief(item,now),/None recorded|data-open-case/);
  }
  assert.doesNotMatch(ui.incidentBrief(value,now+12000),/data-open-case/);
});

test('focused incident opens the trigger ahead of exits and never borrows another event for a response',()=>{
  const id='incident-'+'a'.repeat(24), event_id='behavior-'+'b'.repeat(32);
  const view=ui.create({onContain:()=>{}});
  view.focus(id);
  const value={sensor:{state:'ACTIVE',dropped:1}, incidents:[{id,factors:[
    {points:35,explanation:'Interpreter <launch>',evidence:{event_id}}]}],
    events:[{incident_id:id,title:'Process exited',kind:'process_exit'},
      {incident_id:id,title:'Process executed',event_id,review_available:true,binary:'/usr/bin/test',occurred_at:new Date().toISOString()}]};
  const html=view.focusedMarkup(value);
  assert.match(html,/Interpreter &lt;launch&gt;/);
  assert.match(html,/1 earlier gap</);
  assert.match(html,/Process executed.* open data-behavioral-case=.*data-incident-block=.*Process exited/s);
  assert.doesNotMatch(view.focusedMarkup({...value,historical:true}),/data-incident-block/);
  value.events[1].incident_id='another';
  assert.doesNotMatch(view.focusedMarkup(value),/ open data-behavioral-case|data-incident-block/);
});
