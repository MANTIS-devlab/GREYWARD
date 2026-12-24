"""Run with python3 on a disposable Wayland display. No live policy writes."""
import os
import sys
from pathlib import Path

import gi

gi.require_version("WebKit2", "4.1")
gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk, WebKit2

BRIDGE = r"""
const actions = [];
let holdInventory=false, resumeInventory;
const sample = {event_id:'behavior-'+'c'.repeat(32), file_link:{role:'PARENT',path:'/home/test/QA<img>'},
  review_available:true,binary:'/usr/bin/bash',occurred_at:new Date().toISOString(),
  classification:'HIGH_THREAT',title:'Activity',score:85,channel:'SYSTEM',incident_id:'incident-'+'a'.repeat(24)};
const rule = {id:'greyward-01234567890123456789',provider:'application',path:'/usr/bin/bash',
  action:'deny',name:'QA',scope:'user',uid:1000,lifetime:'15m',protocols:['any'],destinations:[],ports:[]};
window.__TAURI_INTERNALS__ = {invoke:async(key,args)=>{
  if(key==='get_applications'){
    const inventory={inventory_state:'AVAILABLE',apps:[{name:'Editor'},{name:'Player'}]};
    return holdInventory ? new Promise(resolve=>{resumeInventory=()=>resolve(inventory);}) : inventory;
  }
  if(key==='get_updates')return {
    providers:{DNF5:{state:'AVAILABLE'},Flatpak:{state:'AVAILABLE'}},
    records:[
      {category:'system',provider:'DNF5',name:'Desktop',metadata:{compatibility_hold:true,hold_source:'DESKTOP'}},
      {category:'system',provider:'DNF5',name:'Qt',metadata:{compatibility_hold:true,hold_source:'DNF5'}},
      {category:'system',provider:'DNF5',name:'Legacy',metadata:{compatibility_hold:true}},
      {category:'application',provider:'Flatpak',name:'Rebuild',update_available:true,
        current_version:'1.0 · 000000000001',available_version:'1.0 · 000000000002'},
      {category:'system',provider:'DNF5',name:'Package',update_available:true},
      {category:'system',provider:'DNF5',name:'Fix',update_available:true,
        security_relevance:'SECURITY_FIX',metadata:{advisories:[{type:'security',name:'Advisory<img>'}]}},
    ],transaction:{phase:'IDLE'}};
  if(key==='get_devices')return {usb:[{label:'USBGUARD',value:'RUNNING'}],tpm_guide_read:true,
    device_history:{observed_at:new Date().toISOString(),summary:{source_state:'UNAVAILABLE',connected_external:2},
    live_devices:[{name:'QA<img>',features:['storage','input'],access:'BLOCKED',reference:'b'.repeat(32),can_persist:true},
    {name:'External mouse',features:['input'],access:'CURRENT'}]}};
  if(key==='review_usb_device'){
    actions.push(args.reference,args.permanent);
    return 'CANCELLED';
  }
  if(key==='get_overview')return {
    posture:{state:'PROTECTED',tone:'positive',message_key:'overview.posture.protected.message',
      evaluated_at:new Date().toISOString(),fresh_until:new Date(Date.now()+30000).toISOString()},
    domains:[{name_key:'evidence.domain.system',checks:2,state:'PROTECTED',destination:'system'}],
    metrics:{unavailable:0},priority_findings:[],activity_state:'LOADING'};
  if(key==='get_overview_activity')return {activity:[],activity_state:'AVAILABLE'};
  if(key==='get_behavioral_intelligence'){
    if(args.filters.view==='incident_brief')return {
      schema:'greyward.intelligence/v1',view:'incident_brief',sensor:{state:'ACTIVE'},
      window_seconds:600,generated_at:new Date().toISOString(),
      incidents:[{id:sample.incident_id,application:'QA<img>',classification:sample.classification,
        last_seen:sample.occurred_at,reason:'PERSISTENCE_ATTEMPT'}]};
    if(args.filters.incident_id===sample.incident_id)actions.push('case');
    if(args.filters.file_event===sample.event_id)actions.push('receipt');
    return {schema:'greyward.intelligence/v1',sensor:{state:'ACTIVE'},events:[sample],incidents:[],
            file_review:{state:'THREAT',validity:'VALID'}};
  }
  if(key==='network_rules_list')return {ok:true,provider:args.payload.provider,actor_uid:1000,
    revision:1,rules:[],total:0,next_offset:null,capabilities:{edit:true}};
  if(key==='network_rules_preview'){
    const [command]=args.payload.commands;
    actions.push(command.operation,command.event_id);
    return {ok:true,changes:[{operation:'create',rule}],warnings:[],transaction:'review'};
  }
  if(key==='network_rules_cancel'){
    actions.push(args.payload.transaction);
    return {ok:true};
  }
  if(key==='get_filesecurity')return {state:'AVAILABLE',detections:[{detection_id:'qa',
    original_path:sample.file_link.path,state:'DETECTED',source_status:'PRESENT',detection_name:'QA'}]};
  if(key==='network_rules_apply'||key==='start_file_security_scan')actions.push('unexpected mutation');
  return null;
}};
addEventListener('load',async()=>{
  async function until(fn){
    for(let i=0;i<80;i++){
      const target=fn();
      if(target)return target;
      await new Promise(resolve=>setTimeout(resolve,50));
    }
    throw Error('Timed out waiting for '+fn);
  }
  async function historyAction(selector){
    await loadPage('history',{force:true});
    const el=await until(()=>document.querySelector(selector));
    for(let p=el.closest('details');p;p=p.parentElement?.closest('details'))p.open=true;
    if(!el.getClientRects().length || el.disabled)throw Error('Control unreachable');
    el.click();
  }
  try{
    await until(()=>document.querySelector('.content-frame'));
    await document.fonts.ready;
    const nav=document.querySelector('.nav-list');
    if(innerWidth===980 && innerHeight===650 && (!nav || nav.scrollHeight>nav.clientHeight+1))
      throw Error('Compact navigation overflows');
    await loadPage('overview',{force:true});
    const brief=await until(()=>document.querySelector('[data-open-case]'));
    if(!brief.getClientRects().length || brief.querySelector('img') ||
       !brief.textContent.includes('QA<img>'))throw Error('Incorrect overview case');
    brief.click();
    await until(()=>document.querySelector('[data-behavioral-all]'));
    if(!actions.includes('case'))throw Error('Case was not requested');
    actions.length=0;
    document.querySelector('[data-behavioral-all]').click();
    await until(()=>!document.querySelector('[data-behavioral-all]'));
    await historyAction('[data-incident-file]');
    const review=await until(()=>document.querySelector('.incident-file [aria-live] button:nth-of-type(2)'));
    if(document.querySelector('.incident-file img'))throw Error('File path interpreted as markup');
    review.click();
    await until(()=>document.activeElement?.dataset.detectionPath===sample.file_link.path);
    await historyAction('[data-incident-block]');
    const modal=await until(()=>document.querySelector('dialog[open][data-rule-dialog]'));
    if(!modal.textContent.includes(rule.path))throw Error('Missing executable scope');
    modal.querySelector('[data-rule-cancel]').click();
    await until(()=>!document.querySelector('dialog[open][data-rule-dialog]'));
    if(actions.join()!==['receipt','contain',sample.event_id,'review'].join())throw Error(actions.join());
    actions.length=0;
    await loadPage('devices',{force:true});
    const once=await until(()=>document.querySelector('[data-usb-review="once"]'));
    if(!once.getClientRects().length || document.querySelector('.usb-connection img') ||
       document.querySelectorAll('[data-usb-review]').length!==2)throw Error('Incorrect USB actions');
    once.click();
    const modalUSB=await until(()=>document.querySelector('dialog[open]'));
    if(!modalUSB.textContent.includes('QA<img>') || modalUSB.querySelector('img') ||
       !modalUSB.querySelector('dd:last-child') || !modalUSB.textContent.includes(' · '))throw Error('USB scope');
    modalUSB.querySelector('[value=cancel]').click();
    await until(()=>!modalUSB.isConnected);
    document.querySelector('[data-usb-review="always"]').click();
    (await until(()=>document.querySelector('dialog[open] [value=confirm]'))).click();
    await until(()=>!once.isConnected && document.querySelector('[data-usb-message]')?.textContent);
    if(actions.join()!==['b'.repeat(32),true].join() ||
       !document.querySelector('[data-access=BLOCKED]'))throw Error('Incorrect USB decision');
    await loadPage('updates',{force:true});
    const group=await until(()=>document.querySelector('[data-package-group=security]'));
    const apps=document.querySelector('[data-package-group=apps]');
    const locale=globalThis.GREYWARD_I18N.locale;
    const label=locale==='fr'?'Correctifs de sécurité':'Security fixes';
    if(!group.querySelector('summary').innerText.includes(label))throw Error('Incorrect security heading');
    if(!group.open || !group.textContent.includes('Advisory<img>') || group.querySelector('img') ||
       document.querySelectorAll('[data-package-group] .package-row').length!==3 ||
       document.querySelector('[data-update-available-count]')?.dataset.updateAvailableCount!=='3')
      throw Error('Incorrect security group or compatibility hold');
    group.querySelector('summary').click();
    apps.querySelector('summary').click();
    await until(()=>apps.open && apps.querySelector('.package-change')?.getClientRects().length);
    if(group.open || !apps.innerText.includes('000000000002') ||
       apps.scrollWidth>apps.clientWidth+1)throw Error('Rebuild review failed');
    const hold=document.querySelector('.technical-disclosure:not([data-package-group]) .package-row');
    if(!hold || !hold.textContent.includes('Desktop'))throw Error('Missing hold');
    hold.closest('details').querySelector('summary').click();
    if(!hold.getClientRects().length)throw Error('Unreachable hold');
    const reasons=hold.closest('details').innerText;
    if(!reasons.includes(locale==='fr'?'groupée du bureau':'coordinated desktop') ||
       !reasons.includes(locale==='fr'?'DNF n’a pas':'DNF did not') ||
       !reasons.includes('Legacy'))throw Error('Incomplete hold reasons');
    await loadPage('applications',{force:true});
    const search=()=>document.querySelector('[data-permission-search]');
    const field=await until(search);
    field.value='editor';
    field.dispatchEvent(new Event('input'));
    const matches=()=>document.querySelectorAll('.application-inventory-row:not([hidden])').length;
    if(matches()!==1)throw Error('Incorrect permission filter');
    holdInventory=true;
    await loadPage('applications',{force:true});
    if(search() || !resumeInventory)throw Error('Slow inventory did not yield to application protection');
    const launcher=document.querySelector('[data-open-software]');
    launcher.focus();
    resumeInventory();
    await until(search);
    if(search().value!=='editor' || matches()!==1 || document.activeElement!==launcher)
      throw Error('Late inventory lost the query or moved focus');
    const clear=document.querySelector('[data-permission-clear]');
    clear.click();
    if(matches()!==2 || !clear.disabled || document.activeElement!==search())
      throw Error('Permission reset did not restore the full list and focus');
    document.title='QA:passed-'+locale;
  }catch(error){document.title='QA:'+error.message;}
});
"""

result = "timeout"


def changed(view, _property):
    global result
    title = view.get_title() or ""
    if title.startswith("QA:"):
        result = title[3:]
        Gtk.main_quit()


language = os.environ.get("GREYWARD_TEST_LANGUAGE")
if language:
    WebKit2.WebContext.get_default().set_preferred_languages([language])

manager = WebKit2.UserContentManager()
manager.add_script(WebKit2.UserScript.new(
    "(() => {" + BRIDGE + "})();", WebKit2.UserContentInjectedFrames.TOP_FRAME,
    WebKit2.UserScriptInjectionTime.START, None, None))
view = WebKit2.WebView.new_with_user_content_manager(manager)
view.connect("notify::title", changed)
window = Gtk.Window()
window.add(view)
window.set_default_size(*((980, 650) if os.environ.get('GREYWARD_TEST_COMPACT') == '1' else (1200, 768)))
window.show_all()
view.load_uri((Path(__file__).resolve().parents[1] / "tauri/frontend/index.html").as_uri())
GLib.timeout_add_seconds(20, Gtk.main_quit)
Gtk.main()
print("Security Center WebKit workflow:", result)
sys.exit(0 if result in ({"passed-" + language} if language else {"passed-en", "passed-fr"}) else 1)
