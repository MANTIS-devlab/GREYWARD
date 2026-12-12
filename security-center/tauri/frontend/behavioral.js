/* Shared log presentation. Assessment remains in the UID-scoped provider. */
(() => {
  'use strict';
  const local = (en,fr) => globalThis.GREYWARD_I18N?.locale === 'fr' ? fr : en;
  const names = Object.freeze({
    NORMAL: local('Normal','Normal'), POLICY_BLOCKED: local('Policy blocked','Bloqué par la politique'),
    SUSPICIOUS: local('Suspicious','Suspect'), HIGH_THREAT: local('High threat','Menace élevée'),
    UNKNOWN: local('Not evaluated','Non évalué'),
  });
  const escape=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const observationTime = new Intl.DateTimeFormat(globalThis.GREYWARD_I18N?.locale || [], {
    dateStyle: 'medium', timeStyle: 'medium'
  });
  const timestamp = value => {
    const time = Date.parse(value);
    return Number.isFinite(time) ? observationTime.format(time) : '—';
  };
  const sensorLabel = state => {
    switch (state) {
      case 'ACTIVE': return local('Active','Active');
      case 'DEGRADED': return local('Degraded','Dégradée');
      case 'DISABLED': return local('Disabled','Désactivée');
      case 'UNAVAILABLE': return local('Unavailable','Indisponible');
      default: return local('Unknown','Inconnue');
    }
  };
  const numeric = value => Number.isInteger(value) && value >= 0 && value <= 100 ? value : null;
  const assessed = value => {
    if (!value || !Object.hasOwn(names, value.classification) || value.classification === 'UNKNOWN') return null;
    const score = numeric(value.score);
    // A contradictory zero is not evidence that a suspicious event was clear.
    return score === 0 && ['HIGH_THREAT', 'SUSPICIOUS'].includes(value.classification) ? null : score;
  };
  const basename=value=>String(value||local('Unknown process','Processus inconnu')).split('/').pop();
  function networkBadge(value){
    const score=assessed(value);
    const level=score===null?null:score===0?1:score<20?2:score<50?3:score<70?4:score<90?5:6;
    const tone=level===null?'unknown':level<=2?'low':level<=4?'medium':'high';
    const label=level===null?local('Risk not assessed: insufficient evidence.','Risque non évalué par manque de données.'):`${local('Risk ','Risque ')}${level}/6 · ${level<=2?local('Low priority','Priorité basse'):level<=4?local('Inspect','Examiner'):local('Inspect first','Prioritaire')}. ${local('Based on available evidence, not a probability. Expand for reasons.','Indice de priorité. Développez pour voir les motifs.')}`;
    return `<span class="intel-badge network-risk" data-risk="${tone}" role="img" aria-label="${escape(label)}" title="${escape(label)}"><strong>${level??'—'}<small>/6</small></strong><span>${level===null?local('Not assessed','Non évalué'):level<=2?local('Low','Faible'):level<=4?local('Inspect','Examiner'):local('High','Élevé')}</span></span>`;
  }
  function badge(value){
    const v=value&&Object.hasOwn(names,value.classification)?value:{classification:'UNKNOWN',score:null};const score=assessed(v);
    const text=score===null?local('Not assessed','Non évalué'):score===0?local('Nothing suspicious','Aucun indice suspect'):score<35?local('Low concern','Faible'):score<75?local('Review','À examiner'):local('High','Élevé');
    const label=score===null?local('Not assessed: there is insufficient evidence for an assessment.','Données insuffisantes pour une évaluation.'):score===0?`${local('No suspicious indicators found in the assessed evidence.','Aucun indice suspect dans les éléments évalués.')} 0/100 · ${local('Confidence','Confiance')} · ${v.confidence||'—'}`:`${score}/100 · ${text} · ${local('Confidence','Confiance')} · ${v.confidence||'—'}`;
    return `<span class="intel-badge" data-grade="${escape(v.classification)}" data-assessment="${score===null?'unknown':score===0?'clear':'scored'}" role="img" aria-label="${escape(label)}" title="${escape(label)}"><i aria-hidden="true">${score===0?'\u2713':score===null?'\u2014':''}</i>${score===null||score===0?'':`<strong>${score}<small>/100</small></strong>`}<span>${escape(text)}</span></span>`;
  }
  function explanation(value,incident){
    const e = value || {};
    const factors = Array.isArray(incident?.factors) ? incident.factors : Array.isArray(e.factors) ? e.factors : [];
    const chain = Array.isArray(incident?.chain) ? incident.chain : [];
    const lookup = new Map(chain.map(p=>[p.id,p]));
    const fact=(label,v)=>v==null?'':`<div><dt>${escape(label)}</dt><dd>${escape(v)}</dd></div>`;
    return `<section class="behavioral-evidence"><div class="behavioral-evidence-heading"><strong>${local('Security assessment','Évaluation de sécurité')}</strong>${e.risk_scale===6?networkBadge(e):badge(e)}</div><p class="behavioral-limit">${local('Severity index, not probability of compromise.','Indice de gravité, sans estimation de probabilité.')} ${e.scope==='PROCESS_INSTANCE'?local('Latest related process assessment, matched by kernel process instance; this does not change the connection decision.','Dernière évaluation du processus identifié par le noyau. La décision réseau reste inchangée.'):e.scope==='NETWORK_REPUTATION'?local('Destination reputation assessment; process behavior is not established for this connection.','Réputation de la destination. Le comportement du processus reste inconnu.'):e.source==='TETRAGON_KERNEL'?local('Kernel observation; policy outcome is not established.','Observation du noyau. Décision de la politique inconnue.'):''}</p><dl class="behavioral-facts">${fact(local('Assessment scope','Portée de l’évaluation'),e.scope?.replaceAll('_',' '))}${fact(local('Sensor','Capteur'),e.sensor_state)}${fact(local('Sensor coverage','Couverture du capteur'),e.sensor_detail||null)}${fact(local('Earlier reported losses','Pertes antérieures'),e.historical_gaps?`${e.historical_gaps} ${local('(legacy counter; not threats or current health)','(ancien compteur, sans rapport avec les menaces ou l’état actuel)')}`:null)}${fact(local('Network evidence window','Période d’observation réseau'),e.context_partial?local('Partial retained window; patterns may be missed','Historique partiel, certains comportements peuvent ne pas être détectés'):e.risk_scale===6?local('Bounded connection history; evaluated at each event time','Historique limité, évalué à chaque événement'):null)}${fact(local('Reputation coverage','Couverture de la réputation'),e.coverage?`${e.coverage.reputation_provider}: ${e.coverage.reputation==='FRESH'?e.coverage.reputation_indicators+local(' current indicators',' indicateurs à jour'):local('unavailable or stale','indisponible ou périmée')}. ${local('Domain reputation is not evaluated.','La réputation du domaine n’est pas évaluée.')}`:null)}${fact(local('Detection confidence','Confiance'),e.confidence||'UNKNOWN')}${fact(local('Process','Processus'),e.binary||e.executable)}${fact('PID',e.pid)}${fact(local('Execution identity','Identité d’exécution'),e.exec_id)}${fact(local('Rules','Règles'),e.rules)}${incident?fact(local('Correlated incident score','Gravité de l’incident associé'),`${numeric(incident.score)??'—'}/100 · ${incident.confidence||'—'}`):''}</dl>${factors.length?`<ul class="behavioral-factors">${factors.map(f=>`<li><strong>${e.risk_scale===6?local('Weight ','Poids '):'+'}${numeric(f.points)??'—'} · ${escape(f.code?.replaceAll('_',' ')||local('Observed factor','Facteur observé'))}</strong><p>${escape(f.explanation)}</p>${f.evidence?`<small>${escape(timestamp(f.evidence.occurred_at))} · ${escape(basename(f.evidence.binary))} · PID ${escape(f.evidence.pid)}</small>`:''}</li>`).join('')}</ul>`:`<p>${assessed(e)===null?local('This observation was not evaluated.','Cette observation n’a pas été évaluée.'):local('No additional suspicious factor was identified in the available evidence.','Aucun autre facteur suspect dans les données disponibles.')}</p>`}${e.score_components?`<p class="behavioral-limit">${local('Score uses the strongest evidence weight','Le score combine le poids le plus élevé')} (${escape(e.score_components.strongest_evidence)}) ${local('plus capped independent support','et les autres indices indépendants plafonnés')} (${escape(e.score_components.independent_support)}). ${local('Overlapping indicators are not added together.','Les indices redondants ne sont pas cumulés.')}</p>`:''}${chain.length?`<h4>${local('Related processes','Processus associés')}</h4><ol class="behavioral-chain">${chain.map(p=>`<li><strong title="${escape(p.binary)}">${escape(basename(p.binary))}</strong><span>PID ${escape(p.pid??'—')} · ${lookup.has(p.parent)?'Parent: '+escape(basename(lookup.get(p.parent).binary))+' · PID '+escape(lookup.get(p.parent).pid??'—'):local('Parent not retained in this view','Parent absent de cette vue')}</span></li>`).join('')}</ol>`:''}${incident?.timeline?.length?`<h4>${local('Correlated sequence','Chronologie associée')}</h4><ol class="behavioral-timeline">${incident.timeline.map(t=>`<li><time>${escape(timestamp(t.occurred_at))}</time><span>${escape(t.title)} · ${escape(basename(t.binary))}</span><strong>${numeric(t.score)??'—'}</strong></li>`).join('')}</ol>${incident.timeline_truncated?`<small>${incident.timeline.length} / ${escape(incident.total_events)} observations</small>`:''}`:''}<p class="behavioral-limit">${escape(e.detail||incident?.response||local('Existing security controls remain the enforcement authority.','Les mécanismes de sécurité existants restent responsables du blocage.'))}</p></section>`;
  }
  function create({request,onChange=()=>{}}){
    const views = new Map(), cache = new Map(), offsets = new Map(), latest = new Map();
    let focusId = '';
    const focus=value=>{if(value!==undefined){focusId=/^incident-[a-f0-9]{24}$/.test(String(value))?String(value):'';cache.clear();offsets.clear();latest.clear();views.clear();}return focusId;};
    const reset=channel=>{offsets.set(channel,0);latest.delete(channel);views.delete(channel);cache.clear();};
    async function read(channel,options={}){
      const filters={channel,limit:60,offset:offsets.get(channel)||0,...options,...(focusId?{incident_id:focusId}:{})};delete filters.force;
      const visit = Symbol(channel);
      latest.set(channel, visit);
      const key = JSON.stringify(filters), hit = cache.get(key);
      if (!options.force && hit && performance.now()-hit.at < 10000) {
        views.set(channel, hit.value);
        return hit.value;
      }
      let value;
      try{
        value=await request('get_behavioral_intelligence',{filters},10000);
        if(value?.schema!=='greyward.intelligence/v1'||!value.sensor||!Array.isArray(value.events)||(value.incidents!=null&&!Array.isArray(value.incidents)))throw new Error('Unavailable observation');
        if(!['ACTIVE','DEGRADED'].includes(value.sensor.state))value={...value,historical:true};
      }catch{
        const previous=hit?.value||{};
        value={...previous,schema:'greyward.intelligence/v1',historical:true,sensor:{...(previous.sensor||{}),state:'UNAVAILABLE',detail:local('Observation unavailable; retained rows are historical.','Observation indisponible. Les entrées conservées sont historiques.')},events:previous.events||[],incidents:(previous.incidents||[]).map(i=>({...i,state:'HISTORICAL'}))};
      }
      if (latest.get(channel) === visit) {
        views.set(channel, value);
        cache.delete(key);
        if (cache.size >= 12) cache.delete(cache.keys().next().value);
        cache.set(key, {at: performance.now(), value});
      }
      return value;
    }
    const snapshot=channel=>views.get(channel)||null;
    const caseFor=(id,value)=>id ? value?.incidents?.find(i=>i.id===id) : undefined;
    function status(value,channel){
      const sensor=value?.sensor||{},state=sensor.state||'UNAVAILABLE';
      return `<details class="behavioral-status" data-observation-state="${escape(state)}"><summary>${local('Behavioral observation: ','Observation des processus · ')}<strong>${escape(sensorLabel(state))}</strong>${Number.isSafeInteger(sensor.dropped) && sensor.dropped > 0?` · ${sensor.dropped}${local(' earlier gaps',' lacunes antérieures')}`:""}</summary><span>${escape(sensor.detail||local('Coverage not confirmed.','Couverture non confirmée.'))}</span>${Number.isFinite(sensor.dropped)?`<small>${sensor.dropped}${local(' reported gaps',' lacunes signalées')}</small>`:''}${focusId?'<button class="text-button" data-behavioral-all>'+local('Show all events','Tous les événements')+'</button>':''}</details><div class="behavioral-pagination">${(offsets.get(channel)||0)>0?`<button class="text-button" data-behavioral-latest="${channel}">${local('Latest process observations','Observations récentes')}</button>`:''}${value?.next_offset!=null?`<button class="text-button" data-behavioral-more="${channel}">${local('Older process observations','Observations précédentes')} →</button>`:''}</div>`;
    }
    function inspection(event,incident){
      return `<div data-behavioral-evidence>${explanation(event,incident)}</div>${event?.incident_id&&!incident?`<button class="text-button" data-behavioral-load="${escape(event.incident_id)}" data-behavioral-event="${escape(event.event_id)}">${local('Load correlated case','Charger l’incident associé')}</button>`:''}`;
    }
    function historyRow(event,value){
      const incident=caseFor(event.incident_id,value);
      return `<article class="history-event behavioral-event" data-history-event="${escape(event.event_id)}"><span class="history-marker" aria-hidden="true">${event.kind==='process_exit'?'↘':'↗'}</span><div class="history-event-copy"><div class="history-actor"><strong title="${escape(event.binary)}">${escape(basename(event.binary))}</strong><span>${local('Observed process','Processus observé')} · PID ${escape(event.pid??'—')}</span></div><h3>${escape(event.title)}</h3><details class="technical-disclosure" data-behavioral-case="${escape(event.incident_id||'')}"><summary>${local('Score and related activity','Gravité et activité associée')}</summary><div data-behavioral-evidence>${explanation(event,incident)}</div>${event.incident_id&&!incident?`<button class="text-button" data-behavioral-load="${escape(event.incident_id)}" data-behavioral-event="${escape(event.event_id)}">${local('Load correlated case','Charger l’incident associé')}</button>`:''}</details></div><div class="history-event-end">${badge(event)}<span class="history-decision unknown">${local('Observed · outcome not established','Observé · résultat inconnu')}</span><time>${escape(timestamp(event.occurred_at))}</time></div></article>`;
    }
    function bind(root){
      root.querySelectorAll('[data-behavioral-load]').forEach(b=>{if(b.dataset.bound)return;b.dataset.bound='true';b.addEventListener('click',async()=>{b.disabled=true;try{const data=await request('get_behavioral_intelligence',{filters:{incident_id:b.dataset.behavioralLoad,limit:1}},10000),incident=data?.incidents?.find(i=>i.id===b.dataset.behavioralLoad);if(b.isConnected === false)return;if(incident){const box=b.parentElement.querySelector('[data-behavioral-evidence]');if(box){const event=Array.from(views.values()).flatMap(v=>v.events||[]).find(e=>e.event_id===b.dataset.behavioralEvent)||{classification:'UNKNOWN',score:null};box.innerHTML=explanation(event,incident);}b.remove();}else b.textContent=local('Correlated case is not retained','Incident associé non conservé');}catch{b.textContent=local('Case temporarily unavailable','Incident indisponible. Réessayer');}finally{b.disabled=false;}});});
      root.querySelectorAll('[data-behavioral-more],[data-behavioral-latest],[data-behavioral-all]').forEach(b=>{if(b.dataset.bound)return;b.dataset.bound='true';b.addEventListener('click',async()=>{const channel=b.dataset.behavioralMore||b.dataset.behavioralLatest;if(b.hasAttribute('data-behavioral-all'))focus('');else offsets.set(channel,b.dataset.behavioralMore?(snapshot(channel)?.next_offset||0):0);cache.clear();await onChange(channel);});});
      if(focusId){const target=Array.from(root.querySelectorAll('[data-behavioral-case]')).find(e=>e.dataset.behavioralCase===focusId);if(target){target.open=true;target.scrollIntoView?.({block:'nearest'});}}
    }
    return Object.freeze({read,snapshot,reset,focus,status,historyRow,explanation,inspection,caseFor,bind,badge,networkBadge});
  }
  globalThis.GREYWARD_BEHAVIORAL=Object.freeze({create,badge,networkBadge,explanation,names});
})();
