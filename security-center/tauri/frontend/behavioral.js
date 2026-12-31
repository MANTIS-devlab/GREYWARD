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
  const reasons = Object.freeze({
    KNOWN_DESTINATION: local('Flagged destination', 'Destination signalée'),
    OUTBOUND_AFTER_EXECUTION: local('Connection attempt after launch', 'Tentative de connexion après le lancement'),
    PERSISTENCE_ATTEMPT: local('Startup file write requested', 'Demande d’écriture dans un fichier de démarrage'),
    PRIVILEGE_TRANSITION: local('Privilege change', 'Changement de privilèges'),
    REGULAR_COMMUNICATION: local('Repeated connection attempts', 'Tentatives de connexion répétées'),
    UNEXPECTED_INTERPRETER: local('Unexpected interpreter', 'Interpréteur inattendu'),
    UNUSUAL_LOCATION: local('Unusual launch location', 'Emplacement de lancement inhabituel'),
  });
  const processTitles = new Map([
    ['Process executed','Lancement du processus'],
    ['Process exited','Fin du processus'],
    ['Process attribution incomplete','Identification partielle du processus'],
    ['Persistence write permission requested','Demande d’écriture dans un fichier de démarrage'],
    ['Outbound connection attempted','Tentative de connexion sortante'],
  ]);
  const confidences = new Map([['HIGH',local('High','Élevée')], ['MEDIUM',local('Medium','Moyenne')],
    ['LOW',local('Low','Faible')], ['UNKNOWN',local('Unknown','Inconnue')]]);
  const confidenceLabel = value => confidences.get(value) || value;
  const reasonLabel = code => Object.hasOwn(reasons,code) ? reasons[code] : '';
  // A dated observation is independent of the posture verdict. Never use a
  // cached incident summary as a response target. Open fresh case evidence.
  function incidentBrief(value, now=Date.now()) {
    const seen = Date.parse(value?.generated_at);
    const cases = value?.incidents;
    const valid = value?.schema === 'greyward.intelligence/v1' && value.view === 'incident_brief'
      && seen <= now + 1000 && now - seen <= 10000
      && Number.isSafeInteger(value.window_seconds) && value.window_seconds > 0
      && Array.isArray(cases) && cases.length <= 256
      && cases.every(row=>/^incident-[a-f0-9]{24}$/.test(row?.id)
        && ['HIGH_THREAT','SUSPICIOUS'].includes(row.classification) && typeof row.last_seen === 'string'
        && typeof row.application === 'string' && row.application.length <= 192
        && seen >= Date.parse(row.last_seen) && seen - Date.parse(row.last_seen) <= value.window_seconds*1000 + 1000);
    const state = valid ? value.sensor?.state : 'UNAVAILABLE';
    const rows = valid ? cases : [];
    const duration = valid && value.window_seconds % 3600 === 0
      ? value.window_seconds / 3600 + ' h' : valid ? Math.ceil(value.window_seconds / 60) + ' min' : '';
    const scope = local('Last '+duration,'Sur les dernières '+duration);
    const title = local('Process incidents','Incidents liés aux processus');
    const message = !valid ? local('Incident history unavailable','Historique des incidents indisponible')
      : state === 'ACTIVE' ? (rows.length ? scope : local('None recorded in the last '+duration,'Aucun incident sur les dernières '+duration)) : scope + ' · ' + local('Observation incomplete','Observation incomplète');
    const item = row => `<button class="brief-case" data-open-case="${row.id}">
      <span class="case-kind" data-kind="${row.classification}">${escape(names[row.classification])}</span>
      <span class="case-process"><bdi dir="auto">${escape(row.application || local('Unknown process','Processus inconnu'))}</bdi><span>${escape(reasonLabel(row.reason))}</span></span>
      <time>${escape(timestamp(row.last_seen))}</time><span>${row.reviewed === true ? local('Reviewed','Examiné') : local('Review','Examiner')} →</span></button>`;
    return `<div class="case-heading"><strong>${title}</strong><span>${escape(message)}</span>
      ${valid ? `<time>${local('Checked','Vérifié le')} ${escape(timestamp(value.generated_at))}</time>` : ''}
      <button class="text-button" data-brief-history>${local('History','Historique')} →</button></div>
      ${rows.slice(0,3).map(item).join('')}
      ${rows.length>3 ? `<details><summary>${local('More incidents','Autres incidents')} (${rows.length-3})</summary>${rows.slice(3).map(item).join('')}</details>` : ''}`;
  }
  function networkBadge(value){
    const score=assessed(value);
    const level=score===null?null:score===0?1:score<20?2:score<50?3:score<70?4:score<90?5:6;
    const tone=level===null?'unknown':level<=2?'low':level<=4?'medium':'high';
    const label=level===null?local('Risk not assessed: insufficient evidence.','Risque non évalué par manque de données.'):`${local('Risk ','Risque ')}${level}/6 · ${level<=2?local('Low priority','Priorité basse'):level<=4?local('Inspect','Examiner'):local('Inspect first','Prioritaire')}. ${local('Based on available evidence, not a probability. Expand for reasons.','Indice de priorité. Développez pour voir les motifs.')}`;
    return `<span class="intel-badge network-risk" data-risk="${tone}" role="img" aria-label="${escape(label)}" title="${escape(label)}"><strong>${level??'—'}<small>/6</small></strong><span>${level===null?local('Not assessed','Non évalué'):level<=2?local('Low','Faible'):level<=4?local('Inspect','Examiner'):local('High','Élevé')}</span></span>`;
  }
  function badge(value){
    const v=value&&Object.hasOwn(names,value.classification)?value:{classification:'UNKNOWN',score:null};const score=assessed(v);
    const text=score===null?local('Not assessed','Non évalué'):score===0?local('Nothing suspicious','Aucun indice suspect'):score<35?local('Low concern','Faible'):score<75?local('Moderate','Modéré'):local('High','Élevé');
    const label=score===null?local('Not assessed: there is insufficient evidence for an assessment.','Données insuffisantes pour une évaluation.'):score===0?`${local('No suspicious indicators found in the assessed evidence.','Aucun indice suspect dans les éléments évalués.')} 0/100 · ${local('Confidence','Confiance')} · ${v.confidence||'—'}`:`${score}/100 · ${text} · ${local('Confidence','Confiance')} · ${v.confidence||'—'}`;
    return `<span class="intel-badge" data-grade="${escape(v.classification)}" data-assessment="${score===null?'unknown':score===0?'clear':'scored'}" role="img" aria-label="${escape(label)}" title="${escape(label)}"><i aria-hidden="true">${score===0?'\u2713':score===null?'\u2014':''}</i>${score===null||score===0?'':`<strong>${score}<small>/100</small></strong>`}<span>${escape(text)}</span></span>`;
  }
  function relatedActivity(incident){
    const chain = Array.isArray(incident?.chain) ? incident.chain : [];
    const lookup = new Map(chain.map(p=>[p.id,p]));
    return `${chain.length?`<h4>${local('Related processes','Processus associés')}</h4><ol class="behavioral-chain">${chain.map(p=>`<li><strong title="${escape(p.binary)}">${escape(basename(p.binary))}</strong><span>PID ${escape(p.pid??'—')} · ${lookup.has(p.parent)?'Parent: '+escape(basename(lookup.get(p.parent).binary))+' · PID '+escape(lookup.get(p.parent).pid??'—'):local('Parent not retained in this view','Parent absent de cette vue')}</span></li>`).join('')}</ol>`:''}${incident?.timeline?.length?`<h4>${local('Correlated sequence','Chronologie associée')}</h4><ol class="behavioral-timeline">${incident.timeline.map(t=>`<li><time>${escape(timestamp(t.occurred_at))}</time><span>${escape(t.title)} · ${escape(basename(t.binary))}</span><strong>${numeric(t.score)??'—'}</strong></li>`).join('')}</ol>${incident.timeline_truncated?`<small>${incident.timeline.length} / ${escape(incident.total_events)} observations</small>`:''}`:''}`;
  }
  function explanation(value,incident){
    const e = value || {};
    const factors = Array.isArray(e.factors) ? e.factors : [];
    const fact=(label,v)=>v==null?'':`<div><dt>${escape(label)}</dt><dd>${escape(v)}</dd></div>`;
    return `<section class="behavioral-evidence"><div class="behavioral-evidence-heading"><strong>${local('Security assessment','Évaluation de sécurité')}</strong>${e.risk_scale===6?networkBadge(e):badge(e)}</div><p class="behavioral-limit">${local('Severity index, not probability of compromise.','Indice de gravité, sans estimation de probabilité.')} ${e.scope==='PROCESS_INSTANCE'?local('Process evidence at connection time. The firewall decision is shown separately.','Observations du processus au moment de la connexion. La décision du pare-feu est indiquée séparément.'):e.scope==='NETWORK_REPUTATION'?local('Destination reputation assessment; process behavior is not established for this connection.','Réputation de la destination. Le comportement du processus reste inconnu.'):e.source==='TETRAGON_KERNEL'?local('Kernel observation; policy outcome is not established.','Observation du noyau. Décision de la politique inconnue.'):''}</p><dl class="behavioral-facts">${fact(local('Assessment scope','Portée de l’évaluation'),e.scope?.replaceAll('_',' '))}
      ${fact(local('Process observed','Processus observé'),e.process_observed_at)}${fact(local('Sensor','Capteur'),e.sensor_state)}${fact(local('Sensor coverage','Couverture du capteur'),e.sensor_detail||null)}${fact(local('Earlier reported losses','Pertes antérieures'),e.historical_gaps?`${e.historical_gaps} ${local('(legacy counter; not threats or current health)','(ancien compteur, sans rapport avec les menaces ou l’état actuel)')}`:null)}${fact(local('Network evidence window','Période d’observation réseau'),e.context_partial?local('Partial retained window; patterns may be missed','Historique partiel, certains comportements peuvent ne pas être détectés'):e.risk_scale===6?local('Bounded connection history; evaluated at each event time','Historique limité, évalué à chaque événement'):null)}${fact(local('Reputation coverage','Couverture de la réputation'),e.coverage?`${e.coverage.reputation_provider}: ${e.coverage.reputation==='FRESH'?e.coverage.reputation_indicators+local(' current indicators',' indicateurs à jour'):local('unavailable or stale','indisponible ou périmée')}. ${local('Domain reputation is not evaluated.','La réputation du domaine n’est pas évaluée.')}`:null)}${fact(local('Detection confidence','Confiance'),confidenceLabel(e.confidence))}${fact(local('Process','Processus'),e.binary||e.executable)}${fact('PID',e.pid)}${fact(local('Execution identity','Identité d’exécution'),e.exec_id)}${fact(local('Rules','Règles'),e.rules)}${incident && incident.score!==e.score?fact(local('Correlated incident score','Gravité de l’incident associé'),`${numeric(incident.score)??'—'}/100 · ${incident.confidence||'—'}`):''}</dl>${factors.length?`<ul class="behavioral-factors">${factors.map(f=>`<li><strong>${e.risk_scale===6?local('Weight ','Poids '):'+'}${numeric(f.points)??'—'} · ${escape(reasonLabel(f.code)||f.code?.replaceAll('_',' ')||local('Observed factor','Facteur observé'))}</strong><p>${escape(f.explanation)}</p>${f.evidence?`<small>${escape(timestamp(f.evidence.occurred_at))} · ${escape(basename(f.evidence.binary))} · PID ${escape(f.evidence.pid)}</small>`:''}</li>`).join('')}</ul>`:`<p>${assessed(e)===null?local('This observation was not evaluated.','Cette observation n’a pas été évaluée.'):local('No additional suspicious factor was identified in the available evidence.','Aucun autre facteur suspect dans les données disponibles.')}</p>`}${e.score_components?`<p class="behavioral-limit">${local('Score uses the strongest evidence weight','Le score combine le poids le plus élevé')} (${escape(e.score_components.strongest_evidence)}) ${local('plus capped independent support','et les autres indices indépendants plafonnés')} (${escape(e.score_components.independent_support)}). ${local('Overlapping indicators are not added together.','Les indices redondants ne sont pas cumulés.')}</p>`:''}${relatedActivity(incident)}<p class="behavioral-limit">${escape(e.detail||incident?.response||local('This observation does not block the application.','Cette observation ne bloque pas l’application.'))}</p></section>`;
  }
  function create({request,onChange=()=>{},onContain,onScan,onDetections}){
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
      return `<details class="behavioral-status" data-observation-state="${escape(state)}"><summary>${local('Behavioral observation: ','Observation des processus · ')}<strong>${escape(sensorLabel(state))}</strong>${Number.isSafeInteger(sensor.dropped) && sensor.dropped > 0?` · ${sensor.dropped}${sensor.dropped===1 ? local(' earlier gap',' lacune antérieure') : local(' earlier gaps',' lacunes antérieures')}`:""}</summary><span>${escape(sensor.detail||local('Coverage not confirmed.','Couverture non confirmée.'))}</span>${Number.isFinite(sensor.dropped)?`<small>${sensor.dropped}${sensor.dropped===1 ? local(' reported gap',' lacune signalée') : local(' reported gaps',' lacunes signalées')}</small>`:''}</details><div class="behavioral-pagination">${(offsets.get(channel)||0)>0?`<button class="text-button" data-behavioral-latest="${channel}">${local('Latest process observations','Observations récentes')}</button>`:''}${value?.next_offset!=null?`<button class="text-button" data-behavioral-more="${channel}">${local('Older process observations','Observations précédentes')} →</button>`:''}</div>`;
    }
    // Exit records inherit the case score. Surface the event that actually
    // contributed evidence, even when its process has since exited.
    function reviewControl(incident, value, hasEvidence){
      if (!incident || !['SUSPICIOUS','HIGH_THREAT'].includes(incident.classification)) return '';
      const reviewed = incident.reviewed === true;
      const available = !value.historical && hasEvidence && ['ACTIVE','DEGRADED'].includes(value.sensor?.state)
        && /^incident-[0-9a-f]{24}$/.test(incident.id) && /^[0-9a-f]{32}$/.test(incident.review_revision);
      const note = reviewed ? local('Reviewed for this session. Evidence retained.','Examiné pour cette session. Historique conservé.')
        : available ? local('Clear this alert for this session. History and protection stay unchanged.',
            'Ferme cette alerte pour la session. L’historique et la protection restent inchangés.')
        : local('Refresh to verify the evidence before marking this incident as reviewed.',
            'Actualisez les données pour vérifier cet incident avant de le marquer comme examiné.');
      return `<div class="incident-review">
        <span role="status">${note}</span>
        ${!reviewed && available ? `<button type="button" class="action-button primary"
          data-incident-review="${incident.id}" data-revision="${incident.review_revision}">${local('Mark as reviewed','Marquer comme examiné')}</button>` : ''}
      </div>`;
    }
    function focusedMarkup(value){
      const rows=(value?.events||[]).filter(event=>event.incident_id===focusId);
      const incident=caseFor(focusId,value);
      const title=local('Incident review','Examen de l’incident');
      const reasons = (incident?.factors || []).filter(factor=>factor.points>=15);
      const trigger = reasons.slice().reverse().find(factor=>
        factor.evidence?.event_id && rows.some(row=>row.event_id===factor.evidence.event_id));
      const event = trigger && rows.find(row=>row.event_id===trigger.evidence.event_id);
      const reason = trigger || reasons.at(-1);
      const detail = reason && (local(reason.explanation,reasonLabel(reason.code)) || reason.explanation || reasonLabel(reason.code));
      const lead = detail ? `<div class="incident-reason"><strong>${local('Why this was flagged','Motif du signalement')}</strong>
        <p>${escape(detail)}</p></div>` : '';
      const remaining = event ? rows.filter(row=>row!==event) : rows;
      const empty=incident ? relatedActivity(incident) :
        ['ACTIVE','DEGRADED'].includes(value?.sensor?.state)
          ? local('No observations retained for this incident.','Aucune observation conservée pour cet incident.')
          : local('Incident lookup unavailable. Try refreshing.','Recherche indisponible. Actualisez la page.');
      return `<section class="history-workspace"><div class="history-toolbar"><strong title="${escape(focusId)}">${title}${incident?.application ? ` · <bdi>${escape(incident.application)}</bdi>` : ''}</strong><button class="text-button" data-behavioral-all>${local('Show all events','Tous les événements')}</button></div>${lead}${reviewControl(incident,value,rows.length>0)}${status(value,'ALL')}<div class="history-events" tabindex="-1">${event ? historyRow(event,value,true) : ''}${rows.length?remaining.map(event=>historyRow(event,value)).join(''):`<div role="status">${empty}</div>`}</div></section>`;
    }
    function receiptLabel(record){
      if(record?.validity==='VALID'){
        if(record.state==='THREAT')return local('Known threat detected','Menace connue détectée');
        if(record.state==='CLEAN')return local('No known threats in the recorded scan','Aucune menace connue lors de l’analyse');
      }
      if(record?.validity==='CHANGED')return local('File changed since the scan','Fichier modifié depuis l’analyse');
      if(record?.validity==='DEFINITIONS_CHANGED')return local('Scan definitions out of date','Signatures d’analyse périmées');
      return local('No current scan confirmed','Aucune analyse actuelle confirmée');
    }
    function inspection(event,incident,value){
      const identity = event?.runtime_identity;
      const sandbox = identity?.kind === 'SANDBOX_HINT';
      const deployment = identity?.kind === 'DEPLOYMENT_PATH';
      const script = identity?.kind === 'SCRIPT_PATH';
      const target = !sandbox && !deployment && !script && (event?.response || (event?.review_available === true && event));
      const endpoint = target?.destination;
      const scope = endpoint?.ip && endpoint?.port ? ' · ' + escape(endpoint.ip) + ' · ' + escape(endpoint.port) : '';
      const context = deployment
        ? local('Active system deployment at observation', 'Déploiement système actif lors du relevé') +
          ' · ' + escape(identity.scope) + ' · ' + escape(String(identity.revision).slice(0,12)) +
          local(' · Review permissions in Applications.', ' · Consultez les droits dans Applications.')
        : script ? local('System script path observed. Blocking its interpreter would affect other programs.',
                         'Script système observé. Bloquer son interpréteur affecterait d’autres programmes.')
        : sandbox
        ? local('Sandbox hint','Indice de bac à sable') + (identity.scope ? ' · '+escape(identity.scope) : '') +
          local(' · Deployment unverified. Review permissions in Applications.', ' · Déploiement non vérifié. Consultez les droits dans Applications.')
        : identity?.shared ? local('Shared runtime. A block covers every script using this executable at the selected IP and port.', 'Interpréteur partagé. Le blocage concerne tous les scripts utilisant cet exécutable pour cette IP et ce port.') : '';
      const age = Date.now() - Date.parse(target?.occurred_at);
      const review = onContain && (!identity?.shared || scope) && !value?.historical && age >= 0 && age < 600000 &&
        /^behavior-[0-9a-f]{32}$/.test(target?.event_id) ?
        `<button class="text-button" data-incident-block="${escape(target.event_id)}">${local('Review a 15-minute outbound block','Examiner un blocage sortant de 15 minutes')} · ${escape(target.binary)}${scope}</button>` : '';
      const file = event?.file_link, id = file?.event_id || event?.event_id;
      const inspect = onScan && /^behavior-[0-9a-f]{32}$/.test(id) && file?.path?.startsWith('/home/') ?
        `<div class="incident-file"><button class="text-button" data-incident-file="${escape(id)}">${local('Check scan record','Consulter l’analyse')} · ${file.role==='PARENT'?local('Parent process','Processus parent'):local('Executable','Exécutable')}</button><div aria-live="polite"></div></div>` : '';
      return `${context ? '<p class="network-rule-note">'+context+'</p>' : ''}${review}${inspect}<div data-behavioral-evidence>${explanation(event,incident)}</div>${event?.incident_id&&!incident?`<button class="text-button" data-behavioral-load="${escape(event.incident_id)}">${local('Load correlated case','Charger l’incident associé')}</button>`:''}`;
    }
    function historyRow(event,value,highlight=false){
      const incident=caseFor(event.incident_id,value);
      const link = !focusId && /^incident-[0-9a-f]{24}$/.test(event.incident_id)
        && ['SUSPICIOUS','HIGH_THREAT'].includes(incident?.classification || event.classification)
        ? `<button type="button" class="text-button" data-incident-open="${event.incident_id}">${incident?.reviewed === true ? local('View reviewed incident','Voir l’incident examiné') : local('Review incident','Examiner l’incident')} →</button>` : '';
      return `<article class="history-event behavioral-event" data-history-event="${escape(event.event_id)}"><span class="history-marker" aria-hidden="true">${event.kind==='process_exit'?'↘':'↗'}</span><div class="history-event-copy"><div class="history-actor"><strong title="${escape(event.binary)}">${escape(basename(event.binary))}</strong><span>${local('Observed process','Processus observé')} · PID ${escape(event.pid??'—')}</span></div><h3>${escape(local(event.title,processTitles.get(event.title)||event.title))}</h3><details class="technical-disclosure"${highlight?' open':''} data-behavioral-case="${escape(event.incident_id||'')}"><summary>${local('Score and related activity','Gravité et activité associée')}</summary>${inspection(event,incident,value)}</details></div><div class="history-event-end">${badge(event)}<span class="history-decision unknown">${local('Observed · outcome not established','Observé · résultat inconnu')}</span><time>${escape(timestamp(event.occurred_at))}</time>${link}</div></article>`;
    }
    function bind(root){
      root.querySelectorAll('[data-incident-open]').forEach(button=>{
        if(button.dataset.bound)return;
        button.dataset.bound='true';
        button.addEventListener('click',()=>{
          focus(button.dataset.incidentOpen);
          onChange('ALL');
        });
      });
      root.querySelectorAll('[data-incident-review]').forEach(button=>{
        if(button.dataset.bound)return;
        button.dataset.bound='true';
        button.addEventListener('click',async()=>{
          const caseId=button.dataset.incidentReview, revision=button.dataset.revision;
          if(button.disabled || caseId!==focusId)return;
          const note=button.parentElement.querySelector('[role="status"]');
          button.disabled=true;
          let state;
          try {
            const result=await request('review_behavioral_incident',{caseId,revision},8000);
            state=result?.state;
          } catch { state='UNAVAILABLE'; }
          cache.clear();
          if(!button.isConnected || focusId!==caseId)return;
          if(state==='REVIEWED'){
            note.textContent=local('Reviewed for this session. Evidence retained.','Examiné pour cette session. Historique conservé.');
            button.remove();
          } else if(state==='CHANGED'){
            note.textContent=local('The evidence changed. Refresh and review it again.',
              'Les éléments ont changé. Actualisez et vérifiez à nouveau.');
            button.remove();
          } else {
            note.textContent=local('Could not confirm review. Refresh or try again.',
              'Examen non confirmé. Actualisez ou réessayez.');
            button.disabled=false;
          }
        });
      });
      root.querySelectorAll('[data-incident-file]').forEach(button=>{
        if(button.dataset.bound)return;
        button.dataset.bound='true';
        button.addEventListener('click',async()=>{
          const id=button.dataset.incidentFile, output=button.nextElementSibling;
          button.disabled=true;
          output.textContent=local('Checking…','Vérification…');
          try {
            const value=await request('get_behavioral_intelligence',{filters:{file_event:id}},10000);
            const event=value?.events?.[0], path=event?.file_link?.path;
            if(event?.event_id!==id || !path?.startsWith('/home/'))throw Error();
            const record=value.file_review;
            const label=receiptLabel(record);
            output.innerHTML=`<strong>${escape(label)}</strong><p>${escape(path)}</p><small>${local('Checks the file at this path now. The bytes may have changed since execution.','Vérifie le fichier actuel. Son contenu a pu changer depuis l’exécution.')}</small>
              <button class="text-button">${local('Scan current file','Analyser le fichier actuel')}</button>`;
            output.querySelector('button').onclick=()=>onScan(path);
            if(onDetections && record?.state==='THREAT' && record.validity==='VALID'){
              const review=output.ownerDocument.createElement('button');
              review.className='text-button';
              review.textContent=local('Review detections','Examiner les détections');
              review.onclick=()=>onDetections(path);
              output.append(review);
            }
          } catch {
            output.textContent=local('File evidence unavailable.','Preuves de fichier indisponibles.');
          } finally { button.disabled=false; }
        });
      });
      root.querySelectorAll('[data-incident-block]').forEach(button=>{
        if(button.dataset.bound)return;
        button.dataset.bound='true';
        button.addEventListener('click',async()=>{
          button.disabled=true;
          try { await onContain(button.dataset.incidentBlock); }
          finally { button.disabled=false; }
        });
      });
      root.querySelectorAll('[data-behavioral-load]').forEach(button=>{
        if(button.dataset.bound)return;
        button.dataset.bound='true';
        button.addEventListener('click',async()=>{
          button.disabled=true;
          const id=button.dataset.behavioralLoad;
          try {
            const data=await request('get_behavioral_intelligence',{filters:{incident_id:id,limit:1}},10000);
            if(button.isConnected===false)return;
            if(data?.schema!=='greyward.intelligence/v1'||!Array.isArray(data.incidents))throw Error();
            const incident=caseFor(id,data);
            if(!incident){
              if(!['ACTIVE','DEGRADED'].includes(data.sensor?.state))throw Error();
              button.textContent=local('Correlated case is not retained','Incident associé non conservé');
              return;
            }
            // The connection's own assessment is independent of the case score.
            const title=local('Correlated incident score','Gravité de l’incident associé');
            button.insertAdjacentHTML('beforebegin',`<section class="behavioral-evidence"><h4>${title} · ${numeric(incident.score)??'—'}/100</h4>${relatedActivity(incident)}</section>`);
            button.remove();
          } catch {
            button.textContent=local('Case temporarily unavailable','Incident indisponible. Réessayer');
          } finally { button.disabled=false; }
        });
      });
      root.querySelectorAll('[data-behavioral-more],[data-behavioral-latest],[data-behavioral-all]').forEach(b=>{if(b.dataset.bound)return;b.dataset.bound='true';b.addEventListener('click',async()=>{const channel=b.dataset.behavioralMore||b.dataset.behavioralLatest;if(b.hasAttribute('data-behavioral-all'))focus('');else offsets.set(channel,b.dataset.behavioralMore?(snapshot(channel)?.next_offset||0):0);cache.clear();await onChange(channel);});});
    }
    return Object.freeze({read,snapshot,reset,focus,status,focusedMarkup,historyRow,explanation,inspection,caseFor,bind,badge,networkBadge});
  }
  globalThis.GREYWARD_BEHAVIORAL=Object.freeze({create,badge,networkBadge,explanation,names,incidentBrief});
})();
