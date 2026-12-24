import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("./app.js", import.meta.url), "utf8");
const styles = ["styles.css", "theme-tokens.css", "materials.css"].map(file => readFileSync(new URL(file, import.meta.url), "utf8")).join("\n");
const workspaceStyles = readFileSync(new URL("./workspace.css", import.meta.url), "utf8");
const index = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const i18nSource = readFileSync(new URL("./i18n.js", import.meta.url), "utf8");
const iconCatalog = readFileSync(new URL("./assets/network-icons/catalog.js", import.meta.url), "utf8");

test("private folder shortcut reviews a fixed target without trusting a pathname", async()=>{
  const calls=[];
  const context={applicationSecurity:{locksCurrent:value=>value?.current,invalidateFolders(){}},
    copy:key=>key,esc:String,icon:()=>"",currentPage:"protected-data",requestSequence:1,
    app:{querySelectorAll:()=>[]},setStatus(){},loadPage:async()=>{},confirmAction:async()=>false,
    invokeBounded:async(name,params)=>{
      calls.push([name,params]);
      return name==="review_folder"?{token:"review",folder:params.id==="protected"?"Protected Folder":"GREYWARD/Private",entries:2}:"CANCELLED";
    }};
  const part=source.slice(source.indexOf("let lockBusy"),source.indexOf("async function reviewFolder("));
  const review=source.slice(source.indexOf("async function reviewFolder(")).split("\n}")[0]+"\n}";
  vm.runInNewContext(part+review,context);
  const locks={current:true,rows:[],privateFolder:"GREYWARD/Private"};
  const direct=context.folderLocksMarkup({locks:{...locks,privateFolder:"Protected Folder"}});
  assert.match(direct,/data-folder-id="protected"/);
  assert.match(direct,/~\/Protected Folder/);
  const html=context.folderLocksMarkup({locks});
  assert.match(html,/data-folder-action="LOCK" data-folder-id="private"/);
  assert.doesNotMatch(html,/locks.LOCKED/);
  assert.doesNotMatch(context.folderLocksMarkup({locks:{...locks,current:false}}),/GREYWARD|data-folder-action/);
  await context.reviewFolder({dataset:{folderAction:"LOCK",folderId:"protected"}});
  await context.reviewFolder({dataset:{folderAction:"LOCK",folderId:"private"}});
  assert.deepEqual(JSON.parse(JSON.stringify(calls)),[
    ["review_folder",{action:"LOCK",id:"protected"}],["finish_folder_review",{token:"review",approve:false}],
    ["review_folder",{action:"LOCK",id:"private"}],["finish_folder_review",{token:"review",approve:false}]]);
});

test("missing sensor preferences never look like a confirmed off setting", () => {
  const context = {copy:String, esc:String};
  vm.runInNewContext(source.slice(source.indexOf("function sensorPreferenceMarkup("), source.indexOf("function privacyMarkup(")), context);
  for (const prefs of [null, {}, {sensor_start:"false"}]) {
    const markup = context.sensorPreferenceMarkup(prefs);
    assert.doesNotMatch(markup, /<input/);
    assert.match(markup, /privacy.notifications.unavailable/);
  }
  assert.match(context.sensorPreferenceMarkup({sensor_start:true}), /<input[^>]*checked/);
  assert.match(context.sensorPreferenceMarkup({sensor_start:false}), /role="switch"/);
});

test("sensor-start preference requires confirmed readback and rolls back failed changes", async () => {
  const cached = {data: {notification_preferences: {sensor_start: false}}};
  let success = true;
  const context = {
    invokeBounded: async (method, payload) => {
      assert.equal(method, "set_sensor_start_notifications");
      if (!success) throw new Error("Unavailable");
      return {sensor_start: payload.enabled};
    },
    pageCache: new Map([["privacy", cached]]), copy: key => key, setStatus: () => {},
  };
  vm.createContext(context);
  vm.runInContext(source.slice(source.indexOf("async function setSensorStartNotifications("), source.indexOf("function setPrivacyProfilePendingDom(")), context);
  const control = {checked: true, disabled: false,
    setAttribute(k, v) { this[k] = v; }, removeAttribute(k) { delete this[k]; }};
  const pending = context.setSensorStartNotifications({target: control});
  assert.equal(control.disabled, true);
  assert.equal(control["aria-busy"], "true");
  await pending;
  assert.equal(control["aria-busy"], undefined);
  assert.equal(cached.data.notification_preferences.sensor_start, true);
  assert.equal(control.disabled, false);
  success = false;
  control.checked = false;
  await context.setSensorStartNotifications({target: control});
  assert.equal(control.checked, true);
  assert.equal(control["aria-busy"], undefined);
  assert.equal(cached.data.notification_preferences.sensor_start, true);
  assert.equal(control.disabled, false);
});

test("navigation symbols resolve intentionally and unrelated destinations stay distinct", () => {
  const context = {};
  const start = source.indexOf("function icon(name)");
  const end = source.indexOf("function identitySeed", start);
  vm.runInNewContext(source.slice(start, end), context);
  const nav = source.slice(source.indexOf("const primaryNav"), source.indexOf("const pageNameKeys"));
  const glyphs = [...nav.matchAll(/\["[^"]+", "[^"]+", "([^"]+)"/g)].map(match => match[1]);
  assert.equal(glyphs.length, 11);
  const rendered = glyphs.map(glyph => context.icon(glyph));
  assert.equal(new Set(rendered).size, glyphs.length);
  for (const glyph of glyphs.filter(glyph => glyph !== "overview")) {
    assert.notEqual(context.icon(glyph), context.icon("unknown"), glyph);
  }
  assert.notEqual(context.icon("pause"), context.icon("activity"));
  assert.notEqual(context.icon("cancel"), context.icon("clean"));
  assert.notEqual(context.icon("isolation"), context.icon("shield"));
});

function guardFixture(request) {
  const context={window:{}};
  vm.runInNewContext(readFileSync(new URL("./application-security.js",import.meta.url),"utf8"),context);
  return context.window.GREYWARD_APPLICATION_SECURITY.create({request,now:()=>10000});
}
function guardEnvelope(projection) {
  return {schema:"greyward.application-security/v1",source_state:{state:"AVAILABLE"},
    observed_at:new Date(10000).toISOString(),fresh_until:new Date(15000).toISOString(),projection};
}

test("semantic tones survive already evaluated labels and keep uncertainty separate", () => {
  const context = {};
  vm.createContext(context);
  vm.runInContext(source.slice(source.indexOf("function tone("), source.indexOf("function status(")), context);
  for (const value of ["positive", "review", "critical", "uncertain", "muted"]) {
    assert.equal(context.tone(value), value);
  }
  assert.equal(context.tone("UNKNOWN"), "uncertain");
  assert.equal(context.tone("UNAVAILABLE"), "muted");
  assert.equal(context.tone("FAILED"), "critical");
});
test("resource controller requests only typed owner-scoped reads and preserves unavailable state", async()=>{
  const calls=[];
  const controller=guardFixture(async(command,args)=>{
    calls.push([command,args]);
    if(command==="get_application_security_coverage")throw new Error("absent");
    return guardEnvelope({resources:[],policy_revision:1,next_cursor:null});
  });
  const value=await controller.load("resources");
  assert.equal(value.coverage.source_state.state,"UNAVAILABLE");
  assert.deepEqual(JSON.parse(JSON.stringify(calls)),[
    ["get_application_security_coverage",null],
    ["list_application_security_resources",{query:{limit:100,revision:null,after:null}}],
    ["list_application_security_grants",null],
    ["list_locked_folders",null],
  ]);
  assert.equal(controller.live(value.envelope).policy_revision,1);
  const expired=guardEnvelope({resources:[]});expired.fresh_until=new Date(9999).toISOString();
  assert.equal(controller.live(expired),null);
});
test("pagination refuses policy changes and never returns an old detail after navigation",async()=>{
  let complete;
  const controller=guardFixture(async(command)=>command.startsWith("get_application_security_resource")
    ? new Promise(resolve=>{complete=resolve;}) : guardEnvelope({resources:[],policy_revision:2,next_cursor:null}));
  const current={envelope:guardEnvelope({resources:[],policy_revision:1,next_cursor:"resource_"+"a".repeat(64)})};
  await assert.rejects(controller.more("resources",current),/Refresh required/);
  const pending=controller.detail("resources","resource_"+"a".repeat(64));
  controller.cancelDetail(); complete(guardEnvelope({resource:{}}));
  assert.equal(await pending,null);
  await assert.rejects(controller.detail("resources","/home/user/.ssh"),/Invalid/);
});
test("empty registration metadata cannot produce a Protected badge",()=>{
  const context={applicationSecurity:guardFixture(async()=>{}),esc:String,copy:key=>key,
    emptyState:(title,body)=>`${title} ${body}`,icon:()=>""};
  const viewContext={window:{}};
  vm.runInNewContext(readFileSync(new URL("./application-view.js",import.meta.url),"utf8"),viewContext);
  context.applicationView=viewContext.window.GREYWARD_APPLICATION_VIEW.create({...context,
    live:context.applicationSecurity.live,time:String});
  context.guardQueries={applications:"",resources:""};
  context.guardResourceLabel="";context.guardResourceCategory="CUSTOM";
  const start=source.indexOf("function guardSummary(");
  const end=source.indexOf("function protectedDataMarkup(",start);
  vm.runInNewContext(source.slice(start,end),context);
  const value={coverage:guardEnvelope({protection:{health:"UNKNOWN",effective_profile:null}}),
    envelope:guardEnvelope({resources:[],policy_revision:1})};
  const rendered=context.guardInventoryMarkup(value,"resources");
  assert.match(rendered,/guard\.health\.UNKNOWN/);assert.match(rendered,/guard\.accessUnknown/);
  assert.doesNotMatch(rendered,/guard\.empty\.readOnly|guard\.noGrants/);
  const known = context.guardInventoryMarkup({...value, grants:{policy_revision:1,grants:[],capabilities:{policy_changes:false}}},"resources");
  assert.match(known,/guard\.empty\.readOnly/);
  assert.doesNotMatch(known,/guard\.accessUnknown|guard-register-form/);
  assert.doesNotMatch(rendered,/PROTECTED|data-.*allow/);
});

test("missing local history remains unavailable instead of reporting zero records", () => {
  const start = source.indexOf("function privacyHistoryLabel(");
  const end = source.indexOf("function privacyMarkup(", start);
  const context = {copy: (key, values) => ({key, values})};
  vm.runInNewContext(source.slice(start, end), context);
  assert.equal(context.privacyHistoryLabel({activity_state: "UNAVAILABLE", activity: []}).key, "privacy.history.unavailable");
  assert.equal(context.privacyHistoryLabel({activity: []}).key, "privacy.history.unavailable");
  const empty = context.privacyHistoryLabel({activity_state: "AVAILABLE", activity: [], max_activity_items: 64, retention_days: 30});
  assert.equal(empty.key, "privacy.history.summary");
  assert.equal(empty.values.count, 0);
  assert.equal(empty.values.max, 64);
});

test("bundled startup marks remain ordered and event marks occur once", () => {
  const documentEvents = new Map(), windowEvents = new Map();
  const context = {
    window: {addEventListener: (name, callback) => windowEvents.set(name, callback)},
    document: {addEventListener: (name, callback) => documentEvents.set(name, callback)},
    performance: {now: () => 1.234},
  };
  vm.runInNewContext(readFileSync(new URL("./startup.js", import.meta.url), "utf8"), context);
  context.window.__greywardStartupMark("app_script_start");
  documentEvents.get("DOMContentLoaded")(); documentEvents.get("DOMContentLoaded")();
  windowEvents.get("load")(); windowEvents.get("load")();
  assert.deepEqual(Array.from(context.window.__greywardStartupMarks, (mark) => mark.name),
    ["document_script_start", "app_script_start", "dom_content_loaded", "window_load"]);
  assert.equal(context.window.__greywardStartupMarks[0].ms, 1.23);
});

test("bundled document scripting has no inline exception in the CSP", () => {
  assert.doesNotMatch(index, /<script(?:\s[^>]*)?>\s*[^<]/);
  assert.match(index, /<script src="\.\/startup\.js"><\/script>/);
  const configuration = JSON.parse(readFileSync(new URL("../src-tauri/tauri.conf.json", import.meta.url), "utf8"));
  const scripts = configuration.app.security.csp.split(";").map((directive) => directive.trim()).find((directive) => directive.startsWith("script-src "));
  assert.equal(scripts, "script-src 'self'");
});

function requestFixture(invoke) {
  const context = {window: {}};
  vm.runInNewContext(readFileSync(new URL("./request-adapter.js", import.meta.url), "utf8"), context);
  const timers = new Map();
  let sequence = 0;
  const calls = [];
  const request = context.window.GREYWARD_REQUESTS.create({
    invoke, setTimer: (callback) => { timers.set(++sequence, callback); return sequence; },
    clearTimer: (id) => timers.delete(id), timeoutMessage: () => "Still running is possible",
    observe: (command) => calls.push(command),
  });
  return {request, timers, calls};
}

test("request adapter clears success, asynchronous failure and synchronous throw timers", async () => {
  for (const invoke of [() => Promise.resolve(42), () => Promise.reject(new Error("Provider failed")), () => { throw new Error("Transport failed"); }]) {
    const fixture = requestFixture(invoke);
    try { assert.equal(await fixture.request("get_overview"), 42); }
    catch (error) { assert.match(error.message, /failed/); }
    assert.equal(fixture.timers.size, 0);
    assert.deepEqual(fixture.calls, ["get_overview"]);
  }
});

test("presentation expiry does not claim cancellation or retry still-running work", async () => {
  let complete;
  const backend = new Promise((resolve) => { complete = resolve; });
  const fixture = requestFixture(() => backend);
  const pending = fixture.request("set_privacy_profile", {profile: "PRIVATE"}, 10);
  await Promise.resolve();
  fixture.timers.values().next().value();
  await assert.rejects(pending, (error) => error.code === "PRESENTATION_WAIT_TIMEOUT" && error.backendCancelled === false);
  assert.equal(fixture.timers.size, 0);
  complete({ok: true});
  await backend; await Promise.resolve();
  assert.deepEqual(fixture.calls, ["set_privacy_profile"]);
});

test("invalid presentation deadlines do not dispatch backend work", async () => {
  const fixture = requestFixture(() => Promise.resolve());
  for (const timeout of [0, -1, NaN, Infinity, 300001]) await assert.rejects(fixture.request("get_overview", undefined, timeout));
  assert.equal(fixture.calls.length, 0);
  assert.equal(fixture.timers.size, 0);
});

test("every recovery action can dispatch with its native presentation deadline", async () => {
  const fixture = requestFixture((command) => ({command}));
  const actions = [
    ["create_recovery_point", 920000], ["cleanup_recovery_points", 920000],
    ["configure_backup", 1820000], ["backup_now", 7540000], ["verify_backup", 14760000],
    ["list_backup_files", 460000], ["restore_backup_files", 7540000],
  ];
  for (const [command, deadline] of actions) {
    assert.equal((await fixture.request(command, undefined, deadline)).command, command);
    await assert.rejects(fixture.request(command, undefined, deadline + 1));
  }
  assert.deepEqual(fixture.calls, actions.map(([command]) => command));
  assert.equal(fixture.timers.size, 0);
});

test("an old Updates read cannot replace a later visit to the same route", async () => {
  let complete;
  const frames = [];
  const context = {
    currentPage: "updates", requestSequence: 1, updateRequestBusy: false,
    document: {hidden: false}, pageCache: new Map(),
    invokeBounded: () => new Promise((resolve) => { complete = resolve; }),
    app: {querySelector: () => ({set innerHTML(value) { frames.push(value); }})},
    captureViewState: () => ({}), restoreViewState() {}, bindContent() {},
    renderContent: () => "STALE", updatePresentation: () => ({busy: false}), stopUpdatePolling() {},
  };
  const start = source.indexOf("async function refreshUpdates(");
  vm.runInNewContext(source.slice(start, source.indexOf("function startUpdatePolling(", start)), context);
  const pending = context.refreshUpdates();
  context.currentPage = "network";
  context.requestSequence = 2;
  context.currentPage = "updates";
  context.requestSequence = 3;
  complete({state: "OLDER"});
  await pending;
  assert.equal(context.pageCache.size, 0);
  assert.equal(frames.length, 0);
  assert.equal(context.updateRequestBusy, false);
});

function i18nFor(language) {
  const context = {navigator: {language}};
  context.globalThis = context;
  vm.runInNewContext(i18nSource, context);
  return context.GREYWARD_I18N;
}

test("keeps approved application and resource destinations without menu numbering", () => {
  assert.match(source, /\["overview", "nav\.overview".*\["applications", "route\.apps".*\["protected-data", "guard\.resources\.title".*\["activity", "network\.activity\.title".*\["history", "history\.title".*\["recovery", "workspace\.recovery"/s);
  assert.doesNotMatch(source, /\["protection", "Protection"/);
  assert.doesNotMatch(source, /\["files", "File Security"/);
  assert.doesNotMatch(source, /nav-number/);
});

test("normalizes legacy protection navigation and keeps contextual tools discoverable", () => {
  assert.match(source, /pageAliases = Object\.freeze\(\{protection: "evidence", system: "evidence"\}\)/);
  assert.match(source, /const normalizePage/);
  assert.match(source, /const pageParents = Object\.freeze\(\{devices: "system"/);
  assert.match(source, /function contextNavigation/);
  assert.match(source, /\["network", "network\.protection"\], \["network-rules", "network\.rules\.title"\], \["threats", "network\.threats"\]/);
  assert.doesNotMatch(source, /function systemSecurityMarkup/);
  assert.match(source, /\["evidence", "route\.evidence"\], \["devices", "workspace\.devices"\]/);
  assert.match(source, /\["applications", "route\.apps", "applications", "workspace\.protection"\]/);
  assert.match(source, /\["protected-data", "guard\.resources\.title", "lock", "workspace\.protection"\]/);
  assert.equal(i18nFor("en").t("route.evidence"), "System checks");
  assert.equal(i18nFor("fr").t("route.evidence"), "Contrôles système");
});

test("an empty overview digest does not resurrect older fallback activity", () => {
  const start = source.indexOf("function overviewActivity(");
  const end = source.indexOf("function updateHistoryMarkup(", start);
  const context = {};
  vm.runInNewContext(source.slice(start, end), context);
  const old = {title: "Old export"};
  assert.equal(context.overviewActivity({activity: [old]}, {recent_activity: []}).length, 0);
  assert.equal(context.overviewActivity({activity: [old]}, {})[0], old);
  assert.equal(context.overviewActivity({}, {recent_activity: [{summary: "New event"} ]})[0].detail, "New event");
});

test("update history leads with newest records and keeps older records available", () => {
  const start = source.indexOf("function updateHistoryMarkup(");
  const end = source.indexOf("function updateHistoryResultKey(", start);
  const context = {
    esc: String, icon: () => "", copy: (key) => key,
    localizedTime: (value) => `LOCAL:${value}`,
    updateHistoryVersionLine: () => "versions", updateHistoryResultKey: () => "unknown",
    technicalDisclosure: (title, count, body) => `<details><summary>${title} ${count}</summary>${body}</details>`,
  };
  vm.runInNewContext(source.slice(start, end), context);
  const records = Array.from({length: 7}, (_, i) => ({name: `Update ${i}`, timestamp: `2026-09-0${i + 1}T12:00:00Z`}));
  const result = context.updateHistoryMarkup(records);
  assert.ok(result.indexOf("Update 6") < result.indexOf("Update 5"));
  assert.equal(result.split("<details>")[0].match(/data-update-history-row/g).length, 5);
  assert.equal(result.match(/data-update-history-row/g).length, 7);
  assert.match(result, /LOCAL:2026-09-07/);
  assert.equal(records[0].name, "Update 0");
  assert.match(context.updateHistoryMarkup([{}]), /updates.history.unnamed/);
  assert.equal(context.updateHistoryMarkup([]), "");
});

test("selects French from a French system locale and otherwise falls back to English", () => {
  assert.equal(i18nFor("fr").locale, "fr");
  assert.equal(i18nFor("fr-FR").locale, "fr");
  assert.equal(i18nFor("en-US").locale, "en");
  assert.equal(i18nFor("de-DE").locale, "en");
  assert.equal(i18nFor("fr-FR").t("nav.system"), "Sécurité du système");
  assert.equal(i18nFor("en-US").t("nav.system"), "System security");
});

test("keeps semantic French and English catalogs complete without literal text replacement", () => {
  const french = i18nFor("fr-FR");
  assert.equal(french.catalogParity(), true);
  assert.match(index, /i18n\.js[\s\S]*app\.js/);
  assert.equal(french.t("applications.title"), "Accès des applications");
  assert.equal(french.t("backup.restore.limit", {limit: 100}), "Sélectionnez au maximum 100 objets pour une restauration.");
  assert.doesNotMatch(i18nSource, /frenchLiterals|localizeMarkup|localizeText|createTreeWalker/);
});

test("keeps accepted limitations visible without implying active protection", () => {
  const english = i18nFor("en-US");
  const french = i18nFor("fr-FR");
  assert.equal(english.t("design.posture.protected"), "Protected");
  assert.equal(french.t("design.posture.protected"), "Protégé");
  assert.match(english.t("overview.posture.protected.message"), /Verified protections are active.*System security.*any accepted limitations/);
  assert.match(french.t("overview.posture.protected.message"), /protections vérifiées sont actives.*Sécurité système.*éventuelles limites acceptées/);
  assert.doesNotMatch(english.t("overview.posture.protected.message"), /ignored|exception|deviation/i);
  assert.doesNotMatch(french.t("overview.posture.protected.message"), /ignor|exception|déviation/i);
});

test("interrupted updates keep the operation warning in both languages", () => {
  for (const locale of ["en-US", "fr-FR"]) {
    const t = i18nFor(locale).t;
    const c = {t,copy:t,currentPage:"updates",pageName:String,pageHeader:()=>"",errorState:(_,detail)=>detail};
    vm.runInNewContext(source.slice(source.indexOf("function pageFailure("),source.indexOf("function provenanceSummary(")),c);
    const message = t("updates.readbackLost");
    assert.equal(c.pageFailure(null, message), message);
  }
});

test("keeps startup, DNS, and Network Protection product copy in the semantic catalog", () => {
  const french = i18nFor("fr-FR");
  assert.equal(french.t("network.dns.modeLabel"), "Mode DNS");
  assert.equal(french.t("network.protection.removeRule"), "Supprimer la règle");
  assert.equal(french.t("startup.title"), "Le Centre de sécurité n’a pas pu démarrer");
  assert.match(source, /copy\("network\.dns\.modeLabel"\)/);
  assert.match(source, /copy\("network\.protection\.removeRule"\)/);
  assert.match(source, /localize\("startup\.title"/);
  assert.doesNotMatch(source, /<div class="eyebrow">SECURE DNS<\/div>/);
  assert.doesNotMatch(source, /<div class="eyebrow">NETWORK PROTECTION<\/div>/);
});

test("keeps Network Activity and technical timestamps in the localized product contract", () => {
  const french = i18nFor("fr-FR");
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  assert.equal(french.t("network.activity.title"), "Activité réseau");
  assert.equal(french.t("network.activity.clearFilters"), "Effacer les filtres");
  assert.match(source, /network\.activity\.historyUnavailable/);
  assert.match(source, /function localizedTime/);
  assert.match(source, /localizedTime\(technical\.observed_at\)/);
  assert.match(rust, /snapshot\.generated_at\.to_rfc3339\(\)/);
  assert.doesNotMatch(source, /<div class="eyebrow">OBSERVATION<\/div>/);
});

test("uses a narrow delta API for live activity without a full-page poll rerender", () => {
  assert.match(source, /get_network_activity/);
  assert.match(source, /setInterval\(refreshNetworkActivity, 2000\)/);
  assert.match(source, /data-network-activity-list/);
  assert.match(source, /const listMarkup = renderRows \? networkActivityRowsMarkup\(\)/);
  assert.match(source, /listMarkup !== networkActivityState\.renderedListMarkup/);
  assert.match(source, /const active = document\.activeElement/);
});

test("pauses background polling while the Tauri window is hidden", () => {
  assert.match(source, /function handleVisibilityChange/);
  assert.match(source, /document\.addEventListener\("visibilitychange", handleVisibilityChange\)/);
  assert.match(source, /if \(document\.hidden\) \{/);
  assert.match(source, /stopFileSecurityPolling\(\)/);
});

test("keeps network identity enrichment local and deterministic", () => {
  assert.match(source, /function identityColor/);
  assert.match(source, /function identityInitial/);
assert.match(source, /function networkIdentityMark/);
assert.match(source, /const glyph = kind === "application" \? serviceGlyph \|\| "applications" : "globe"/);
assert.match(source, /icon\(glyph\)/);
assert.match(source, /assets\/network-icons\/\$\{localIcon\}\.svg/);
assert.match(source, /function localNetworkIcon/);
assert.doesNotMatch(source, /https?:\/\/.*(?:favicon|icon)/i);
assert.match(source, /get_network_activity", \{sinceSequence:/);
assert.doesNotMatch(source, /get_network_activity", \{since_sequence:/);
  assert.doesNotMatch(source, /favicon|fetch\(|XMLHttpRequest|DESTINATION_LOGOS/);
});

test("shows a locally resolved endpoint-country flag or neutral fallback", () => {
  assert.match(source, /country_code/);
  assert.doesNotMatch(source, /networkCountrySuffixes|networkKnownDomainCountries|networkKnownIpCountries/);
  assert.match(source, /function networkCountrySignal/);
  assert.match(source, /function networkCountryFlag/);
  assert.match(source, /networkCountryFlag\(destination\)/);
  assert.match(source, /networkDestinationIdentity\(destination\)/);
  assert.match(source, /role="img" aria-label="\$\{esc\(label\)\}" title="\$\{esc\(label\)\}"/);
  assert.match(i18nSource, /network\.activity\.country\.inferred/);
  assert.match(i18nSource, /network\.activity\.country\.conflict/);
  assert.match(i18nSource, /network\.activity\.country\.unknown/);
  assert.match(styles, /\.network-country-flag/);
  assert.match(source, /function networkCountryFlagSvg/);
  assert.match(styles, /\.network-country-flag-art/);
});

test("uses only backend country metadata and never treats a domain suffix as location", () => {
  const start = source.indexOf("function networkCountrySignal");
  const end = source.indexOf("function networkActivityMeta");
  assert.ok(start >= 0 && end > start, "country resolver block is present");
  const context = {
    copy: (key, values = {}) => key.endsWith("country.inferred") ? `Endpoint country: ${values.country}` : key.endsWith("country.domainHint") ? `Domain hint: ${values.country}` : key.endsWith("country.conflict") ? `Conflict: ${values.country}` : key.includes("country.confidence") ? "low confidence" : "Endpoint country unavailable locally",
    esc: (value) => String(value),
    icon: () => "<svg></svg>",
    i18n: {locale: "en"},
  };
  context.globalThis = context;
  vm.runInNewContext(`${readFileSync(new URL("./assets/country-flags/catalog.js", import.meta.url),"utf8")}; ${source.slice(start, end)}; globalThis.countrySignal = networkCountrySignal; globalThis.countryFlag = networkCountryFlag;`, context);
  assert.equal(context.countrySignal({host: "updates.example.fr", country_code: "FR"}).code, "FR");
  assert.equal(context.countrySignal({host: "updates.example.fr"}).code, "");
  assert.equal(context.countrySignal({host: "cdn.example.co.uk", country_code: "GB"}).code, "GB");
  assert.equal(context.countrySignal({host: "dl.flathub.org", ip: "9.9.9.9"}).code, "");
  assert.equal(context.countrySignal({host: "192.168.1.8", ip: "192.168.1.8"}).code, "");
  assert.equal(context.countrySignal({host: "service.example.com"}).code, "");
  assert.match(context.countryFlag({host: "service.example.de", country_code: "DE"}), /data-country="DE"/);
  assert.match(context.countryFlag({host: "9.9.9.9", country_code: "CH"}), /data-country="CH"/);
  assert.match(context.countryFlag({host: "9.9.9.9", country_code: "CH", country_confidence: "LOW", country_converged: false}), /Conflict: (?:Switzerland|CH)/);
  const suffixHint = context.countryFlag({host: "updates.example.fr", country_code: "FR", country_source: "DOMAIN_SUFFIX", country_confidence: "VERY_LOW"});
  assert.match(suffixHint, /data-country="FR"/);
  assert.match(suffixHint, /Domain hint: (?:France|FR)/);
  assert.doesNotMatch(suffixHint, /data-country-confidence/);
  assert.doesNotMatch(context.countryFlag({host: "9.9.9.9"}), /data-country="CH"/);
  assert.match(context.countryFlag({host: "192.168.1.8"}), /network-country-flag-unknown/);
  assert.match(context.countryFlag("192.168.1.8"), /data-country="UN"/);
});

test("renders the country marker on every network observation row", () => {
  const start = source.indexOf("function networkActivityDestination");
  const end = source.indexOf("function networkActivityRowsMarkup");
  assert.ok(start >= 0 && end > start, "network activity row block is present");
  const intel = {}; vm.runInNewContext(readFileSync(new URL("./behavioral.js", import.meta.url),"utf8"),intel);
  const context = {behavioral: intel.GREYWARD_BEHAVIORAL.create({request:async()=>({})}),
    app: {},
    copy: (key, values = {}) => key === "network.activity.country.inferred" ? `Domain country: ${values.country}` : key,
    esc: (value) => String(value),
    icon: (name) => name === "globe" ? "<svg data-icon=globe></svg>" : "<svg></svg>",
    localizedTime: (value) => value || "unknown",
    networkActivityState: {expanded: new Set(), mutationAvailable: false},
    networkIdentityMark: () => "<span data-identity></span>",
  };
  context.globalThis = context;
  vm.runInNewContext(`${readFileSync(new URL("./assets/country-flags/catalog.js", import.meta.url),"utf8")}; ${source.slice(start, end)}; globalThis.renderRow = networkActivityRowMarkup;`, context);
  const inferred = context.renderRow({
    event_id: "fr-event",
    application: "curl",
    destination: {host: "mirror.example.fr", ip: "203.0.113.10", port: 443, country_code: "FR", country_confidence: "LOW", country_converged: false},
    decision: "ALLOWED",
    protocol: "HTTPS",
    occurred_at: "2026-08-31T05:00:00Z",
  });
  const fallback = context.renderRow({
    event_id: "ip-event",
    application: "curl",
    destination: {host: "203.0.113.10", ip: "203.0.113.10", port: 443},
    decision: "ALLOWED",
    protocol: "HTTPS",
    occurred_at: "2026-08-31T05:00:00Z",
  });
  assert.match(inferred, /data-country="FR"/);
  assert.match(fallback, /network-country-flag-unknown/);
  assert.match(fallback, /data-country="UN"/);
});

test("loads a broad local icon catalog before rendering network activity", () => {
  assert.match(index, /assets\/network-icons\/catalog\.js/);
  assert.match(index, /assets\/network-icons\/catalog\.js[\s\S]*app\.js/);
  assert.match(source, /GREYWARD_NETWORK_ICON_CATALOG/);
  assert.match(iconCatalog, /Simple Icons 16\.28\.0/);
  assert.match(iconCatalog, /"firefox":"firefox"/);
  assert.match(iconCatalog, /"github":"github"/);
});

test("keeps Network Activity focused on app, destination, and decision", () => {
  assert.match(source, /network-activity-application/);
  assert.match(source, /network-activity-destination/);
  assert.match(source, /network-decision/);
  assert.match(source, /networkActivityMeta/);
  assert.match(source, /protocol/);
  assert.doesNotMatch(source, /throughput|active connections|ASN/i);
});

test("network protocol and port use a clean Unicode separator", () => {
  const start = source.indexOf("function isInboundNetworkEvent(");
  const end = source.indexOf("function networkActivityFiltersAreDefault", start);
  const context = {
    networkActivityDestination: item => item.destination || {},
    copy: (key, values = {}) => key === "network.activity.portValue" ? `Port ${values.port}` : key === "network.history.incoming" ? "Incoming" : "Details unavailable",
  };
  vm.runInNewContext(source.slice(start, end), context);
  assert.equal(context.networkActivityMeta({protocol:"udp", destination:{port:53}}), "UDP \u00b7 Port 53");
  assert.equal(context.networkActivityMeta({protocol:"TCP", destination:{port:443}}), "TCP \u00b7 Port 443");
  assert.equal(context.networkActivityMeta({protocol:"UDP"}), "UDP");
  assert.equal(context.networkActivityMeta({source:"sshd", protocol:"TCP"}), "Incoming \u00b7 TCP");
  assert.equal(context.networkActivityMeta({}), "Details unavailable");
  assert.doesNotMatch(source, /\u00c3\u201a\u00c2\u00b7|\u00c3\u00a2\u00e2\u20ac/);
});

test("Updates renders package and provider separators without mojibake", () => {
  const start = source.indexOf("function updatesMarkup(");
  const end = source.indexOf("function contextNavigation(", start);
  const context = {
    UPDATE_PAGE_SIZE: 2, updatePhase: "", reviewedFirmware: null,
    updatePresentation: data => ({available: data.items, ordinaryCount: data.items.length, held: data.held || [], driverIssues: [], state: "AVAILABLE", action: "apply"}),
    copy: key => key, esc: value => String(value),
    status: () => "", actionButton: () => "", pageHeader: () => "", emptyState: () => "",
    technicalDisclosure: (_title, _count, markup) => markup, updateHistoryMarkup: () => "",
    statusRow: item => item.label,
  };
  vm.runInNewContext(source.slice(start, end), context);
  const markup = context.updatesMarkup({
    items: [{name: "greyward-writer", category: "SYSTEM", provider: "DNF5", current_version: "0.10.0-6", available_version: "0.11.0-7"}],
    transaction: {provider_results: [{provider: "DNF5", state: "SUCCESS"}]},
  });
  assert.ok(markup.includes("SYSTEM \u00b7 DNF5"));
  assert.ok(markup.includes("DNF5 \u00b7 last operation"));
  const app = {category:"application", provider:"Flatpak", name:"App"};
  const items = [
    app, {...app, name:"Runtime"}, {...app, name:"Translation"},
    {category:"system", name:"System", provider:"DNF5", current_version:"0:1.0", available_version:"1:2.0"},
    {category:"system", name:"Library", provider:"DNF5", security_relevance:"SECURITY_FIX",
      metadata:{advisories:[{type:"security", name:"FEDORA-001"}]}},
  ];
  const updates = context.updatesMarkup({items});
  const mixed = context.updatesMarkup({held:[{...app, name:"DeferredPackage"}], items:[app]});
  assert.ok(mixed.includes(">App<") && mixed.indexOf(">App<") < mixed.indexOf("DeferredPackage"));
  assert.match(updates, /data-package-group="security" open/);
  assert.match(updates, /FEDORA-001/);
  assert.doesNotMatch(updates, /Runtime/);
  assert.equal((updates.match(/class="update-row package-row"/g) || []).length, 1);
  assert.match(updates, /3–3 \/ 3/);
  const pages = Array.from(updates.matchAll(/data-view-key="([^"]+)" data-package-group="([^"]+)" data-package-offset="(\d+)"/g),
    ([, key, packageGroup, packageOffset]) => ({
      key, dataset: {packageGroup, packageOffset}, open: false, isConnected: true, rows: {innerHTML: ""},
      querySelector() {return this.rows;},
      addEventListener(type, cb) {this[type] = cb;}, removeEventListener(type) {delete this[type];},
    }));
  assert.deepEqual(pages.filter(p => p.dataset.packageGroup === "apps").map(p => p.key), ["packages-apps-0", "packages-apps-2"]);
  context.app = {querySelectorAll: () => pages};
  context.pageCache = new Map([["updates", {data: {items}}]]);
  context.bindPackagePages();
  for (const page of pages) {
    assert.equal(page.rows.innerHTML, "");
    page.open = true;
    page.toggle();
    assert.equal(page.toggle, undefined);
  }
  const expanded = updates + pages.map(p => p.rows.innerHTML).join("");
  assert.match(expanded, /Runtime/);
  assert.equal((expanded.match(/class="update-row package-row"/g) || []).length, 5);
  assert.ok(!expanded.includes("0:1.0") && expanded.includes("1:2.0"));
  assert.doesNotMatch(markup, /\u00c3|\u00c2|\ufffd/);
});

test("keeps application and destination identities in aligned columns with a legend", () => {
  assert.match(source, /network-activity-application/);
  assert.match(source, /network-activity-destination/);
  assert.match(source, /function networkActivityLegendMarkup/);
  assert.match(source, /networkActivityLegendMarkup\(\)/);
  assert.match(styles, /\.network-activity-row-main,?[^\n]*grid-template-columns/);
  assert.match(styles, /\.network-activity-legend[^\n]*grid-template-columns/);
  assert.match(i18nSource, /network\.activity\.legend\.application/);
  assert.match(i18nSource, /network\.activity\.legend\.destination/);
});

test("does not claim network protection when freshness, DNS, or firewall zone is unavailable", () => {
  assert.match(source, /healthFreshness = String\(opensnitch\.health\?\.freshness/);
  assert.match(source, /healthFreshness === "STALE"/);
  assert.match(source, /opensnitchDegraded = linkState === "DEGRADED"/);
  assert.match(source, /!\["SecureProvider", "VPNOwned"\]\.includes\(dnsState\)/);
  assert.match(source, /firewallZone = String\(firewalld\.zone/);
  assert.match(source, /firewallState !== "AVAILABLE"[\s\S]*\.includes\(firewallZone\)/);
  assert.match(source, /network\.protection\.detail\.dnsDegraded/);
  assert.match(source, /network\.protection\.capability\.installed/);
  assert.match(source, /capabilities\?\.activity && linkState === "OPERATING"/);
});

test("keeps firewall actions aligned with the authoritative active zone", () => {
  assert.match(source, /zone === "trusted"/);
  assert.match(source, /trustedActive/);
  assert.match(source, /data-zone="public"/);
  assert.match(source, /zone === "public"/);
  assert.match(source, /publicActive/);
  assert.match(source, /await loadPage\("network", \{force: true\}\)/);
});

test("keeps historical activity in the existing page and uses bounded backend queries", () => {
  assert.match(source, /data-activity-mode/);
  assert.match(source, /get_network_history/);
  assert.match(source, /network\.activity\.range\.thirtyMinutes/);
  assert.match(source, /network\.activity\.range\.sevenDays/);
  assert.match(source, /HISTORY_QUERY_DEBOUNCE_MS = 250/);
  assert.match(source, /scheduleNetworkHistoryLoad/);
  assert.match(source, /querySequence === historyQuerySequence/);
  assert.match(source, /NETWORK_HISTORY_PAGE_SIZE = 120/);
  assert.match(source, /historyCursor/);
  assert.match(source, /network\.activity\.loadOlder/);
  assert.match(source, /data-activity-load-more/);
  assert.doesNotMatch(source, /localStorage|indexedDB/);
});

test("keeps Network Activity pause state and pending count authoritative", () => {
  assert.match(source, /function syncNetworkActivityData\(payload, \{trackPending = false\} = \{\}\)/);
  assert.match(source, /if \(trackPending && networkActivityState\.paused\) networkActivityState\.pending \+= addedCount/);
  assert.match(source, /renderNetworkActivityView\(\{renderRows: !networkActivityState\.paused\}\)/);
  assert.match(source, /syncNetworkActivityControls\(\)/);
  const start = source.indexOf("function syncNetworkActivityData");
  const end = source.indexOf("function renderNetworkActivityView");
  const context = {
    copy: () => "unavailable",
    networkActivityState: {
      sessionId: "session-1",
      nextSequence: 1,
      events: [{event_id: "old", sequence: 1}],
      expanded: new Set(),
      paused: true,
      pending: 0,
    },
  };
  context.globalThis = context;
  vm.runInNewContext(`${source.slice(start, end)}; globalThis.sync = syncNetworkActivityData;`, context);
  const payload = {session_id: "session-1", next_sequence: 3, events: [{event_id: "old", sequence: 1}, {event_id: "new", sequence: 2}], state: "OPERATING", detail: "ok", rule_mutation: "TYPED_POLICY"};
  context.sync(payload, {trackPending: true});
  context.sync(payload, {trackPending: true});
  assert.equal(context.networkActivityState.pending, 1, "duplicate polling results inflated the pending count");
  assert.equal([...context.networkActivityState.events].map((event) => event.event_id).join(","), "new,old");
});

test("keeps Network Activity filters as one model across mode and clear transitions", () => {
  assert.match(source, /const DEFAULT_NETWORK_ACTIVITY_FILTERS = Object\.freeze/);
  assert.match(source, /function networkActivityDefaultFilters\(\)/);
  assert.match(source, /networkActivityState\.filters = networkActivityDefaultFilters\(\)/);
  assert.match(source, /data-activity-toolbar data-activity-mode-state/);
  assert.match(source, /toolbar\.dataset\.activityModeState !== networkActivityState\.mode/);
  assert.match(source, /if \(search && search\.value !== filters\.search\) search\.value = filters\.search/);
  assert.match(source, /if \(windowControl && windowControl\.value !== filters\.window\) windowControl\.value = filters\.window/);
  assert.match(source, /clear\.disabled = networkActivityFiltersAreDefault\(\)/);
  assert.match(source, /networkActivityState\.mode === "history"\) loadNetworkHistory\(\); else renderNetworkActivityView\(\)/);
});

test("matches the Tauri argument names for network rules and history", () => {
  assert.match(source, /from: iso\(from\), to: iso\(to\), limit: NETWORK_HISTORY_PAGE_SIZE/);
  assert.match(source, /invokeBounded\("get_network_history", \{filters: \{\.\.\.query, cursor: cursor \|\| undefined\}\}, 12000\)/);
  assert.match(source, /networkRules\.begin\(/);
  assert.match(source, /await loadPage\("network-rules", \{force: true\}\)/);
  assert.match(source, /operation: "delete", id: button\.dataset\.ruleId/);
});

test("refreshes firewall aggregates without retrieving other users’ rules", () => {
  const userBus = readFileSync(new URL("../../security-context/greyward_security_context/user_bus.py", import.meta.url), "utf8");
  const policy = readFileSync(new URL("../../security-context/greyward_security_context/network_policy_service.py", import.meta.url), "utf8");
  assert.match(userBus, /"GetPolicySummary", "", \(\), timeout=DBUS_CALL_TIMEOUT/);
  assert.doesNotMatch(userBus, /"ListRules"/);
  assert.match(userBus, /return _normalize_network_capabilities\(_with_policy_summary\(value\)\)/);
  assert.match(userBus, /def _network_policy_async\(self,member,payload,reply\)/);
  assert.match(userBus, /self\._network_policy_async\("SetRule",payload,reply\)/);
  assert.match(userBus, /if result\.get\("ok"\) is True: self\._invalidate_caches\(\)/);
  assert.match(policy, /self\.manager\.store\.read\(\)\['rules'\]/);
  assert.match(policy, /def ListRules\(self, sender=None\):\s+try:\s+self.peer\(sender, admin=True\)/);
  const busPolicy = readFileSync(new URL("../../security-context/dbus/systems.mantis.greyward.OpenSnitchPolicy1.conf", import.meta.url), "utf8");
  assert.match(busPolicy, /send_member="GetPolicySummary"/);
  assert.doesNotMatch(busPolicy, /send_member="ListRules"/);
});

test("network investigation keeps the same time range when retrying another page", async () => {
  const calls = [];
  const state = {mode: "history", filters: {window: "7d", decision: "BLOCKED", protocol: "TCP", port: "443",
    search: "office", application: "", destination: "", pid: "42", rule: "", destinationIp: "", destinationHost: "", processKey: ""}, expanded: new Set()};
  let fail = true;
  const context = {
    networkActivityState: state, historyQuerySequence: 0, historyQueryTimer: null,
    currentPage: "activity", NETWORK_HISTORY_PAGE_SIZE: 120, copy: String,
    renderNetworkActivityView: () => {}, app: {querySelector: () => null},
    invokeBounded: async (command, {filters}) => {
      assert.equal(command, "get_network_history");
      calls.push(filters);
      if (filters.cursor && fail) throw new Error("provider unavailable");
      return {source_state: {state: "AVAILABLE"}, events: [{event_id: filters.cursor || "first"}],
        next_cursor: filters.cursor ? null : "second"};
    },
  };
  vm.runInNewContext(source.slice(source.indexOf("function buildNetworkHistoryQuery("), source.indexOf("function scheduleNetworkHistoryLoad(")), context);
  await context.loadNetworkHistory();
  assert.equal(state.historyCursor, "second");
  await context.loadNetworkHistory(null, "older");
  assert.equal(state.historyCursor, "second");
  assert.equal(state.historyEvents[0].event_id, "first");
  fail = false;
  await context.loadNetworkHistory(null, "older");
  assert.equal(state.historyEvents[0].event_id, "second");
  await context.loadNetworkHistory(null, "newer");
  assert.equal(state.historyEvents[0].event_id, "first");
  assert.ok(calls.every(value => value.from === calls[0].from && value.to === calls[0].to && value.pid === "42"));
});

test("failed update checks and readback never imply current state", () => {
  const context = {};
  const start = source.indexOf("const UPDATE_ACTIVE_PHASES");
  const end = source.indexOf("});", start) + 3;
  const functions = source.slice(source.indexOf("function updateProviderAvailability("), source.indexOf("function overviewActivitySection("));
  vm.runInNewContext(source.slice(start, end) + "\n" + functions, context);
  assert.equal(context.updatePresentation({
    snapshot_error: "timed out", providers: {DNF5: {state: "CHECKING"}}, records: [],
  }).state, "DEGRADED");
  assert.equal(context.updatePresentation({
    transaction: {phase: "COMPLETE"}, providers: {Flatpak: {state: "DEGRADED"}}, records: [],
  }).state, "DEGRADED");
});

test("uses typed D-Bus values for Security Context JSON instead of gdbus display text", () => {
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  assert.match(rust, /use dbus::blocking::Connection;/);
  assert.match(rust, /fn security_context_json_call<A>/);
  assert.match(rust, /Connection::new_session\(\)/);
  assert.match(rust, /let member = method\s+\.rsplit\('\.'\)/);
  assert.match(rust, /\.method_call\(SECURITY_CONTEXT_BUS_NAME, member, arguments\)/);
  assert.match(rust, /security_context_json_call\(method, \(path,\)\)/);
  assert.match(rust, /security_context_json_call\(method, \(payload,\)\)/);
  assert.doesNotMatch(rust.slice(rust.indexOf("fn security_context_string_method"), rust.indexOf("fn session_gdbus_call")), /strip_prefix\("\('\"\)/);
});

test("packages deliberate Security Center deep-link destinations", () => {
  const route = readFileSync(new URL("../../data/greyward-security-center-route", import.meta.url), "utf8");
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  assert.match(route, /overview\|system\|network\|privacy\|updates\|files\|applications\|protected-data\|devices\|evidence\|recovery/);
  assert.match(route, /history\|activity\)/);
  assert.match(route, /\[\[ -n "\$event_id" && ! "\$event_id"/);
  assert.match(route, /"\$page" == "intelligence"/);
  assert.match(route, /exit 64/);
  assert.match(rust, /const SECURITY_CENTER_ROUTES: &\[&str\]/);
  assert.match(rust, /SECURITY_CENTER_ROUTES\.contains\(&value\.as_str\(\)\)/);
  assert.match(rust, /app\.emit\("security-navigation", \(\)\)/);
});

test("keeps live and historical observations dense while retaining identity cues", () => {
  assert.match(styles, /\.network-activity-row \{ min-height: 0; \}/);
  assert.match(styles, /\.network-activity-row-main \{ min-height: 52px; padding: 8px 12px/);
  assert.match(styles, /\.network-activity-details\[hidden\] \{ display: none !important; \}/);
  assert.match(styles, /\.network-activity-identity \.network-identity-logo \{ width: 28px; height: 28px/);
  assert.match(styles, /\.network-activity-row strong \{ font-size: 14px; \}/);
});

test("keeps labeled grouped navigation scrollable at the actual minimum window height", () => {
  assert.match(workspaceStyles, /\.nav-list[^}]*min-height: 0[^}]*overflow-y: auto/);
  assert.match(workspaceStyles, /\.nav-item[^}]*grid-template-columns: 20px minmax\(0, 1fr\)/);
  assert.match(workspaceStyles, /\.nav-item > span:last-child[^}]*font-size: 15px/);
  assert.match(workspaceStyles, /@media \(max-height: 760px\)/);
  assert.match(index, /workspace\.css/);
});

test("keeps device history behind backend projections", () => {
  assert.match(source, /device_history/);
  assert.match(source, /devices\.history\.newUnknown/);
  assert.match(source, /network\.activity\.historyUnavailable/);
  assert.match(source, /page === "overview"[\s\S]*invokeBounded\("get_overview"/);
});

test("Overview waits for real coverage before its initial protection projection", async () => {
  let finishCoverage;
  const envelope = guardEnvelope({protection: {health: "AVAILABLE", effective_profile: "PROTECTED"}});
  const coverage = new Promise(resolve => { finishCoverage = resolve; });
  const context = {pageDataRequests: new Map(), window: {__greywardStartupOverviewRequested: true},
    startupMarkOnce: () => {}, invokeBounded: async () => ({state: "PROTECTED"}),
    applicationSecurity: {overview: async () => ({coverage: await coverage,locks:null})}};
  vm.createContext(context);
  vm.runInContext(source.slice(source.indexOf("function getPageData("), source.indexOf("async function refreshUpdates(")), context);
  let complete = false;
  const request = context.getPageData("overview").then(value => { complete = true; return value; });
  await Promise.resolve();
  assert.equal(complete, false);
  finishCoverage(envelope);
  const result = await request;
  assert.equal(result.guard.coverage, envelope);
});

test("shares a short-lived authoritative core snapshot across read-only pages", () => {
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  assert.match(rust, /CORE_SNAPSHOT_CACHE_TTL: Duration = Duration::from_secs\(3\)/);
  assert.match(rust, /fn core_collection_for_read\(\)/);
  assert.match(rust, /fn invalidate_core_snapshot_cache\(\)/);
  assert.match(rust, /fn get_overview\(\)[\s\S]*core_collection_for_read\(\)/);
  assert.match(rust, /fn get_evidence\(\)[\s\S]*core_collection_for_read\(\)/);
  assert.match(rust, /fn get_devices\([^)]*\)[\s\S]*collect_usb_facts\(\)/);
  assert.match(rust, /fn emit_state_changed\([\s\S]*invalidate_core_snapshot_cache\(\)/);
});

test("bypasses presentation caches after mutable security actions", () => {
  assert.match(source, /await loadPage\("network", \{force: true\}\)/);
  assert.match(source, /await loadPage\("privacy", \{force: true\}\)/);
  assert.match(source, /await loadPage\("files", \{force: true\}\)/);
  assert.match(source, /pageCache\.delete\("updates"\);\s+await loadPage\("updates", \{force:true\}\)/);
  assert.match(source, /pageCache\.delete\("devices"\)/);
  assert.match(source, /getPageData\(page, force = false\)[\s\S]*`get_\$\{page\}`/);
  assert.doesNotMatch(source, /const APPLICATION_PERMISSION_CACHE/);
});

test("keeps cold provider reads page-specific and Flatpak inspection bounded", () => {
  const adapters = readFileSync(new URL("../../crates/greyward-security-backends/src/adapters.rs", import.meta.url), "utf8");
  assert.match(adapters, /pub fn collect_tpm_capability\(\)/);
  assert.match(adapters, /pub fn collect_flatpak_facts\(\)[\s\S]*thread::scope/);
  assert.match(adapters, /descriptors\.chunks\(4\)/);
  assert.match(adapters, /flatpak_permissions\(&reference, scope_flag\.as_str\(\), deadline\)/);
  assert.doesNotMatch(adapters, /flatpak_overrides\(/);
  assert.match(adapters, /let before = flatpak_commit[\s\S]*flatpak_permissions[\s\S]*let after = flatpak_commit/);
  assert.match(adapters, /pub fn collect_portal_facts\(\)[\s\S]*thread::scope/);
});

test("reuses fresh page data for navigation while refreshes still query the current state", () => {
  assert.match(source, /const PAGE_CACHE_TTL_MS = 5000/);
  assert.match(source, /const PAGE_CACHE_REUSE_ROUTES = new Set\(\["overview", "evidence"\]\)/);
  assert.match(source, /const pageDataRequests = new Map\(\)/);
  assert.match(source, /const existing = pageDataRequests\.get\(key\)/);
  assert.match(source, /request\.finally\(\(\) =>/);
  assert.match(source, /const initialCachedData = PAGE_CACHE_REUSE_ROUTES\.has\(currentPage\)[\s\S]*assessmentCurrent\(currentPage, cachedData\)[\s\S]*applicationSecurity\.live/);
  assert.doesNotMatch(source, /relatedCachedData/);
  assert.match(source, /const canReuseCachedPage = !options\.focusTarget && options\.force !== true && PAGE_CACHE_REUSE_ROUTES\.has\(currentPage\)/);
  assert.match(source, /if \(canReuseCachedPage\) \{[\s\S]*?return;/);
  assert.match(source, /pageCache\.set\(currentPage, \{data, loadedAt: Date\.now\(\)\}\)/);
  assert.match(source, /if \(canReuseCachedPage && preserveScroll && app\.querySelector/);
});

test("keeps update polling mounted and avoids full-shell reloads", () => {
  assert.match(source, /async function refreshUpdates\(\)/);
  assert.match(source, /invokeBounded\("get_updates", undefined, 12000\)/);
  assert.match(source, /frame\.innerHTML = renderContent\("updates", data\)/);
  assert.match(source, /startUpdatePolling\(\)/);
  assert.doesNotMatch(source, /setInterval\(\(\) => loadPage\("updates"\), 1500\)/);
});

test("does not show a review list when no updates are ready", () => {
  assert.match(source, /const availableSection = available\.length/);
  assert.match(source, /\n    : "";/);
  assert.doesNotMatch(source, /No updates ready/);
  assert.doesNotMatch(source, /Changes to review/);
});

test("keeps technical evidence and provider detail behind disclosure", () => {
  assert.match(source, /<details class="evidence-group">/);
  assert.match(source, /function technicalDisclosure/);
  assert.match(source, /technicalDisclosure\(copy\("updates\.sources\.title"\)/);
});

test("counts only actionable evidence findings and treats unknown as attention", () => {
  assert.match(source, /const findings = applicable\.filter[\s\S]*!\["SECURE", "PROTECTED"\]\.includes\(row\.state\)/);
  assert.match(source, /row\.accepted_deviation !== true/);
  assert.match(source, /const protectedCount = rows\.filter/);
});

test("gives system checks an explicit resolution workflow", () => {
  assert.match(i18nSource, /system\.protection\": \"System updates & checks/);
  assert.doesNotMatch(source, /class="evidence-workflow"/);
  assert.match(source, /function evidenceNextStep/);
  assert.match(source, /const remediation = row\?\.remediation/);
  assert.match(source, /copy\(remediation\.action_key, evidenceValues\(row\)\)/);
  assert.doesNotMatch(source, /const routes = \{/);
  assert.match(source, /class="evidence-resolution-card/);
  assert.doesNotMatch(source, /data-deviation-id="recovery\.readiness"/);
  assert.match(source, /get_recovery_workspace/);
});

test("TPM acknowledgement survives reload without changing posture", async () => {
  const calls = [];
  const state = {isConnected: true};
  const button = {};
  const context = {
    app: {querySelector: () => state},
    pageCache: new Map([["overview", {}]]),
    copy: String, esc: String, icon: String,
    invokeBounded: async (command) => { calls.push(command); },
  };
  vm.runInNewContext(source.slice(source.indexOf("let tpmGuideReadThisSession"), source.indexOf("function overviewMarkup(")), context);
  assert.match(context.tpmGuideMarkup("Missing", false), /data-tpm-guide-read/);
  assert.doesNotMatch(context.tpmGuideMarkup("Missing", true), /data-tpm-guide-read/);
  await context.markTpmGuideRead(button);
  assert.deepEqual(calls, ["mark_tpm_guide_read"]);
  assert.equal(state.textContent, "devices.tpm.read");
  assert.equal(button.hidden, true);
  assert.equal(context.pageCache.has("overview"), false);
});

test("shows measured firmware security attributes without routing to an empty updates page", () => {
  assert.match(source, /function firmwareSecurityAttributesMarkup/);
  assert.match(source, /row\.check_id === "system\.firmware\.hsi" \? firmwareSecurityAttributesMarkup\(row\)/);
  assert.match(source, /firmware\.attribute\.observed/);
  assert.match(i18nSource, /GREYWARD does not change firmware settings automatically/);
});

test("lets users ignore unavailable recommendations and refreshes posture", () => {
  assert.match(source, /\["REVIEW NEEDED", "ACTION REQUIRED", "UNAVAILABLE"\]/);
  assert.match(source, /evidence\.deviation\.ignore/);
  assert.match(source, /invokeBounded\("set_deviation", \{checkId: button\.dataset\.deviationId, accepted\}/);
  assert.match(source, /pageCache\.set\("overview", \{data: updatedOverview/);
  assert.match(source, /pageCache\.delete\("evidence"\)/);
  assert.match(source, /setDeviationFeedback\(workingCopy\)/);
  assert.match(source, /row\.can_ignore !== true[\s\S]*?data-acknowledge-check/);
});

test("does not present unavailable posture as if nothing needs attention", () => {
  assert.match(source, /posture\.state === "UNAVAILABLE"/);
  assert.match(source, /overview\.unavailable\.title/);
  assert.match(i18nSource, /overview\.unavailable\.title/);
});

test("keeps optional unavailable evidence visible without downgrading protected posture", () => {
  assert.match(source, /const limited = Number\(overview\.metrics\?\.unavailable/);
  assert.match(source, /overview\.limited\.title/);
  assert.match(i18nSource, /overview\.posture\.limited\.message/);
});

test("keeps Update Center responsive while provider data refreshes", () => {
  assert.match(source, /snapshot_refreshing === true/);
  assert.match(source, /updates\.message\.reading/);
  assert.match(source, /presentation\.progressKey/);
  assert.doesNotMatch(source, /transaction\.current_item \|\| "Applying/);
  assert.match(source, /pageCache\.delete\("updates"\)/);
  assert.match(source, /presentation\.transactionActive && transaction\.current_item/);
  assert.match(source, /transaction\.error/);
  assert.match(source, /updates\.diagnostic\.title/);
});

test("gives current availability precedence over historical completion", () => {
  const start = source.indexOf("const UPDATE_ACTIVE_PHASES");
  const end = source.indexOf("function updateHistoryResultKey");
  assert.ok(start >= 0 && end > start, "Updates presentation model is present");
  const context = {UPDATE_PAGE_SIZE: 100};
  context.globalThis = context;
  vm.runInNewContext(`${source.slice(start, end)}; globalThis.present = updatePresentation;`, context);
  const available = context.present({
    transaction: {phase: "COMPLETE", progress: 100},
    records: [{id: "system.dnf5.kernel.x86_64", update_available: true}],
    providers: {DNF5: {state: "AVAILABLE"}},
  });
  assert.equal(available.state, "AVAILABLE");
  assert.equal(available.action, "apply");
  assert.equal(available.progress, false);
  const complete = context.present({
    transaction: {phase: "COMPLETE", progress: 100},
    records: [{id: "system.dnf5", update_available: false}],
    providers: {DNF5: {state: "AVAILABLE"}},
  });
  assert.equal(complete.state, "COMPLETE");
  assert.equal(complete.progress, false);
});

test("exposes the same Apply-all action when only an optional provider has updates", () => {
  const start = source.indexOf("const UPDATE_ACTIVE_PHASES");
  const end = source.indexOf("function updateHistoryResultKey");
  const context = {UPDATE_PAGE_SIZE: 100};
  context.globalThis = context;
  vm.runInNewContext(`${source.slice(start, end)}; globalThis.present = updatePresentation;`, context);
  const available = context.present({
    transaction: {phase: "COMPLETE"},
    records: [{id: "application.flatpak.user.org.example.App", category: "application", update_available: true}],
    providers: {DNF5: {state: "AVAILABLE"}, Flatpak: {state: "AVAILABLE"}},
  });
  assert.equal(available.state, "AVAILABLE");
  assert.equal(available.action, "apply");
});

test("keeps one phase mapping for busy, terminal, and provider-degraded states", () => {
  const start = source.indexOf("const UPDATE_ACTIVE_PHASES");
  const end = source.indexOf("function updateHistoryResultKey");
  const context = {UPDATE_PAGE_SIZE: 100};
  context.globalThis = context;
  vm.runInNewContext(`${source.slice(start, end)}; globalThis.present = updatePresentation;`, context);
  const resolving = context.present({transaction: {phase: "RESOLVING", progress: 42}, records: [], providers: {DNF5: {state: "AVAILABLE"}}});
  assert.equal(resolving.state, "RESOLVING");
  assert.equal(resolving.progress, true);
  assert.equal(resolving.progressKey, "updates.phase.resolving");
  const degraded = context.present({transaction: {phase: "IDLE"}, records: [], providers: {DNF5: {state: "DEGRADED"}, Flatpak: {state: "AVAILABLE"}}});
  assert.equal(degraded.state, "DEGRADED");
  assert.equal(degraded.availableCount, 0);
  const unavailable = context.present({transaction: {phase: "IDLE"}, records: [], providers: {DNF5: {state: "UNAVAILABLE"}}});
  assert.equal(unavailable.state, "UNAVAILABLE");
  assert.equal(unavailable.progress, false);
  const retryRestart = context.present({transaction: {phase: "FAILED", restart_required: "REQUIRED", error: "The system did not restart."}, records: [], providers: {DNF5: {state: "AVAILABLE"}}});
  assert.equal(retryRestart.state, "FAILED");
  assert.equal(retryRestart.action, "restart");
});

test("surfaces provider failures recorded by a completed UpdateAll transaction", () => {
  const start = source.indexOf("const UPDATE_ACTIVE_PHASES");
  const end = source.indexOf("function updateHistoryResultKey");
  const context = {UPDATE_PAGE_SIZE: 100};
  context.globalThis = context;
  vm.runInNewContext(`${source.slice(start, end)}; globalThis.present = updatePresentation;`, context);
  const degraded = context.present({
    transaction: {phase: "COMPLETE", provider_results: [{provider: "fwupd", state: "DEGRADED", reason: "Firmware update failed."}]},
    records: [],
    providers: {DNF5: {state: "AVAILABLE"}},
  });
  assert.equal(degraded.state, "DEGRADED");
  assert.match(source, /transaction\.provider_results/);
  assert.match(source, /last operation/);
});

test("renders update history as an identified version/result record", () => {
  assert.match(source, /data-update-history-row/);
  assert.match(source, /item\.name \|\| item\.identity/);
  assert.match(source, /updateHistoryVersionLine\(item\)/);
  assert.match(source, /updateHistoryResultKey\(item\.result\)/);
  assert.match(source, /updates\.history\.versionsUnavailable/);
  assert.match(source, /updates\.history\.result\.unknown/);
});

test("uses explicit accessible feedback for file and DNS operations", () => {
  assert.match(source, /copy\("network\.dns\.saving"\)/);
  assert.match(i18nSource, /network\.dns\.saving/);
  assert.match(source, /copy\("file\.feedback\.openingCopy"\)/);
  assert.match(source, /id="safe-open-status" class="action-status" role="status" aria-live="polite"/);
});

test("keeps File Security focused on scan, detection, and remediation", () => {
  assert.match(source, /data-file-scan-file/);
  assert.match(source, /data-file-scan-folder/);
  assert.match(source, /data-file-scan-system/);
  assert.match(source, /file\.detections\.eyebrow/);
  assert.match(source, /data-file-quarantine/);
  assert.match(source, /data-file-restore/);
  assert.match(source, /data-file-delete/);
  assert.match(source, /file\.protection\.readyCopy/);
  assert.doesNotMatch(source, /data-file-ignore|Ignore threat/i);
});

test("keeps a durable, state-specific last scan result with its measured scope", () => {
  assert.match(source, /file\.operation\.lastEyebrow/);
  assert.match(source, /operation\.scope\?\.label/);
  assert.match(source, /operation\.ended_at \|\| operation\.started_at/);
  assert.match(source, /state === "PARTIAL"/);
  assert.match(source, /state === "CANCELLED"/);
  assert.match(source, /state === "INTERRUPTED"/);
  assert.match(source, /file\.operation\.partialCopy/);
  assert.match(source, /file\.operation\.cancelledCopy/);
  assert.match(source, /file\.operation\.failedCopy/);
  assert.match(source, /PARTIAL: "state\.partial"/);
});

test("keeps File Security action feedback visible as well as announced", () => {
  assert.match(source, /const fileSecurityState = \{starting: false, operationId: null, polling: null, pollDelayMs: 900, requestBusy: false, feedback: ""\}/);
  assert.match(source, /id="file-security-action-status" class="action-status" role="status" aria-live="polite"/);
  assert.match(source, /function setFileSecurityFeedback\(message\)/);
  assert.match(source, /file\.feedback\.restored/);
  assert.match(source, /result\?\.staging_path \|\| result\?\.restore_staging_path/);
});

test("renders File Security safely while the local status is still loading", () => {
  assert.match(source, /currentPage === "files"\s*\?\s*filesMarkup\(\{loading: true/);
  assert.match(source, /const scanAvailable = !loading/);
  assert.match(source, /file\.protection\.unavailable/);
  assert.match(source, /file\.protection\.checkingCopy/);
  assert.match(source, /A broken optional control must not strand the whole page/);
});

test("polls file scans by operation without replacing the whole page", () => {
  assert.match(source, /get_file_security_scan_status/);
  assert.match(source, /file-security-operation/);
  assert.match(source, /template\.innerHTML = fileSecurityOperationMarkup\(result\)/);
  assert.match(source, /current\?\.dataset\.fileOperation === operationId/);
  assert.doesNotMatch(source, /setInterval\(\(\) => loadPage\("files"\)/);
  assert.match(source, /pollDelayMs = Math\.min\(fileSecurityState\.pollDelayMs \+ 500, 3000\)/);
  assert.match(source, /scheduleFileSecurityPolling\(\)/);
});

test("preserves scroll position when the current page is refreshed", () => {
  assert.match(source, /const destination = normalizePage\(page\)/);
  assert.match(source, /const preserveScroll = destination === currentPage/);
  assert.match(source, /let scrollPosition = preserveScroll \? readPageScrollPosition\(\) : null/);
  assert.match(source, /function readPageScrollPosition\(\)/);
  assert.match(source, /function applyPageScroll\(position\)/);
  assert.match(source, /applyPageScroll\(scrollPosition\)/);
});

test("refreshes the mounted view in place instead of showing a loading shell", () => {
  assert.match(source, /const refreshInPlace = preserveScroll && Boolean\(app\.querySelector\("\.app-shell \.content-frame"\)\)/);
  assert.match(source, /if \(refreshInPlace\) \{\s+setRefreshBusy\(true\);/);
  assert.match(source, /app\.querySelector\("\.content-frame"\)\.innerHTML = renderContent\(currentPage, data\)/);
  assert.match(source, /function setRefreshBusy\(busy\)/);
  assert.match(source, /function bindContent\(\)/);
});

test("keeps Recovery V1 results durable, bounded, and separate from integrity verification", () => {
  assert.match(source, /backup\.status\.completed/);
  assert.match(source, /data-backup-now/);
  assert.match(source, /data-backup-verify/);
  assert.match(source, /backup\.retention\.daily/);
  assert.match(source, /data-recovery-create/);
  assert.match(source, /backup\.configure\.setup/);
  assert.match(source, /backup\.panel\.notConfigured/);
  assert.match(source, /backup\.configure\.choose/);
  assert.doesNotMatch(source, /local GREYWARD default/);
  assert.match(source, /recovery-operation-queue/);
  assert.match(source, /recovery-operation-progress/);
  assert.match(source, /backup\.operation/);
  assert.match(source, /syncRestoreSelectionLimit/);
  assert.match(source, /restore_selection_limit|selection_limit/);
  assert.doesNotMatch(source, /recoveryOperationState|setRecoveryOperationState/);
  assert.match(source, /state === "FAILED"/);
  assert.match(source, /backup\.recovery\.copy/);
});

test("keeps recovery operation wording aligned with terminal state", () => {
  assert.match(source, /operationState === "COMPLETED"/);
  assert.match(source, /backup\.operation\.completed/);
  assert.match(source, /operationState === "PREPARING" \|\| operationState === "QUEUED"/);
  assert.match(source, /backup\.operation\.preparing/);
  assert.match(source, /backup\.operation\.active/);
});

test("labels restore candidates and clears the picker after success", () => {
  assert.match(source, /result\.candidates/);
  assert.match(source, /backup\.restore\.directory/);
  assert.match(source, /backup\.restore\.file/);
  assert.match(source, /function resetRestorePicker\(\)/);
  assert.match(source, /list\.after\(feedback\)/);
  assert.match(source, /panel\.before\(feedback\)/);
  assert.match(source, /resetRestorePicker\(\);\s+setStatus\("#backup-action-status", copy\("backup\.restore\.staged"/);
  assert.match(source, /replaceChildren\(\)/);
});

test("uses typed effective application access and keeps raw grants behind disclosure", () => {
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  const backend = readFileSync(new URL("../../crates/greyward-security-backends/src/facts.rs", import.meta.url), "utf8");
  assert.match(rust, /fn normalize_application_access/);
  assert.match(rust, /resolve_flatpak_access/);
  assert.match(rust, /access_categories/);
  assert.match(rust, /review_needed_count/);
  assert.match(rust, /inventory_state/);
  assert.match(backend, /pub struct EffectiveFlatpakAccess/);
  assert.match(backend, /filesystems/);
  assert.match(backend, /support the `!permission` form/);
  assert.match(source, /applications\.inventory\.count/);
  assert.match(source, /applications\.inventory\.partialCount/);
  assert.match(source, /applications\.access\.unavailable/);
  assert.match(rust, /applications\.status\.isolation/);
  assert.match(rust, /applications\.status\.integration/);
  assert.match(source, /item\.technical/);
  assert.doesNotMatch(source, /access_summary|broad_access|home_filesystem/);
});

test("failed application reads stay unavailable and override disclosure cannot replace effective permissions", () => {
  const functions = source.slice(source.indexOf("function applicationAccessLabel("), source.indexOf("function recoveryTime("));
  for (const language of ["en", "fr"]) {
    const translations = i18nFor(language);
    const context = {
      copy: (key, values) => translations.t(key, values), esc: String,
      pageHeader: () => "", actionButton: () => "", plainSection: () => "",
      emptyState: () => "", technicalDisclosure: (title, count, body) => `<details>${body}</details>`,
    };
    vm.runInNewContext(functions, context);
    const application = {name: "Synthetic application", access_state: "UNAVAILABLE", access_categories: [], review_reasons: [], technical: {app_id: "org.example.App", effective_permissions: [], local_overrides: ["UNAPPLIED_OVERRIDE"]}};
    const payload = {inventory_state: "PARTIAL", apps: [application]};
    const unavailable = context.applicationsMarkup(payload);
    assert.ok(unavailable.includes(translations.t("applications.access.unavailableCopy")));
    assert.ok(unavailable.includes(translations.t("state.unavailable")));
    assert.ok(!unavailable.includes(translations.t("applications.scoped.copy")));
    assert.ok(!unavailable.includes("UNAPPLIED_OVERRIDE"));
    const exposed = context.applicationsMarkup({...payload, apps: [{...application, access_state: "REVIEW_NEEDED", access_categories: ["ADDITIONAL_FILES"], review_reasons: ["ADDITIONAL_FILES"]}]});
    assert.ok(exposed.includes(translations.t("applications.access.additionalFiles")));
    assert.ok(exposed.includes(translations.t("state.reviewNeeded")));
  }
});

test("keeps evidence product-first and moves implementation references into a technical record", () => {
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  assert.match(rust, /pub struct EvidenceTechnicalDetails/);
  assert.match(rust, /recorded_result/);
  assert.match(rust, /recommendation/);
  assert.match(source, /system\.checks\.technicalRecord/);
  assert.match(source, /technical\.reference/);
  assert.doesNotMatch(source, /<code>\$\{esc\(row\.check_id\)\}<\/code>/);
});

test("uses the DMS localization mechanism and product-safe privacy feedback", () => {
  const widget = readFileSync(new URL("../../../environment/session/dankmaterialshell/plugins/greywardSecure/SecureWidget.qml", import.meta.url), "utf8");
  assert.match(widget, /qsTr\("Status unavailable"\)/);
  assert.match(widget, /qsTr\("Privacy profile applied"\)/);
  assert.match(widget, /qsTr\("Privacy profile could not be applied"\)/);
  assert.doesNotMatch(widget, /actionMessage = result && result\.ok \? .*result\?\.detail/);
});

test("routes USBGuard approval through its fixed, separately confined entrypoint", () => {
  const widget = readFileSync(new URL("../../../environment/session/dankmaterialshell/plugins/greywardSecure/SecureWidget.qml", import.meta.url), "utf8");
  const policy = readFileSync(new URL("../../../environment/production/selinux/greyward-application-usbguard-approval.te", import.meta.url), "utf8");
  const authPolicy = readFileSync(new URL("../../../environment/production/selinux/greyward-application-auth.te", import.meta.url), "utf8");
  const helper = readFileSync(new URL("../../../packaging/greyward-dms/usbguard-approval.go", import.meta.url), "utf8");
  const authHelper = readFileSync(new URL("../../../packaging/greyward-dms/usbguard-approval-execute.go", import.meta.url), "utf8");
  const authShell = readFileSync(new URL("../../../security-center/packaging/application-security/authentication/assemble.py", import.meta.url), "utf8");
  assert.match(widget, /usbguardApproval: "\/usr\/libexec\/greyward-usbguard-approval"/);
  assert.match(widget, /\[usbguardApproval, String\(item\.connection_ref\), mode\]/);
  assert.match(widget, /Proc\.runCommand\(root\.processCommandId\("usb\." \+ mode \+ "\." \+ String\(item\.connection_ref\) \+ "\." \+ \(\+\+usbActionGeneration\)\)/);
  assert.match(widget, /\}, 0, 150000, root\);/);
  assert.match(widget, /const confirmed = code === 0 && result\?\.ok === true && result\?\.state === "COMPLETE"/);
  assert.doesNotMatch(widget, /code === 0 \? qsTr\("USB approval completed"\)/);
  assert.match(widget, /interval: 160000; onTriggered: \{ root\.actionPending = false; root\.actionMessage = qsTr\("Authorization timed out/);
  assert.match(widget, /Waiting for administrator approval/);
  assert.match(widget, /busy: root\.actionPending/);
  assert.doesNotMatch(widget, /call\("RequestUsbTrust"/);
  assert.match(policy, /domtrans_pattern\(greyward_guard_t, greyward_usbguard_approval_exec_t,/);
  assert.match(policy, /role system_r types greyward_usbguard_approval_t;/);
  assert.match(policy, /domtrans_pattern\(greyward_as_auth_t, greyward_usbguard_auth_approval_exec_t,/);
  assert.match(policy, /type_transition greyward_as_auth_t greyward_as_auth_runtime_t:sock_file/);
  assert.match(policy, /greyward_usbguard_auth_ipc_t:sock_file \{ getattr open write \}/);
  assert.match(policy, /greyward_usbguard_approval_t greyward_as_auth_t:unix_stream_socket connectto/);
  assert.match(policy, /allow greyward_as_auth_t greyward_usbguard_auth_approval_t:process2 nnp_transition;/);
  assert.match(policy, /allow greyward_usbguard_auth_approval_t usbguard_t:dbus send_msg/);
  assert.match(policy, /allow usbguard_t greyward_usbguard_auth_approval_t:dbus send_msg/);
  assert.doesNotMatch(policy, /greyward_usbguard_approval_t usbguard_t:dbus send_msg/);
  assert.doesNotMatch(policy, /greyward_usbguard_approval_t auth_approval_exec_t:file \{ entrypoint map read execute \}/);
  assert.doesNotMatch(policy, /allow greyward_guard_t usbguard_t:dbus send_msg/);
  assert.doesNotMatch(policy, /allow greyward_as_auth_t usbguard_t:dbus send_msg/);
  assert.doesNotMatch(authPolicy, /usbguard_t:dbus send_msg/);
  assert.match(helper, /os\.Args\[2\] != "once"/);
  assert.match(helper, /os\.Args\[2\] != "always"/);
  assert.match(helper, /"\/usr\/bin\/qs"/);
  assert.match(helper, /"requestUsbTrust"/);
  assert.match(helper, /"usbTrustStatus"/);
  assert.match(helper, /"usbguard-approval", "readiness\.json"/);
  assert.doesNotMatch(helper, /authentication-ready\.json/);
  assert.match(authShell, /function requestUsbTrust\(reference: string, mode: string, requestId: string\)/);
  assert.match(authShell, /PolkitService\.agent\?\.isRegistered !== true/);
  assert.match(authShell, /"\/usr\/libexec\/greyward-usbguard-auth-approval"/);
  assert.match(authHelper, /syscall\.Exec\("\/usr\/bin\/python3", argv, os\.Environ\(\)\)/);
  assert.doesNotMatch(helper, /sh -c|bash -c/);
});

test("keeps Privacy profile transitions authoritative and single-flight", () => {
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  const helper = readFileSync(new URL("../../crates/greyward-security-backends/src/bin/greyward-security-profile.rs", import.meta.url), "utf8");
  assert.match(source, /const privacyState = \{feedback: "", (?:exportPath: "", )?profilePending: null/);
  assert.match(source, /data-privacy-profile-state/);
  assert.match(source, /if \(privacyState\.profilePending \|\| !\["STANDARD", "PRIVATE", "TRAVEL"\]/);
  assert.match(source, /result\?\.ok !== true \|\| confirmed !== target/);
  assert.match(source, /loadPage\("privacy", \{force: true\}\)/);
  assert.match(source, /pageCache\.delete\("privacy"\)/);
  assert.match(source, /data-profile-pending/);
  assert.match(rust, /pub profile: Option<String>/);
  assert.match(rust, /confirmed_profile\.as_deref\(\) == Some\(target\.as_str\(\)\)/);
  assert.match(helper, /fn failed_state_payload/);
  assert.match(helper, /payload\["effective_state"\]/);
});

test("keeps Privacy export destination feedback visible and failure-safe", () => {
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  assert.match(source, /privacy\.local\.exported/);
  assert.match(source, /const path = String\(result\.path \|\| ""\)\.trim\(\)/);
  assert.match(source, /The export completed without a returned destination/);
  assert.match(source, /privacyState\.feedback = privacyActionError/);
  assert.doesNotMatch(source, /window\.setTimeout\(\(\) => loadPage\("privacy"\)/);
  assert.match(rust, /pub path: Option<String>/);
  assert.match(rust, /path: Some\(path\.to_string_lossy\(\)\.into_owned\(\)\)/);
});

test("separates confirmed DMS display freshness from evidence and action authority", () => {
  const widget = readFileSync(new URL("../../../environment/session/dankmaterialshell/plugins/greywardSecure/SecureWidget.qml", import.meta.url), "utf8");
  assert.match(widget, /items: showingSnapshot \? presentation\.notification_items \|\| \[\]/);
  assert.match(widget, /activities: showingSnapshot \? presentation.activity/);
  assert.match(widget, /readonly property bool fresh: freshnessLeaseValid/);
  assert.match(widget, /readonly property bool showingSnapshot: displayFresh \|\| requestPending/);
  assert.match(widget, /Date.parse\(presentation.fresh_until/);
  assert.match(widget, /Date.parse\(presentation.display_fresh_until \|\| presentation.fresh_until/);
  assert.match(widget, /if \(!freshnessLeaseValid \|\| actionPending\) return;/);
  assert.match(widget, /Current security status cannot be confirmed/);
  assert.match(widget, /const nextFreshUntil = Date.parse\(next\.fresh_until \|\| ""\)/);
  assert.match(widget, /initialized = Number\.isFinite\(nextFreshUntil\)/);
  assert.match(widget, /Reading security status/);
});

test("uses the native DMS subscription for live privacy capsule changes", () => {
  const widget = readFileSync(new URL("../../../environment/session/dankmaterialshell/plugins/greywardSecure/SecureWidget.qml", import.meta.url), "utf8");
  assert.match(widget, /dbusSubscribe\("session", busName, objectPath, busName, "ShellSummaryChanged"/);
  assert.match(widget, /call\("GetShellPresentation"/);
  assert.match(widget, /onDbusSignalReceived/);
  assert.match(widget, /previousIds/);
  assert.match(widget, /interval: 10000; onTriggered: root.attentionId = ""/);
  assert.match(widget, /duration: root.reducedMotion \? 0 : 200/);
  assert.match(widget, /greyward-security-status/);
  assert.match(widget, /liveIcons.slice\(0,2\)/);
  assert.match(widget, /Layout.minimumHeight: 34/);
  assert.match(widget, /capsuleWatchdogIntervalMs: 5000/);
  assert.match(widget, /readonly property bool freshnessLeaseValid/);
  assert.match(widget, /readonly property bool fresh: freshnessLeaseValid/);
  assert.match(widget, /readonly property bool showingSnapshot: displayFresh \|\| requestPending/);
  assert.match(widget, /if \(!freshnessLeaseValid \|\| actionPending\) return;/);
  assert.match(widget, /const eligibleItems = next\.notification_items \|\| \[\]/);
  assert.match(widget, /root\.items\.slice\(0,1\)/);
  assert.doesNotMatch(widget, /notificationStabilityMs|deferredAttentionSince|item\.notification_stability_seconds/);
  assert.doesNotMatch(widget, /gdbus monitor|notify-send/);
});

test("protected DMS reads only aggregate system posture when its private session bus has no Context service", () => {
  const widget = readFileSync(new URL("../../../environment/session/dankmaterialshell/plugins/greywardSecure/SecureWidget.qml", import.meta.url), "utf8");
  const busPolicy = readFileSync(new URL("../../packaging/application-security/systems.mantis.greyward.ApplicationSecurity1.conf", import.meta.url), "utf8");
  const broker = readFileSync(new URL("../../crates/greyward-application-security/src/development_bus.rs", import.meta.url), "utf8");
  assert.match(widget, /gdbus", "call", "--system"/);
  assert.match(widget, /ApplicationSecurity1\.GetSystemPosture/);
  assert.match(widget, /greyward\.security\.system-posture\/v1/);
  assert.match(widget, /items: \[\], notification_items: \[\], activity: \[\], details: \[\], operations: \[\]/);
  assert.match(widget, /root\.applyProtectedDesktopPosture\(posture\)/);
  assert.match(widget, /Math\.min\(previousDisplayUntil, now \+ 12000\)/);
  assert.match(widget, /The last confirmed status is shown\. Actions are paused/);
  assert.match(widget, /items: \[\], notification_items: \[\], activity: \[\], details: \[\], operations: \[\]/);
  assert.match(busPolicy, /send_member="GetSystemPosture"/);
  assert.match(broker, /<method name="GetSystemPosture"><arg type="s" direction="out"\/><\/method>/);
  assert.match(broker, /fn system_posture_projection/);
  assert.match(broker, /SYSTEM_POSTURE_INITIAL_DISPLAY_GRACE: Duration = Duration::from_secs\(20\)/);
  assert.match(broker, /SYSTEM_POSTURE_INITIAL_DISPLAY_GRACE\n/);
});

test("cleans up local request timers and bounds Security Context D-Bus calls", () => {
  assert.match(source, /function invokeBounded/);
  assert.match(source, /clearTimer: \(timer\) => window\.clearTimeout\(timer\)/);
  assert.doesNotMatch(source, /Promise\.race\(\[/);
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  assert.match(rust, /fn update_center_dbus_method\(method: &str\)/);
  assert.match(rust, /org\.greyward\.Update1/);
  assert.match(rust, /SECURITY_CONTEXT_CALL_TIMEOUT/);
  assert.match(rust, /const FAST_HELPER_TIMEOUT_SECONDS: u64 = 20/);
  assert.match(rust, /Command::new\("\/usr\/bin\/timeout"\)/);
  assert.match(rust, /matches!\(output\.status\.code\(\), Some\(124 \| 137\)\)/);
  const widget = readFileSync(new URL("../../../environment/session/dankmaterialshell/plugins/greywardSecure/SecureWidget.qml", import.meta.url), "utf8");
  assert.match(widget, /requestGeneration/);
  assert.match(widget, /requestTimeout/);
  assert.match(widget, /"--timeout", "6"/);
});

test("keeps update cancellation and package labels truthful", () => {
  const updates = readFileSync(new URL("../../security-context/greyward_security_context/update_center_bus.py", import.meta.url), "utf8");
  assert.match(updates, /"cancellable": False/);
  assert.match(updates, /def package_progress_label\(nevra\)/);
  assert.match(updates, /return f"Updating \{name\}\."/);
  assert.match(updates, /if current\.get\("cancellable"\) is not True:/);
  assert.match(source, /transaction\.cancellable === true/);
});

test("makes wrong Restic passphrases actionable without exposing them", () => {
  assert.match(source, /copy\("feedback\.passphrase"/);
  assert.match(source, /message\.includes\("wrong password"\)/);
  assert.doesNotMatch(source, /password.*console\.(log|warn|error)/i);
});

test("explains missing Polkit authorization for privileged recovery actions", () => {
  assert.match(source, /authentication agent/);
  assert.match(source, /create_recovery_point/);
  assert.match(source, /controlling terminal/);
  assert.match(source, /feedback\.authorizationSession/);
});

test("primary navigation retains its selected parent for contextual destinations", () => {
  const context = {primaryNav: [["system", "System", "shield"], ["network", "Network", "network"]], pageParents: {files: "system", activity: "network"}, normalizePage: (page) => page === "system" ? "evidence" : page, currentPage: "files", esc: String, t: String, icon: () => ""};
  vm.runInNewContext(source.slice(source.indexOf("function primaryNavMarkup("), source.indexOf("function shell(")), context);
  for (const [page, parent] of [["files", "system"], ["evidence", "system"], ["activity", "network"]]) {
    context.currentPage = page;
    const html = context.primaryNavMarkup();
    const selected = html.match(/<button[^>]*class="nav-item active"[^>]*>/g);
    assert.equal(selected.length, 1);
    assert.ok(selected[0].includes(`data-page="${parent}"`));
    assert.match(selected[0], /aria-label=/);
  }
});

test("recovery queue shows real pending work without inventing an idle checklist", () => {
  const context = {copy: String, esc: String, status: String, stateLabel: String, backupProblemCopy: String, recoveryOperationLabels: {backup_now: ["Backup", "Copy"], verify_backup: ["Verify", "Check"]}};
  vm.runInNewContext(source.slice(source.indexOf("function recoveryQueueItem("), source.indexOf("function recoveryMarkup(")), context);
  assert.equal(context.recoveryQueueMarkup({}), "");
  assert.equal(context.recoveryQueueMarkup({backup: {operation: {kind: "BACKUP", state: "COMPLETED"}}}), "");
  for (const state of ["QUEUED", "PREPARING", "RUNNING"]) {
    const html = context.recoveryQueueMarkup({backup: {configured: true, destination_available: true, repository_available: true, operation: {kind: "BACKUP", state}}});
    assert.equal((html.match(/<article/g) || []).length, 1);
    assert.match(html, /role="progressbar"/);
    assert.ok(html.includes(state));
  }
});

test("file review keeps missing sources unresolved and allows review copies to be scanned again", () => {
  const context = {copy: String, esc: String, icon: () => "", status: String, stateLabel: String, localizedTime: String, pageHeader: () => "", actionButton: (a,b,c,attrs) => `<button ${attrs}>${a}</button>`, emptyState: (a) => a, technicalDisclosure: (title,count,body) => `<details><summary>${title}</summary>${body}</details>`, fileSecurityState: {feedback: ""}, fileSecurityOperationMarkup: () => "ACTIVE_SCAN", activityMarkup: () => ""};
  context.i18n = {locale:"en"};
  vm.runInNewContext(source.slice(source.indexOf("function formatDefinitionAge("), source.indexOf("function privacyMarkup(")), context);
  assert.match(context.formatDefinitionAge(20), /^20\s*s/);
  assert.match(context.formatDefinitionAge(61), /^1\s*min/);
  context.i18n.locale = "fr";
  assert.match(context.formatDefinitionAge(90000), /^1\s*j\s+1\s*h/);
  const data = {state: "AVAILABLE", clamav: {status: "CURRENT", engine_version: "1"}, detections: [{state: "DELETED", detection_name: "Old deleted", detection_id: "old"}, {state: "DETECTED", detection_name: "Unresolved", detection_id: "pending"}, {state: "QUARANTINED", detection_name: "Contained", detection_id: "contained"}]};
  const html = context.filesMarkup({...data, administrator:true});
  const ordinary = context.filesMarkup({...data, administrator:false});
  assert.doesNotMatch(ordinary, /data-file-(restore|delete|quarantine|scan-system)/);
  assert.match(ordinary, /file.adminHint/);
  assert.ok(html.indexOf("Unresolved") < html.indexOf("Old deleted"));
  assert.match(html, /<details><summary>design.files.resolved<\/summary>[\s\S]*Old deleted/);
  assert.match(html, /data-file-quarantine="pending"/);
  const candidate = {state:"DETECTED", detection_id:"det-1", file_hash:"a".repeat(64), source_status:"PRESENT", detection_name:"Test", exception_eligible:true};
  const draw = (administrator, changes) => context.filesMarkup({...data,administrator,detections:[{...candidate,...changes}]});
  assert.doesNotMatch(draw(false, {}), /data-file-review/);
  assert.doesNotMatch(draw(true, {file_hash:null}), /data-file-review/);
  assert.doesNotMatch(draw(true, {exception_eligible:undefined}), /data-file-review/);
  assert.doesNotMatch(draw(true, {exception_eligible:false}), /data-file-review/);
  assert.match(draw(true, {}), /data-decision="ALLOW_24H"/);
  assert.match(draw(true, {allowed_until:"2099-01-01T00:00:00Z",source_status:"MISSING"}), /data-decision="REVOKE"/);
  assert.doesNotMatch(draw(true, {allowed_until:"2000-01-01T00:00:00Z"}), /data-decision="REVOKE"/);
  assert.match(html, /data-file-restore="contained"/);
  assert.match(html, /data-file-delete="contained"/);
  const historyStart = html.indexOf('<details><summary>design.files.resolved');
  assert.ok(html.indexOf('Contained') > historyStart);
  const handled = context.filesMarkup({...data, detections: [data.detections[0], data.detections[2], {state: 'DETECTED', source_status: 'MISSING', detection_name: 'Missing source', detection_id: 'missing'}]});
  assert.match(handled, /file.protection.review/);
  assert.doesNotMatch(handled, /data-file-quarantine="missing"/);
  const review = context.filesMarkup({...data, clamav: {...data.clamav, definitions_state:"CURRENT", database_age_seconds:3},
    detections:[{state:"RESTORED", restore_staging_path:"/home/review/sample", detection_id:"copy"}]});
  assert.match(review, /data-file-recheck="\/home\/review\/sample"/);
  assert.match(handled, /SOURCE_MISSING/);
  for (const item of [{state: 'DETECTED', source_status: 'UNKNOWN'}, {state: 'QUARANTINE_FAILED', source_status: 'MISSING'}, {state: 'RESTORED'}, {state: 'RESTORE_FAILED'}, {state: 'DELETE_FAILED'}]) {
    const unresolved = context.filesMarkup({...data, detections: [{...item, detection_name: 'Needs action', detection_id: 'retry'}]});
    assert.match(unresolved, /file.protection.review/);
    assert.doesNotMatch(unresolved, /design.files.resolved/);
  }
  const active = context.filesMarkup({...data, active_scan: {state: "RUNNING"}});
  assert.ok(active.indexOf("ACTIVE_SCAN") < active.indexOf("Unresolved"));
  assert.equal((active.match(/id="file-security-action-status"/g) || []).length, 1);
  const unavailable = context.filesMarkup({state: "UNAVAILABLE"});
  assert.match(unavailable, /disabled aria-disabled="true" data-file-scan-file/);
});

test("busy buttons keep their original label through repeated refresh requests", () => {
  const context = {};
  const start = source.indexOf("function beginButton(");
  vm.runInNewContext(source.slice(start, source.indexOf("async function probeNetwork(", start)), context);
  const classes = new Set();
  const button = {innerHTML: "Refresh", dataset: {}, disabled: false, classList: {contains: (x) => classes.has(x), add: (x) => classes.add(x), remove: (x) => classes.delete(x)}, setAttribute() {}, removeAttribute() {}, querySelector() {return null;}};
  context.beginButton(button, "Refreshing");
  button.innerHTML = "Refreshing";
  context.beginButton(button, "Refreshing again");
  context.endButton(button);
  assert.equal(button.innerHTML, "Refresh");
  assert.equal(button.disabled, false);
  button.disabled = true;
  context.beginButton(button, "Reading");
  context.endButton(button);
  assert.equal(button.disabled, true, "an unavailable action stays unavailable after a refresh");
  context.endButton(button);
  assert.equal(button.disabled, true, "ending an unrelated refresh must not enable an unavailable action");
});

test("manual refresh feedback expires and yields immediately to another request", () => {
  const timers = new Set(), classes = new Set();
  const glyph = {innerHTML:"arrow"};
  const label = {textContent:"Actualiser", setAttribute(){}, removeAttribute(){}};
  const button = {
    dataset:{}, isConnected:true, disabled:false, setAttribute(){}, removeAttribute(){},
    querySelector: key => key === ".action-icon" ? glyph : label,
    classList:{contains:k=>classes.has(k),add:k=>classes.add(k),remove:k=>classes.delete(k)},
    get innerHTML(){return glyph.innerHTML + "/" + label.textContent;},
    set innerHTML(value){[glyph.innerHTML, label.textContent] = value.split("/");},
  };
  const context = vm.createContext({app:{querySelector:()=>button}, icon:k=>k, copy:k=>k,
    window:{setTimeout(fn){timers.add(fn);return fn;},clearTimeout:fn=>timers.delete(fn)}});
  vm.runInContext(source.slice(source.indexOf("const refreshFeedback ="),source.indexOf("function setRefreshBusy(")) +
    source.slice(source.indexOf("function beginButton("),source.indexOf("async function reviewUpdates(")), context);
  context.confirmRefresh();
  assert.equal(button.innerHTML, "check/ui.refreshed");
  [...timers][0]();
  assert.equal(button.innerHTML, "arrow/Actualiser");
  context.confirmRefresh();
  context.beginButton(button, "Lecture");
  assert.equal(timers.size, 0);
  assert.equal(label.textContent, "Lecture");
  context.confirmRefresh();
  assert.equal(timers.size, 0);
  context.endButton(button);
  assert.equal(button.innerHTML, "arrow/Actualiser");
});

test("disclosure continuity distinguishes identical labels in different applications", () => {
  const context = {};
  vm.runInNewContext(source.slice(source.indexOf("function disclosureKey("), source.indexOf("function captureViewState(")), context);
  const details = (owner) => ({querySelector: () => ({querySelector: () => ({textContent: "Technical details"})}), closest: (selector) => selector === "[data-view-key]" ? {dataset: {viewKey: owner}} : null});
  assert.notEqual(context.disclosureKey(details("Brave:user")), context.disclosureKey(details("Office:user")));
  assert.equal(context.disclosureKey(details("Brave:user")), context.disclosureKey(details("Brave:user")));
});

test("modal decisions default to cancel and survive application rerenders", async () => {
  let dialog, closeHandler, focused = false;
  const trigger = {isConnected: true, focus: () => {focused = true;}};
  const context = {requestSequence: 11, copy: String, esc: String, icon: () => "", document: {activeElement: trigger, querySelector: () => null, createElement: () => (dialog = {setAttribute() {}, addEventListener: (event, handler) => {closeHandler = handler;}, showModal() {}, remove() {}}), body: {append() {}}}};
  vm.runInNewContext(source.slice(source.indexOf("function confirmAction("), source.indexOf("function viewControlKey(")), context);
  const canceled = context.confirmAction("Clear", "Cannot undo", "Clear", true);
  assert.match(dialog.innerHTML, /value="cancel" autofocus/);
  dialog.returnValue = "cancel"; closeHandler();
  assert.equal(await canceled, false);
  assert.equal(focused, true);
  const confirmed = context.confirmAction("Scan", "Scan files", "Scan");
  dialog.returnValue = "confirm"; closeHandler();
  assert.equal(await confirmed, true);
  const leaving = context.confirmAction("Delete", "Cannot undo", "Delete", true);
  context.requestSequence++;
  dialog.returnValue = "confirm"; closeHandler();
  assert.equal(await leaving, false, "late confirmation cannot follow a new page request");
});

test("privacy IPC dispatch runs off the window thread without changing the typed boundary", () => {
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  assert.match(rust, /#\[tauri::command\(async\)\]\s*fn set_privacy_profile\(/);
  assert.match(rust, /#\[tauri::command\(async\)\]\s*fn get_privacy\(/);
  assert.doesNotMatch(index, /id="app" aria-live/);
});


test("page collection is dispatched off the window thread", () => {
  const rust = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  for (const name of ["get_overview", "get_evidence", "get_filesecurity", "get_devices", "get_applications", "get_updates", "get_network_protection", "get_network_activity", "get_threat_protection", "get_secure_dns", "get_security_center_digest",
    "get_network_history", "query_telemetry", "get_related_telemetry", "get_file_context", "get_file_security_scan_status", "get_provenance"]) {
    assert.ok(rust.replace(/\r\n/g, "\n").includes(`#[tauri::command(async)]\nfn ${name}(`), name);
  }
});

 test("functional service marks never invent brands or grant identity to unknown processes", () => {
  const context = {localNetworkIcon: () => "", icon: name => `<svg data-kind="${name}"></svg>`,
    esc: String, identityInitial: () => "", identityColor: () => 0};
  vm.runInNewContext(source.slice(source.indexOf("function networkIdentityMark"), source.indexOf("function stateLabel")), context);
  assert.match(context.networkIdentityMark("application", "/usr/lib/systemd/systemd-resolved"), /data-kind="resolver"/);
  assert.match(context.networkIdentityMark("application", "chronyd"), /data-kind="clock"/);
  assert.match(context.networkIdentityMark("application", "unknown-resolver-tool"), /data-kind="applications"/);
  assert.match(context.networkIdentityMark("destination", "systemd-resolved"), /data-kind="globe"/);
});

test("accepted limitation rows preserve their measured status and explain acceptance", () => {
  const english=i18nFor("en-US");
  const context={tone:()=>"neutral", esc:String, copy:english.t,
    status:value=>`<span>${value}</span>`, evidenceCopy:(row,key)=>row[key]||"Evidence",
    evidenceNextStep:()=>"", deviationAction:()=>""};
  const start=source.indexOf("function evidenceResolutionMarkup(row)");
  const end=source.indexOf("function evidenceTechnicalMarkup",start);
  vm.runInNewContext(source.slice(start,end),context);
  const row={state:"ACTION REQUIRED",accepted_deviation:true};
  const accepted=context.evidenceResolutionMarkup(row);
  assert.match(accepted,/ACTION REQUIRED/);
  assert.match(accepted,/Accepted limitation/);
  assert.doesNotMatch(accepted,/PROTECTED/);
  assert.doesNotMatch(context.evidenceResolutionMarkup({...row,accepted_deviation:false}),/Accepted limitation/);
});

test("VPN ownership UI describes observations without a verified security tone", () => {
  const english=i18nFor("en-US");
  const context={esc:String,copy:english.t,icon:()=>"",technicalDisclosure:(_title,_count,body)=>body};
  const start=source.indexOf("function secureDnsMarkup(dns)");
  const end=source.indexOf("\nfunction ",start+1);
  vm.runInNewContext(source.slice(start,end),context);
  const html=context.secureDnsMarkup({effective_policy:"VPNOwned",effective_owner:"VPN",effective_transport:"VPNTunnel",validation:"Unknown"});
  assert.match(html,/VPN tunnel detected/);
  assert.match(html,/have not been verified/);
  assert.match(html,/tone-neutral/);
  assert.doesNotMatch(html,/tone-positive|VPNProtected|Measured by VPN/);
});

test("network observation identifies unavailable evidence and keeps real zeroes distinct", () => {
  const english = i18nFor("en-US");
  const state = {mode: "live", state: "UNAVAILABLE", summary: {total: 5}, events: []};
  const context = {copy: english.t, esc: String, status: () => "", networkActivityState: state,
    networkActivitySource: () => state.events, networkActivityMatches: () => true,
    emptyState: (title, detail) => title + " " + detail};
  vm.runInNewContext(source.slice(source.indexOf("function networkActivityRowsMarkup"), source.indexOf("function networkSeveritySortLabel")), context);
  assert.match(context.networkActivityRowsMarkup(), /Unavailable/);
  assert.doesNotMatch(context.networkActivitySummaryMarkup(), /<strong>[05]<\/strong>/);
  state.state = "OPERATING";
  assert.match(context.networkActivityRowsMarkup(), /No recent connections/);
  assert.match(context.networkActivitySummaryMarkup(), /<strong>5<\/strong>/);
  state.summary = {total:5, allowed:5, blocked:1, unknown:0};
  assert.match(context.networkActivityRowsMarkup(), /Unavailable/);
});

test("changing the network risk order keeps the current history page and filters", () => {
  const button = {setAttribute(name, value) {this[name] = value;}};
  let renders = 0;
  const context = {
    app: {querySelector: selector => selector === "[data-network-severity-sort]" ? button : null,
      querySelectorAll: () => []},
    behavioral: {bind() {}}, networkSeveritySort: false, copy: () => "Risk /6",
    renderNetworkActivityView: () => {renders++;},
  };
  const label = source.slice(source.indexOf("function networkSeveritySortLabel"), source.indexOf("function networkActivityLegendMarkup"));
  const bind = source.slice(source.indexOf("function bindNetworkActivityContent"), source.indexOf("function networkActivityMarkup"));
  vm.runInNewContext(label + bind, context);
  context.bindNetworkActivityContent();
  button.onclick();
  assert.equal(button["aria-pressed"], "true");
  assert.equal(button.textContent, "Risk /6 ↓");
  assert.equal(renders, 1);
});

test("posture expires at its deadline and needs evidence and a plausible timestamp", () => {
  const now = Date.parse("2026-12-01T10:00:00Z");
  const stamp = offset => new Date(now + offset).toISOString();
  const context = {Date: {parse: Date.parse, now: () => now}};
  vm.runInNewContext(source.slice(source.indexOf("function assessmentDeadline("), source.indexOf("function domainEmblem(")),context);
  const overview = {posture:{evaluated_at:stamp(-100),fresh_until:stamp(1)}, domains:[{}]};
  assert.equal(context.assessmentCurrent("overview",overview),true);
  assert.equal(context.assessmentCurrent("overview",{...overview,domains:[]}),false);
  for (const change of [{fresh_until:stamp(0)}, {fresh_until:null}, {evaluated_at:stamp(1)}]) {
    assert.equal(context.assessmentCurrent("overview",{...overview,posture:{...overview.posture,...change}}),false);
  }
  const check = rows => context.assessmentCurrent("evidence", {generated_at:stamp(-1), sections:[{rows}]});
  const valid = {technical:{fresh_until:stamp(500)}};
  assert.equal(check([valid]),true);
  assert.equal(check([]),false);
  assert.equal(check([valid,{}]),false);
  assert.equal(check([valid,{technical:{fresh_until:stamp(-1)}}]),false);
});

test("only complete coverage with explicit counters is a clean scan", () => {
  const context = {copy:String,esc:String,icon:()=>"",stateLabel:String,status:(_,tone)=>tone,recoveryTime:String};
  vm.runInNewContext(source.slice(source.indexOf("function fileSecurityOperationMarkup("), source.indexOf("function filesMarkup(")),context);
  const result = {state:"COMPLETED",files_inspected:3,detection_count:0,error_count:0,skipped_count:0};
  const render = changes => context.fileSecurityOperationMarkup({...result,...changes});
  assert.match(render({}), /file.operation.cleanCopy/);
  assert.match(render({detection_count:1}), /file.operation.detectedCopy/);
  for (const delta of [{files_inspected:0},{detection_count:null},{files_inspected:1.5},{error_count:1},{skipped_count:1},{skipped_count:undefined},{state:"CANCELLED"}]) {
    assert.doesNotMatch(render(delta), /file.operation.cleanCopy|positive/);
  }
});

test("updates distinguish incomplete checks, held packages and separate firmware approval", () => {
  const context = {UPDATE_PAGE_SIZE:100};
  vm.runInNewContext(source.slice(source.indexOf("const UPDATE_ACTIVE_PHASES"), source.indexOf("function updateHistoryResultKey")),context);
  const baseline = {providers:{DNF5:{state:"AVAILABLE"}},records:[]};
  const present = extra => context.updatePresentation({...baseline,...extra});
  assert.equal(present({}).state,"CURRENT");
  for (const change of [{records:null},{snapshot_error:"timeout"},{providers:{DNF5:{state:"UNKNOWN"}}}]) {
    assert.equal(present(change).state,"DEGRADED");
  }
  const firmware = {category:"firmware",update_available:true};
  const held = {update_available:true,metadata:{compatibility_hold:true}};
  assert.equal(present({records:[held]}).state,"HELD");
  const fix = {...held,update_available:false,security_relevance:"SECURITY_FIX"};
  for (const update_window of ["QUIET","NOTIFY","REVIEW","UNKNOWN",undefined]) {
    const base = {update_window,records:[fix]};
    assert.equal(present(base).state, ["QUIET","NOTIFY"].includes(update_window) ? "HELD" : "REVIEW");
    assert.equal(present({...base,records:[fix,{update_available:true}]}).action,"apply");
    assert.equal(present({...base,transaction:{phase:"FAILED"}}).state,"FAILED");
    assert.equal(present({...base,snapshot_error:"timeout"}).state,"DEGRADED");
    assert.equal(present({...base,transaction:{phase:"READY_TO_RESTART"}}).action,"restart");
  }
  const installable = {update_available:true, provider:"DNF5", category:"system"};
  for (const update_window of ["QUIET","NOTIFY","REVIEW"]) {
    const ready = present({records:[installable,held],update_window});
    assert.equal(ready.action,"apply");
    assert.equal(ready.stateKey,update_window === "REVIEW" ? "updates.phase.review" : "updates.phase.available");
  }
  assert.equal(present({records:[firmware,held]}).ordinaryCount,0);
  assert.equal(present({records:[firmware,held]}).action,"check");
  assert.equal(present({records:[firmware,{update_available:true}]}).ordinaryCount,1);
});

test("network chart keeps partial endpoints and does not infer a verdict", () => {
  const context = {};
  vm.runInNewContext(readFileSync(new URL("./activity-chart.js", import.meta.url), "utf8"), context);
  const chart = context.GREYWARD_ACTIVITY_CHART;
  const buckets = Array.from({length:31}, () => ({total:0,allowed:0,blocked:0,unknown:0}));
  buckets[0] = {total:5,allowed:2,blocked:1,unknown:2};
  buckets[1] = {total:3,allowed:2,blocked:0,unknown:0};
  buckets[2] = {total:-2};
  buckets[30] = {total:10};
  const points = chart.series({buckets});
  assert.equal(points.length,31);
  assert.equal(points[0].split,true);
  assert.equal(points[1].split,false);
  assert.equal(points[2],null);
  assert.equal(points[30].split,false);
  const html = chart.preview({buckets},String,String);
  assert.match(html,/class="denied" style="height:10%"/);
  assert.match(html,/class="unsplit" style="height:100%"/);
  assert.doesNotMatch(html,/NaN|undefined/);
  assert.equal(chart.preview({buckets:[null]},String,String),"");
});

test("paused observations cannot present a live health claim or hide the loss of service", () => {
  const state = {mode:"live",paused:true,state:"UNAVAILABLE",frozen:{
    state:"OPERATING",summary:{total:9,blocked:2,allowed:6,unknown:1}
  }};
  const c = {networkActivityState:state, copy:i18nFor("en-US").t,esc:String,status:(_,color)=>color};
  for (const [a,b] of [["networkActivitySummaryMarkup","networkSeveritySortLabel"],["networkActivityStatusText","networkActivityProtocolOptionsMarkup"]]) {
    vm.runInNewContext(source.slice(source.indexOf("function "+a),source.indexOf("function "+b)),c);
  }
  assert.match(c.networkActivityStatusText(),/Unavailable/i);
  assert.match(c.networkActivitySummaryMarkup(),/data-state="PAUSED"/);
  assert.doesNotMatch(c.networkActivitySummaryMarkup(),/positive|>Active</);
  state.frozen=null;
  state.paused=false;
  state.state="OPERATING";
  state.summary={total:10,blocked:8,allowed:6,unknown:0};
  assert.match(c.networkActivitySummaryMarkup(),/data-state="UNAVAILABLE"/);
  assert.match(c.networkActivityStatusText(),/Unavailable/i);
});

test("firmware reviews require device, release and explicit safety requirements", () => {
  const c={};
  vm.runInNewContext(source.slice(source.indexOf("function validFirmwareOffers"),source.indexOf("function beginUpdateCommand")),c);
  const good={id:"a".repeat(64),name:"UEFI",current_version:"1",target_version:"2",shutdown:false,restart:true,ac_power:true};
  assert.equal(c.validFirmwareOffers([good]),true);
  assert.equal(c.validFirmwareOffers([good,good]),false);
  for(const delta of [{id:"invalid"},{name:" "},{target_version:null},{current_version:""},{ac_power:null},{restart:1},{shutdown:undefined}]) {
    assert.equal(c.validFirmwareOffers([{...good,...delta}]),false);
  }
});

test("firmware review is single use and expires on either clock before authorization", async () => {
  const id="a".repeat(64), calls=[];
  const button={dataset:{firmwareInstall:id},isConnected:true,disabled:false};
  const c={currentPage:"updates", requestSequence:1, updateCommandBusy:false,
    app:{querySelectorAll:()=>[button],querySelector:()=>null},window:{clearTimeout(){}},firmwareTimer:null,
    copy:String, Date:{now:()=>200},performance:{now:()=>300},beginButton(){},endButton(){},
    invokeBounded:async (command,args)=>{calls.push([command,args.reviewId]);return {phase:"AUTHENTICATING"};},
    startUpdatePolling(){},refreshUpdates:async()=>{}};
  vm.runInNewContext(source.slice(source.indexOf("const FIRMWARE_REVIEW_MS"),source.indexOf("async function runUpdateAction")),c);
  for (const [deadline,until] of [[200,400],[300,300]]) {
    c.reviewedFirmware={offers:[{id}],deadline,until};
    await c.installFirmware(button);
    assert.equal(c.reviewedFirmware,null);
  }
  assert.equal(calls.length,0);
  c.reviewedFirmware={offers:[{id}],deadline:201,until:301};
  await Promise.all([c.installFirmware(button),c.installFirmware(button)]);
  assert.deepEqual(calls,[["apply_firmware_update",id]]);
  assert.equal(c.updateCommandBusy,false);
});

test("remediation requires completion for the selected detection", () => {
  const ctx = {copy: String};
  vm.runInNewContext(source.slice(source.indexOf("function requireDetectionResult("), source.indexOf("async function quarantineFileSecurityDetection(")), ctx);
  for (const state of ["DELETED", "RESTORED", "QUARANTINED"]) {
    for (const value of [null, {}, {state, detection_id:"other"}, {state:"UNAVAILABLE", detection_id:"a"}, {state:"RESTORE_PENDING", detection_id:"a"}])
      assert.throws(() => ctx.requireDetectionResult(value, "a", state));
    ctx.requireDetectionResult({state, detection_id:"a"}, "a", state);
  }
});

test("recovery comparison makes conflicts, missing evidence and update review visible", () => {
  const block = source.slice(source.indexOf("function comparisonMarkup"), source.indexOf("async function comparePoint"));
  const compare = vm.runInNewContext(block + "\ncomparisonMarkup", {copy:k=>k,esc:k=>k,status:k=>k});
  const data = {schema:"greyward.recovery.review/v1", automatic_restore:false,requires_reconciliation:true,
    encrypted_receipt:"MISMATCH", checks:{usb:"CHANGED",dns:"MATCH",network_rules:"<bad>"}};
  const text = compare(data);
  for (const key of ["MISMATCH","CHANGED","UNKNOWN","MATCH","warning"]) assert.ok(text.includes("backup.compare."+key));
  assert.ok(!text.includes("<bad>"));
  assert.ok(!compare({...data,automatic_restore:true}).includes("compare.MATCH"));
  assert.match(text,/checkpoint.UNKNOWN/);
  assert.match(compare({...data,network_checkpoint:"CONFLICT"}),/checkpoint.CONFLICT/);
  assert.match(compare({...data,network_checkpoint:"MATCH",automatic_restore:true}),/checkpoint.UNKNOWN/);
});

test("network status expires at its source deadline and rejects future or missing observations", () => {
  const context = {};
  vm.runInNewContext(source.slice(source.indexOf("function networkEvidenceDeadline("),
    source.indexOf("function networkProtectionMarkup(")), context);
  const now = 1700000000000;
  const iso = offset => new Date(now + offset).toISOString();
  const current = {generated_at:iso(-20), fresh_until:iso(5)};
  assert.equal(context.networkEvidenceDeadline("network",current,now), now + 5);
  for (const change of [{fresh_until:iso(0)}, {fresh_until:null}, {generated_at:iso(1)}]) {
    assert.ok(!(context.networkEvidenceDeadline("network",{...current,...change},now) > now));
  }
  assert.equal(context.networkEvidenceDeadline("threats",{
    enabled:true,state:"READY",last_successful_update:iso(-86400000+10)
  },now),now+10);
});

test("Feodo refresh errors preserve valid coverage, recover visibly and never extend expiry", () => {
  const timers = [], reads = [];
  const c = {window:{setTimeout:(fn,ms)=>timers.push([fn,ms]),clearTimeout:()=>{}},
    document:{hidden:false}, currentPage:"threats", pageCache:new Map(), assessmentTimer:null,
    loadPage:route=>reads.push(route), copy:k=>k, esc:String, pageHeader:()=>"", tone:String,
    localizedTime:String, emptyState:()=>"", actionButton:()=>"", stateLabel:String,
    networkActionState:{feedback:""}, focusedThreatEventId:null};
  for (const [start,end] of [["networkEvidenceDeadline","networkProtectionMarkup"],
    ["threatProtectionMarkup","networkActivityDestination"]]) {
    vm.runInNewContext(source.slice(source.indexOf("function "+start+"("),source.indexOf("function "+end+"(")), c);
  }
  vm.runInNewContext(source.slice(source.indexOf("function armAssessment(")).split("\n}")[0]+"\n}", c);
  const data = {state:"READY",enabled:true,indicator_count:1,last_error:"private",
    last_successful_update:new Date().toISOString(),recent_blocked_connections:[],exceptions:[]};
  c.pageCache.set("threats",{data});
  assert.match(c.threatProtectionMarkup(data),/feed.ready.*feed.retained/s);
  assert.doesNotMatch(c.threatProtectionMarkup(data),/private/);
  c.armAssessment("threats",data);
  assert.equal(timers.pop()[1],60000);
  data.last_successful_update = new Date(Date.now()-86400000+3000).toISOString();
  c.armAssessment("threats",data);
  assert.ok(timers.pop()[1]<3100);
  data.state = "STALE";
  assert.doesNotMatch(c.threatProtectionMarkup(data),/feed.retained/);
  c.armAssessment("threats",data);
  timers.pop()[0]();
  assert.deepEqual(reads,["threats"]);
  c.armAssessment("threats",data);
  c.currentPage="files";
  timers.pop()[0]();
  assert.equal(reads.length,1);
});

test("zone change sends only the displayed profile, interface and expected zone", async () => {
  const commands=[];
  const now=Date.now();
  const snapshot={zoneInterface:"wlan0",zoneProfile:"office",expectedZone:"public"};
  const data={generated_at:new Date(now-1000).toISOString(),fresh_until:new Date(now+25000).toISOString()};
  const button={isConnected:true, dataset:{zone:"trusted"}, closest:()=>({dataset:snapshot})};
  const context={
    pageCache:new Map([["network",{data}]]),currentPage:"network",networkActionState:{},
    app:{querySelectorAll:()=>[button]}, beginButton(){},setStatus(){},copy:k=>k,
    invokeBounded:async(command,args)=>{commands.push([command,args]);return {ok:true};},
    loadPage:async()=>{}
  };
  vm.runInNewContext(source.slice(source.indexOf("function networkEvidenceDeadline("),
    source.indexOf("function networkProtectionMarkup(")) + source.slice(source.indexOf("async function changeZone("),
    source.indexOf("async function setNetworkRule(")),context);
  await context.changeZone(button);
  assert.deepEqual(JSON.parse(JSON.stringify(commands)),[["set_network_trust_zone",{
    interface:"wlan0",profileUuid:"office",expectedZone:"public",target:"trusted"
  }]]);
  data.fresh_until=new Date(now-1).toISOString();
  await context.changeZone(button);
  assert.equal(commands.length,1);
});

test("an update command supersedes old readback, suppresses repeats and releases its controls on failure", async () => {
  let reply;
  const button = {isConnected: true, disabled: false}, other = {...button};
  const context = {
    currentPage: "updates", requestSequence: 4, document: {hidden: false}, updateRequestBusy: false, updateCommandBusy: false,
    app: {querySelectorAll: () => [button, other]}, pageCache: new Map(),
    invokeBounded: () => new Promise(resolve => {reply = resolve;}),
    beginButton: b => {b.wasDisabled = b.disabled; b.disabled = true;}, endButton: b => {b.disabled = b.wasDisabled;},
  };
  vm.runInNewContext(source.slice(source.indexOf("async function refreshUpdates("), source.indexOf("function startUpdatePolling("))
    + source.slice(source.indexOf("function beginUpdateCommand("), source.indexOf("async function reviewFirmware(")), context);
  const poll = context.refreshUpdates();
  const finish = context.beginUpdateCommand(button, "Working");
  assert.ok(button.disabled && other.disabled);
  assert.equal(context.beginUpdateCommand(button, "Again"), null);
  reply({records: []});
  await poll;
  assert.equal(context.pageCache.size, 0);
  finish();
  assert.ok(!button.disabled && !other.disabled && !context.updateCommandBusy);
  const frame = {querySelector: () => true}, data = {records: [{name:"Kernel"}], transaction: {phase:"DOWNLOADING", updated_at:1}};
  context.reviewedFirmware = null;
  assert.ok(context.retainUpdateView(frame, data, {...data, transaction: {...data.transaction, updated_at:2}}));
  for (const change of [{records:[]}, {administrator:false}, {transaction:{phase:"FAILED"}}]) {
    assert.ok(!context.retainUpdateView(frame, data, {...data, ...change}));
  }
  context.reviewedFirmware = {offers:[]};
  assert.ok(!context.retainUpdateView(frame, data, data));
});

test("a picker result from a previous visit cannot start a scan", async () => {
  let resolvePicker, starts = 0, requests = 0;
  const button = {isConnected:true, disabled:false, querySelector:()=>null};
  const ctx = {requestSequence: 1, fileSecurityState: {}, app: {querySelectorAll:()=>[button]},
    beginButton: b => {b.disabled = true;}, endButton: b => {b.disabled = false;}, copy: k => k,
    invokeBounded: () => {requests++; return new Promise(resolve => {resolvePicker = resolve;});},
    startFileSecurityScan: async () => {starts++;}};
  vm.runInNewContext(source.slice(source.indexOf("function beginScanChoice("), source.indexOf("async function startFileSecurityScan("))
    + source.slice(source.indexOf("async function pickAndStartFileSecurityScan("), source.indexOf("async function refreshFileSecurityOperation(")), ctx);
  const pick = () => ctx.pickAndStartFileSecurityScan("FILE", false, button);
  const pending = pick();
  await pick();
  assert.equal(requests, 1);
  ctx.requestSequence++;
  resolvePicker("/tmp/sample");
  await pending;
  assert.equal(starts, 0);
  assert.equal(button.disabled, false);
  const second = pick();
  resolvePicker("/tmp/new");
  await second;
  assert.equal(starts, 1);
});

test("an in-place refresh cannot extend the displayed Guard lease", () => {
  let timer, loading, painted = 0;
  const ctx = {
    guardExpiryTimer:null, currentPage:"applications", requestSequence:1,
    applicationSecurity:{live: evidence=>!!evidence, locksCurrent:()=>false},
    window:{setTimeout: callback=>{timer=callback;return 1;}, clearTimeout:()=>{timer=null;}},
    mountPage:(content, options)=>{loading=options.busy && content;}, pageLoading:page=>page, bindPageLinks() {},
  };
  vm.runInNewContext(source.slice(source.indexOf("function clearGuardExpiry("), source.indexOf("function armGuardExpiry(")), ctx);
  const schedule = () => ctx.scheduleGuardExpiry("applications", {coverage:{fresh_until:new Date(Date.now()+220).toISOString()}}, ()=>painted++);
  schedule();
  ctx.requestSequence++;
  timer();
  assert.equal(loading,"applications");
  assert.equal(painted,0);
  schedule();
  timer();
  assert.equal(painted,1);
  schedule();
  ctx.clearGuardExpiry();
  assert.equal(timer,null);
});
