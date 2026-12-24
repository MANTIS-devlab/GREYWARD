import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

function fixture(language = "en") {
  const read = name => readFileSync(new URL(name, import.meta.url), "utf8");
  const source = read("app.js");
  const context = vm.createContext({navigator: {language}, privacyState: {}, icon: String,
    esc: value => String(value).replaceAll("<", "&lt;"), localizedTime: String});
  vm.runInContext(read("i18n.js"), context);
  context.copy = context.GREYWARD_I18N.t;
  vm.runInContext(source.slice(source.indexOf("const connectionProviders ="), source.indexOf("function privacyHistoryLabel")), context);
  return context;
}

const disclosures = [{component:"GeoClue", endpoints:"<private>"}, {component:"DB-IP", endpoints:"download.db-ip.com"}];
test("no invented off state or actions when the read is missing or restricted", () => {
  for (const language of ["en", "fr"]) {
    const ctx = fixture(language);
    for (const country of [null, {}, {enabled:"false",writable:true}, {enabled:false,writable:false}]) {
      const html = ctx.connectionsMarkup({disclosures, connections:{country}});
      assert.match(html, /data-readout="unavailable"/);
      assert.doesNotMatch(html, /data-country-refresh|<private>|connections\./);
    }
    assert.ok(ctx.GREYWARD_I18N.catalogParity());
  }
});
test("stale decisions stay historical and blocked events are not presented as transfers", () => {
  const ctx = fixture("fr");
  const html = ctx.connectionsMarkup({disclosures, connections:{state:"stale",
    country:{enabled:true,writable:true},last:{location:{decision:"BLOCKED",at:"2026-01-01T10:00:00Z"}}}});
  assert.match(html, /Observations antérieures/);
  assert.match(html, /Bloqué/);
  assert.doesNotMatch(html, /is-observed/);
  assert.match(html, /data-country-refresh="pause"/);
});
test("cancel never mutates, failed confirmation invalidates the cache and requires a fresh read", async () => {
  const c = fixture();
  let called = 0, refreshed = 0;
  Object.assign(c, {pageCache:new Map([["privacy",{}]]),confirmAction:async()=>false,
    invokeBounded:async()=>{ called++; return {ok:true,enabled:true}; },
    currentPage:"privacy",loadPage:async()=>{ refreshed++;assert.match(c.privacyState.countryFeedback,/unconfirmed/); },
    app:{querySelector:()=>null},beginButton(){},setStatus(){}});
  const button = {dataset:{countryRefresh:"pause"},isConnected:true};
  await c.changeCountryRefresh(button);
  assert.equal(called,0);
  c.confirmAction = async()=>true;
  await c.changeCountryRefresh(button);
  assert.equal(called,1);
  assert.equal(refreshed,1);
  assert.equal(c.pageCache.size,0);
});
