// The provider can return 30 whole minute slots or 31 slots with partial
// endpoints. Never manufacture timestamps or decisions from the visible rows.
(() => {
  "use strict";
  const count = n => Number.isSafeInteger(n) && n >= 0;
  function series(summary) {
    const source = summary?.buckets;
    if (!Array.isArray(source) || !source.length || source.length > 31) return [];
    return source.map(row => {
      if (!count(row?.total)) return null;
      const {total, allowed, blocked, unknown, started_at} = row;
      const split = [allowed, blocked, unknown].every(count) && allowed + blocked + unknown === total;
      return {total, split, allowed, blocked, unknown, started_at};
    });
  }

  function bars(points) {
    const peak = Math.max(1, ...points.map(p => p?.total || 0));
    const segment = (kind, n) => n ? `<i class="${kind}" style="height:${100 * n / peak}%"></i>` : "";
    return points.map(p => {
      if (!p) return '<span class="missing"></span>';
      const content = p.split
        ? segment("denied", p.blocked) + segment("unrated", p.unknown) + segment("passed", p.allowed)
        : segment("unsplit", p.total);
      return `<span>${content}</span>`;
    }).join("");
  }

  function preview(summary, copy, esc) {
    const points = series(summary);
    if (!points.some(Boolean)) return "";
    return `<button type="button" class="network-activity-chart" data-activity-chart aria-haspopup="dialog" aria-label="${esc(copy("flow.inspect"))}">
      <span class="flow-label">${esc(copy("flow.minute"))}<b aria-hidden="true">↗</b></span>
      <span class="flow-bars" aria-hidden="true">${bars(points)}</span></button>`;
  }

  function inspect(summary, captured, copy, esc) {
    const points = series(summary);
    if (!points.some(Boolean) || document.querySelector("dialog[open]")) return;
    const dialog = document.createElement("dialog");
    dialog.className = "flow-inspector";
    dialog.setAttribute("aria-labelledby","flow-title");
    const time = new Intl.DateTimeFormat(globalThis.GREYWARD_I18N?.locale || [], {hour:"2-digit", minute:"2-digit", second:"2-digit"});
    const when = Number.isFinite(captured) ? time.format(captured) : copy("ui.unknown");
    const labels = ["allowed","blocked","unknown"].map(key => copy("network.activity.decision." + key));
    dialog.innerHTML = `<header><div><div class="eyebrow">${esc(copy("flow.snapshot",{time:when}))}</div>
      <h2 id="flow-title">${esc(copy("flow.minute"))}</h2></div>
      <button type="button" class="text-button">${esc(copy("window.close"))}</button></header>
      <p>${esc(copy("flow.scope"))}</p>
      <div class="flow-readout"><strong></strong><span></span></div>
      <div class="flow-bars" role="slider" tabindex="0" aria-label="${esc(copy("flow.minute"))}" aria-valuemin="1" aria-valuemax="${points.length}">${bars(points)}</div>
      <div class="flow-axis"><span>${esc(copy("flow.oldest"))}</span><span>${esc(copy("flow.recent"))}</span></div>
      <dl>${labels.map(label=>`<div><dt>${esc(label)}</dt><dd></dd></div>`).join("")}</dl>
      <small>${esc(copy("flow.help"))}</small>`;
    const plot = dialog.querySelector(".flow-bars");
    const counts = dialog.querySelectorAll("dd");
    let index = -1;
    function select(i) {
      const next = Math.min(points.length - 1, Math.max(0,i));
      if (next === index) return;
      plot.children[index]?.classList.remove("selected");
      index = next;
      plot.children[index].classList.add("selected");
      const p = points[index];
      const start = Date.parse(p?.started_at);
      const label = Number.isFinite(start) ? time.format(start)
        : copy("flow.interval",{index:index+1, count:points.length});
      const total = p ? copy(p.total === 1 ? "flow.single" : "network.activity.observedEvents", {count:p.total}) : copy("ui.unavailable");
      dialog.querySelector(".flow-readout strong").textContent = total;
      dialog.querySelector(".flow-readout span").textContent = label;
      const values = p?.split ? [p.allowed, p.blocked, p.unknown] : [];
      counts.forEach((node,j) => {node.textContent = values[j] ?? "—";});
      plot.setAttribute("aria-valuenow",String(index+1));
      plot.setAttribute("aria-valuetext",[label,total,...values.map((v,j)=>labels[j]+" "+v)].join(", "));
    }
    plot.onkeydown = event => {
      const move = {ArrowLeft:index-1, ArrowDown:index-1, ArrowRight:index+1, ArrowUp:index+1, Home:0, End:points.length-1};
      if (!Object.hasOwn(move,event.key)) return;
      event.preventDefault();
      select(move[event.key]);
    };
    plot.onpointerdown = plot.onpointermove = event => {
      const rect = plot.getBoundingClientRect();
      if (rect.width) select(Math.floor((event.clientX - rect.left) * points.length / rect.width));
    };
    dialog.querySelector("button").onclick = () => dialog.close();
    dialog.onclose = () => {
      dialog.remove();
      document.querySelector("[data-activity-chart]")?.focus({preventScroll:true});
    };
    document.body.append(dialog);
    select(points.length-1);
    dialog.showModal();
    plot.focus();
  }
  globalThis.GREYWARD_ACTIVITY_CHART = Object.freeze({series, preview, inspect});
})();
