// Shared helpers. All content comes from data.json.
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const SEVS = ['critical','high','medium','low'];
const cap = s => s.charAt(0).toUpperCase() + s.slice(1);
const sevOf = x => SEVS.includes(x.severity) ? x.severity : 'high';
const sevTag = x => `<span class="sev"><i class="c-${sevOf(x)}"></i>${cap(sevOf(x))}</span>`;
const MONTHS = 'jan feb mar apr may jun jul aug sep oct nov dec'.split(' ');
// Latest year and month mentioned in a free-text date, as a sortable number
const dateKey = s => {
  const t = String(s ?? '').toLowerCase();
  const y = (t.match(/\d{4}/g) || [0]).map(Number);
  const m = (t.match(/[a-z]+/g) || []).map(w => MONTHS.indexOf(w.slice(0, 3)) + 1);
  return Math.max(...y) * 100 + Math.max(0, ...m);
};
const when = i => i.month ? `${i.month} ${i.year}` : i.year;
const byDate = f => (a, b) => dateKey(f(b)) - dateKey(f(a));
const sector = i => i.sector.split('/')[0].trim();
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const updated = d => new Date(d).toLocaleString('en-GB', {day:'numeric',month:'long',year:'numeric',hour:'2-digit',minute:'2-digit',timeZone:'UTC'}) + ' UTC';
const src = (url, name) => /^https?:/.test(url || '') ? `<a href="${esc(url)}" target="_blank" rel="noopener">Source: ${esc(name)}</a>` : '';
// All links for a record: uses its sources list, or the single source_url / url
const srcs = x => {
  const l = (x.sources || []).filter(s => /^https?:/.test(s.url));
  if (!l.length) return src(x.source_url || x.url, x.source_name || x.source);
  return `<span>${l.length > 1 ? 'Sources' : 'Source'}: ` + l.map(s => `<a href="${esc(s.url)}" target="_blank" rel="noopener">${esc(s.name)}</a>`).join(', ') + '</span>';
};
const fact = (k, v, wide) => v ? `<div${wide ? ' class="wide"' : ''}><dt>${k}</dt><dd>${esc(v)}</dd></div>` : '';
const row = (title, meta, body) => `<details class="row"><summary><span class="t">${esc(title)}</span><span class="m">${meta}</span></summary><div class="more">${body}</div></details>`;
const getData = async () => {
  const r = await fetch('data.json?v=' + Date.now());
  if (!r.ok) throw new Error('data.json returned ' + r.status);
  return r.json();
};
const loadError = '<p class="empty">The report data did not load. Check your connection, then refresh the page.</p>';
// Break long text into short paragraphs at sentence ends
const paras = t => {
  const out = [''];
  String(t ?? '').split(/(?<!\b(?:Dr|Mr|Ms|St|No|vs|Art)\.)(?<=[a-z0-9)%'"]\.) (?=[A-Z(])/).forEach(x => {
    const k = out.length - 1;
    if (out[k].length > 260) out.push(x); else out[k] += (out[k] ? ' ' : '') + x;
  });
  return out.map(p => `<p>${esc(p)}</p>`).join('');
};
