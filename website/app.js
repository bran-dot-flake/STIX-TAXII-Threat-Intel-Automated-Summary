import {mountExplorer,mountGraph} from './dashboard-tools.js';
import {mountChrome,observeSections} from './site.js';
import {editionNumber,recordHref,entityHref,editionHref,lookupRecord} from './observatory.js';
import {definition} from './glossary.js';
import {highlight,readableText,briefParagraphs} from './presentation.js';
import {readerHeadline} from './headlines.js';
import {metrics, recentKevAdditions, dailyKev, kevMovingAverage, kevRecords, kindCounts, matches, briefDigest, editionEvidence, evidenceGroups, readerTarget, isRawSource, additionalStories, usefulExcerpt, searchResults, catalogEntries, publicationTime, publicationView, visibleHistory, featuredPublication, weeklyPeriod, weeklyIssue} from './analytics.js';

mountChrome('home');
const main = document.querySelector('main');
const dialog = document.querySelector('dialog');
const names = {'cert-eu':'CERT-EU','ncsc-uk':'UK NCSC','cisa-kev':'CISA KEV','circl-osint':'CIRCL OSINT','cisa-advisories':'CISA','mitre-enterprise':'MITRE ATT&CK®','sans-isc':'SANS ISC','cisco-talos':'Cisco Talos','google-gti':'Google GTI'};
const kinds = {'vulnerability':'CVEs','ip-dst':'IP addresses',domain:'Domains',url:'URLs',md5:'MD5',sha1:'SHA-1',sha256:'SHA-256'};
const types = {'attack-pattern':'Technique','intrusion-set':'Group',malware:'Malware',tool:'Tool'};
const e = value => String(value ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const date = value => value ? new Date(value).toLocaleDateString('en-GB',{day:'numeric',month:'short',year:'numeric',timeZone:'UTC'}) : 'Not available';
const time = value => value ? `${date(value)} · ${new Date(value).toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit',timeZone:'UTC'})} UTC` : 'Not available';
const num = value => Number(value).toLocaleString('en-US');
const shortHeadline = title => {const text=title.replace(/,\s*\([A-Za-z]{3},\s*[A-Za-z]{3}\s+\d+(?:st|nd|rd|th)?\)$/,'');return text.length>105?text.slice(0,102).replace(/\s+\S*$/,'')+'…':text;};
const link = (url,text,cls='') => {
  try {const p=new URL(url);if(p.protocol!=='https:'||!['www.cisa.gov','www.circl.lu','attack.mitre.org','isc.sans.edu','blog.talosintelligence.com','creativecommons.org','cloud.google.com','cert.europa.eu','www.ncsc.gov.uk'].includes(p.hostname)||p.username||p.password||!['','443'].includes(p.port))return e(text);}
  catch {return e(text);}
  return `<a class="${e(cls)}" href="${e(url)}" target="_blank" rel="noopener noreferrer">${e(text)} ↗</a>`;
};
let data, chartAsOf, period=30, searchHits=[], newsLimit=6, cveQuery='', cvePage=0, catalogQuery='', catalogType='all', catalogLimit=12,selectedArchiveId='';
const empty = text => `<p class="empty">${e(text)}</p>`;

function warnings() {
  if(data.synthetic)return '<div class="notice">Synthetic demonstration — fictional examples, not operational intelligence.</div>';
  if(!data.exported_at)return '<div class="notice">Development preview — no collected data loaded.</div>';
  const stale = !data.collected_at || Date.now()-Date.parse(data.collected_at)>36*3600000;
  const failed = data.sources.filter(s=>s.status!=='ok');
  const sourceNotice=failed.map(source=>{
    const name=names[source.id]||source.id;
    return source.last_success_at?`${e(name)} could not be refreshed; showing saved data from ${e(date(source.last_success_at))}.`:`${e(name)} could not be refreshed; no saved collection is available.`;
  }).join(' ');
  return (stale?'<div class="notice" role="status">Collection is over 36 hours old. Showing the last valid dataset.</div>':'')+(failed.length?`<div class="notice" role="status">${sourceNotice}${data.sources.some(source=>source.status==='ok')?' Other sources are updating.':''}</div>`:'');
}

const freshness = {'catalog-added':'Catalog addition','newly-published':'New publication','source-updated':'Source updated','newly-collected-history':'Newly collected · historical','historical-context':'Historical context',undated:'Publication date unavailable'};
const prose = clauses => (clauses||[]).map(c=>c.text).join(' ');
function topicMarkup(topic,technical=false) {
  const rows=topic.records;
  return `<article class="${technical?'report-topic':'finding'}"><div class="source-line">${e(freshness[topic.freshness])}</div><h3>${e(topic.headline)}</h3><p>${e(prose(topic.summary)||rows[0]?.excerpt)}</p>${topic.why_it_matters?`<p class="significance">${e(topic.why_it_matters.text)}</p>`:''}<div class="topic-sources">${readerLinks(rows)}</div>${technical?`<details class="topic-evidence"><summary>Technical evidence · ${rows.length}</summary>${rows.map(row=>`<article class="evidence"><div class="indicator">${e(row.kind)} · ${e(row.value)}</div><p>${e(row.excerpt)}</p><dl><dt>${row.source==='cisa-kev'?'Catalog added':'Source published'}</dt><dd>${e(time(row.published_at))}</dd>${row.modified_at?`<dt>Source modified</dt><dd>${e(time(row.modified_at))}</dd>`:''}${row.first_seen?`<dt>First collected / last seen</dt><dd>${e(time(row.first_seen))} / ${e(time(row.last_seen))}</dd>`:''}</dl>${sourceLink(row)}</article>`).join('')}</details>`:''}</article>`;
}
function reportMarkup(report) {
  const topics=briefDigest(report);
  const covered=new Set(topics.flatMap(t=>t.records.map(r=>r.id)));
  const withheld=(report.observations||report.items).filter(r=>!covered.has(r.id));
  const defaultAction='Review indicator against local telemetry before taking action.';
  const actions=new Map();
  for(const topic of topics)for(const row of topic.records){if(row.action&&row.action!==defaultAction){if(!actions.has(row.action))actions.set(row.action,new Map());actions.get(row.action).set(row.source_url,row);}}
  return `<div class="metadata">${e(time(report.generated_at))} · ${report.evidence_count} source observations · ${report.narrative?.mode==='ollama-grounded'?'Ollama fact-cited composition':'Source-grounded fallback'}</div>${report.narrative?`<p class="report-overview">${e(prose(report.narrative.plan.overview))}</p>`:''}${topics.map(t=>topicMarkup(t,true)).join('')}${withheld.length?`<details class="topic-evidence"><summary>Source metadata requires review · ${withheld.length}</summary>${withheld.map(row=>`<article class="evidence"><div class="indicator">${e(row.kind)} · ${e(row.value)}</div>${sourceLink(row)}</article>`).join('')}</details>`:''}${actions.size?`<div class="source-actions"><h3>Source defensive considerations</h3>${[...actions].map(([action,sources])=>`<p>${e(action)} <span class="topic-sources">${[...sources.values()].map(r=>sourceLink(r)).join(' · ')}</span></p>`).join('')}</div>`:''}`;
}

const editionRows = editionEvidence;
function editorialTopics(edition) {
  const rows=editionRows(edition);
  return edition.topics.map(topic=>({...topic,records:rows.filter(r=>topic.evidence_ids.includes(r.id)),summary:edition.plan.topics.find(t=>t.topic_id===topic.id)?.summary.text||''}));
}

function editionMarkup(edition) {
  const topics=editorialTopics(edition);
  const actions=[...new Set(topics.flatMap(t=>t.records.map(r=>r.action)).filter(Boolean))];
  return `<h3 class="archive-headline">${e(edition.headline||topics[0]?.headline||'Weekly topic')}</h3><div class="metadata">${e(weeklyPeriod(edition.window_start,edition.window_end))}</div>${edition.plan.overview.flatMap(p=>briefParagraphs(edition.version===6?p:[{text:prose(p)}])).map(text=>`<p class="report-overview">${e(text)}</p>`).join('')}${topics.map(topic=>`<article class="report-topic"><div class="source-line">${e(date(topic.published_at))} · ${e(freshness[topic.freshness])}${topic.previously_reported?' · Previously covered':''}</div><h3>${e(topic.headline)}</h3><p>${e(topic.summary)}</p><details class="topic-evidence"><summary>Supporting evidence · ${topic.records.length}</summary>${topic.records.map(row=>`<article class="evidence"><div class="source-line">${e(names[row.source])}</div><h4>${e(row.value||row.title)}</h4>${description(row)?`<p>${e(description(row))}</p>`:''}<dl><dt>${row.source==='cisa-kev'?'Catalog added':'Source published'}</dt><dd>${e(date(row.published_at))}</dd>${row.modified_at?`<dt>Source modified</dt><dd>${e(time(row.modified_at))}</dd>`:''}${row.first_seen?`<dt>First collected / last seen</dt><dd>${e(time(row.first_seen))} / ${e(time(row.last_seen))}</dd>`:''}</dl>${sourceLink(row)}</article>`).join('')}${(topic.context_ids||[]).map(id=>{const obj=edition.input.context.find(o=>o.id===id);return obj?`<p>${link(obj.url,`${obj.external_id} · ${obj.name}`)}</p>`:''}).join('')}</details></article>`).join('')}${actions.length?`<details class="source-actions"><summary>Source defensive guidance</summary>${actions.map(action=>`<p>${e(action)}</p>`).join('')}</details>`:''}`;
}
const description = row => row.description==='Public CIRCL OSINT observation. Source attribution is not independent verification.'?'':readableText(row.description||row.excerpt||'');
const sourceLink = row => link(row.source_url,isRawSource(row.source_url)?'Raw source data':'Original source','link');
function readerReference(row,text,cls='') {
  const target=readerTarget(row);
  return target.kind==='article'?link(target.url,text,cls):`<button class="link ${e(cls)}" data-evidence="${e(row.id)}">${e(text)} →</button>`;
}

function readerLinks(rows,{lead=false}={}) {
  const articles=[...new Map(rows.filter(row=>readerTarget(row).kind==='article').map(row=>[row.source_url,row])).values()];
  if(articles.length)return articles.slice(0,lead?3:2).map(row=>link(row.source_url,articles.length>1?shortHeadline(row.title):row.category==='Exploitation watch'?'CISA announcement':names[row.source]||'Original report')).join(' · ');
  const cves=[...new Map(rows.filter(r=>r.kind==='vulnerability').map(r=>[r.value,r])).values()];
  if(cves.length&&!lead)return cves.map(row=>`<button class="link" data-evidence="${e(row.id)}">${e(row.value)} →</button>`).join(' · ');
  const row=rows[0];
  if(!row)return '';
  if(lead||rows.length>1)return `<button class="link" data-supporting="${e(row.id)}">Supporting evidence ↓</button>`;
  return `<button class="link" data-evidence="${e(row.id)}">Details →</button>`;
}
function recordEvidence(row,index) {
  const title=row.kind==='vulnerability'?row.value:!row.kind?row.title:`${kinds[row.kind]||row.kind} · ${index+1}`;
  return `<article class="evidence" data-record="${e(row.id)}"><h4 tabindex="-1">${e(title)}${row.kind==='vulnerability'?`<span>${e(row.title)}</span>`:''}</h4><div class="record-detail">${row.kind&&row.kind!=='vulnerability'?`${row.value?`<div class="indicator">${e(row.value)}</div>`:''}`:''}${description(row)?`<p>${e(description(row))}</p>`:''}${row.action?`<div class="source-actions"><strong>Source defensive guidance</strong><p>${e(row.action)}</p></div>`:''}<dl><dt>${row.source==='cisa-kev'?'Catalog added':'Source published'}</dt><dd>${e(date(row.published_at))}</dd>${row.modified_at?`<dt>Source modified</dt><dd>${e(time(row.modified_at))}</dd>`:''}${row.content_changed_at?`<dt>Content change recorded</dt><dd>${e(time(row.content_changed_at))}</dd>`:''}${row.first_seen?`<dt>First collected / last seen</dt><dd>${e(time(row.first_seen))} / ${e(time(row.last_seen))}</dd>`:''}</dl>${sourceLink(row)}</div></article>`;
}
function supportingEvidence(source) {
  const rows=source.input?editionRows(source):(source.observations||source.items);
  const topics=source.input?source.topics:briefDigest(source);
  const groups=evidenceGroups(rows,topics);
  if(!groups.length)return '';
  return `<details class="supporting-evidence"><summary>Supporting evidence</summary>${source.input?`<p class="source-line coverage-period">Reporting window: ${e(weeklyPeriod(source.window_start,source.window_end))}</p>`:''}<div class="evidence-groups">${groups.map(group=>`<section class="evidence-group" data-group="${e(group.key)}"><h3>${e(group.label)} <small>${group.records.length} ${e(group.unit)}${group.records.length===1?'':'s'}</small></h3><div class="group-records">${group.records.map(recordEvidence).join('')}${group.context_ids.map(id=>{const node=source.input?.context.find(r=>r.id===id);return node?`<p class="topic-sources">${link(node.url,`${node.external_id} · ${node.name}`)}</p>`:''}).join('')}</div></section>`).join('')}</div></details>`;
}

const archives = () => visibleHistory(data);
const editionLabel = edition => edition.publication_kind==='weekly'?'Weekly edition':edition.publication_kind==='update'?'Interim update':'Published edition';
function opening(edition) {
  if(!edition)return `<div class="section-head"><h1>Weekly Brief</h1></div>${empty('No accepted weekly brief is available yet.')}`;
  const topics=editorialTopics(edition),rows=editionRows(edition);
  const actions=edition.version===6?edition.plan.checks.map(c=>c.text):[...new Set(rows.map(r=>r.source==='cisa-kev'&&r.action?.includes('vendor instructions')&&r.action.includes('internet exposure')?'CISA calls for vendor-directed mitigations and an assessment of each asset’s internet exposure. Consult each advisory for its detailed requirements.':r.action).filter(a=>a&&a!=='Review indicator against local telemetry before taking action.'))];
  const pending=data.collection?.weekly_window_end&&Date.parse(data.collection.weekly_window_end)>Date.parse(edition.window_end);
  const copy=clauses=>briefParagraphs([{text:prose(clauses)}]).map(text=>`<p class="brief-overview">${highlight(text)}</p>`).join('');
  const impacts=edition.plan.overview.slice(1).flatMap(paragraph=>edition.version===6?paragraph.map(claim=>[claim]):[paragraph]);
  const cisaExposures=edition.version===6&&impacts.length&&impacts.every(p=>p[0].text.startsWith('CISA describes this exposure: '));
  const impactMarkup=impacts.map(paragraph=>{
    const claims=cisaExposures?paragraph.map(c=>({...c,text:c.text.slice('CISA describes this exposure: '.length)})):paragraph;
    const source=cisaExposures?rows.find(r=>r.id===claims[0].evidence_ids?.[0]&&r.kind==='vulnerability'):null;
    return `<div class="brief-finding">${source?`<div class="brief-reference"><button class="link" data-evidence="${e(source.id)}">${e(source.value)} →</button></div>`:''}${copy(claims)}</div>`;
  }).join('');
  return `<div class="section-head"><h1>Weekly Brief</h1><time class="edition-date">${e(weeklyIssue(edition))}</time></div><div class="brief-flow"><section class="brief-developments"><h2>What’s new</h2>${topics.map((topic,index)=>`<article><h3>${e(topic.headline)}</h3>${copy(index===0?edition.plan.overview[0]:[{text:topic.summary||description(topic.records[0]||{})}])}<div class="topic-sources">${readerLinks(topic.records)}</div></article>`).join('')}</section><section class="brief-impact"><h2>What it affects${cisaExposures?'<span class="brief-attribution">CISA KEV</span>':''}</h2>${impactMarkup||empty('No additional impact assessment is supported by this edition.')}</section><section class="brief-checks"><h2>What to check</h2>${actions.length?actions.slice(0,2).map(action=>`<p>${e(action)}</p>`).join(''):'<p>Check whether the reported products or services are used in your environment, then review the linked source before taking action.</p>'}</section></div>${supportingEvidence(edition)}${pending?'<p class="brief-status">Next weekly brief pending. Daily intelligence continues below.</p>':''}`;
}

function archiveCards(history){return `<div class="archive-grid">${history.map(row=>`<a class="archive-card" data-archive="${e(row.id)}" href="${editionHref(row.id)}" ${row.id===selectedArchiveId?'aria-current="true"':''}><span>No. ${e(editionNumber(row))} · ${e(weeklyPeriod(row.window_start,row.window_end))}</span><strong>${e(row.headline||row.topics[0]?.headline||'Weekly topic')}</strong></a>`).join('')}</div>`;}
function selectArchive(id,updateUrl=true){
  const row=archives().find(r=>r.id===id);if(!row)return;
  selectedArchiveId=id;const region=document.querySelector('#archived-report');region.innerHTML=editionMarkup(row);region.dataset.edition=id;
  document.querySelectorAll('[data-archive]').forEach(a=>{if(a.dataset.archive===id)a.setAttribute('aria-current','true');else a.removeAttribute('aria-current');});
  document.querySelector('#archive').open=true;if(updateUrl)history.pushState(null,'',editionHref(id));
}
function render() {
  const {primary:edition}=publicationView(data);
  const history=archives();
  const requested=new URLSearchParams(location.search).get('edition');selectedArchiveId=history.find(r=>r.id===requested)?.id||history[0]?.id||'';
  const m=metrics(data,new Date().toISOString());
  const week=dailyKev(data.records,7,new Date().toISOString()).reduce((sum,row)=>sum+row.count,0);
  main.innerHTML=`${warnings()}<section id="search-results" class="search-results" hidden></section>
    <section class="brief" id="brief" data-edition="${e(edition?.id||'')}">${opening(edition)}</section>
    <section class="metrics" aria-label="Collection statistics">${[[week,'KEV additions · 7d'],[m.iocs,'Unique public IOCs'],[m.advisories,'Source reports'],[history.length,'Archived briefs']].map(([count,label])=>`<div class="metric"><strong>${num(count)}</strong><span>${label}</span></div>`).join('')}</section>
    <section id="intelligence"><div class="section-head"><h2>Latest Intelligence</h2></div><div id="news-content"></div><aside id="kev-focus" class="kev-focus" aria-labelledby="kev-focus-title"></aside></section>
    <section id="explorer" class="dashboard-section"></section>
    <section id="graph" class="dashboard-section"></section>
    <section id="trends"><div class="section-head"><h2>Trends</h2><div class="segmented" aria-label="Chart period"><button data-period="7" aria-pressed="${period===7}">7D</button><button data-period="30" aria-pressed="${period===30}">30D</button></div></div>
      <div class="trend-grid"><div><div class="chart-head"><h3>KEV catalog additions</h3><span id="chart-total"></span></div><div id="trend"></div></div>
      <details class="collection-composition"><summary>Data composition by type</summary><div id="types" class="type-list"></div></details></div></section>
      <details id="context" class="context"><summary>MITRE ATT&CK® context <small>${catalogEntries(data.stix.objects).length} catalog objects · ${data.stix.relationships.length} source relationships</small></summary>
        <p class="catalog-note mitre-credit">© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. <a href="./assets/licenses/MITRE-ATTACK.txt">License</a>.</p><div class="filter-row"><label class="sr-only" for="catalog-search">Search catalog context</label><input id="catalog-search" type="search" placeholder="Technique, software, or group…"><label class="sr-only" for="catalog-type">Catalog type</label><select id="catalog-type"><option value="all">All types</option><option value="attack-pattern">Techniques</option><option value="intrusion-set">Groups</option><option value="malware">Malware</option><option value="tool">Tools</option></select></div><div id="catalog-results"></div></details>

    <details class="register" id="vulnerabilities"><summary>Vulnerabilities <small>${m.kev} KEV entries</small></summary><div class="filter-row"><label class="sr-only" for="cve-search">Filter vulnerabilities</label><input id="cve-search" type="search" placeholder="CVE, vendor, or keyword…"><small id="cve-count"></small></div><div id="cve-results"></div></details>
    <details class="archive" id="archive"><summary>Archive <small>${history.length} previous weekly editions</small></summary>${history.length?`${archiveCards(history)}<div id="archived-report" class="report-body" data-edition="${e(selectedArchiveId)}">${editionMarkup(history.find(r=>r.id===selectedArchiveId))}</div>`:empty('No previous weekly editions.')}</details>`;
  const sans=new Map();
  for(const row of [...data.news,...(data.editions||[]).flatMap(edition=>edition.input.news)]){
    if(row.source==='sans-isc'&&(!sans.has(row.source_url)||(!sans.get(row.source_url).author&&row.author)))sans.set(row.source_url,row);
  }
  document.querySelector('#sans-credits').innerHTML=[...sans.values()].map(row=>`<li>${row.author?e(row.author)+' · ':''}${link(row.source_url,row.title)}</li>`).join('')||'<li>No SANS diary material in this dataset.</li>';
  trend();typeChart();news();cveRows();catalog();kevFocus();mountExplorer(data);mountGraph(data);observeSections();
}

function kevFocus() {
  const rows=recentKevAdditions(data.records,7,new Date().toISOString());
  document.querySelector('#kev-focus').innerHTML=`<div class="section-head"><h3 id="kev-focus-title">Recent exploited-vulnerability additions</h3><span class="source-line">CISA KEV · 7 days</span></div>${rows.length?`<div class="kev-focus-grid">${rows.map(row=>`<article><div class="source-line">Added ${e(date(row.published_at))}</div><h4>${readerReference(row,row.value)}</h4><p class="kev-product">${e(row.title)}</p><p class="kev-description">${highlight(row.description||'')}</p></article>`).join('')}</div>`:empty('No additions in the current seven-day window.')}`;
}

function trend() {
  chartAsOf=new Date().toISOString();
  const rows=dailyKev(data.records,period,chartAsOf);
  const averages=kevMovingAverage(data.records,period,chartAsOf);
  const max=Math.max(...rows.map(r=>r.count),...averages.map(r=>r.average),1)*1.1;
  const points=averages.map((r,i)=>`${(i+.5)*1000/period},${100-r.average/max*100}`).join(' ');
  document.querySelector('#chart-total').textContent=`${rows.reduce((sum,r)=>sum+r.count,0)} / ${period} days`;
  const total=rows.reduce((sum,row)=>sum+row.count,0);
  const nonzero=rows.filter(row=>row.count);
  const description=`${period} UTC calendar days; ${total} KEV catalog additions. Counts describe catalog additions, not attack frequency. The line is a trailing seven-day mean, including zero-addition days and the current, incomplete UTC day. `+`Seven-day averages: ${averages.map(r=>r.date+': '+r.average.toFixed(2)).join('; ')}. `+(nonzero.length?nonzero.map(row=>`${row.date}: ${row.count}`).join('; ')+'. Other days: zero.':'All days: zero.');
  document.querySelector('#trend').innerHTML=`<p class="sr-only" id="trend-description">${e(description)}</p><div class="bar-chart" role="group" aria-label="Daily KEV catalog additions" aria-describedby="trend-description">${rows.map(r=>`<div class="bar-slot"><button class="bar" data-height="${r.count/max*100}" data-kev-date="${r.date}" aria-controls="kev-popover" aria-expanded="false" aria-label="${r.date}: ${r.count} catalog additions"><span class="bar-tip">${e(date(r.date))}: ${r.count}</span></button></div>`).join('')}<svg class="kev-average" viewBox="0 0 1000 100" preserveAspectRatio="none" aria-hidden="true"><polyline class="kev-average-line" points="${points}" vector-effect="non-scaling-stroke"/></svg></div><div class="chart-axis"><span>${e(date(rows[0].date))}</span><span>${e(date(rows.at(-1).date))}</span></div><div class="chart-legend"><span class="legend-daily">Daily additions</span><span class="legend-average">7-day average</span></div><section id="kev-popover" class="chart-popover" role="dialog" aria-modal="false" aria-labelledby="kev-popover-title" hidden></section>`;
  document.querySelectorAll('[data-height]').forEach(el=>el.style.height=`${el.dataset.height}%`);
}

let chartAnchor=null,chartPinned=false,chartPointer=null,chartHideTimer,chartFrame;
function hideChart(){clearTimeout(chartHideTimer);const panel=document.querySelector('#kev-popover');if(panel){panel.hidden=true;panel.removeAttribute('data-active');}chartAnchor?.setAttribute('aria-expanded','false');chartAnchor=null;chartPinned=false;chartPointer=null;}
function positionChart(){
  const panel=document.querySelector('#kev-popover');
  if(!chartAnchor||panel.hidden)return;
  const bar=chartAnchor.getBoundingClientRect(),box=panel.getBoundingClientRect();
  const headerBottom=Math.max(0,document.querySelector('.site-header').getBoundingClientRect().bottom);
  if(bar.bottom<headerBottom||bar.top>innerHeight){hideChart();return;}
  const x=chartPointer?bar.left+chartPointer.x:bar.left+bar.width/2;
  const y=chartPointer?bar.top+chartPointer.y:bar.top+Math.min(20,bar.height/2);
  // Prefer beside the pointer; flip at the viewport edge, then clamp once.
  const left=x+18+box.width<=innerWidth-12?x+18:x-box.width-18;
  const top=y+14+box.height<=innerHeight-12?y+14:y-box.height-14;
  panel.style.left=Math.max(12,Math.min(innerWidth-box.width-12,left))+'px';
  panel.style.top=Math.max(headerBottom+12,Math.min(innerHeight-box.height-12,top))+'px';
}

function showChart(bar,pin=false,pointer=null){
  if(!bar||!data)return;
  clearTimeout(chartHideTimer);
  if(chartPinned&&!pin&&bar!==chartAnchor)return;
  if(bar!==chartAnchor)chartPointer=null;
  if(pointer){const bounds=bar.getBoundingClientRect();chartPointer={x:pointer.clientX-bounds.left,y:pointer.clientY-bounds.top};}
  chartAnchor?.setAttribute('aria-expanded','false');chartAnchor=bar;chartPinned=pin||chartPinned;bar.setAttribute('aria-expanded','true');
  const rows=kevRecords(data.records,period,chartAsOf,bar.dataset.kevDate);
  const panel=document.querySelector('#kev-popover');
  panel.innerHTML=`<h3 id="kev-popover-title">${e(date(bar.dataset.kevDate))} — ${rows.length} addition${rows.length===1?'':'s'}</h3>${rows.length?`<ul>${rows.slice(0,5).map(r=>`<li><button class="link" data-evidence="${e(r.id)}">${e(r.value)}</button><span>${e(r.title.replace(/ Vulnerability$/,''))}</span></li>`).join('')}</ul>`:'<p>No catalog additions.</p>'}${rows.length>5?`<button class="link" data-kev-all>View all ${rows.length} additions →</button>`:''}`;
  panel.hidden=false;panel.dataset.active='true';positionChart();
}
main.addEventListener('pointerover',event=>{const bar=event.target.closest('[data-kev-date]');if(bar&&event.pointerType!=='touch')showChart(bar,false,event);if(event.target.closest('#kev-popover'))clearTimeout(chartHideTimer);});
main.addEventListener('pointermove',event=>{const bar=event.target.closest('[data-kev-date]');if(bar&&event.pointerType!=='touch'&&!chartPinned){const bounds=bar.getBoundingClientRect();chartPointer={x:event.clientX-bounds.left,y:event.clientY-bounds.top};cancelAnimationFrame(chartFrame);chartFrame=requestAnimationFrame(positionChart);}});
main.addEventListener('pointerout',event=>{if(event.target.closest('[data-kev-date],#kev-popover')&&!chartPinned)chartHideTimer=setTimeout(hideChart,240);});
main.addEventListener('focusin',event=>{const bar=event.target.closest('[data-kev-date]');if(bar)showChart(bar);});
main.addEventListener('keydown',event=>{const bar=event.target.closest('[data-kev-date]');if(bar&&event.key==='ArrowDown'){event.preventDefault();showChart(bar,true);document.querySelector('#kev-popover button')?.focus();}});
document.addEventListener('keydown',event=>{if(event.key==='Escape'&&!document.querySelector('dialog[open]')){const bar=chartAnchor;hideChart();if(bar){bar.focus({preventScroll:true});hideChart();}}});
document.addEventListener('pointerdown',event=>{if(!event.target.closest('[data-kev-date],#kev-popover,dialog'))hideChart();});
window.addEventListener('scroll',()=>{if(chartAnchor&&!document.querySelector('dialog[open]')){cancelAnimationFrame(chartFrame);chartFrame=requestAnimationFrame(positionChart);}},{passive:true});
window.addEventListener('resize',hideChart);

function typeChart() {
  const rows=kindCounts(data.records);const max=Math.max(...rows.map(r=>r[1]),1);
  document.querySelector('#types').innerHTML=rows.length?rows.map(([kind,count])=>`<div class="type-row"><span>${e(kinds[kind]||kind)}</span><div class="type-track" role="img" aria-label="${e(kinds[kind]||kind)}: ${count}"><span class="type-bar" data-width="${count/max*100}"></span></div><b>${count}</b></div>`).join(''):empty('No observations available.');
  document.querySelectorAll('[data-width]').forEach(el=>el.style.width=`${el.dataset.width}%`);
}

function news() {
  const stories=additionalStories(data.news,data.exported_at||new Date().toISOString(),featuredPublication(data));
  const markup=stories.map((row,index)=>{
    const excerpt=readableText(usefulExcerpt(row));
    return `<article data-story-id="${e(row.id)}" class="story ${index===0?'story-featured':index>=3?'story-brief':'story-secondary'}"><div class="source-line">${e(names[row.source]||row.publisher)} · ${e(date(row.published_at))}${row.author&&row.author!==row.publisher?` · ${e(row.author)}`:''}</div><h3 title="${e(row.title)}">${readerReference(row,shortHeadline(readerHeadline(row)))}</h3>${excerpt?`<details class="story-excerpt"><summary title="Expand or collapse full source excerpt"><span class="story-preview">${e(excerpt)}</span><span class="excerpt-close">Collapse excerpt</span></summary><p>${highlight(excerpt)}</p></details>`:''}${row.related.length?`<details class="related-updates"><summary>${row.related.length} related source updates</summary><ul>${row.related.map(r=>`<li>${readerReference(r,date(r.published_at))} — ${e(r.title)}</li>`).join('')}</ul></details>`:''}<div class="story-meta"><span>${e(row.category)}</span>${readerReference(row,readerTarget(row).kind==='article'?'Read source':'View details')}</div></article>`;
  });
  const expanded=newsLimit>6;
  document.querySelector('#news-content').innerHTML=stories.length?`<div class="news-grid">${markup.slice(0,6).join('')}</div>${stories.length>6?`<button class="more" data-more-news aria-expanded="${expanded}" aria-controls="more-intelligence">${expanded?'Less intelligence ↑':'More intelligence ↓'}</button><div id="more-intelligence" ${expanded?'':'hidden'}>${expanded?`<div class="news-grid news-extra">${markup.slice(6).join('')}</div>`:''}</div>`:''}`:empty('No additional source reports are available for this edition.');
}

function cveRows() {
  const rows=data.records.filter(r=>r.source==='cisa-kev'&&matches(r,cveQuery));
  cvePage=Math.min(cvePage,Math.max(0,Math.ceil(rows.length/10)-1));
  document.querySelector('#cve-count').textContent=`${rows.length} matching entries`;
  document.querySelector('#cve-results').innerHTML=rows.length?`<div class="table-wrap"><table class="data-table"><thead><tr><th scope="col">CVE</th><th scope="col">Vulnerability</th><th scope="col">Catalog added</th></tr></thead><tbody>${rows.slice(cvePage*10,cvePage*10+10).map(row=>`<tr><td><button class="link" data-evidence="${e(row.id)}">${e(row.value)} ↗</button></td><td class="table-title">${e(row.title)}</td><td>${e(date(row.published_at))}</td></tr>`).join('')}</tbody></table></div><div class="pagination"><button data-page="-1" ${cvePage===0?'disabled':''}>← Previous</button><span>${cvePage+1} / ${Math.ceil(rows.length/10)}</span><button data-page="1" ${(cvePage+1)*10>=rows.length?'disabled':''}>Next →</button></div>`:empty('No matching vulnerabilities.');
}

function catalog() {
  const rows=catalogEntries(data.stix.objects).filter(row=>(catalogType==='all'||row.type===catalogType)&&matches(row,catalogQuery));
  document.querySelector('#catalog-results').innerHTML=rows.length?`<div class="catalog-grid">${rows.slice(0,catalogLimit).map(row=>`<button class="catalog-item" data-stix="${e(row.id)}"><span>${e(row.external_id)} · ${e(types[row.type]||row.type)}</span><strong>${e(row.name)}</strong></button>`).join('')}</div>${rows.length>catalogLimit?'<button class="more" data-more-catalog>More catalog context ↓</button>':''}`:empty('No matching catalog objects.');
}

function evidence(id,scope=null,preferred=null) {
  const scoped=scope?(scope.input?editionRows(scope):scope.observations||scope.items).find(r=>r.id===id):null;
  const row=preferred||scoped||data.records.find(r=>r.id===id)||data.news.find(r=>r.id===id)||[...data.reports.flatMap(r=>r.observations||r.items),...(data.editions||[]).flatMap(editionRows)].find(r=>r.id===id);if(!row)return;
  document.querySelector('#dialog-content').innerHTML=`<div class="source-line">${e(names[row.source])}</div><h2 id="dialog-title">${e(row.title)}</h2>${row.value?`<div class="indicator">${e(row.value)}</div>`:''}${description(row)?`<p>${e(description(row))}</p>`:''}${row.action?`<h3>Defensive consideration</h3><p>${e(row.action)}</p>`:''}<dl><dt>${row.source==='cisa-kev'?'Catalog added':'Source published'}</dt><dd>${e(date(row.published_at))}</dd>${row.first_seen?`<dt>First collected</dt><dd>${e(time(row.first_seen))}</dd>`:''}</dl><p class="source-line"><a class="link" href="${recordHref(row)}">Open shareable record →</a></p>${sourceLink(row)}`;
  if(!dialog.open)openModal(dialog);else document.querySelector('.dialog-close').focus();
}

function stixDetail(id) {
  const row=catalogEntries(data.stix.objects).find(r=>r.id===id);if(!row)return;
  const tactics=Array.isArray(row.tactics)?row.tactics:[];
  const lookup=new Map(catalogEntries(data.stix.objects).map(o=>[o.id,o]));
  const edges=data.stix.relationships.filter(r=>(r.source_ref===id||r.target_ref===id)&&lookup.has(r.source_ref)&&lookup.has(r.target_ref));
  document.querySelector('#dialog-content').innerHTML=`<div class="source-line">MITRE ATT&CK® · ${e(types[row.type]||row.type)} · ${e(row.external_id)}</div><h2 id="dialog-title">${e(row.name)}</h2>${tactics.length?`<p>Tactics: ${tactics.map(e).join(', ')}</p>`:''}<p class="source-line">Catalog modified ${e(date(row.modified))}</p>${link(row.url,'ATT&CK reference','link')}<p class="source-line"><a class="link" href="${entityHref(row.id)}">Open shareable catalog record →</a></p>${edges.length?`<h3>Source relationships</h3><ul class="relationship-list">${edges.map(edge=>{
    const source=lookup.get(edge.source_ref),target=lookup.get(edge.target_ref);
    return `<li><button class="link" data-stix="${e(source.id)}">${e(source.name)}</button> ${e(edge.relationship_type.replaceAll('-',' '))} <button class="link" data-stix="${e(target.id)}">${e(target.name)}</button><small>${e(edge.id)} · <span title="Source STIX relationship object's modified field; separate from entity dates and collection time">Relationship modified: ${e(date(edge.modified))}</span></small></li>`;
  }).join('')}</ul>`:''}`;
  if(!dialog.open)openModal(dialog);else document.querySelector('.dialog-close').focus();
}

function search() {
  const query=document.querySelector('#global-search').value.trim();
  const url=new URL(location.href);if(query)url.searchParams.set('q',query);else url.searchParams.delete('q');history.replaceState(null,'',url.pathname+url.search+url.hash);
  const region=document.querySelector('#search-results');if(!region)return;
  if(!query){region.hidden=true;return;}
  searchHits=searchResults(data,query);
  region.hidden=false;
  region.innerHTML=`<div class="section-head"><h2>${searchHits.length} search results</h2><button class="link" data-clear-search>Clear search</button></div>${searchHits.length?`<ul class="search-list">${searchHits.slice(0,40).map((hit,index)=>{
    const row=hit.record;
    if(hit.type==='report')return `<li class="search-hit"><details class="search-report"><summary><span class="source-line">${e(hit.label)} · ${e(names[row.source])}</span><strong>${e(hit.title)}</strong><small>${hit.matching.length<hit.records.length?`${hit.matching.length} matching / `:''}${hit.records.length} observation${hit.records.length===1?'':'s'}</small></summary><ul class="matching-indicators">${hit.matching.map(record=>`<li><button class="link" data-search-hit="${index}" data-search-record="${e(record.id)}">${e(record.kind)} · ${e(record.value)}</button></li>`).join('')}</ul><div class="topic-sources">${sourceLink(row)}</div></details></li>`;
    const title=hit.type==='stix'?row.name:row.title;
    const action=hit.type==='stix'?`<button class="link" data-stix="${e(row.id)}">${e(title)} →</button>`:hit.type==='advisory'?readerReference(row,title):`<button class="link" data-search-hit="${index}">${e(title)} →</button>`;
    return `<li class="search-hit"><small>${e(hit.label)} · ${e(row.external_id||row.value||names[row.source])}</small>${action}</li>`;
  }).join('')}</ul>${searchHits.length>40?'<p class="source-line">First 40 results. Refine your search to narrow the list.</p>':''}`:empty('No matching intelligence.')}`;

}

function anchor() {
  const legacy={overview:'brief',briefings:'archive',sources:'brief'};
  const raw=location.hash.slice(1).split('?')[0];let id=legacy[raw]||raw;
  if(raw==='licenses'){openModal(sourcesDialog);return;}
  if(raw==='methodology'){openModal(document.querySelector('#methodology-dialog'));return;}
  if(raw==='record'||raw==='entity'){
    const uid=new URLSearchParams(location.hash.split('?')[1]||'').get('id');
    if(raw==='entity'&&data.stix.objects.some(r=>r.id===uid)){stixDetail(uid);return;}
    const row=raw==='record'?lookupRecord(data,uid):null;if(row){evidence(uid,null,row);return;}
    document.querySelector('#dialog-content').innerHTML='<h2 id="dialog-title">Record unavailable</h2><p>This record is not in the retained public dataset.</p>';openModal(dialog);return;
  }
  if(raw==='archive'&&new URLSearchParams(location.search).get('edition')===publicationView(data).primary?.id)id='brief';
  if(raw==='search'){
    document.querySelector('#global-search').value=new URLSearchParams(location.hash.split('?')[1]||'').get('q')||'';search();return;
  }
  const target=document.getElementById(id);if(!target)return;
  if(target.tagName==='DETAILS')target.open=true;
  target.scrollIntoView({block:'start'});
}

function click(event) {
  const permalink=event.target.closest('a[href^="./#record?"],a[href^="./#entity?"]');
  if(permalink&&!event.ctrlKey&&!event.metaKey&&!event.shiftKey&&event.button===0){event.preventDefault();history.pushState(null,'',permalink.href);anchor();return;}
  const archive=event.target.closest('[data-archive]');if(archive&&!event.ctrlKey&&!event.metaKey&&!event.shiftKey&&event.button===0){event.preventDefault();selectArchive(archive.dataset.archive);return;}
  const button=event.target.closest('button');if(!button||!data)return;
  if(button.dataset.glossary){
    const entry=definition(button.dataset.glossary);if(!entry)return;
    document.querySelector('#dialog-content').innerHTML=`<div class="source-line">Term definition</div><h2 id="dialog-title">${e(entry.title)}</h2><p class="glossary-definition">${e(entry.text)}</p><a class="glossary-reference" href="${e(entry.url)}" target="_blank" rel="noopener noreferrer">${e(entry.source)} ↗</a>`;
    openModal(dialog);dialog.returnTarget=button;return;
  }

  if(button.dataset.evidence){const scope=button.closest('#archived-report')?archives().find(r=>r.id===selectedArchiveId):button.closest('#brief')?data.editions?.find(e=>e.id===button.closest('[data-edition]')?.dataset.edition)||data.reports.find(r=>r.mode!=='quiet-day'):null;evidence(button.dataset.evidence,scope);}
  if(button.hasAttribute('data-supporting')){
    const archived=button.closest('#archived-report');
    const existing=archived?button.closest('.report-topic')?.querySelector('.topic-evidence'):null;
    const supporting=existing||(!archived?document.querySelector('#brief > .supporting-evidence'):null);
    if(supporting){supporting.open=true;const record=[...supporting.querySelectorAll('[data-record]')].find(r=>r.dataset.record===button.dataset.supporting);const target=record||supporting;target.querySelector('h4,summary').focus({preventScroll:true});target.scrollIntoView({block:'nearest'});}
  }
  if(button.hasAttribute('data-search-hit')){const hit=searchHits[Number(button.dataset.searchHit)];const row=hit&&(button.dataset.searchRecord?hit.matching.find(r=>r.id===button.dataset.searchRecord):hit.record);if(row)evidence(row.id,null,row);}
  if(button.dataset.stix)stixDetail(button.dataset.stix);
  if(button.dataset.kevDate){showChart(button,true);if(event.detail===0)document.querySelector('#kev-popover button')?.focus();}
  if(button.hasAttribute('data-kev-all')&&chartAnchor){const rows=kevRecords(data.records,period,chartAsOf,chartAnchor.dataset.kevDate);document.querySelector('#dialog-content').innerHTML=`<h2 id="dialog-title">${e(date(chartAnchor.dataset.kevDate))} — ${rows.length} KEV additions</h2><ul class="kev-all">${rows.map(r=>`<li><button class="link" data-evidence="${e(r.id)}">${e(r.value)}</button> — ${e(r.title)}</li>`).join('')}</ul>`;openModal(dialog);dialog.returnTarget=chartAnchor;}
  if(button.dataset.period){hideChart();period=Number(button.dataset.period);document.querySelectorAll('[data-period]').forEach(b=>b.setAttribute('aria-pressed',Number(b.dataset.period)===period));trend();}

  if(button.hasAttribute('data-more-news')){newsLimit=newsLimit===6?Number.MAX_SAFE_INTEGER:6;news();document.querySelector('[data-more-news]')?.focus({preventScroll:true});}
  if(button.hasAttribute('data-more-catalog')){const before=catalogLimit;catalogLimit+=12;catalog();document.querySelectorAll('.catalog-item')[before]?.focus();}
  if(button.dataset.page){cvePage+=Number(button.dataset.page);cveRows();document.querySelector('[data-page]:not(:disabled)')?.focus();}
  if(button.hasAttribute('data-clear-search')){document.querySelector('#global-search').value='';search();document.querySelector('#global-search').focus();}
}
main.addEventListener('click',click);dialog.addEventListener('click',click);
main.addEventListener('open-entity',event=>stixDetail(event.detail));

main.addEventListener('input',event=>{
  if(event.target.id==='cve-search'){cveQuery=event.target.value;cvePage=0;cveRows();}
  if(event.target.id==='catalog-search'){catalogQuery=event.target.value;catalogLimit=12;catalog();}
});
main.addEventListener('change',event=>{
  if(event.target.id==='catalog-type'){catalogType=event.target.value;catalogLimit=12;catalog();}
});
document.querySelector('#search-form').addEventListener('submit',event=>{event.preventDefault();if(data){search();document.querySelector('#search-results')?.scrollIntoView({block:'start'});}});
document.querySelector('#global-search').addEventListener('input',event=>{if(data&&!event.target.value)search();});
document.querySelector('#detail-dialog .dialog-close').addEventListener('click',()=>dialog.close());
const sourcesDialog=document.querySelector('#sources-dialog');
document.querySelector('#sources-open').addEventListener('click',()=>openModal(sourcesDialog));
sourcesDialog.querySelector('.dialog-close').addEventListener('click',()=>sourcesDialog.close());
const methodologyDialog=document.querySelector('#methodology-dialog');
document.querySelector('#methodology-open').addEventListener('click',()=>openModal(methodologyDialog));
methodologyDialog.querySelector('.dialog-close').addEventListener('click',()=>methodologyDialog.close());

function openModal(modal) {
  if(modal.open)return;
  modal.returnTarget=document.activeElement;
  modal.showModal();document.documentElement.classList.add('modal-open');
}
for(const modal of document.querySelectorAll('dialog')) {
  let outside=false;
  const inBox=event=>{const r=modal.getBoundingClientRect();return event.clientX>=r.left&&event.clientX<=r.right&&event.clientY>=r.top&&event.clientY<=r.bottom;};
  modal.addEventListener('pointerdown',event=>{outside=event.target===modal&&!inBox(event);});
  modal.addEventListener('click',event=>{if(outside&&event.target===modal&&!inBox(event))modal.close();outside=false;});
  modal.addEventListener('close',()=>{if(!document.querySelector('dialog[open]'))document.documentElement.classList.remove('modal-open');if(modal.returnTarget?.isConnected)modal.returnTarget.focus({preventScroll:true});});
}
window.addEventListener('hashchange',()=>{if(data)anchor();});
window.addEventListener('popstate',()=>{if(data){document.querySelectorAll('dialog[open]').forEach(modal=>modal.close());if(location.hash==='#archive')selectArchive(new URLSearchParams(location.search).get('edition')||archives()[0]?.id,false);document.querySelector('#global-search').value=new URLSearchParams(location.search).get('q')||'';search();anchor();}});
document.querySelector('nav').addEventListener('click',event=>{const a=event.target.closest('a');if(a&&a.hash===location.hash)anchor();});
try {
  const response=await fetch('./snapshot.json',{cache:'no-cache'});if(!response.ok)throw new Error();data=await response.json();
  if(![1,2,3,4,5,6,7].includes(data.schema_version)||typeof data.synthetic!=='boolean'||!['records','news','reports','sources'].every(k=>Array.isArray(data[k])))throw new Error();
  data.stix ||= {objects:[],relationships:[],status:'unavailable',collected_at:null};
  render();const query=new URLSearchParams(location.search).get('q');if(query){document.querySelector('#global-search').value=query;search();}if(location.hash)anchor();
} catch {
  data=null;main.innerHTML='<h1>Intelligence unavailable</h1><p class="empty">The public data file could not be loaded. Refresh to retry.</p>';
}
