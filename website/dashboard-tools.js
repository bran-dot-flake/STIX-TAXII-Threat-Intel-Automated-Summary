import {indicatorGroups,catalogGraph,escape as e,publishers,kindLabels,dateTime,recordHref} from './observatory.js';

export function mountExplorer(data){
  const host=document.querySelector('#explorer');
  const filters=[['ioc','All'],['ip','IPs'],['domain','Domains'],['url','URLs'],['hash','Hashes'],['cve','CVEs']];
  let type='ioc',query='',source='all',page=0;
  host.innerHTML=`<div class="section-head"><h2>IOC Explorer</h2><span id="ioc-count" class="source-line" role="status"></span></div><div class="filter-row"><label class="sr-only" for="ioc-search">Search indicators</label><input id="ioc-search" type="search" placeholder="IP, domain, hash or report keyword…" autocomplete="off"><label class="sr-only" for="ioc-source">Indicator source</label><select id="ioc-source"><option value="all">All sources</option>${[...new Set(data.records.map(r=>r.source))].map(id=>`<option value="${e(id)}">${e(publishers[id]||id)}</option>`).join('')}</select></div><div class="filter-chips" aria-label="Indicator type">${filters.map(([id,label])=>`<button data-ioc-type="${id}" aria-pressed="${id==='ioc'}">${label}</button>`).join('')}</div><div id="ioc-results"></div><div id="ioc-pagination" class="pagination"></div>`;
  function update(){
    const groups=indicatorGroups(data,{query,type,source}),size=6;page=Math.min(page,Math.max(0,Math.ceil(groups.length/size)-1));
    host.querySelector('#ioc-count').textContent=`${groups.length} unique ${type==='cve'?'CVEs':'indicators'}`;
    host.querySelectorAll('[data-ioc-type]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.iocType===type));
    host.querySelector('#ioc-results').innerHTML=groups.length?`<div class="table-wrap"><table class="data-table ioc-table"><thead><tr><th>Indicator</th><th>Type / source</th><th>Last collected</th></tr></thead><tbody>${groups.slice(page*size,page*size+size).map(g=>`<tr><td><a class="link mono" href="${recordHref(g.record)}">${e(g.value)}</a><small>${e(g.record.title)}</small></td><td>${e(kindLabels[g.kind])}<small>${[...new Set(g.records.map(r=>publishers[r.source]||r.source))].map(e).join(' · ')}</small></td><td>${e(dateTime(g.lastSeen))}</td></tr>`).join('')}</tbody></table></div>`:'<p class="empty">No matching indicators. <button class="link" data-ioc-reset>Reset filters</button></p>';
    host.querySelector('#ioc-pagination').innerHTML=groups.length>size?`<button data-ioc-page="-1" ${page===0?'disabled':''}>← Previous</button><span>${page+1} / ${Math.ceil(groups.length/size)}</span><button data-ioc-page="1" ${(page+1)*size>=groups.length?'disabled':''}>Next →</button>`:'';
  }
  host.addEventListener('input',event=>{if(event.target.id==='ioc-search'){query=event.target.value;page=0;update();}});
  host.addEventListener('change',event=>{if(event.target.id==='ioc-source'){source=event.target.value;page=0;update();}});
  host.addEventListener('click',event=>{const b=event.target.closest('button');if(!b)return;if(b.dataset.iocType){type=b.dataset.iocType;page=0;}else if(b.dataset.iocPage)page+=Number(b.dataset.iocPage);else if(b.hasAttribute('data-ioc-reset')){type='ioc';query='';source='all';page=0;host.querySelector('#ioc-search').value='';host.querySelector('#ioc-source').value='all';}else return;update();});
  update();
}

export function mountGraph(data){
  const host=document.querySelector('#graph');let root='',offset=0;
  host.innerHTML='<div class="section-head"><h2>STIX relationships</h2><span id="graph-count" class="source-line" role="status"></span></div><div class="filter-row"><label for="graph-root">Explore</label><select id="graph-root"></select></div><div id="graph-view"></div><p class="source-line">MITRE ATT&CK® catalog context. These links do not attribute the collected IOCs to an actor.</p>';
  const initial=catalogGraph(data.stix);
  host.querySelector('#graph-root').innerHTML=initial.roots.map(o=>`<option value="${e(o.id)}">${e(o.name)} · ${e(o.external_id||o.type)}</option>`).join('');
  function update(){
    const view=catalogGraph(data.stix,root,offset);root=view.root?.id||'';offset=view.offset;
    host.querySelector('#graph-root').value=root;host.querySelector('#graph-root').disabled=!root;
    host.querySelector('#graph-count').textContent=`${view.edgeCount} documented relationships`;
    const lookup=new Map(view.nodes.map(o=>[o.id,o])),neighbors=view.nodes.filter(o=>o.id!==root);
    if(!root){host.querySelector('#graph-view').innerHTML='<p class="empty">No relationships with both endpoints are available in this public snapshot.</p>';return;}
    const positions=new Map([[root,[360,160]]]);neighbors.forEach((o,i)=>{const angle=2*Math.PI*i/neighbors.length-Math.PI/2;positions.set(o.id,[360+245*Math.cos(angle),160+110*Math.sin(angle)]);});
    const label=o=>o.name.length>25?o.name.slice(0,23)+'…':o.name;
    host.querySelector('#graph-view').innerHTML=`<svg class="relationship-graph" viewBox="0 0 720 330" role="group" aria-label="Documented relationships around ${e(view.root.name)}"><defs><marker id="edge-arrow" markerWidth="7" markerHeight="7" refX="7" refY="3.5" orient="auto" markerUnits="userSpaceOnUse"><path d="M0 0L7 3.5L0 7" fill="currentColor"/></marker></defs>${view.edges.map(edge=>{const a=positions.get(edge.source_ref),b=positions.get(edge.target_ref),dx=b[0]-a[0],dy=b[1]-a[1],length=Math.hypot(dx,dy),start=edge.source_ref===root?26:17,end=edge.target_ref===root?26:17;return `<line data-edge="${e(edge.id)}" x1="${a[0]+dx/length*start}" y1="${a[1]+dy/length*start}" x2="${b[0]-dx/length*end}" y2="${b[1]-dy/length*end}" marker-end="url(#edge-arrow)"/>`;}).join('')}${view.nodes.map(o=>{const [x,y]=positions.get(o.id);return `<g role="button" tabindex="0" data-graph-node="${e(o.id)}" aria-label="Open ${e(o.name)}" class="graph-node ${o.id===root?'graph-root':''}" transform="translate(${x} ${y})"><circle r="${o.id===root?25:16}"/><text y="${o.id===root?44:33}" text-anchor="middle">${e(label(o))}</text><title>${e(o.name)} · ${e(o.type)}</title></g>`;}).join('')}</svg><div class="graph-caption"><span>${e(view.root.name)} · ${view.total} connections</span>${view.total>8?`<div><button data-graph-page="-1" ${offset===0?'disabled':''}>←</button> <span>${Math.floor(offset/8)+1} / ${Math.ceil(view.total/8)}</span> <button data-graph-page="1" ${offset+8>=view.total?'disabled':''}>→</button></div>`:''}</div><ul class="graph-edges">${view.edges.map(edge=>`<li><button class="link" data-stix="${e(edge.source_ref)}">${e(lookup.get(edge.source_ref).name)}</button> <span>${e(edge.relationship_type.replaceAll('-',' '))}</span> <button class="link" data-stix="${e(edge.target_ref)}">${e(lookup.get(edge.target_ref).name)}</button></li>`).join('')}</ul>`;
  }
  host.addEventListener('change',event=>{if(event.target.id==='graph-root'){root=event.target.value;offset=0;update();}});
  host.addEventListener('click',event=>{const node=event.target.closest('[data-graph-node]');if(node){host.dispatchEvent(new CustomEvent('open-entity',{bubbles:true,detail:node.dataset.graphNode}));}const b=event.target.closest('[data-graph-page]');if(b){offset+=Number(b.dataset.graphPage)*8;update();}});
  host.addEventListener('keydown',event=>{const node=event.target.closest('[data-graph-node]');if(node&&['Enter',' '].includes(event.key)){event.preventDefault();node.dispatchEvent(new MouseEvent('click',{bubbles:true}));}});
  update();
}
