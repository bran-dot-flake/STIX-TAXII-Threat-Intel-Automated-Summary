import {editionEvidence,weeklyEditions} from './analytics.js';

export const publishers={'cisa-kev':'CISA KEV','circl-osint':'CIRCL OSINT','cisa-advisories':'CISA','cert-eu':'CERT-EU','ncsc-uk':'UK NCSC','sans-isc':'SANS ISC','cisco-talos':'Cisco Talos','google-gti':'Google GTI','mitre-enterprise':'MITRE ATT&CK®'};
export const kindLabels={'ip-dst':'IP address',domain:'Domain',url:'URL',md5:'MD5',sha1:'SHA-1',sha256:'SHA-256',vulnerability:'CVE'};
export const escape=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export const stamp=value=>Number.isFinite(Date.parse(value))?Date.parse(value):null;
export const dateTime=value=>stamp(value)===null?'Not available':new Date(value).toLocaleString('en-GB',{day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',timeZone:'UTC'})+' UTC';
export const recordHref=row=>'./#record?'+new URLSearchParams({id:typeof row==='string'?row:row.id});
export const entityHref=id=>'./#entity?'+new URLSearchParams({id});
export const editionHref=id=>'./?'+new URLSearchParams({edition:id})+'#archive';

export function publicLink(url,label){
  try{const u=new URL(url);if(u.protocol!=='https:'||u.username||u.password||!['','443'].includes(u.port)||!['www.cisa.gov','www.circl.lu','attack.mitre.org','isc.sans.edu','blog.talosintelligence.com','cloud.google.com','cert.europa.eu','www.cert.europa.eu','www.ncsc.gov.uk'].includes(u.hostname))return escape(label);}
  catch{return escape(label);}
  return `<a class="link" href="${escape(url)}" target="_blank" rel="noopener noreferrer">${escape(label)} ↗</a>`;
}
export function evidenceRecords(snapshot){
  const rows=[...(snapshot.records||[]),...(snapshot.news||[]),...(snapshot.reports||[]).flatMap(r=>r.observations||r.items||[]),...(snapshot.editions||[]).flatMap(editionEvidence)];
  const seen=new Set();return rows.filter(r=>r?.id&&!seen.has(r.id)&&seen.add(r.id));
}
export function lookupRecord(snapshot,id){return evidenceRecords(snapshot).find(r=>r.id===id)||null;}

// Public catalog edges only. Missing endpoints never become invented nodes.
export function catalogGraph(stix,root='',offset=0){
  const objects=new Map((stix?.objects||[]).map(o=>[o.id,o]));
  const seen=new Set(),edges=(stix?.relationships||[]).filter(r=>r.id&&!seen.has(r.id)&&seen.add(r.id)&&r.source_ref!==r.target_ref&&objects.has(r.source_ref)&&objects.has(r.target_ref));
  const degree=new Map();for(const edge of edges)for(const id of [edge.source_ref,edge.target_ref])degree.set(id,(degree.get(id)||0)+1);
  const roots=[...degree.keys()].map(id=>objects.get(id)).sort((a,b)=>degree.get(b.id)-degree.get(a.id)||a.name.localeCompare(b.name));
  const selected=roots.find(o=>o.id===root)||roots[0]||null;
  const all=selected?edges.filter(r=>r.source_ref===selected.id||r.target_ref===selected.id):[];
  const page=Math.max(0,Math.min(Math.floor(offset/8),Math.max(0,Math.ceil(all.length/8)-1)));
  const shown=all.slice(page*8,page*8+8),ids=new Set(shown.flatMap(r=>[r.source_ref,r.target_ref]));
  return {roots,root:selected,edges:shown,total:all.length,offset:page*8,nodes:[...ids].map(id=>objects.get(id)),edgeCount:edges.length};
}
const refang=value=>String(value??'').replaceAll('[.]','.').replace(/^hxxps?:/i,p=>p.toLowerCase()==='hxxps:'?'https:':'http:');
export function indicatorGroups(snapshot,{query='',type='ioc',source='all'}={}){
  const kinds={ioc:['ip-dst','domain','url','md5','sha1','sha256'],ip:['ip-dst'],domain:['domain'],url:['url'],hash:['md5','sha1','sha256'],cve:['vulnerability']};
  const allowed=Object.hasOwn(kinds,type)?kinds[type]:kinds.ioc,groups=new Map(),q=refang(query).trim().toLowerCase();
  for(const row of snapshot.records||[]){
    if(!allowed.includes(row.kind)||(source!=='all'&&row.source!==source))continue;
    // URL paths are case-sensitive; case-fold only types whose values permit it.
    const value=refang(row.value),key=row.kind+'|'+(row.kind==='url'?value:value.toLowerCase());
    if(!groups.has(key))groups.set(key,{key,kind:row.kind,value:row.value,records:[]});
    const group=groups.get(key);if(!group.records.some(r=>r.id===row.id))group.records.push(row);
  }
  return [...groups.values()].filter(g=>!q||g.records.some(r=>refang([r.value,r.title,r.description,publishers[r.source]||r.source].join(' ')).toLowerCase().includes(q)))
    .map(g=>({...g,record:g.records[0],firstSeen:g.records.map(r=>r.first_seen).filter(v=>stamp(v)!==null).sort((a,b)=>stamp(a)-stamp(b))[0]||null,lastSeen:g.records.map(r=>r.last_seen).filter(v=>stamp(v)!==null).sort((a,b)=>stamp(b)-stamp(a))[0]||null}))
    .sort((a,b)=>(stamp(b.lastSeen)||0)-(stamp(a.lastSeen)||0)||a.value.localeCompare(b.value));
}
export function associatedEditions(snapshot,row){
  return weeklyEditions(snapshot).filter(edition=>editionEvidence(edition).some(r=>r.id===row.id||(r.kind&&r.kind===row.kind&&r.value===row.value)||(row.source==='circl-osint'&&row.source_url===r.source_url)));
}
export function collectionHealth(snapshot,now=new Date().toISOString()){
  const end=stamp(now),freshWindow=36*3600000;
  const classify=row=>{
    const last=stamp(row.last_success_at),valid=last!==null&&end!==null&&last<=end;
    const fresh=valid&&end-last<=freshWindow;
    const state=row.status==='unavailable'?'unavailable':row.status==='cached'?(valid?'retained':'unknown'):row.status==='ok'?(fresh?'healthy':valid?'stale':'unknown'):'unknown';
    return {...row,state,last_success_at:valid?row.last_success_at:null,name:publishers[row.id]||row.id,records:new Set((snapshot.records||[]).filter(r=>r.source===row.id).map(r=>r.kind+'|'+r.value)).size,reports:(snapshot.news||[]).filter(r=>r.source===row.id).length};
  };
  const feeds=(snapshot.sources||[]).map(classify);
  const latest=feeds.map(r=>r.last_success_at).filter(Boolean).sort((a,b)=>stamp(b)-stamp(a))[0]||null;
  const catalog=snapshot.stix?classify({id:'mitre-enterprise',status:snapshot.stix.status==='cached'?'cached':snapshot.stix.status==='ok'?'ok':'unavailable',last_success_at:snapshot.stix.collected_at,attempted_at:null}):null;
  return {feeds,catalog,healthy:feeds.filter(r=>r.state==='healthy').length,total:feeds.length,latest,allHealthy:feeds.length>0&&feeds.every(r=>r.state==='healthy')};
}
export function editionNumber(edition){
  const d=new Date(edition.window_start);if(!Number.isFinite(d.getTime()))return '';
  d.setUTCHours(0,0,0,0);d.setUTCDate(d.getUTCDate()+4-(d.getUTCDay()||7));
  const year=d.getUTCFullYear(),week=Math.ceil((((d-new Date(Date.UTC(year,0,1)))/86400000)+1)/7);
  return `${year}-${String(week).padStart(2,'0')}`;
}
