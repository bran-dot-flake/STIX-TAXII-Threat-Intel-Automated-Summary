import test from 'node:test';
import assert from 'node:assert/strict';
import {indicatorGroups,collectionHealth,lookupRecord,associatedEditions,editionNumber,publicLink,escape,recordHref,entityHref} from '../website/observatory.js';
const record=(id,kind,value,extra={})=>({id,kind,value,source:'circl-osint',title:'An attributed source event',source_url:'https://www.circl.lu/doc/misp/feed-osint/00000000-0000-4000-8000-000000000000.json',first_seen:'2026-12-01T08:00:00Z',last_seen:'2026-12-03T08:00:00Z',...extra});
test('IOC groups normalize defanged searches, keep original values and deduplicate observations',()=>{
  const a=record('a','domain','Example[.]com'),b=record('b','domain','example.com',{first_seen:'2026-11-01T08:00:00Z'});
  const rows=indicatorGroups({records:[a,b,a,record('c','sha256','abcd'),record('d','vulnerability','CVE-2026-10000')]},{query:'example.com'});
  assert.equal(rows.length,1);assert.equal(rows[0].value,'Example[.]com');assert.equal(rows[0].records.length,2);assert.equal(rows[0].firstSeen,b.first_seen);
  assert.equal(indicatorGroups({records:[a,b]},{query:'attributed source'}).length,1);
});
test('IOC type and source filters keep CVEs separate and URL paths case-sensitive',()=>{
  const records=[record('a','url','hxxps://example[.]com/A'),record('b','url','https://example.com/a'),record('c','md5','aabb'),record('d','vulnerability','CVE-2026-10000',{source:'cisa-kev'})];
  assert.equal(indicatorGroups({records},{type:'url',query:'https://example.com'}).length,2);
  assert.equal(indicatorGroups({records},{type:'hash'}).length,1);
  assert.equal(indicatorGroups({records},{type:'cve',source:'cisa-kev'}).length,1);
  assert.equal(indicatorGroups({records},{type:'cve',source:'circl-osint'}).length,0);
  assert.equal(indicatorGroups({records},{type:'__proto__'}).length,3);
});
test('source health distinguishes success, retained data, stale, unavailable and unknown',()=>{
  const sources=[{id:'cisa-kev',status:'ok',last_success_at:'2026-12-03T08:00:00Z'},{id:'circl-osint',status:'cached',last_success_at:'2026-12-02T08:00:00Z'},{id:'sans-isc',status:'ok',last_success_at:'2026-11-29T08:00:00Z'},{id:'cert-eu',status:'unavailable',last_success_at:null},{id:'google-gti',status:'ok',last_success_at:'2027-01-01T00:00:00Z'}];
  const health=collectionHealth({sources,records:[],news:[]},'2026-12-03T12:00:00Z');
  assert.deepEqual(health.feeds.map(r=>r.state),['healthy','retained','stale','unavailable','unknown']);
  assert.equal(health.healthy,1);assert.equal(health.latest,sources[0].last_success_at);assert.equal(health.allHealthy,false);assert.equal(health.feeds[4].last_success_at,null);
  assert.equal(collectionHealth({sources:[]},'2026-12-03').allHealthy,false);
});
test('health counts public values and handles the MITRE catalog independently',()=>{
  const r=record('a','domain','a[.]example',{source:'cisa-kev'});
  const h=collectionHealth({sources:[{id:'cisa-kev',status:'ok',last_success_at:'2026-12-03T08:00:00Z'}],records:[r,r],news:[{source:'cisa-kev'}],stix:{status:'cached',collected_at:'2026-11-01T00:00:00Z'}},'2026-12-03T12:00:00Z');
  assert.equal(h.total,1);assert.equal(h.healthy,1);assert.equal(h.feeds[0].records,1);assert.equal(h.catalog.state,'retained');
});
test('record lookup prefers current records and also finds exact historical evidence',()=>{
  const a=record('a','domain','a.example'),old=record('old','md5','aabb');
  const edition={id:'week',publication_kind:'weekly',window_start:'2026-11-23',window_end:'2026-11-30',topics:[{}],input:{records:[{...a,title:'Older source wording'},old],news:[],updates:[]}};
  const snapshot={records:[a],news:[],reports:[],editions:[edition]};
  assert.equal(lookupRecord(snapshot,'a').title,a.title);assert.equal(lookupRecord(snapshot,'old').value,old.value);assert.equal(lookupRecord(snapshot,'missing'),null);
  assert.equal(associatedEditions(snapshot,old).length,1);
});
test('a shared CISA catalog URL does not associate unrelated CVEs with a weekly edition',()=>{
  const a=record('a','vulnerability','CVE-2026-10000',{source:'cisa-kev',source_url:'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'});
  const edition={publication_kind:'weekly',topics:[{}],input:{records:[a],news:[],updates:[]}};
  assert.equal(associatedEditions({editions:[edition]},{...a,id:'b',value:'CVE-2026-20000'}).length,0);
});
test('edition numbers remain stable at ISO-year boundaries',()=>{
  assert.equal(editionNumber({window_start:'2021-01-01T00:00:00Z'}),'2020-53');
  assert.equal(editionNumber({window_start:'2026-11-23T00:00:00Z'}),'2026-48');assert.equal(editionNumber({window_start:'invalid'}),'');
});
test('record links encode identifiers and outgoing reference links reject unsafe targets',()=>{
  assert(recordHref('a&b').includes('a%26b'));assert(entityHref('a/b').includes('a%2Fb'));
  assert.equal(publicLink('javascript:alert(1)','<img>'),'&lt;img&gt;');assert.equal(publicLink('https://attacker.example/','Source'),'Source');
  assert.equal(publicLink('https://www.cisa.gov@attacker.example/','Source'),'Source');assert(escape('"<script> &').includes('&lt;script&gt;'));
});

test('reader punctuation cleanup preserves words and ordinary Unicode',async()=>{
  const {readableText}=await import('../website/presentation.js');
  assert.equal(readableText('Researchers \u00e2\u20ac\u201c findings'),'Researchers – findings');
  assert.equal(readableText('PHP, café, naïve — source text'),'PHP, café, naïve — source text');
});

// Only source edges with real retained endpoints enter the graph.
test('catalog graph preserves edge direction and bounds a neighborhood',async()=>{
  const {catalogGraph}=await import('../website/observatory.js');
  const objects=Array.from({length:12},(_,i)=>({id:'n'+i,name:'Node '+i,type:'tool'}));
  const relationships=objects.slice(1).map((o,i)=>({id:'e'+i,source_ref:i%2?'n0':o.id,target_ref:i%2?o.id:'n0',relationship_type:'uses'}));
  relationships.push({...relationships[0]},{id:'missing',source_ref:'n0',target_ref:'absent'},{id:'self',source_ref:'n0',target_ref:'n0'});
  const stix={objects,relationships},first=catalogGraph(stix);
  assert.equal(first.root.id,'n0');assert.equal(first.total,11);assert.equal(first.edgeCount,11);assert.equal(first.edges.length,8);assert.equal(first.nodes.length,9);
  assert.deepEqual(first.edges[0],relationships[0]);
  const second=catalogGraph(stix,'n0',8);assert.equal(second.edges.length,3);assert.equal(second.offset,8);assert(!second.edges.some(e=>first.edges.includes(e)));
  assert.equal(catalogGraph(stix,'unknown').root.id,'n0');assert.equal(catalogGraph({objects,relationships:[]}).root,null);
  assert.equal(catalogGraph(stix,'n0',999).offset,8);
});
