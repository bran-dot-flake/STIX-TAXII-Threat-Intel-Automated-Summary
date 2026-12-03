/* Acceptance for the compact, single-page dashboard. */
const {chromium}=require('playwright'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const base=(process.argv[2]||'http://127.0.0.1:4173').replace(/\/$/,''),output=process.argv[3];
(async()=>{
  const browser=await chromium.launch({headless:true,...(process.env.BROWSER_EXECUTABLE?{executablePath:process.env.BROWSER_EXECUTABLE}:{})});
  try{
    const context=await browser.newContext({viewport:{width:1440,height:1050},reducedMotion:'reduce'}),page=await context.newPage(),errors=[],foreign=[];
    page.on('pageerror',e=>errors.push(e.message));context.on('request',r=>{if(new URL(r.url()).origin!==new URL(base).origin)foreign.push(r.url());});
    const snapshot=await(await page.request.get(base+'/snapshot.json')).json(),model=await import('../website/observatory.js');
    await page.route('**/snapshot.json',async route=>{await new Promise(r=>setTimeout(r,250));await route.continue();});
    const loading=page.goto(base);await page.locator('.skeleton').waitFor();assert.equal(await page.locator('.skeleton').evaluate(n=>getComputedStyle(n).animationName),'none');await loading;await page.locator('#ioc-search').waitFor();await page.unroute('**/snapshot.json');
    assert.equal(await page.locator('.site-header').evaluate(n=>getComputedStyle(n).position),'sticky');
    assert.equal(await page.locator('.health-strip,.weekly-illustration,.original-title,.edition-number,.footer-brand').count(),0);
    assert(!(await page.locator('.chart-legend').innerText()).includes('/ day now'));
    assert.equal(await page.locator('.collection-composition > summary').innerText(),'Data composition by type');
    assert(!(await page.locator('footer').innerText()).includes('Observatory'));
    assert((await page.request.get(base+'/assets/social-preview.png')).ok());
    await page.keyboard.press('/');assert(await page.locator('#global-search').evaluate(n=>document.activeElement===n));
    await page.locator('#global-search').fill('CVE');await page.keyboard.press('/');assert((await page.locator('#global-search').inputValue()).endsWith('/'));await page.locator('#global-search').fill('');await page.locator('#global-search').blur();
    await page.locator('nav a[href="#graph"]').click();await page.waitForFunction(()=>document.querySelector('nav a[href="#graph"]').getAttribute('aria-current')==='location');
    const graph=model.catalogGraph(snapshot.stix);
    assert.deepEqual(await page.locator('[data-edge]').evaluateAll(ns=>ns.map(n=>n.dataset.edge)),graph.edges.map(e=>e.id));
    if(graph.root){
      await page.locator('[data-graph-node]').first().focus();await page.keyboard.press('Enter');await page.locator('#detail-dialog[open]').waitFor();await page.keyboard.press('Escape');
      assert(await page.locator('[data-graph-node]').first().evaluate(n=>document.activeElement===n));
      const next=graph.roots.at(-1);await page.locator('#graph-root').selectOption(next.id);assert.deepEqual(await page.locator('[data-edge]').evaluateAll(ns=>ns.map(n=>n.dataset.edge)),model.catalogGraph(snapshot.stix,next.id).edges.map(e=>e.id));
      await page.goto(base+'/'+model.entityHref(next.id));await page.locator('#detail-dialog[open]').waitFor();assert.equal(await page.locator('#dialog-title').innerText(),next.name);await page.keyboard.press('Escape');
    }
    for(const [button,modal] of [['Methodology','methodology'],['Sources & Licenses','sources']]){
      const trigger=page.getByRole('button',{name:button,exact:true});await trigger.click();await page.locator('#'+modal+'-dialog[open]').waitFor();
      assert((await page.locator('#'+modal+'-dialog').innerText()).split(/\s+/).length<300,'Popup summary stays short');
      await page.keyboard.press('Escape');assert(await trigger.evaluate(n=>document.activeElement===n));
    }
    // Isolated synthetic rows keep CI's small demo useful; never modify served data.
    const fixture=structuredClone(snapshot),now=new Date().toISOString();fixture.synthetic=true;
    const hash={id:'f'.repeat(24),source:'circl-osint',kind:'sha256',value:'a'.repeat(64),title:'Synthetic hash report',description:'Fictional test observation.',source_url:'https://www.circl.lu/doc/misp/feed-osint/00000000-0000-4000-8000-000000000000.json',published_at:now,first_seen:now,last_seen:now};
    const domain={...hash,id:'e'.repeat(24),kind:'domain',value:'test[.]example',title:'Synthetic domain report'};
    fixture.records.push(hash,domain);
    if(!model.catalogGraph(fixture.stix).root){
      fixture.stix={objects:Array.from({length:10},(_,i)=>({id:'tool--fixture-'+i,type:'tool',name:'Fictional catalog '+i,external_id:'S'+String(i).padStart(4,'0'),url:'https://attack.mitre.org/software/S0000/',modified:now})),relationships:Array.from({length:9},(_,i)=>({id:'relationship--fixture-'+i,source_ref:'tool--fixture-0',target_ref:'tool--fixture-'+(i+1),relationship_type:'uses',modified:now}))};
    }
    await page.route('**/snapshot.json',route=>route.fulfill({json:fixture}));
    await page.goto(base+'/?tools-test#explorer');await page.locator('#ioc-search').waitFor();
    const fixtureGraph=model.catalogGraph(fixture.stix);
    assert.deepEqual(await page.locator('[data-edge]').evaluateAll(ns=>ns.map(n=>n.dataset.edge)),fixtureGraph.edges.map(e=>e.id));
    if(fixtureGraph.total>8){await page.locator('[data-graph-page="1"]').click();assert.deepEqual(await page.locator('[data-edge]').evaluateAll(ns=>ns.map(n=>n.dataset.edge)),model.catalogGraph(fixture.stix,fixtureGraph.root.id,8).edges.map(e=>e.id));}
    await page.getByRole('button',{name:'Hashes',exact:true}).click();await page.locator('#ioc-search').fill(hash.value.toUpperCase());assert.equal(await page.locator('#ioc-results tbody tr').count(),1);
    await page.locator('#ioc-results a').click();await page.locator('#detail-dialog[open]').waitFor();assert.equal(await page.locator('#dialog-title').innerText(),hash.title);assert.equal(new URL(page.url()).pathname,'/');
    await page.reload();await page.locator('#detail-dialog[open]').waitFor();assert.equal(await page.locator('#dialog-title').innerText(),hash.title);await page.keyboard.press('Escape');
    await page.locator('#ioc-search').fill(hash.value);await page.locator('#ioc-results a').click();await page.locator('#detail-dialog[open]').waitFor();await page.keyboard.press('Escape');
    await page.locator('[data-ioc-type="domain"]').click();await page.locator('#ioc-search').fill('test.example');assert.equal(await page.locator('#ioc-results tbody tr').count(),1);
    await page.locator('#ioc-source').selectOption('circl-osint');assert.equal(await page.locator('#ioc-results tbody tr').count(),1);
    await page.locator('#ioc-search').fill('<img src=x onerror=alert(1)>');assert.equal(await page.locator('#ioc-results img').count(),0);await page.locator('[data-ioc-reset]').click();
    await page.locator('[data-ioc-type="cve"]').click();assert.equal(await page.locator('#ioc-results tbody tr').count(),Math.min(6,fixture.records.filter(r=>r.kind==='vulnerability').length));
    await page.goto(base+'/#explorer');await page.locator('[data-ioc-type="hash"]').click();await page.locator('#ioc-search').fill(hash.value);await page.locator('#ioc-results a').click();await page.locator('#detail-dialog[open]').waitFor();await page.goBack();await page.waitForFunction(()=>!document.querySelector('dialog[open]'));assert.equal(new URL(page.url()).hash,'#explorer');
    await page.goForward();await page.locator('#detail-dialog[open]').waitFor();assert.equal(await page.locator('#dialog-title').innerText(),hash.title);await page.keyboard.press('Escape');
    await page.goto(base+'/#record?id=missing');await page.getByRole('heading',{name:'Record unavailable',exact:true}).waitFor();await page.keyboard.press('Escape');
    for(const [legacy,hash] of [['explorer.html','#explorer'],['sources.html','#licenses'],['about.html','#methodology'],['record.html?id='+domain.id,'#record?id='+domain.id]]){
      await page.goto(base+'/'+legacy);await page.waitForURL(u=>u.pathname==='/'&&u.hash===hash);await page.locator('#ioc-search').waitFor();if(await page.locator('dialog[open]').count())await page.keyboard.press('Escape');
    }
    await page.unroute('**/snapshot.json');
    for(const width of [360,390,768,1440]){
      await page.setViewportSize({width,height:900});await page.goto(base);await page.locator('#ioc-search').waitFor();
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'No horizontal page overflow at '+width);
      await page.locator('nav a[href="#explorer"]').click();assert.equal(await page.locator('#explorer').count(),1);
      if(output&&[390,1440].includes(width)){fs.mkdirSync(output,{recursive:true});await page.evaluate(()=>scrollTo(0,0));await page.screenshot({path:path.join(output,'single-dashboard-'+width+'.png'),fullPage:true});}
    }
    assert.deepEqual(foreign,[]);assert.deepEqual(errors,[]);
    console.log(JSON.stringify({status:'passed',checks:'inline IOC filters, documented graph, permalinks, concise dialogs, redirects, keyboard, mobile, no external browser calls'}));
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
