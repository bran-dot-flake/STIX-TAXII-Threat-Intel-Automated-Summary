/* Browser acceptance for the focused PARALLAX launch; no production dependency. */
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const base=(process.argv[2]||'http://127.0.0.1:4173').replace(/\/$/,''),output=process.argv[3];
(async()=>{
  const browser=await chromium.launch({headless:true,...(process.env.BROWSER_EXECUTABLE?{executablePath:process.env.BROWSER_EXECUTABLE}:{})});
  try{
    const context=await browser.newContext({viewport:{width:1440,height:1050},reducedMotion:'reduce'}),page=await context.newPage(),errors=[];
    const foreign=[];context.on('request',r=>{if(new URL(r.url()).origin!==new URL(base).origin)foreign.push(r.url());});
    page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error')errors.push(m.text());});
    const model=await import('../website/observatory.js'),analytics=await import('../website/analytics.js');
    let snapshot=await(await page.request.get(base+'/snapshot.json')).json();
    await page.route('**/snapshot.json',async route=>{await new Promise(resolve=>setTimeout(resolve,250));await route.continue();});const loading=page.goto(base);await page.locator('.skeleton').waitFor();assert.equal(await page.locator('.skeleton').getAttribute('aria-hidden'),'true');assert.equal(await page.locator('.skeleton').evaluate(n=>getComputedStyle(n).animationName),'none');await loading;await page.getByRole('heading',{name:'Weekly Topic',exact:true}).waitFor();await page.unroute('**/snapshot.json');
    assert.equal(await page.locator('.site-header').evaluate(n=>getComputedStyle(n).position),'sticky');
    assert.equal(await page.locator('meta[property="og:image"]').getAttribute('content'),'https://cti.brandonchaney.dev/assets/social-preview.png');
    const image=await page.request.get(base+'/assets/social-preview.png');assert(image.ok());assert(image.headers()['content-type'].includes('image/png'));
    await page.keyboard.press('/');assert(await page.locator('#global-search').evaluate(n=>n===document.activeElement));
    await page.locator('#global-search').fill('CVE');await page.locator('#global-search').press('/');assert((await page.locator('#global-search').inputValue()).endsWith('/'));
    await page.locator('#global-search').fill('');await page.locator('#global-search').blur();
    await page.locator('nav a[href="#trends"]').click();await page.waitForFunction(()=>document.querySelector('nav a[href="#trends"]').getAttribute('aria-current')==='location');
    assert.equal((await page.locator('.site-header').boundingBox()).y,0);
    const previous=analytics.visibleHistory(snapshot);
    if(previous.length){
      await page.locator('nav a[href="#archive"]').click();const target=previous.at(-1);await page.locator(`[data-archive="${target.id}"]`).click();
      assert.equal(new URL(page.url()).searchParams.get('edition'),target.id);await page.reload();await page.locator('#archive[open]').waitFor();assert.equal(await page.locator('#archived-report').getAttribute('data-edition'),target.id);
    }
    // Keep CI's small public demo useful for IOC and failure-state acceptance.
    // These isolated browser fixtures never alter the served or published snapshot.
    snapshot=structuredClone(snapshot);
    const now=new Date().toISOString();
    if(!snapshot.records.some(r=>r.kind==='sha256'))snapshot.records.push({id:'f'.repeat(24),source:'circl-osint',kind:'sha256',value:'a'.repeat(64),title:'Synthetic indicator source event',description:'Fictional test observation.',source_url:'https://www.circl.lu/doc/misp/feed-osint/00000000-0000-4000-8000-000000000000.json',published_at:now,first_seen:now,last_seen:now});
    if(!snapshot.records.some(r=>r.kind==='domain'))snapshot.records.push({id:'e'.repeat(24),source:'circl-osint',kind:'domain',value:'example[.]invalid',title:'Synthetic indicator source event',source_url:'https://www.circl.lu/doc/misp/feed-osint/00000000-0000-4000-8000-000000000000.json',published_at:now,first_seen:now,last_seen:now});
    if(snapshot.sources.length<3)snapshot.sources=['cisa-kev','circl-osint','sans-isc'].map(id=>({id,status:'ok',attempted_at:now,last_success_at:now}));
    let servedSnapshot=snapshot;await page.route('**/snapshot.json',route=>route.fulfill({json:servedSnapshot}));
    await page.goto(base+'/explorer.html');await page.getByRole('heading',{name:'IOC Explorer',exact:true}).waitFor();
    assert.equal(await page.locator('nav a[aria-current=page]').textContent(),'IOC Explorer');
    assert.equal(await page.locator('#ioc-count').textContent(),`${model.indicatorGroups(snapshot).length} unique indicators`);
    const hash=snapshot.records.find(r=>['md5','sha1','sha256'].includes(r.kind));
    if(hash){
      await page.locator('[data-ioc-type=hash]').click();await page.locator('#ioc-search').fill(hash.value.toUpperCase());
      assert.equal(await page.locator('.indicator-card').count(),1);assert.equal(await page.locator('.indicator-value').textContent(),hash.value);
      await page.locator('.indicator-card-head a').click();await page.locator('.record-value').waitFor();
      assert.equal(await page.locator('.record-value').textContent(),hash.value);assert.equal(new URL(page.url()).searchParams.get('id'),hash.id);
      await context.grantPermissions(['clipboard-read','clipboard-write'],{origin:new URL(base).origin});
      await page.locator('[data-copy-link]').click();await page.getByRole('button',{name:'Copied',exact:true}).waitFor();assert.equal(await page.evaluate(()=>navigator.clipboard.readText()),page.url());
    }
    await page.goto(base+'/explorer.html?q='+encodeURIComponent('<img src=x onerror=alert(1)>'));
    await page.getByRole('heading',{name:'No matching indicators',exact:true}).waitFor();assert.equal(await page.locator('#ioc-results img').count(),0);
    await page.locator('#ioc-reset').click();assert.equal(await page.locator('#ioc-search').inputValue(),'');
    await page.locator('[data-ioc-type=cve]').click();assert.equal(await page.locator('#ioc-count').textContent(),`${model.indicatorGroups(snapshot,{type:'cve'}).length} unique CVEs`);
    if(model.indicatorGroups(snapshot,{type:'cve'}).length>15){await page.locator('[data-ioc-page="1"]').click();assert((await page.locator('#ioc-pagination').textContent()).includes('2 /'));}
    await page.locator('[data-ioc-type=ioc]').click();
    const domain=snapshot.records.find(r=>r.kind==='domain');
    if(domain){await page.locator('#ioc-search').fill(domain.value.replaceAll('[.]','.'));assert(await page.locator('.indicator-card').count()>0);}
    await page.goto(base+'/record.html?id=unknown');await page.getByRole('heading',{name:'Record unavailable',exact:true}).waitFor();
    const entity=snapshot.stix?.objects.find(r=>snapshot.stix.relationships.some(edge=>edge.source_ref===r.id||edge.target_ref===r.id));
    if(entity){await page.goto(base+'/record.html?entity='+encodeURIComponent(entity.id));await page.getByRole('heading',{name:entity.name,exact:true}).waitFor();assert(await page.locator('.relationship-list li').count()>0);}
    await page.goto(base+'/sources.html');await page.getByRole('heading',{name:'Source health',exact:true}).waitFor();
    const health=model.collectionHealth(snapshot);assert.equal(await page.locator('.source-grid .source-card').count(),health.total);
    assert.equal(await page.locator('.source-grid .status-badge.healthy').count(),health.healthy);
    if(snapshot.sources.length>=3){
      const fixture=structuredClone(snapshot),now=new Date().toISOString();
      fixture.sources[0]={...fixture.sources[0],status:'cached',last_success_at:now};
      fixture.sources[1]={...fixture.sources[1],status:'unavailable',last_success_at:null};
      fixture.sources[2]={...fixture.sources[2],status:'ok',last_success_at:'2000-01-01T00:00:00Z'};
      servedSnapshot=fixture;await page.reload();await page.getByRole('heading',{name:'Source health',exact:true}).waitFor();
      assert(await page.locator('.source-grid .status-badge.retained').count()>0);assert(await page.locator('.source-grid .status-badge.unavailable').count()>0);assert(await page.locator('.source-grid .status-badge.stale').count()>0);servedSnapshot=snapshot;
    }
    await page.goto(base+'/about.html');await page.getByRole('heading',{name:'Two paths, one publication boundary',exact:true}).waitFor();
    assert.equal(await page.locator('.pipeline-lanes article').count(),2);assert((await page.locator('main').textContent()).includes('does not dump private platform databases'));
    await page.locator('main a[href="./#licenses"]').click();await page.locator('#sources-dialog[open]').waitFor();await page.keyboard.press('Escape');await page.goto(base+'/about.html');await page.getByRole('heading',{name:'Two paths, one publication boundary',exact:true}).waitFor();await page.keyboard.press('/');await page.locator('#global-search').fill('CVE');await page.locator('#global-search').press('Enter');await page.locator('#search-results:not([hidden])').waitFor();assert.equal(new URL(page.url()).searchParams.get('q'),'CVE');
    for(const route of ['explorer.html','sources.html','about.html',hash?'record.html?id='+hash.id:'record.html?id=unknown']){
      await page.goto(base+'/'+route);await page.locator('.page-header h1').waitFor();
      for(const width of [360,390,768,1440]){
        await page.setViewportSize({width,height:width===390?900:1050});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,route+' fits at '+width);
        assert.equal(await page.locator('h1').count(),1);assert(await page.locator('main').evaluate(n=>n.innerText.length>100));
        if(output&&[390,1440].includes(width)&&['explorer.html','sources.html','about.html'].includes(route)){
          fs.mkdirSync(output,{recursive:true});await page.screenshot({path:path.join(output,route.replace('.html','')+(width===390?'-mobile':'-desktop')+'.png'),fullPage:true});
        }
      }
    }
    await page.route('**/snapshot.json',route=>route.fulfill({status:200,json:{invalid:true}}));await page.goto(base+'/explorer.html');await page.getByRole('heading',{name:'Intelligence unavailable',exact:true}).waitFor();await page.unroute('**/snapshot.json');
    assert.deepEqual(foreign,[],'Browsing uses no external/private/model requests');assert.deepEqual(errors,[]);console.log(JSON.stringify({status:'passed',pages:['home','explorer','sources','record','methodology'],widths:[390,768,1440],errors}));
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
