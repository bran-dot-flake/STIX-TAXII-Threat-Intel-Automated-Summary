const homeLinks=[['#brief','Weekly Brief'],['#intelligence','Intelligence'],['#trends','Trends'],['explorer.html','IOC Explorer'],['sources.html','Sources'],['about.html','Methodology'],['#archive','Archive']];
let stopSectionTracking;
export function mountChrome(page='home'){
  const home=page==='home',header=document.querySelector('.site-header');
  header.innerHTML=`<div class="header-inner"><a class="brand" href="./" aria-label="PARALLAX home"><img src="./assets/parallax-mark.svg" width="34" height="34" alt=""><span>PARALLAX<small>Intelligence Observatory</small></span></a><nav aria-label="Sections">${homeLinks.map(([url,label])=>{const local=url.startsWith('#');const href=local?(home?url:'./'+url):'./'+url;return `<a href="${href}" ${url===page+'.html'?'aria-current="page"':''}>${label}</a>`;}).join('')}</nav><form id="search-form" role="search"><label for="global-search" class="sr-only">Search intelligence</label><input id="global-search" type="search" placeholder="Search intelligence…" autocomplete="off"><button aria-label="Search" type="submit">↵</button></form></div>`;
  document.querySelector('footer').innerHTML=`<div class="footer-brand">PARALLAX <span>Intelligence Observatory</span></div><div class="footer-links"><a href="https://brandonchaney.dev/" target="_blank" rel="noopener noreferrer">Portfolio ↗</a><a href="https://github.com/bran-dot-flake/STIX-TAXII-Threat-Intel-Automated-Summary" target="_blank" rel="noopener noreferrer">GitHub ↗</a><a href="./about.html">Methodology</a>${home?'<button class="link" id="sources-open" type="button" aria-haspopup="dialog">Sources &amp; Licenses</button>':'<a href="./#licenses">Sources &amp; Licenses</a>'}</div><p>Public-source observations. Daily collection · weekly perspective.</p>`;
  if(!home)document.querySelector('#search-form').addEventListener('submit',event=>{event.preventDefault();location.href='./?'+new URLSearchParams({q:document.querySelector('#global-search').value})+'#search-results';});
  document.addEventListener('keydown',event=>{
    if(event.key==='/'&&!event.ctrlKey&&!event.metaKey&&!event.altKey&&!document.querySelector('dialog[open]')&&!event.target.closest('input,textarea,select,[contenteditable="true"]')){event.preventDefault();document.querySelector('#global-search').focus();}
  });
}
export function observeSections(){
  stopSectionTracking?.();
  const nav=document.querySelector('nav'),links=[...nav.querySelectorAll('a[href^="#"]')];
  const sections=links.map(a=>document.querySelector(a.hash)).filter(Boolean);
  let requested=location.hash.slice(1),frame;
  const set=id=>links.forEach(a=>{if(a.hash==='#'+id)a.setAttribute('aria-current','location');else a.removeAttribute('aria-current');});
  const update=()=>{
    const edge=document.querySelector('.site-header').getBoundingClientRect().bottom+24;
    const selected=sections.find(n=>n.id===requested),box=selected?.getBoundingClientRect();
    // A clicked section remains current when the document is too short to align it at the top.
    if(box&&box.bottom>edge&&box.top<innerHeight){set(requested);return;}
    requested=null;const reached=sections.filter(n=>n.getBoundingClientRect().top<=edge+40);
    set((reached.at(-1)||sections[0])?.id);
  };
  const schedule=()=>{cancelAnimationFrame(frame);frame=requestAnimationFrame(update);};
  const click=event=>{const a=event.target.closest('a[href^="#"]');if(a){requested=a.hash.slice(1);set(requested);}};
  const manual=event=>{if(event.type==='keydown'&&(!['ArrowUp','ArrowDown','PageUp','PageDown','Home','End',' '].includes(event.key)||event.target.closest('input,textarea,select')))return;requested=null;schedule();};
  nav.addEventListener('click',click);window.addEventListener('scroll',schedule,{passive:true});window.addEventListener('resize',schedule);window.addEventListener('wheel',manual,{passive:true});window.addEventListener('touchstart',manual,{passive:true});document.addEventListener('keydown',manual);
  stopSectionTracking=()=>{cancelAnimationFrame(frame);nav.removeEventListener('click',click);window.removeEventListener('scroll',schedule);window.removeEventListener('resize',schedule);window.removeEventListener('wheel',manual);window.removeEventListener('touchstart',manual);document.removeEventListener('keydown',manual);};update();
}
export async function loadSnapshot(){
  const response=await fetch('./snapshot.json',{cache:'no-cache'});if(!response.ok)throw new Error('Data unavailable');
  const data=await response.json();if(![1,2,3,4,5,6,7].includes(data.schema_version)||!Array.isArray(data.records)||!Array.isArray(data.sources)||!Array.isArray(data.news))throw new Error('Data unavailable');return data;
}
export function loadFailure(main){main.innerHTML='<div class="page-header"><p class="eyebrow">Public data</p><h1>Intelligence unavailable</h1><p>The validated public snapshot could not be loaded. Refresh to retry.</p><a class="button" href="./">Return to briefing</a></div>';}
export async function copyText(value,button){
  try{await navigator.clipboard.writeText(value);const previous=button.textContent;button.textContent='Copied';setTimeout(()=>{if(button.isConnected)button.textContent=previous;},1800);}
  catch{const field=document.createElement('textarea');field.value=value;field.setAttribute('aria-label','Select and copy this value');button.after(field);field.focus();field.select();}
}
