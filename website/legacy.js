const page=location.pathname.split('/').at(-1),params=new URLSearchParams(location.search);
let hash={"explorer.html":"explorer","sources.html":"licenses","about.html":"methodology"}[page]||"brief";
if(page==='record.html'){const entity=params.get('entity');hash=(entity?'entity':'record')+'?'+new URLSearchParams({id:entity||params.get('id')||''});}
location.replace('./#'+hash);
