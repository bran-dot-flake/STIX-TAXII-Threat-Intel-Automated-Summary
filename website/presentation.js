import {termKey} from './glossary.js';
// Repair only recognizable UTF-8/cp1252 punctuation damage for display.
// The public snapshot and its source-version digests remain untouched.
export function readableText(value) {
 return String(value??'').replace(/\u00e2\u20ac[\u201c\u201d\u2122\u0153\u009d\u00a6]|\u00c2\u00a0/g,s=>({'\u00e2\u20ac\u201c':'–','\u00e2\u20ac\u201d':'—','\u00e2\u20ac\u2122':'’','\u00e2\u20ac\u0153':'“','\u00e2\u20ac\u009d':'”','\u00e2\u20ac\u00a6':'…','\u00c2\u00a0':' '}[s]));
}
// Preserve the supplied words while making long source findings readable.
// Claim boundaries remain paragraph boundaries; long claims split at sentences.
export function briefParagraphs(clauses,words=95) {
 const output=[];
 for(const claim of clauses||[]){
   const text=String(claim.text??'').trim();if(!text)continue;
   if(text.split(/\s+/).length<=words){output.push(text);continue;}
   const sentences=[...new Intl.Segmenter('en',{granularity:'sentence'}).segment(text)].map(s=>s.segment.trim()).filter(Boolean);
   let paragraph='';
   for(const sentence of sentences){
     if(paragraph&&(paragraph+' '+sentence).split(/\s+/).length>words){output.push(paragraph);paragraph='';}
     paragraph+=(paragraph?' ':'')+sentence;
   }
   if(paragraph)output.push(paragraph);
 }
 return output;
}
// Presentation-only emphasis: preserve words and escape source text before markup.
const escape = value => String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const terms = /\b(?:remote code execution|authentication bypass|post-quantum cryptography|PHP obfuscator|trust risk|code obfuscation|backdoor(?:ed|s)?|ransomware|phishing|malware|botnet|LiteLLM|Starlette|CVE-\d{4}-\d{4,7}|PHP)\b/gi;
export function highlight(text,limit=3) {
 text=String(text??'');let output='',offset=0,count=0;
 for(const match of text.matchAll(terms)){
   if(count++>=limit)break;
   output+=escape(text.slice(offset,match.index))+`<button type="button" class="keyword keyword-link" data-glossary="${termKey(match[0])}" aria-haspopup="dialog" title="Definition: ${escape(match[0])}">${escape(match[0])}</button>`;
   offset=match.index+match[0].length;
 }
 return output+escape(text.slice(offset));
}
