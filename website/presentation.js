import {termKey} from './glossary.js';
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
