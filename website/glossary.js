// Short plain-language explanations; references are curated, never source-supplied URLs.
const entries = {
 'remote-code-execution': {title:'Remote code execution',text:'Running code on another system from a distance. In vulnerability reporting, this usually concerns an attacker executing code without authorization.',url:'https://cwe.mitre.org/data/definitions/94.html',source:'MITRE CWE: code injection'},
 'authentication-bypass': {title:'Authentication bypass',text:'Reaching functionality that should require proof of identity without completing the intended authentication check.',url:'https://cwe.mitre.org/data/definitions/306.html',source:'MITRE CWE: missing authentication'},
 'post-quantum-cryptography': {title:'Post-quantum cryptography',text:'Cryptographic methods designed to resist attacks from both conventional computers and future quantum computers.',url:'https://csrc.nist.gov/projects/post-quantum-cryptography',source:'NIST post-quantum cryptography'},
 'php-obfuscator': {title:'PHP obfuscator',text:'A tool that makes PHP code harder for people to read. Obfuscation does not, by itself, establish that the code or the tool is safe.',url:'https://community.owasp.org/controls/Bytecode_obfuscation',source:'OWASP: bytecode obfuscation'},
 'trust-risk': {title:'Trust risk',text:'In this brief, the possibility that a service behaves differently from what its users expect. The PHP report raises this concern about an external code-processing service.',url:'https://isc.sans.edu/diary/rss/33556',source:'Context: SANS PHP obfuscator report'},
 'code-obfuscation': {title:'Code obfuscation',text:'Changing how code is represented to make it harder to understand while aiming to preserve its intended behavior.',url:'https://community.owasp.org/controls/Bytecode_obfuscation',source:'OWASP: bytecode obfuscation'},
 'backdoor': {title:'Backdoor',text:'An access path that bypasses the usual controls or authentication. It may be deliberately inserted or left behind in a system.',url:'https://csrc.nist.gov/glossary/term/backdoor',source:'NIST glossary: backdoor'},
 'ransomware': {title:'Ransomware',text:'Malicious software used to deny access to systems or data, commonly by encryption, while demanding payment.',url:'https://csrc.nist.gov/projects/ransomware-protection-and-response',source:'NIST: ransomware protection and response'},
 'phishing': {title:'Phishing',text:'Deceptive messages or websites that impersonate a trusted party to trick people into revealing information or taking unsafe actions.',url:'https://csrc.nist.gov/glossary/term/phishing',source:'NIST glossary: phishing'},
 'malware': {title:'Malware',text:'Software or firmware designed to carry out harmful or unauthorized actions on a system.',url:'https://csrc.nist.gov/glossary/term/malware',source:'NIST glossary: malware'},
 'botnet': {title:'Botnet',text:'A collection of compromised devices controlled together, often remotely, to perform coordinated activity.',url:'https://csrc.nist.gov/glossary/term/botnet',source:'NIST glossary: botnet'},
 'litellm': {title:'LiteLLM',text:'An open-source gateway and software library for working with language-model providers through a common interface.',url:'https://docs.litellm.ai/',source:'LiteLLM documentation'},
 'starlette': {title:'Starlette',text:'An asynchronous Python framework and toolkit used to build web services.',url:'https://starlette.dev/',source:'Starlette documentation'},
 'cve': {title:'CVE identifier',text:'A public identifier for a reported cybersecurity vulnerability. The identifier alone does not tell you its severity or whether your systems are affected.',url:'https://www.cve.org/About/Overview',source:'CVE Program overview'},
 'php': {title:'PHP',text:'A programming language widely used for server-side web applications.',url:'https://www.php.net/',source:'PHP documentation'}
};
export function definition(key) { return Object.hasOwn(entries,key)?entries[key]:null; }
export function termKey(text) {
 const normalized=text.toLowerCase().replace(/\s+/g,'-');
 if(/^cve-\d{4}-\d{4,7}$/.test(normalized))return 'cve';
 if(['backdoors','backdoored'].includes(normalized))return 'backdoor';
 return definition(normalized)?normalized:null;
}
