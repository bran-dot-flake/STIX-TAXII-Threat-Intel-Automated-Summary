// Reviewed presentation headings. Exact source matching prevents stale paraphrases.
const reviewed = {
  "272b2db1a27b5630ff556b2b": {
    "source_title": "The times, they are a-changing: A look at evolving third-party testing in the agentic AI era",
    "source_excerpt": "Third-party security product testing matters now more than ever. As capabilities develop and exploitation windows shrink, Talos proposes a future model for continuous independent assurance.",
    "headline": "How agentic AI changes third-party security testing",
    "commentary": false
  },
  "c04cae8932d9083fc1a1d15a": {
    "source_title": "Oh, is it Thanksgiving? I hadn’t noticed!",
    "source_excerpt": "In true Thanksgiving fashion, David has a few thank-yous to give to the cybersecurity community (and a few choice words for threat actors).",
    "headline": "Talos Thanksgiving commentary on the cybersecurity community",
    "commentary": true
  },
  "b00b07c608a8ec49b6152faa": {
    "source_title": "The internet needs a nap (and you do, too)",
    "source_excerpt": "Bill takes a break from the non-stop breaking news to promote prioritizing environmental awareness and team stability over reactive patching.",
    "headline": "Talos commentary: team stability versus reactive patching",
    "commentary": true
  }
};
function matching(row) {
  const entry=reviewed[row.id];
  return entry&&entry.source_title===row.title&&entry.source_excerpt===row.excerpt?entry:null;
}
export function readerHeadline(row) {
  const approved=matching(row);
  if(approved)return approved.headline;
  return (row.title||'').replace(/,\s*\([A-Za-z]{3},\s*[A-Za-z]{3}\s+\d+(?:st|nd|rd|th)?\)$/,'').trim();
}
export function isCommentary(row) { return matching(row)?.commentary===true; }
