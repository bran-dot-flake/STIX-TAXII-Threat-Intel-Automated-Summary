# PARALLAX dashboard

A compact public intelligence dashboard complements the private MISP/OpenCTI lab. It summarizes public evidence; it does not reproduce a full intelligence platform.

- One home page contains the weekly brief, daily intelligence, IOC Explorer, documented STIX relationships, trends, vulnerabilities and weekly archive.
- IOC search accepts defanged values and supports type/source filters. Record and catalog links open shareable dialogs on the home page. Old tool-page bookmarks redirect home.
- The graph explores one catalog entity at a time, with at most eight documented edges per view. Directed edges and a text list retain source/target semantics. Missing endpoints and self-links are excluded. Catalog context does not establish attribution of the collected indicators.
- Methodology and concise source/license information live in footer dialogs. Full MITRE terms and SANS credits remain available inside the license disclosure.
- Daily updates remain independent of frozen weekly editions. Future weekly inputs retain unrelated KEV additions alongside reporting; source-bound review is still required for new prose. Historical review receipts remain unchanged.
- Styling uses one dark design system, compact tables, cyan controls and a thin blue/cyan navigation accent. No external font, model or private-service request is needed to browse.

Validation covers calculations, public evidence boundaries, graph endpoint/direction integrity, filtering, deep links, modal keyboard/focus behavior, retained history, loading/error states and mobile overflow. CVSS/EPSS enrichment, watchlists, PDF and RSS products are outside this change.
