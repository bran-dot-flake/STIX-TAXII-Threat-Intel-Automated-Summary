# PARALLAX focused launch

PARALLAX — Intelligence Observatory. Public signals. Source-linked context. Weekly perspective.

This release follows the approved focus: IOC Explorer and source health, with identity, methodology and product polish. It does not advertise example graph relationships or enrichment values as live intelligence.

## Identity and foundation

- [x] Product name, tagline, orbital logo, favicon and social preview.
- [x] One design system for typography, surfaces, spacing and components.
- [x] Editorial homepage with prominent routes into the intelligence tools.
- [x] Shared sticky navigation, active states, keyboard search and portfolio footer.

## Intelligence tools

- [x] IOC Explorer: public types, defanged search, source filters, deduplication and source-record views.
- [x] Source health: attempt/success timestamps, stale/retained/unavailable states and separate catalog context.
- [ ] Enhanced vulnerability enrichment: no CVSS, EPSS or deadline values are invented when absent from the public projection.
- [ ] Interactive STIX graph: any later graph must use only documented source relationships and included endpoints.

## Product polish

- [x] About / Methodology page explaining the private lab and independent public exporter.
- [x] Shareable record, entity and weekly-edition views; archive cards show titles and reporting periods. Record availability follows the bounded public dataset.
- [ ] RSS and additional permitted export products. The existing public evidence JSON remains available.
- [x] Mobile, keyboard, failure-state, reduced-motion and loading checks; no external font, model or private-service request is needed to browse.

## Verification

Pure JavaScript tests cover indicator grouping, normalization, chronology, associations, stable IDs and source-health states. Browser acceptance covers the editorial page and every new route, deep links, clipboard actions, hostile query input, sticky navigation, keyboard search, empty/failed/stale states, and narrow layouts. The existing Python publication and artwork tests continue to validate the static build and public boundary.
