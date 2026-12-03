# Advisory sources

- [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) supplies dated evidence of exploitation for listed CVEs.
- [FIRST EPSS](https://api.first.org/epss/) publishes dated estimates of observed exploitation probability over the next 30 days.
- [OSV](https://google.github.io/osv.dev/api/) provides ecosystem-specific package version ranges and advisory aliases.
- [NVD](https://nvd.nist.gov/developers/vulnerabilities) supplies CVE enrichment. Confirm product applicability against the originating vendor advisory.

The repository's `knowledge/catalog.json` contains a curated offline index with edition and source links. It is installed only where the repository or its knowledge assets are made available. Record a gap when the catalog is unavailable and use the official references for interpretation.

For an explicitly requested periodic review, use `openbot.create_routine` after checking for an existing routine. Name the approved feeds, public lookup keys, destination, freshness limit, and no-change conditions. Read feeds and report matches. Ask the operator before any environment change or external disclosure.
