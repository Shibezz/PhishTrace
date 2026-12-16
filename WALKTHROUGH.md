# PhishTrace technical walkthrough

## From input to report

1. The CLI in `phishtrace/__main__.py` and the dashboard in `app.py` validate the brand and the candidate list. Candidate names are normalized and deduplicated before collection. The dashboard keeps the most recent report in session state so selecting a finding or exporting results reuses the same investigation.
2. `domains.py` converts each hostname to its IDNA ASCII representation for public lookups and decodes the registered site label for analysis. `suffixes.py` applies longest matching Public Suffix List rules, including wildcards and exceptions. For a tenant under `github.io`, the tenant label supplies the brand comparison and `github.io` supplies the registry lookup. That registry age describes the platform domain.
3. `dns_analysis.py` requests six record types from a public resolver. The parser preserves `NXDOMAIN`, an empty answer, a resolver error and a timeout as separate outcomes. It associates records with the queried name or a canonical name reached through its CNAME chain. The mail heuristic excludes a null MX. [Google Public DNS JSON reference](https://developers.google.com/speed/public-dns/docs/doh/json)
4. `rdap.py` reads IANA's bootstrap registry, chooses the longest matching suffix with an HTTPS endpoint and asks the registry for the registered domain. It keeps public event dates, registrar and statuses. It caches the bootstrap and repeated registration lookups for the current investigation. The parser leaves redacted fields empty and exports registrar data only. [RDAP bootstrap](https://www.rfc-editor.org/rfc/rfc9224.html) · [RDAP response structure](https://www.rfc-editor.org/rfc/rfc9083.html)
5. `threat_feeds.py` checks URLhaus and ThreatFox if the environment contains a key. URLhaus records qualify when the URL hostname equals the candidate. ThreatFox can report an IP and port together. PhishTrace retains the port in the evidence and assigns address scope because DNS establishes only the address relationship. The clients use bounded input and stop additional requests to a provider after a permission or rate-limit failure. [URLhaus](https://urlhaus-api.abuse.ch/) · [ThreatFox](https://threatfox.abuse.ch/api/)
6. `certificates.py` groups duplicate provider IDs and reports exact certificate names, issuer and dates. Optional discovery returns concrete names beneath the supplied legitimate domain for review. Discovery itself queries the public index. A researcher can submit a discovered hostname in a separate investigation. [crt.sh](https://crt.sh/)
7. `advisories.py` validates a curated JSON file of public reporting and retains its provenance. It matches an organization name or exact domain. Organization matches are context. Domain corroboration requires documentation as an IOC on the same topic from distinct publishers and source websites. A related onion reference remains documentary evidence. Check the cited material for shared sourcing before treating two publications as independent.
8. `scoring.py` assigns points, identifies the contributing rules and caps the sum at 100. `correlation.py` indexes shared evidence across submitted hosts. `investigation.py` assembles these results, and `reporting.py` renders the JSON and Markdown reports used by both entry points.

## Scoring decisions

Levenshtein distance is the minimum count of insertions, deletions and substitutions between the compared labels. The implementation stores the previous row and current row of the dynamic program, giving $O(mn)$ time and $O(n)$ space for labels of lengths $m$ and $n$. Adjacent swaps are identified separately. A small mapping handles selected visually similar characters, so unsupported Unicode pairs can be missed.

A name can be a one-character typo, highly similar and a known lookalike at once. The scoring code keeps the strongest of those overlapping name signals. Feed and corroborated advisory evidence form another strongest-signal group. In the synthetic demo, the domain with the verification keyword scores 89 from a brand match, a keyword, recent registration, MX and a historical URL feed entry. Its address overlap is retained in the reports as evidence of lower strength.

The risk levels are decision aids. Moderate starts at 25 and high at 55. A short, unrelated organization acronym can trigger a typo rule, while a long descriptive suffix can evade token-based detection. The historical evaluation illustrates both failures. A known legitimate site suppresses name-based impersonation rules while allowing feed evidence to flag a possibly compromised host.

## Debugging an investigation

| Observation | What to check |
|---|---|
| The name was rejected | Supply a bare hostname with a known suffix. Copy any URL host without its scheme, path, or port. |
| DNS shows `nxdomain` | Inspect the exact name and record type. An empty record, resolver error and connection timeout have separate statuses. |
| Registration fields are empty | Use the RDAP status and source to distinguish redaction from lookup failures, unsupported suffixes or redirects. |
| The feed reports `missing_key` | Check whether the process environment has `ABUSE_CH_AUTH_KEY`. Check provider reachability separately. |
| Certificate discovery returns few names | Confirm the legitimate domain scope. The lookup has a response size cap and returns a bounded subset of the public index. |
| Two candidates share a certificate or address | Treat the overlap as a lead and compare the rest of the evidence. Hosting, CDNs and managed certificates can explain it. |
| The score looks low despite a known case | Check the score breakdown and separate historical labels from current evidence. A domain used for email impersonation may have limited public DNS history. |

## Evaluation and trade-offs

`evaluate.py` scores the historical dataset without network calls, DNS or RDAP features, feed matches, or public advisory features. Its labels come from published decisions and documented control domains. Repeated positive examples from one campaign and easy canonical-domain controls make the results sensitive to the dataset's composition. The threshold sweep shows the observed trade-off for these 16 rows. A threshold chosen after reviewing these rows would need validation on new cases from different campaigns.

The synthetic benchmark reuses four labeled scenarios. It measures the same rules first with fixture DNS/RDAP and spelling, then with fixture feeds, and finally with all fixture evidence. The score changes verify that enrichment reaches the normal scoring path. Public-feed detection quality would need independently labeled incidents, historical source snapshots, and network and rate-limit measurements.
