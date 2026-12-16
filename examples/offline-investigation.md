# PhishTrace investigation

- Brand: `example.test`
- Observation time (UTC): `2025-06-20T12:00:00+00:00`
- Data mode: `synthetic_demo`
- DNS source: `PhishTrace synthetic DNS fixture`

**Summary:** 2 high, 0 moderate, 2 low.

All infrastructure and registration observations below are synthetic fixtures.

## `example.test`

- Risk: **low (0/100)**
- Site boundary: `example.test`
- Registry-level domain: `example.test`
- Compared label: `example`
- Name similarity: 100% (edit distance 0)
- Typo pattern: none detected
- IDN: no
- Character lookalike: none detected
- Keywords: none detected

### Scoring evidence

- +0 — Shares the supplied legitimate site boundary.

### DNS

- A: `found` — `192.0.2.2`
- AAAA: `no_record`
- MX: `found` — `0 .`
- NS: `no_record`
- TXT: `no_record`
- CNAME: `no_record`

### Registration

- Lookup status: `found`
- Source: `PhishTrace synthetic RDAP fixture`
- Created: `2018-01-01T00:00:00+00:00`
- Registration age in days: `2727`
- Expires: Unavailable
- Last changed: Unavailable
- Registrar: `Example Fixture Registrar`
- Registry status: `active`

### Certificate transparency

- `found` · `Synthetic CT fixture` · `example.test`
- Record `101` · Issuer `Example Fixture CA` · Logged `2025-06-05T14:00:00`
  - Validity: `2025-06-05T00:00:00` to `2025-09-05T00:00:00`
  - Names: `*.example.test`, `example.test`, `portal.example.test`

### Threat feeds

- `URLhaus` · `example.test` · `no_match`
  - Source: `Synthetic URLhaus fixture`
- `ThreatFox` · `example.test` · `no_match`
  - Source: `Synthetic ThreatFox fixture`

## `example-verify.test`

- Risk: **high (89/100)**
- Site boundary: `example-verify.test`
- Registry-level domain: `example-verify.test`
- Compared label: `example-verify`
- Name similarity: 50% (edit distance 7)
- Typo pattern: none detected
- IDN: no
- Character lookalike: none detected
- Keywords: verify

### Scoring evidence

- +30 — Brand appears in the site label.
- +12 — Brand-like label with verify.
- +8 — Brand-like host publishes mail exchangers.
- +14 — Registry creation date was 3 days before observation.
- +25 — A feed lists a URL on this host as offline or of unknown activity.

### DNS

- A: `found` — `192.0.2.10`
- AAAA: `found` — `2001:db8::10`
- MX: `found` — `10 mail.example-verify.test.`
- NS: `found` — `ns1.edge.test.`
- TXT: `found` — `"v=spf1 -all"`
- CNAME: `no_record`

### Registration

- Lookup status: `found`
- Source: `PhishTrace synthetic RDAP fixture`
- Created: `2025-06-16T18:00:00+00:00`
- Registration age in days: `3`
- Expires: Unavailable
- Last changed: Unavailable
- Registrar: `Example Fixture Registrar`
- Registry status: `active`

### Certificate transparency

- `found` · `Synthetic CT fixture` · `example-verify.test`
- Record `102` · Issuer `Example Fixture CA` · Logged `2025-06-17T17:00:00`
  - Validity: Unavailable to Unavailable
  - Names: `examp1e.test`, `example-verify.test`

### Threat feeds

- `URLhaus` · `example-verify.test` · `matched`
  - Source: `Synthetic URLhaus fixture`
  - `url` `https://example-verify.test/fixture` · Scope `host`
    - Record `101` · `malware_download` · First seen `2025-06-17 14:00:00 UTC` · Confidence Unavailable · Activity `offline`
- `ThreatFox` · `example-verify.test` · `no_match`
  - Source: `Synthetic ThreatFox fixture`
- `ThreatFox` · `192.0.2.10` · `matched`
  - Source: `Synthetic ThreatFox fixture`
  - `ip:port` `192.0.2.10:443` · Scope `address`
    - Record `102` · `botnet_cc` · First seen `2025-06-17 14:05:00 UTC` · Confidence `75` · Activity Unavailable

## `examp1e.test`

- Risk: **high (75/100)**
- Site boundary: `examp1e.test`
- Registry-level domain: `examp1e.test`
- Compared label: `examp1e`
- Name similarity: 86% (edit distance 1)
- Typo pattern: substitution
- IDN: no
- Character lookalike: ascii
- Keywords: none detected

### Scoring evidence

- +35 — Brand label matches after ascii substitutions.
- +40 — Two publishers document the exact hostname as an IOC.

### DNS

- A: `found` — `192.0.2.10`
- AAAA: `no_record`
- MX: `no_record`
- NS: `found` — `ns1.edge.test.`
- TXT: `no_record`
- CNAME: `found` — `edge.test.`

### Registration

- Lookup status: `timeout`
- Source: `PhishTrace synthetic RDAP fixture`
- Created: Unavailable
- Registration age in days: Unavailable
- Expires: Unavailable
- Last changed: Unavailable
- Registrar: Unavailable
- Registry status: Unavailable

### Certificate transparency

- `found` · `Synthetic CT fixture` · `examp1e.test`
- Record `102` · Issuer `Example Fixture CA` · Logged `2025-06-17T17:00:00`
  - Validity: Unavailable to Unavailable
  - Names: `examp1e.test`, `example-verify.test`

### Threat feeds

- `URLhaus` · `examp1e.test` · `no_match`
  - Source: `Synthetic URLhaus fixture`
- `ThreatFox` · `examp1e.test` · `no_match`
  - Source: `Synthetic ThreatFox fixture`
- `ThreatFox` · `192.0.2.10` · `matched`
  - Source: `Synthetic ThreatFox fixture`
  - `ip:port` `192.0.2.10:443` · Scope `address`
    - Record `102` · `botnet_cc` · First seen `2025-06-17 14:05:00 UTC` · Confidence `75` · Activity Unavailable

## `unrelated.test`

- Risk: **low (0/100)**
- Site boundary: `unrelated.test`
- Registry-level domain: `unrelated.test`
- Compared label: `unrelated`
- Name similarity: 11% (edit distance 8)
- Typo pattern: none detected
- IDN: no
- Character lookalike: none detected
- Keywords: none detected

### Scoring evidence

- No scored signals observed.

### DNS

- A: `nxdomain`
- AAAA: `nxdomain`
- MX: `nxdomain`
- NS: `nxdomain`
- TXT: `nxdomain`
- CNAME: `nxdomain`

### Registration

- Lookup status: `not_found`
- Source: `PhishTrace synthetic RDAP fixture`
- Created: Unavailable
- Registration age in days: Unavailable
- Expires: Unavailable
- Last changed: Unavailable
- Registrar: Unavailable
- Registry status: Unavailable

### Certificate transparency

- `no_match` · `Synthetic CT fixture` · `unrelated.test`

### Threat feeds

- `URLhaus` · `unrelated.test` · `no_match`
  - Source: `Synthetic URLhaus fixture`
- `ThreatFox` · `unrelated.test` · `no_match`
  - Source: `Synthetic ThreatFox fixture`

## Certificate discovery

- Source: `Synthetic CT fixture`
- Query: `%.example.test`
- Status: `found`
- Logged hostname: `portal.example.test`

## Public dark web advisory matches

- `example` · `organization` · `reported`
  - Topic: `Fictional leak-site reporting`
  - `Synthetic Research Group` (`2025-06-18`) · `https://research.example/advisory-1`
    - `A synthetic advisory mentions the example brand in discussion of a fictional leak site.`
- `examp1e.test` · `domain` · `corroborated_ioc`
  - Topic: `Fictional leak-site reporting`
  - `Synthetic Research Group` (`2025-06-18`) · `https://research.example/advisory-2`
    - `A synthetic advisory lists this hostname as an indicator.`
  - `Synthetic Response Team` (`2025-06-19`) · `https://response.example/advisory-2`
    - `A second synthetic publisher documents the same hostname.`

## Shared infrastructure and indicators

- `certificate` `102` — `examp1e.test`, `example-verify.test`
- `indicator:ip:port` `192.0.2.10:443` — `examp1e.test`, `example-verify.test`
- `ip` `192.0.2.10` — `examp1e.test`, `example-verify.test`
- `nameserver` `ns1.edge.test` — `examp1e.test`, `example-verify.test`

## Defensive follow-up

- Review elevated findings against known legitimate domains and independently verified evidence.

## Limitations

- Risk scores are heuristic triage ratings. A low score does not establish safety.
- DNS is scoped to the supplied hostname. RDAP is scoped to the registry-level domain.
- Unavailable evidence adds zero points. IDN indicator coverage is limited to selected lookalikes.
- Feed absence reflects source coverage and query scope. Shared infrastructure can be incidental.
- Certificate names reflect logged certificates. Discovery does not verify ownership or current DNS.
- Dark web evidence comes from public secondary sources. A mention is context only.
