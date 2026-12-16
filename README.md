# PhishTrace

PhishTrace is a Python CLI for triaging brand impersonation and suspicious domains. It combines name similarity, public infrastructure data, threat feeds, and curated dark web advisories. It writes a Markdown summary for review and a JSON report for further processing.

```mermaid
flowchart TD
    A[CLI or Streamlit] --> B[Domain normalization]
    B --> C[Name analysis]
    B --> D[Public intelligence]
    C --> E[Risk scoring and correlation]
    D --> E
    E --> F[JSON and Markdown]
```

See [offline-investigation.md](examples/offline-investigation.md) for a sample report and [WALKTHROUGH.md](WALKTHROUGH.md) for implementation and interview notes.

## Run the demo

From this directory, use Python 3.11 or newer.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m phishtrace --demo --out reports/demo
```

On macOS or Linux, use `.venv/bin/python` in place of `.\.venv\Scripts\python.exe`. If your current Python already has the two dependencies from `requirements.txt`, use `python` directly.

The demo uses reserved `.test` names, documentation IP addresses, and synthetic observations. It makes zero network requests and writes `investigation.json` and `investigation.md` in the output directory. Each run replaces those two filenames in the chosen directory.

## Run the dashboard

```powershell
python -m pip install -r requirements-dashboard.txt
python -m streamlit run app.py --server.address 127.0.0.1
```

The dashboard opens with the offline demo. Select **Live investigation** to enter a brand, candidate hostnames or a certificate discovery query. Select a hostname to inspect the score breakdown and source evidence. The report remains available in the browser session while you switch between findings and export JSON or Markdown. [Streamlit session state](https://docs.streamlit.io/develop/api-reference/caching-and-state/st.session_state)

## Run a live investigation

```powershell
python -m phishtrace --brand iana.org www.iana.org --out reports/iana
```

Pass a brand name or a legitimate domain for `--brand`, followed by one or more hostnames. Use a legitimate domain to let PhishTrace identify candidates that share the same site boundary. Live mode sends each hostname to Google Public DNS, certificate transparency and configured threat feeds. It sends the registry-level domain to RDAP. ThreatFox can also receive up to two public IPs resolved from each hostname. [Google Public DNS JSON API](https://developers.google.com/speed/public-dns/docs/doh/json) · [IANA RDAP bootstrap](https://data.iana.org/rdap/dns.json)

Set `ABUSE_CH_AUTH_KEY` in the process environment to enable URLhaus and ThreatFox. URLhaus reports tagged URLs whose parsed hostname exactly matches the submitted name. ThreatFox queries exact domains and resolved addresses. The report retains available dates, activity, confidence and feed record IDs. A missing key, denied access, or a provider error each have their own lookup status. [abuse.ch key portal](https://auth.abuse.ch/) · [URLhaus host reference](https://urlhaus-api.abuse.ch/#host) · [ThreatFox Community API](https://threatfox.abuse.ch/api/)

### Certificate discovery

```powershell
python -m phishtrace --brand iana.org --discover --out reports/iana-discovery
```

Discovery lists up to 15 concrete certificate names below the legitimate domain. Add reviewed names as explicit candidates for a full investigation. Each run makes exact certificate searches for up to eight submitted hostnames. crt.sh provides a best-effort JSON interface, so the report records unavailable responses and limits. [crt.sh](https://crt.sh/) · [crt.sh operator discussion](https://groups.google.com/g/crtsh/c/IIb3h_v-P20/m/PJfiOc5PFQAJ)

### Public dark web advisories

Use `--advisories PATH` to include an additional local JSON array. Each entry has `publisher`, `source_url`, `published` (ISO date), `summary`, `topic`, `match_type`, `value` and `role`. Use `organization` with `mention` for names that provide context, `domain` with `mention` or `documented_ioc` for exact hostnames, and `onion` for documentary references that can be included under a matching topic. Source URLs point to public HTTPS publications. Use a consistent `topic` across records that document the same finding. Published dates, source URLs and summaries carry into the report. The bundled public entry documents the historical ALPHV leak-site reporting. [Bundled advisory source](https://www.justice.gov/archives/opa/pr/justice-department-disrupts-prolific-alphvblackcat-ransomware-variant)

## How the core works

PhishTrace converts internationalized names to ASCII for lookups and compares their Unicode site labels for brand similarity. The Public Suffix List distinguishes a hosting tenant's site boundary from the registry-level domain. DNS examines the submitted hostname for A, AAAA, MX, NS, TXT and CNAME. RDAP uses IANA's bootstrap registry to select an HTTPS registry endpoint and reads available dates, registrar and status. [Public Suffix List](https://publicsuffix.org/list/) · [RDAP bootstrap specification](https://www.rfc-editor.org/rfc/rfc9224.html) · [RDAP JSON specification](https://www.rfc-editor.org/rfc/rfc9083.html)

The default weights are in `phishtrace/scoring.py`. Spelling and brand signals compete for one contribution. Feed matches and corroborated domain advisories compete for a second contribution. A corroborated advisory requires exact IOC matches on the same topic from two distinct publishers and public source websites. Brand-related keywords and mail records can add points when the name evidence warrants it. Recent registration applies to the registered domain. The supplied legitimate site's boundary suppresses name and registration heuristics while preserving intelligence signals on the submitted hostname. Scores are for triage and carry no probability interpretation.

| Signal | Points |
|---|---:|
| Selected character lookalike, brand match, typo, or close spelling | Highest applicable weight of 35, 30, 28, or 18 |
| Brand-like name with a selected keyword | 12 |
| Registration within the previous 30 days | 14 |
| Mail exchanger on a brand-like hostname | 8 |
| Exact-host IOC with online activity or feed confidence of at least 75 | 55 |
| Exact domain IOC corroborated by public advisories | 40 |
| Other exact-host IOC | 35 |
| Exact-host URL listed as offline or of unknown activity | 25 |
| IOC on a resolved IP | 10 |

Low covers 0–24, moderate covers 25–54, and high begins at 55. General advisory mentions carry zero points. The correlation section lists IPs, nameservers, certificate IDs and feed indicators observed on multiple submitted hostnames. Shared hosting, CDNs and providers can explain these overlaps, so correlation carries zero additional points.

The bundled Public Suffix List snapshot was converted from the installed JDK 21 data into the standard text format. Its source revision and MPL 2.0 notice are documented in `phishtrace/data/PUBLIC_SUFFIX_LICENSE.md`.

## Verify

```powershell
python -m unittest discover -s tests -v
```

The tests use fixtures and mocks for external services. Install the dashboard dependencies to run the Streamlit interaction tests. [HANDOFF.md](HANDOFF.md) records the latest verification.

## Evaluation

```powershell
python -m phishtrace.evaluate --out reports/evaluation
```

The historical CSV in `phishtrace/data` includes eight positive domains across six published WIPO decisions and eight controls, with per-row source URLs and dates. The benchmark runs offline using only the domain names, so the historical labels cannot leak in through the feeds or public advisory import. At a threshold of 25, it produced **4 true positives, 2 false positives, 6 true negatives and 4 false negatives**. Precision was 0.667, recall 0.500, F1 0.571 and false positive rate 0.250. The two similar but unrelated acronym controls exposed false positives from character substitution and transposition. This small, selected dataset measures name-based triage in historical cases. Present-day domain status and live feed coverage remain outside that result.

The four synthetic cases isolate the contribution of feeds and public advisories for the same inputs. The evaluation records threshold sweeps, per-case scores, data coverage and measured runtime. The historical run includes normalization and the initial suffix-list load when run first in a fresh process. Fixture runtimes exclude real network latency. See [evaluation.md](examples/evaluation.md).
