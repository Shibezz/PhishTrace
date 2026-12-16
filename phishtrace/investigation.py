from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

import requests

from . import demo
from .advisories import PUBLIC_ADVISORIES, load_advisories, match_advisories
from .certificates import CRT_SH, MAX_LOOKUPS, CertificateSearch, search_certificates
from .correlation import correlate
from .dns_analysis import DNS_URL, DNSRecord, lookup_dns
from .domains import Brand, Domain, Similarity, compare
from .rdap import Registration, RDAPClient, utc_date
from .scoring import Risk, assess
from .threat_feeds import FeedQuery, ThreatFeeds


@dataclass(frozen=True)
class Finding:
    domain: Domain
    similarity: Similarity
    dns: dict[str, DNSRecord]
    registration: Registration
    registration_age_days: int | None
    risk: Risk
    certificates: CertificateSearch
    threat_feeds: list[FeedQuery]


def investigate(brand: Brand, domains: list[Domain], *, offline: bool = False, discover: bool = False,
                advisory_files: tuple[Path, ...] = ()) -> dict:
    if offline and advisory_files:
        raise ValueError('import advisory files with a live investigation, separately from the synthetic demo')
    observed_at = demo.OBSERVED_AT if offline else datetime.now(timezone.utc)
    advisories = list(demo.ADVISORIES) if offline else load_advisories(PUBLIC_ADVISORIES)
    for path in advisory_files:
        advisories.extend(load_advisories(path))
    advisory_matches = match_advisories(advisories, brand, domains)
    corroborated_hosts = {match.value for match in advisory_matches
                          if match.match_type == 'domain' and match.status == 'corroborated_ioc'}
    findings: list[Finding] = []
    registrations: dict[str, Registration] = {}
    discovery = None
    with requests.Session() as session:
        get_dns = demo.dns_fixture if offline else partial(lookup_dns, session=session)
        get_rdap = demo.rdap_fixture if offline else RDAPClient(session).lookup
        get_ct = demo.certificate_fixture if offline else partial(search_certificates, session)
        get_feeds = demo.threat_fixture if offline else ThreatFeeds(session).lookup
        if discover and brand.site_domain:
            discovery = get_ct(brand.site_domain, discover=True)
        ct_rate_limited = discovery is not None and discovery.status == 'rate_limited'
        for index, domain in enumerate(domains):
            similarity = compare(brand, domain)
            dns = get_dns(domain.hostname)
            root = domain.registration_domain
            if root not in registrations:
                registrations[root] = get_rdap(root)
            registration = registrations[root]
            registered = utc_date(registration.registered)
            age = (observed_at - registered).days if registered and registered <= observed_at else None
            feeds = get_feeds(domain.hostname, dns)
            if ct_rate_limited:
                certificates = CertificateSearch(CRT_SH, domain.hostname, 'skipped_rate_limited')
            elif index < MAX_LOOKUPS:
                certificates = get_ct(domain.hostname)
                ct_rate_limited = certificates.status == 'rate_limited'
            else:
                certificates = CertificateSearch(CRT_SH, domain.hostname, 'lookup_limit')
            risk = assess(similarity, registration, dns['MX'], observed_at,
                          tenant=domain.site_domain != root,
                          indicators=tuple(match for query in feeds for match in query.matches),
                          corroborated_advisory=domain.hostname in corroborated_hosts)
            findings.append(Finding(domain, similarity, dns, registration, age, risk, certificates, feeds))

    return {
        'schema_version': 2,
        'mode': 'synthetic_demo' if offline else 'live',
        'observed_at': observed_at.isoformat(),
        'brand': asdict(brand),
        'dns_source': 'PhishTrace synthetic DNS fixture' if offline else DNS_URL,
        'summary': {level: sum(finding.risk.level == level for finding in findings)
                    for level in ('high', 'moderate', 'low')},
        'findings': [asdict(finding) for finding in findings],
        'certificate_discovery': asdict(discovery) if discovery else None,
        'advisory_matches': [asdict(match) for match in advisory_matches],
        'relationships': [asdict(relationship) for relationship in correlate(findings)],
        'limitations': [
            'Risk scores are heuristic triage ratings. A low score does not establish safety.',
            'DNS is scoped to the supplied hostname. RDAP is scoped to the registry-level domain.',
            'Unavailable evidence adds zero points. IDN indicator coverage is limited to selected lookalikes.',
            'Feed absence reflects source coverage and query scope. Shared infrastructure can be incidental.',
            'Certificate names reflect logged certificates. Discovery does not verify ownership or current DNS.',
            'Dark web evidence comes from public secondary sources. A mention is context only.',
        ],
    }
