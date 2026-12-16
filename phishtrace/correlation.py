from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .domains import dns_name
from .threat_feeds import addresses

if TYPE_CHECKING:
    from .investigation import Finding


@dataclass(frozen=True)
class Relationship:
    kind: str
    value: str
    hosts: list[str]


def correlate(findings: 'list[Finding]') -> list[Relationship]:
    index: dict[tuple[str, str], set[str]] = defaultdict(set)
    for finding in findings:
        host = finding.domain.hostname
        for ip in addresses(finding.dns):
            index[('ip', ip)].add(host)
        ns = finding.dns['NS']
        if ns.status == 'found':
            for server in ns.values:
                try:
                    index[('nameserver', dns_name(server))].add(host)
                except ValueError:
                    continue
        for cert in finding.certificates.certificates:
            index[('certificate', str(cert.record_id))].add(host)
        for query in finding.threat_feeds:
            for indicator in query.matches:
                index[(f'indicator:{indicator.kind}', indicator.value)].add(host)
    return [Relationship(kind, value, sorted(hosts)) for (kind, value), hosts in sorted(index.items())
            if len(hosts) > 1]
