from dataclasses import dataclass, field

import requests

from .domains import dns_name
from .http_json import request_json


CRT_SH = 'https://crt.sh/'
MAX_CERTIFICATES = 20
MAX_DISCOVERY_NAMES = 15
MAX_LOOKUPS = 8


@dataclass(frozen=True)
class Certificate:
    record_id: int
    names: list[str]
    issuer: str | None
    logged_at: str | None
    valid_from: str | None
    valid_until: str | None


@dataclass(frozen=True)
class CertificateSearch:
    source: str
    query: str
    status: str
    certificates: list[Certificate] = field(default_factory=list)
    discovered: list[str] = field(default_factory=list)


def certificate_names(row: dict) -> set[str]:
    names = set()
    for field_name in ('name_value', 'common_name'):
        value = row.get(field_name)
        if not isinstance(value, str):
            continue
        for name in value.splitlines():
            name = name.strip()
            prefix = '*.' if name.startswith('*.') else ''
            try:
                names.add(prefix + dns_name(name[len(prefix):]))
            except ValueError:
                continue
    return names


def parse_certificates(payload: object, target: str, *, discover: bool = False,
                       source: str = CRT_SH) -> CertificateSearch:
    query = f'%.{target}' if discover else target
    if not isinstance(payload, list):
        return CertificateSearch(source, query, 'invalid_response')

    grouped: dict[int, tuple[dict, set[str]]] = {}
    for row in payload:
        if not isinstance(row, dict) or type(row.get('id')) is not int or row['id'] < 1:
            continue
        _, names = grouped.setdefault(row['id'], (row, set()))
        names.update(certificate_names(row))

    certificates: list[Certificate] = []
    discovered: set[str] = set()
    for record_id, (row, names) in sorted(grouped.items(), reverse=True):
        if discover:
            in_scope = {name for name in names if not name.startswith('*.') and name.endswith('.' + target)}
            if not in_scope:
                continue
            discovered.update(sorted(in_scope - discovered)[:MAX_DISCOVERY_NAMES - len(discovered)])
        elif target not in names:
            continue
        if len(certificates) < MAX_CERTIFICATES:
            fields = [row.get(key) for key in ('issuer_name', 'entry_timestamp', 'not_before', 'not_after')]
            certificates.append(Certificate(record_id, sorted(names)[:100],
                                            *(value if isinstance(value, str) else None for value in fields)))
        if len(certificates) == MAX_CERTIFICATES and (not discover or len(discovered) == MAX_DISCOVERY_NAMES):
            break
    return CertificateSearch(source, query, 'found' if certificates else 'no_match',
                             certificates, sorted(discovered))


def search_certificates(session: requests.Session, target: str, *, discover: bool = False) -> CertificateSearch:
    query = f'%.{target}' if discover else target
    status, payload = request_json(session, 'GET', CRT_SH, params={'q': query, 'output': 'json'})
    if status != 'ok':
        return CertificateSearch(CRT_SH, query, status)
    return parse_certificates(payload, target, discover=discover)
