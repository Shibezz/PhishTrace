from dataclasses import dataclass, field

import requests


DNS_URL = 'https://dns.google/resolve'
RECORD_TYPES = {'A': 1, 'AAAA': 28, 'MX': 15, 'NS': 2, 'TXT': 16, 'CNAME': 5}


@dataclass(frozen=True)
class DNSRecord:
    status: str
    values: list[str] = field(default_factory=list)


def parse_dns(payload, kind: str, hostname: str) -> DNSRecord:
    if not isinstance(payload, dict) or type(payload.get('Status')) is not int:
        return DNSRecord('invalid_response')
    if payload.get('TC'):
        return DNSRecord('truncated')
    status = payload['Status']
    if status not in (0, 3):
        return DNSRecord('resolver_error')

    answers = payload.get('Answer', [])
    if not isinstance(answers, list):
        return DNSRecord('invalid_response')
    records = [row for row in answers if isinstance(row, dict)
               and isinstance(row.get('name'), str) and isinstance(row.get('data'), str)]

    # Address and mail answers can be owned by a canonical name in the answer chain.
    aliases = {hostname}
    if kind != 'CNAME':
        cnames = {row['name'].lower().rstrip('.'): row['data'].lower().rstrip('.')
                  for row in records if row.get('type') == RECORD_TYPES['CNAME']}
        current = hostname
        while current in cnames and cnames[current] not in aliases:
            current = cnames[current]
            aliases.add(current)

    values = sorted({row['data'] for row in records if row.get('type') == RECORD_TYPES[kind]
                     and row['name'].lower().rstrip('.') in aliases})
    if values:
        return DNSRecord('found', values)
    return DNSRecord('nxdomain' if status == 3 else 'no_record')


def lookup_record(hostname: str, kind: str, session: requests.Session) -> DNSRecord:
    try:
        response = session.get(DNS_URL, params={'name': hostname, 'type': kind},
                               timeout=(2.5, 3), allow_redirects=False)
    except requests.Timeout:
        return DNSRecord('timeout')
    except requests.RequestException:
        return DNSRecord('unavailable')
    if response.status_code == 429:
        return DNSRecord('rate_limited')
    if response.status_code != 200:
        return DNSRecord('unavailable')
    try:
        return parse_dns(response.json(), kind, hostname)
    except ValueError:
        return DNSRecord('invalid_response')


def lookup_dns(hostname: str, session: requests.Session) -> dict[str, DNSRecord]:
    return {kind: lookup_record(hostname, kind, session) for kind in RECORD_TYPES}


def has_mail(record: DNSRecord) -> bool:
    # A null MX (0 .) declares that the domain does not accept mail.
    return record.status == 'found' and any(
        len(parts) == 2 and parts[0].isdigit() and parts[1] != '.'
        for parts in (value.split() for value in record.values)
    )
