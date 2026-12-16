from datetime import datetime, timezone

from .advisories import Advisory
from .certificates import CertificateSearch, parse_certificates
from .dns_analysis import DNSRecord, RECORD_TYPES
from .rdap import Registration, parse_registration
from .threat_feeds import FeedQuery, parse_threatfox, parse_urlhaus


BRAND = 'example.test'
OBSERVED_AT = datetime(2025, 6, 20, 12, tzinfo=timezone.utc)
CANDIDATES = ('example.test', 'example-verify.test', 'examp1e.test', 'unrelated.test')

DNS_DATA = {
    'example.test': {'A': ['192.0.2.2'], 'MX': ['0 .']},
    'example-verify.test': {'A': ['192.0.2.10'], 'AAAA': ['2001:db8::10'],
                            'MX': ['10 mail.example-verify.test.'], 'TXT': ['"v=spf1 -all"'],
                            'NS': ['ns1.edge.test.']},
    'examp1e.test': {'A': ['192.0.2.10'], 'CNAME': ['edge.test.'], 'NS': ['ns1.edge.test.']},
}

CERTIFICATE_DATA = [
    {'id': 101, 'name_value': 'example.test\nportal.example.test\n*.example.test',
     'issuer_name': 'Example Fixture CA', 'entry_timestamp': '2025-06-05T14:00:00',
     'not_before': '2025-06-05T00:00:00', 'not_after': '2025-09-05T00:00:00'},
    {'id': 102, 'name_value': 'example-verify.test\nexamp1e.test', 'issuer_name': 'Example Fixture CA',
     'entry_timestamp': '2025-06-17T17:00:00'},
]

ADVISORIES = [
    Advisory('Synthetic Research Group', 'https://research.example/advisory-1', '2025-06-18',
             'A synthetic advisory mentions the example brand in discussion of a fictional leak site.',
             'Fictional leak-site reporting', 'organization', 'Example', 'mention'),
    Advisory('Synthetic Research Group', 'https://research.example/advisory-2', '2025-06-18',
             'A synthetic advisory lists this hostname as an indicator.',
             'Fictional leak-site reporting', 'domain', 'examp1e.test', 'documented_ioc'),
    Advisory('Synthetic Response Team', 'https://response.example/advisory-2', '2025-06-19',
             'A second synthetic publisher documents the same hostname.',
             'Fictional leak-site reporting', 'domain', 'examp1e.test', 'documented_ioc'),
]


def dns_fixture(hostname: str) -> dict[str, DNSRecord]:
    if hostname not in DNS_DATA:
        return {kind: DNSRecord('nxdomain') for kind in RECORD_TYPES}
    payload = DNS_DATA[hostname]
    return {kind: DNSRecord('found', payload[kind]) if kind in payload else DNSRecord('no_record')
            for kind in RECORD_TYPES}


def rdap_fixture(domain: str) -> Registration:
    source = 'PhishTrace synthetic RDAP fixture'
    if domain == 'unrelated.test':
        return Registration('not_found', source)
    if domain == 'examp1e.test':
        return Registration('timeout', source)
    dates = {'example.test': '2018-01-01T00:00:00Z', 'example-verify.test': '2025-06-16T18:00:00Z'}
    return parse_registration({
        'events': [{'eventAction': 'registration', 'eventDate': dates[domain]}],
        'status': ['active'],
        'entities': [{'roles': ['registrar'], 'vcardArray': [
            'vcard', [['fn', {}, 'text', 'Example Fixture Registrar']],
        ]}],
    }, source)


def certificate_fixture(host: str, *, discover: bool = False) -> CertificateSearch:
    return parse_certificates(CERTIFICATE_DATA, host, discover=discover, source='Synthetic CT fixture')


def threat_fixture(host: str, records: dict[str, DNSRecord]) -> list[FeedQuery]:
    urlhaus = {'query_status': 'no_results'}
    if host == 'example-verify.test':
        urlhaus = {'query_status': 'ok', 'urls': [{'id': '101',
                   'url': 'https://example-verify.test/fixture', 'url_status': 'offline',
                   'date_added': '2025-06-17 14:00:00 UTC', 'threat': 'malware_download'}]}
    results = [parse_urlhaus(urlhaus, host, endpoint='Synthetic URLhaus fixture'),
               parse_threatfox({'query_status': 'no_result'}, host, endpoint='Synthetic ThreatFox fixture')]
    if '192.0.2.10' in records['A'].values:
        payload = {'query_status': 'ok', 'data': [{'id': '102', 'ioc': '192.0.2.10:443',
                   'ioc_type': 'ip:port', 'threat_type': 'botnet_cc', 'confidence_level': 75,
                   'first_seen': '2025-06-17 14:05:00 UTC'}]}
        results.append(parse_threatfox(payload, '192.0.2.10', is_address=True,
                                       endpoint='Synthetic ThreatFox fixture'))
    return results
