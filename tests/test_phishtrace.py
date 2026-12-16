from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import requests

from phishtrace.__main__ import main
from phishtrace.dns_analysis import DNSRecord, lookup_record, parse_dns
from phishtrace.domains import compare, parse_brand, parse_domain
from phishtrace.rdap import BOOTSTRAP_URL, RDAPClient, Registration, parse_registration, service_url
from phishtrace.scoring import assess


class DomainTests(unittest.TestCase):
    def test_normalizes_case_and_trailing_dot(self):
        domain = parse_domain('  Login.EXAMPLE.CO.UK.  ')
        self.assertEqual(domain.hostname, 'login.example.co.uk')
        self.assertEqual(domain.registration_domain, 'example.co.uk')

    def test_private_boundary_and_public_registration(self):
        domain = parse_domain('pages.example.github.io')
        self.assertEqual(domain.site_domain, 'example.github.io')
        self.assertEqual(domain.registration_domain, 'github.io')
        self.assertEqual(parse_domain('github.io').site_domain, 'github.io')

    def test_suffix_wildcard_and_exception(self):
        self.assertEqual(parse_domain('a.b.ck').site_domain, 'a.b.ck')
        self.assertEqual(parse_domain('a.www.ck').site_domain, 'www.ck')
        with self.assertRaises(ValueError):
            parse_domain('b.ck')

    def test_rejects_urls_ips_and_bare_suffixes(self):
        for invalid in ('http://example.com', '127.0.0.1', 'co.uk', 'x.invalid', 'a..com', 'a.test'):
            with self.subTest(domain=invalid), self.assertRaises(ValueError):
                parse_domain(invalid)

    def test_typo_patterns(self):
        brand = parse_brand('Example.com')
        for label, expected in [('exxample', 'insertion'), ('exampl', 'deletion'),
                                ('exampke', 'substitution'), ('examlpe', 'transposition')]:
            with self.subTest(label=label):
                self.assertEqual(compare(brand, parse_domain(label + '.net')).typo, expected)

    def test_unicode_lookalike_and_exact_site(self):
        brand = parse_brand('example.com')
        lookalike = compare(brand, parse_domain('exаmple.net'))  # Cyrillic а
        self.assertTrue(lookalike.is_idn)
        self.assertEqual(lookalike.lookalike, 'unicode')
        self.assertTrue(compare(brand, parse_domain('login.example.com')).same_site)
        self.assertFalse(compare(brand, parse_domain('example.net')).same_site)

    def test_joined_keywords_without_unrelated_substring_matches(self):
        brand = parse_brand('Example')
        self.assertEqual(compare(brand, parse_domain('exampleverify.net')).keywords, ['verify'])
        self.assertEqual(compare(brand, parse_domain('verification.net')).keywords, [])


class SourceTests(unittest.TestCase):
    def test_dns_statuses(self):
        for payload, expected in [({'Status': 0}, 'no_record'), ({'Status': 3}, 'nxdomain'),
                                  ({'Status': 2}, 'resolver_error'), ({'Status': 0, 'TC': True}, 'truncated'),
                                  ({'Status': True}, 'invalid_response')]:
            with self.subTest(payload=payload):
                self.assertEqual(parse_dns(payload, 'A', 'example.com').status, expected)

    def test_dns_alias_only_accepts_answers_in_the_chain(self):
        payload = {'Status': 0, 'Answer': [
            {'name': 'example.com.', 'type': 5, 'data': 'edge.example.net.'},
            {'name': 'edge.example.net.', 'type': 1, 'data': '192.0.2.4'},
            {'name': 'unrelated.net.', 'type': 1, 'data': '192.0.2.9'},
        ]}
        self.assertEqual(parse_dns(payload, 'A', 'example.com').values, ['192.0.2.4'])
        self.assertEqual(parse_dns(payload, 'CNAME', 'example.com').values, ['edge.example.net.'])

    def test_dns_transport_timeout_and_rate_limit(self):
        session = Mock()
        session.get.side_effect = [requests.Timeout(), Mock(status_code=429)]
        self.assertEqual(lookup_record('example.com', 'TXT', session).status, 'timeout')
        self.assertEqual(lookup_record('example.com', 'A', session).status, 'rate_limited')

    def test_rdap_longest_https_service(self):
        data = {'services': [[['uk'], ['https://registry1.example/']],
                             [['co.uk'], ['http://registry2.example/', 'https://registry3.example/']]]}
        self.assertEqual(service_url('example.co.uk', data), 'https://registry3.example/domain/example.co.uk')

    def test_rdap_preserves_unknowns_and_selects_public_fields(self):
        record = parse_registration({
            'events': [{'eventAction': 'registration', 'eventDate': '2025-01-01T06:00:00+06:00'},
                       {'eventAction': 'expiration', 'eventDate': 'malformed'}],
            'entities': [{'roles': ['registrant'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'Private']]]},
                         {'roles': ['registrar'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'Public']]]}],
        }, 'registry')
        self.assertEqual(record.registered, '2025-01-01T00:00:00+00:00')
        self.assertIsNone(record.expires)
        self.assertEqual(record.registrar, 'Public')

    def test_rdap_uses_bootstrap_once_and_keeps_negative_statuses(self):
        session = Mock()
        bootstrap = Mock(status_code=200)
        bootstrap.json.return_value = {'services': [[['com'], ['https://registry.example/']]]}
        session.get.side_effect = [bootstrap, Mock(status_code=404), Mock(status_code=429)]
        client = RDAPClient(session)
        self.assertEqual(client.lookup('a.com').status, 'not_found')
        self.assertEqual(client.lookup('a.example').status, 'unsupported_suffix')
        self.assertEqual(client.lookup('b.com').status, 'rate_limited')
        self.assertEqual([call.args[0] for call in session.get.call_args_list],
                         [BOOTSTRAP_URL, 'https://registry.example/domain/a.com',
                          'https://registry.example/domain/b.com'])

    def test_rdap_bootstrap_timeout_is_not_domain_absence(self):
        session = Mock()
        session.get.side_effect = requests.Timeout()
        client = RDAPClient(session)
        self.assertEqual(client.lookup('a.com'), Registration('timeout', BOOTSTRAP_URL))
        self.assertEqual(client.lookup('b.com'), Registration('timeout', BOOTSTRAP_URL))
        self.assertEqual(session.get.call_count, 1)


class InvestigationTests(unittest.TestCase):
    def test_scoring_does_not_double_count_spelling_or_empty_mx(self):
        similarity = compare(parse_brand('example.com'), parse_domain('examp1e.net'))
        risk = assess(similarity, Registration('unavailable'), DNSRecord('found', ['0 .']),
                      datetime(2025, 1, 10, tzinfo=timezone.utc))
        self.assertEqual(risk.score, 35)
        self.assertEqual([signal.code for signal in risk.signals], ['lookalike'])

    def test_registration_age_of_private_suffix_owner_does_not_score_for_tenant(self):
        similarity = compare(parse_brand('Example'), parse_domain('example.github.io'))
        registration = Registration('found', registered='2025-01-05T00:00:00Z')
        risk = assess(similarity, registration, DNSRecord('no_record'),
                      datetime(2025, 1, 10, tzinfo=timezone.utc), tenant=True)
        self.assertEqual(risk.score, 30)

    def test_demo_writes_both_reports_without_network(self):
        with TemporaryDirectory() as tmp, patch.object(requests.Session, 'request') as request:
            self.assertEqual(main(['--demo', '--out', tmp]), 0)
            request.assert_not_called()
            report = json.loads((Path(tmp) / 'investigation.json').read_text(encoding='utf-8'))
            overview = (Path(tmp) / 'investigation.md').read_text(encoding='utf-8')
        self.assertEqual(report['mode'], 'synthetic_demo')
        self.assertEqual([item['risk']['score'] for item in report['findings']], [0, 89, 75, 0])
        self.assertEqual(report['certificate_discovery']['discovered'], ['portal.example.test'])
        self.assertEqual({entry['kind'] for entry in report['relationships']},
                         {'certificate', 'indicator:ip:port', 'ip', 'nameserver'})
        self.assertEqual({entry['status'] for entry in report['advisory_matches']},
                         {'reported', 'corroborated_ioc'})
        self.assertIn('synthetic fixtures', overview)
        self.assertIn('example-verify.test', overview)
        self.assertIn('Shared infrastructure and indicators', overview)
