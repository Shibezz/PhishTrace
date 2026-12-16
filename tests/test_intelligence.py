from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import MagicMock, Mock, patch

import requests

from phishtrace.advisories import Advisory, PUBLIC_ADVISORIES, load_advisories, match_advisories
from phishtrace.certificates import MAX_DISCOVERY_NAMES, parse_certificates
from phishtrace.dns_analysis import DNSRecord, RECORD_TYPES
from phishtrace.domains import compare, parse_brand, parse_domain
from phishtrace.http_json import request_json
from phishtrace.investigation import investigate
from phishtrace.rdap import Registration
from phishtrace.scoring import assess
from phishtrace.threat_feeds import Indicator, ThreatFeeds, parse_threatfox, parse_urlhaus


class FeedTests(unittest.TestCase):
    def test_urlhaus_checks_exact_host_and_keeps_url_activity(self):
        items = [{'url': 'https://example.com.other.test/sample'},
                 {'url': 'https://example.com@other.test/sample'},
                 {'url': 'https://EXAMPLE.COM./sample', 'url_status': 'offline',
                  'threat': 'malware_download', 'date_added': '2025-06-10 11:00:00 UTC'}]
        result = parse_urlhaus({'query_status': 'ok', 'urls': items}, 'example.com')
        self.assertEqual(result.status, 'matched')
        self.assertEqual(len(result.matches), 1)
        self.assertEqual(result.matches[0].activity, 'offline')
        self.assertEqual(result.matches[0].first_seen, '2025-06-10 11:00:00 UTC')

    def test_threatfox_checks_domain_case_boundary_and_confidence(self):
        payload = {'query_status': 'ok', 'data': [
            {'ioc': 'other-example.com', 'ioc_type': 'domain'},
            {'ioc': 'EXAMPLE.COM.', 'ioc_type': 'domain', 'confidence_level': 85},
        ]}
        result = parse_threatfox(payload, 'example.com')
        self.assertEqual(result.matches, [Indicator('domain', 'example.com', 'host', confidence=85)])

    def test_threatfox_keeps_ip_and_port_with_address_scope(self):
        payload = {'query_status': 'ok', 'data': [
            {'ioc': '[2001:db8::1]:443', 'ioc_type': 'ip:port', 'confidence_level': 80},
            {'ioc': '[2001:db8::12]:443', 'ioc_type': 'ip:port'},
            {'ioc': '[2001:db8::1]:65536', 'ioc_type': 'ip:port'},
        ]}
        result = parse_threatfox(payload, '2001:db8::1', is_address=True)
        self.assertEqual(len(result.matches), 1)
        self.assertEqual(result.matches[0].value, '[2001:db8::1]:443')
        self.assertEqual(result.matches[0].scope, 'address')

    def test_no_match_and_failed_response_are_distinct(self):
        self.assertEqual(parse_urlhaus({'query_status': 'no_results'}, 'example.com').status, 'no_match')
        self.assertEqual(parse_threatfox({'query_status': 'no_result'}, 'example.com').status, 'no_match')
        self.assertEqual(parse_threatfox({'query_status': 'unexpected'}, 'example.com').status, 'invalid_response')

    def test_missing_credentials_disables_feed_requests(self):
        session = Mock()
        with patch.dict('os.environ', {'ABUSE_CH_AUTH_KEY': ''}):
            results = ThreatFeeds(session).lookup('example.com', {})
        self.assertEqual([result.status for result in results], ['missing_key', 'missing_key'])
        session.request.assert_not_called()

    def test_rate_limit_stops_followup_and_public_ip_queries_are_deduplicated(self):
        dns = {'A': DNSRecord('found', ['1.1.1.1', '127.0.0.1'])}
        with patch.dict('os.environ', {'ABUSE_CH_AUTH_KEY': 'fixture-key'}), patch(
                'phishtrace.threat_feeds.request_json', side_effect=[
                    ('rate_limited', None), ('ok', {'query_status': 'no_result'}),
                    ('ok', {'query_status': 'no_result'}), ('ok', {'query_status': 'no_result'}),
                ]) as get:
            feeds = ThreatFeeds(Mock())
            self.assertEqual([item.status for item in feeds.lookup('example.com', dns)],
                             ['rate_limited', 'no_match', 'no_match'])
            subsequent = feeds.lookup('example.net', dns)
            self.assertEqual(subsequent[0].status, 'skipped_rate_limited')
            self.assertEqual([item.target for item in subsequent], ['example.net', 'example.net', '1.1.1.1'])
        self.assertEqual(get.call_count, 4)
        self.assertEqual(get.call_args_list[2].kwargs['json'],
                         {'query': 'search_ioc', 'search_term': '1.1.1.1', 'exact_match': True})


class CertificateTests(unittest.TestCase):
    def test_exact_certificate_search_merges_duplicate_ids_and_rejects_wildcard_only(self):
        rows = [{'id': 42, 'name_value': 'EXAMPLE.COM.\nother.example.com'},
                {'id': 42, 'common_name': 'alias.example.com'},
                {'id': 43, 'name_value': '*.example.com'}]
        result = parse_certificates(rows, 'example.com')
        self.assertEqual([cert.record_id for cert in result.certificates], [42])
        self.assertEqual(result.certificates[0].names, ['alias.example.com', 'example.com', 'other.example.com'])

    def test_discovery_returns_only_concrete_names_below_root_and_applies_limit(self):
        names = '\n'.join(f'x{index:02}.example.com' for index in range(30))
        result = parse_certificates([{'id': 5, 'name_value': names + '\n' +
                  'example.com\n*.example.com\nx.example.com.other.net\nbadexample.com'}],
                                    'example.com', discover=True)
        self.assertEqual(result.query, '%.example.com')
        self.assertEqual(result.discovered, [f'x{index:02}.example.com' for index in range(MAX_DISCOVERY_NAMES)])


class AdvisoryTests(unittest.TestCase):
    def test_public_reference_is_importable_and_brand_match_is_context_only(self):
        match, = match_advisories(load_advisories(PUBLIC_ADVISORIES), parse_brand('ALPHV'), [])
        self.assertEqual((match.status, match.role), ('reported', 'mention'))
        self.assertEqual(match.sources[0].published, '2023-12-19')

    def test_exact_ioc_requires_multiple_publishers_and_websites(self):
        entries = [
            Advisory('Publisher A', 'https://example.com/a', '2025-01-05', 'Source A.',
                     'Example topic', 'domain', 'example.org', 'documented_ioc'),
            Advisory('Publisher B', 'https://example.com/b', '2025-01-06', 'Source B.',
                     'Example topic', 'domain', 'example.org', 'documented_ioc'),
            Advisory('Publisher B', 'https://example.net/b', '2025-01-06', 'Source B.',
                     'Example topic', 'domain', 'example.org', 'documented_ioc'),
        ]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'advisories.json'
            path.write_text(json.dumps([asdict(entry) for entry in entries]), encoding='utf-8')
            advisories = load_advisories(path)
        brand = parse_brand('Example')
        self.assertEqual(match_advisories(advisories, brand, [parse_domain('sub.example.org')]), [])
        candidate = [parse_domain('example.org')]
        self.assertEqual(match_advisories(advisories[:2], brand, candidate)[0].status, 'reported')
        self.assertEqual(match_advisories(advisories, brand, candidate)[0].status, 'corroborated_ioc')

    def test_import_rejects_nonpublic_sources(self):
        record = Advisory('Publisher A', 'https://127.0.0.1/advisory', '2025-01-05', 'Source A.',
                          'Topic', 'domain', 'example.org', 'mention')
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'advisories.json'
            path.write_text(json.dumps([asdict(record)]), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'row 1'):
                load_advisories(path)


class IntelligenceIntegrationTests(unittest.TestCase):
    def test_transport_body_is_bounded(self):
        session = Mock()
        response = MagicMock(status_code=200)
        response.__enter__.return_value = response
        response.iter_content.return_value = [b' ' * 1_010_000, b' ' * 1_010_000]
        session.request.return_value = response
        self.assertEqual(request_json(session, 'GET', 'https://example.com'), ('response_too_large', None))
        self.assertFalse(session.request.call_args.kwargs['allow_redirects'])
        response.__exit__.assert_called_once()

    def test_evidence_can_flag_a_compromised_legitimate_hostname_without_double_counting(self):
        similarity = compare(parse_brand('example.org'), parse_domain('example.org'))
        indicators = (Indicator('ip:port', '192.0.2.2:443', 'address'),
                      Indicator('url', 'https://example.org/fixture', 'host', activity='online'))
        result = assess(similarity, Registration('unavailable'), DNSRecord('found', ['10 mail.example.org.']),
                        datetime(2025, 6, 20, tzinfo=timezone.utc), indicators=indicators,
                        corroborated_advisory=True)
        self.assertEqual(result.score, 55)
        self.assertEqual([item.code for item in result.signals], ['same_site', 'feed_active_host'])

    def test_failed_live_services_are_marked_and_absent_evidence_adds_nothing(self):
        with patch.dict('os.environ', {'ABUSE_CH_AUTH_KEY': ''}), patch.object(
                requests.Session, 'request', side_effect=requests.ConnectionError):
            report = investigate(parse_brand('example.org'), [parse_domain('www.example.org')], discover=True)
        finding, = report['findings']
        self.assertEqual(report['mode'], 'live')
        self.assertEqual(report['certificate_discovery']['status'], 'unavailable')
        self.assertEqual(finding['certificates']['status'], 'unavailable')
        self.assertEqual(finding['registration']['status'], 'unavailable')
        self.assertEqual(finding['risk']['score'], 0)
        self.assertEqual(set(finding['dns']), set(RECORD_TYPES))
        self.assertEqual({record['status'] for record in finding['dns'].values()}, {'unavailable'})
        self.assertEqual({query['status'] for query in finding['threat_feeds']}, {'missing_key'})
