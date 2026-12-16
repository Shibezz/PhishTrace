from dataclasses import dataclass, field
from ipaddress import ip_address
from os import getenv
from urllib.parse import urlsplit

import requests

from .dns_analysis import DNSRecord
from .domains import dns_name
from .http_json import request_json


URLHAUS = 'https://urlhaus-api.abuse.ch/v1/host/'
THREATFOX = 'https://threatfox-api.abuse.ch/api/v1/'
MAX_MATCHES = 15
STOP_STATUSES = {'denied', 'rate_limited'}


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str
    scope: str
    classification: str | None = None
    first_seen: str | None = None
    confidence: int | None = None
    record_id: str | None = None
    activity: str | None = None


@dataclass(frozen=True)
class FeedQuery:
    source: str
    endpoint: str
    target: str
    status: str
    matches: list[Indicator] = field(default_factory=list)


def addresses(records: dict[str, DNSRecord], *, public_only: bool = False) -> list[str]:
    result = set()
    for kind in ('A', 'AAAA'):
        record = records.get(kind)
        if record is None or record.status != 'found':
            continue
        for value in record.values:
            try:
                address = ip_address(value)
            except ValueError:
                continue
            if not public_only or (address.is_global and not address.is_multicast):
                result.add(str(address))
    return sorted(result)


def string_field(row: dict, key: str) -> str | None:
    value = row.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def url_host(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
        if parsed.scheme in ('https', 'http') and parsed.hostname and parsed.username is None:
            return dns_name(parsed.hostname)
    except ValueError:
        pass
    return None


def indicator_ip(value: str) -> str | None:
    try:
        return str(ip_address(value))
    except ValueError:
        host, mark, port = value.rpartition(':')
        if mark and port.isascii() and port.isdecimal() and len(port) <= 5 and 0 < int(port) < 65_536:
            try:
                address = ip_address(host.removeprefix('[').removesuffix(']'))
                if address.version == 4 or host.startswith('[') and host.endswith(']'):
                    return str(address)
            except ValueError:
                pass
    return None


def parse_urlhaus(payload: object, host: str, *, endpoint: str = URLHAUS) -> FeedQuery:
    if not isinstance(payload, dict):
        return FeedQuery('URLhaus', endpoint, host, 'invalid_response')
    status, rows = payload.get('query_status'), payload.get('urls')
    if status == 'no_results':
        return FeedQuery('URLhaus', endpoint, host, 'no_match')
    if status != 'ok' or not isinstance(rows, list):
        return FeedQuery('URLhaus', endpoint, host, 'invalid_response')

    matches = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = string_field(row, 'url')
        if url and url_host(url) == host:
            matches.append(Indicator('url', url, 'host', string_field(row, 'threat'),
                                     string_field(row, 'date_added'), record_id=string_field(row, 'id'),
                                     activity=string_field(row, 'url_status')))
        if len(matches) == MAX_MATCHES:
            break
    return FeedQuery('URLhaus', endpoint, host, 'matched' if matches else 'no_match', matches)


def parse_threatfox(payload: object, target: str, *, is_address: bool = False,
                    endpoint: str = THREATFOX) -> FeedQuery:
    if not isinstance(payload, dict):
        return FeedQuery('ThreatFox', endpoint, target, 'invalid_response')
    status, rows = payload.get('query_status'), payload.get('data')
    if status in ('no_result', 'no_results'):
        return FeedQuery('ThreatFox', endpoint, target, 'no_match')
    if status != 'ok' or not isinstance(rows, list):
        return FeedQuery('ThreatFox', endpoint, target, 'invalid_response')

    matches = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        value = string_field(row, 'ioc')
        kind = string_field(row, 'ioc_type')
        if not value or not kind:
            continue
        observed = None
        if is_address and kind in ('ip:port', 'ip'):
            observed = indicator_ip(value)
        elif not is_address and kind == 'domain':
            try:
                observed = dns_name(value)
            except ValueError:
                continue
        elif not is_address and kind == 'url':
            observed = url_host(value)
        if observed != target:
            continue
        confidence = row.get('confidence_level')
        if type(confidence) is not int or not 0 <= confidence <= 100:
            confidence = None
        matches.append(Indicator(kind, observed if kind == 'domain' else value,
                                 'address' if is_address else 'host', string_field(row, 'threat_type'),
                                 string_field(row, 'first_seen'), confidence, string_field(row, 'id')))
        if len(matches) == MAX_MATCHES:
            break
    return FeedQuery('ThreatFox', endpoint, target, 'matched' if matches else 'no_match', matches)


class ThreatFeeds:
    def __init__(self, session: requests.Session):
        self.session = session
        self.key = getenv('ABUSE_CH_AUTH_KEY', '').strip()
        self.stopped: dict[str, str] = {}
        self.threatfox_cache: dict[tuple[str, bool], FeedQuery] = {}

    def lookup(self, host: str, records: dict[str, DNSRecord]) -> list[FeedQuery]:
        if not self.key:
            return [FeedQuery('URLhaus', URLHAUS, host, 'missing_key'),
                    FeedQuery('ThreatFox', THREATFOX, host, 'missing_key')]
        status, payload = self.query(URLHAUS, data={'host': host})
        urlhaus = (parse_urlhaus(payload, host) if status == 'ok'
                   else FeedQuery('URLhaus', URLHAUS, host, status))
        results = [urlhaus, self.lookup_threatfox(host, is_address=False)]
        if results[-1].status in ('matched', 'no_match'):
            for address in addresses(records, public_only=True)[:2]:
                results.append(self.lookup_threatfox(address, is_address=True))
                if results[-1].status not in ('matched', 'no_match'):
                    break
        return results

    def lookup_threatfox(self, target: str, *, is_address: bool) -> FeedQuery:
        cache_key = (target, is_address)
        if cache_key not in self.threatfox_cache:
            status, payload = self.query(THREATFOX, json={
                'query': 'search_ioc', 'search_term': target, 'exact_match': True,
            })
            self.threatfox_cache[cache_key] = (
                parse_threatfox(payload, target, is_address=is_address) if status == 'ok'
                else FeedQuery('ThreatFox', THREATFOX, target, status)
            )
        return self.threatfox_cache[cache_key]

    def query(self, endpoint: str, **kwargs) -> tuple[str, object]:
        if endpoint in self.stopped:
            return f'skipped_{self.stopped[endpoint]}', None
        status, payload = request_json(self.session, 'POST', endpoint, headers={'Auth-Key': self.key}, **kwargs)
        if status in STOP_STATUSES:
            self.stopped[endpoint] = status
        return status, payload
