from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests


BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json'
TIMEOUT = (3, 5)


@dataclass(frozen=True)
class Registration:
    status: str
    source: str | None = None
    registered: str | None = None
    expires: str | None = None
    changed: str | None = None
    registrar: str | None = None
    domain_status: list[str] = field(default_factory=list)


def entries(value):
    if isinstance(value, list):
        return (entry for entry in value if isinstance(entry, dict))
    return iter(())


def utc_date(value) -> datetime | None:
    if isinstance(value, str):
        try:
            date = datetime.fromisoformat(value)
            return date.astimezone(timezone.utc) if date.tzinfo is not None else None
        except (ValueError, OverflowError):
            pass
    return None


def registrar_name(payload: dict) -> str | None:
    for entity in entries(payload.get('entities')):
        roles = entity.get('roles')
        if not isinstance(roles, list) or 'registrar' not in roles:
            continue
        card = entity.get('vcardArray')
        if not isinstance(card, list) or len(card) != 2 or not isinstance(card[1], list):
            continue
        for item in card[1]:
            if isinstance(item, list) and len(item) == 4 and item[0] == 'fn':
                if isinstance(item[3], str) and item[3].strip():
                    return item[3].strip()
    return None


def parse_registration(payload: dict, source: str) -> Registration:
    dates: dict[str, list[datetime]] = {}
    for event in entries(payload.get('events')):
        action = event.get('eventAction')
        date = utc_date(event.get('eventDate'))
        if action in ('registration', 'expiration', 'last changed') and date:
            dates.setdefault(action, []).append(date)

    raw_status = payload.get('status')
    domain_status = [item for item in raw_status if isinstance(item, str)] if isinstance(raw_status, list) else []
    registered = dates.get('registration')
    expires = dates.get('expiration')
    changed = dates.get('last changed')
    return Registration(
        status='found', source=source, registrar=registrar_name(payload), domain_status=domain_status,
        registered=min(registered).isoformat() if registered else None,
        expires=max(expires).isoformat() if expires else None,
        changed=max(changed).isoformat() if changed else None,
    )


def service_url(domain: str, bootstrap: dict) -> str | None:
    candidates = []
    for entry in bootstrap.get('services', []):
        suffixes, urls = entry
        for suffix in suffixes:
            suffix = suffix.lower()
            if domain == suffix or domain.endswith('.' + suffix):
                for url in urls:
                    parts = urlsplit(url)
                    if parts.scheme == 'https' and parts.hostname and not parts.username:
                        if not parts.query and not parts.fragment and not parts.password:
                            candidates.append((len(suffix), url))
    if candidates:
        _, url = max(candidates, key=lambda entry: entry[0])
        return f'{url.rstrip("/")}/domain/{domain}'
    return None


class RDAPClient:
    def __init__(self, session: requests.Session):
        self.session = session
        self.bootstrap: dict | None = None
        self.bootstrap_status = 'unavailable'

    def lookup(self, domain: str) -> Registration:
        if self.bootstrap is None:
            self.bootstrap_status, self.bootstrap = self._get_json(BOOTSTRAP_URL)
            if self.bootstrap_status == 'not_found':
                self.bootstrap_status = 'unavailable'
        if self.bootstrap_status != 'found':
            return Registration(self.bootstrap_status, BOOTSTRAP_URL)

        try:
            url = service_url(domain, self.bootstrap)
        except (TypeError, ValueError, AttributeError):
            return Registration('invalid_response', BOOTSTRAP_URL)
        if url is None:
            return Registration('unsupported_suffix', BOOTSTRAP_URL)

        status, payload = self._get_json(url)
        if status != 'found':
            return Registration(status, url)
        if payload.get('objectClassName') != 'domain':
            return Registration('invalid_response', url)
        return parse_registration(payload, url)

    def _get_json(self, url: str) -> tuple[str, dict]:
        try:
            response = self.session.get(
                url, timeout=TIMEOUT, allow_redirects=False,
                headers={'Accept': 'application/rdap+json, application/json', 'User-Agent': 'PhishTrace/0.1'},
            )
        except requests.Timeout:
            return 'timeout', {}
        except requests.RequestException:
            return 'unavailable', {}
        if response.status_code == 404:
            return 'not_found', {}
        if response.status_code == 429:
            return 'rate_limited', {}
        if 300 <= response.status_code < 400:
            return 'redirect', {}
        if response.status_code != 200:
            return 'unavailable', {}
        try:
            payload = response.json()
        except ValueError:
            return 'invalid_response', {}
        return ('found', payload) if isinstance(payload, dict) else ('invalid_response', {})
