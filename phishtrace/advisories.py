from dataclasses import dataclass
from datetime import date
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from .domains import Brand, Domain, dns_name, parse_domain


PUBLIC_ADVISORIES = Path(__file__).with_name('data') / 'darkweb_advisories.json'
MATCH_TYPES = {'organization', 'domain', 'onion'}
ONION = re.compile(r'[a-z2-7]{56}\.onion')


@dataclass(frozen=True)
class Advisory:
    publisher: str
    source_url: str
    published: str
    summary: str
    topic: str
    match_type: str
    value: str
    role: str


@dataclass(frozen=True)
class AdvisoryMatch:
    topic: str
    match_type: str
    value: str
    role: str
    status: str
    sources: list[Advisory]
    related_onion_references: list[Advisory]


def advisory_value(kind: str, value: str) -> str:
    if kind == 'organization':
        return ''.join(char for char in value.casefold() if char.isalnum())
    normalized = dns_name(value)
    if kind == 'onion' and not ONION.fullmatch(normalized):
        raise ValueError('expected a v3 onion hostname')
    if kind == 'domain' and ('.' not in normalized or normalized.endswith('.onion')):
        raise ValueError('expected a public DNS hostname')
    return normalized


def load_advisories(path: Path) -> list[Advisory]:
    with path.open('rb') as source:
        content = source.read(500_001)
    if len(content) > 500_000:
        raise ValueError('advisory file exceeds 500 KB')
    try:
        rows = json.loads(content)
    except (ValueError, RecursionError) as error:
        raise ValueError('advisory file must contain valid UTF-8 JSON') from error
    if not isinstance(rows, list) or len(rows) > 500:
        raise ValueError('advisory file must contain a JSON array of at most 500 records')
    advisories = []
    for index, row in enumerate(rows, start=1):
        try:
            if not isinstance(row, dict):
                raise ValueError('expected a JSON object')
            fields = {key: row.get(key) for key in Advisory.__dataclass_fields__}
            if not all(isinstance(value, str) and value.strip() for value in fields.values()):
                raise ValueError('all advisory fields must be nonempty strings')
            advisory = Advisory(**{key: value.strip() for key, value in fields.items()})
            link = urlsplit(advisory.source_url)
            if (link.scheme != 'https' or not link.hostname or '.' not in link.hostname
                    or link.hostname.rstrip('.').endswith('.onion') or link.username is not None):
                raise ValueError('source_url must point to a public HTTPS advisory')
            parse_domain(link.hostname)
            date.fromisoformat(advisory.published)
            if advisory.match_type not in MATCH_TYPES or advisory.role not in ('mention', 'documented_ioc'):
                raise ValueError('unknown match_type or role')
            if advisory.match_type == 'organization' and advisory.role != 'mention':
                raise ValueError('organization names are contextual mentions')
            if not advisory_value(advisory.match_type, advisory.value):
                raise ValueError('match value is empty after normalization')
        except ValueError as error:
            raise ValueError(f'{path.name}, row {index}: {error}') from error
        advisories.append(advisory)
    return advisories


def match_advisories(advisories: list[Advisory], brand: Brand, domains: list[Domain]) -> list[AdvisoryMatch]:
    targets = {'organization': {advisory_value('organization', brand.label)},
               'domain': {domain.hostname for domain in domains}, 'onion': set()}
    if brand.site_domain:
        targets['domain'].add(brand.site_domain)
    # Onion values can be retained as documentary evidence but are never looked up.
    grouped: dict[tuple[str, str, str, str], list[Advisory]] = {}
    for advisory in advisories:
        value = advisory_value(advisory.match_type, advisory.value)
        if value in targets[advisory.match_type]:
            key = (advisory.topic.casefold(), advisory.match_type, value, advisory.role)
            grouped.setdefault(key, []).append(advisory)
    matches = []
    for (topic, kind, value, role), entries in grouped.items():
        sources = list({entry.source_url: entry for entry in entries}.values())
        publishers = {entry.publisher.casefold() for entry in sources}
        websites = {urlsplit(entry.source_url).hostname.removeprefix('www.') for entry in sources}
        corroborated = role == 'documented_ioc' and min(len(publishers), len(websites)) >= 2
        references = [entry for entry in advisories if entry.match_type == 'onion'
                      and entry.topic.casefold() == topic]
        matches.append(AdvisoryMatch(entries[0].topic, kind, value, role,
                                     'corroborated_ioc' if corroborated else 'reported', sources, references))
    return matches
