from dataclasses import dataclass
from ipaddress import ip_address
import re
import unicodedata

import idna

from .suffixes import extract_registered_domains

KEYWORDS = frozenset({'login', 'verify', 'secure', 'support', 'account', 'signin', 'update', 'auth'})
ASCII_LOOKALIKES = str.maketrans({'0': 'o', '1': 'l', '3': 'e', '5': 's', '7': 't'})
# A deliberately small set of common Latin-shaped characters in other scripts.
UNICODE_LOOKALIKES = str.maketrans({
    'а': 'a', 'е': 'e', 'і': 'i', 'ј': 'j', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',
    'у': 'y', 'ѕ': 's', 'ԁ': 'd', 'α': 'a', 'ο': 'o', 'ρ': 'p', 'ι': 'i',
})


@dataclass(frozen=True)
class Domain:
    hostname: str
    site_domain: str
    registration_domain: str
    label: str


@dataclass(frozen=True)
class Brand:
    given: str
    label: str
    site_domain: str | None = None


@dataclass(frozen=True)
class Similarity:
    distance: int
    similarity: float
    typo: str | None
    is_idn: bool
    lookalike: str | None
    brand_in_label: bool
    keywords: list[str]
    same_site: bool


def dns_name(value: str) -> str:
    try:
        hostname = idna.encode(value.strip(), uts46=True, std3_rules=True).decode('ascii')
    except idna.IDNAError as error:
        raise ValueError(f'{value!r} is not a valid hostname') from error
    return hostname.removesuffix('.')


def parse_domain(value: str, *, allow_test: bool = False) -> Domain:
    hostname = dns_name(value)
    try:
        ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError(f'{value!r} is an IP address. Supply a domain name.')

    try:
        site, registered = extract_registered_domains(hostname, allow_test=allow_test)
    except ValueError as error:
        raise ValueError(f'{value!r} needs a registrable domain under a known suffix') from error
    return Domain(hostname, site, registered, idna.decode(site.split('.')[0]))


def parse_candidates(values: list[str] | tuple[str, ...], *, allow_test: bool = False) -> list[Domain]:
    if len(values) > 20:
        raise ValueError('Supply at most 20 candidate hostnames per run.')
    return list(dict.fromkeys(parse_domain(value, allow_test=allow_test) for value in values))


def parse_brand(value: str, *, allow_test: bool = False) -> Brand:
    value = value.strip()
    if any(mark in value for mark in ('.', '。', '．', '｡')):
        domain = parse_domain(value, allow_test=allow_test)
        return Brand(value, domain.label, domain.site_domain)

    label = unicodedata.normalize('NFKC', value).lower()
    if not all(char.isalnum() or char in ' -' for char in label):
        raise ValueError('Supply a brand name or a legitimate domain without a URL scheme.')
    label = re.sub(r' +', '', label)
    if not any(char.isalpha() for char in label) or len(label) > 63:
        raise ValueError('Supply a brand name with a letter and at most 63 characters.')
    return Brand(value, label)


def typo_pattern(brand: str, candidate: str, distance: int) -> str | None:
    if distance == 1:
        if len(candidate) > len(brand):
            return 'insertion'
        if len(candidate) < len(brand):
            return 'deletion'
        return 'substitution'
    if distance == 2 and len(brand) == len(candidate):
        for i in range(len(brand) - 1):
            if brand[:i] + brand[i:i + 2][::-1] + brand[i + 2:] == candidate:
                return 'transposition'
    return None


def edit_distance(left: str, right: str) -> int:
    # Each row uses only the current row and the preceding one.
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        row = [i]
        for j, right_char in enumerate(right, start=1):
            row.append(min(row[-1] + 1, previous[j] + 1, previous[j - 1] + (left_char != right_char)))
        previous = row
    return previous[-1]


def compare(brand: Brand, domain: Domain) -> Similarity:
    label = domain.label
    distance = edit_distance(brand.label, label)
    confusable = label.translate(UNICODE_LOOKALIKES)
    skeleton = confusable.translate(ASCII_LOOKALIKES)
    lookalike = None
    if label != brand.label and skeleton == brand.label:
        lookalike = 'unicode' if confusable != label else 'ascii'

    tokens = set(label.split('-'))
    compact = label.replace('-', '')
    compact_brand = brand.label.replace('-', '')
    joined = {word for word in KEYWORDS if compact in (compact_brand + word, word + compact_brand)}
    return Similarity(
        distance=distance,
        similarity=round(1 - distance / max(len(label), len(brand.label)), 4),
        typo=typo_pattern(brand.label, label, distance),
        is_idn=any(part.startswith('xn--') for part in domain.hostname.split('.')),
        lookalike=lookalike,
        brand_in_label=brand.label in tokens or bool(joined) or compact == compact_brand,
        keywords=sorted((tokens & KEYWORDS) | joined),
        same_site=brand.site_domain == domain.site_domain,
    )
