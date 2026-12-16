from functools import cache
from pathlib import Path

import idna


SNAPSHOT = Path(__file__).with_name('data') / 'public_suffix_list.dat'


@cache
def suffix_rules() -> tuple[set[str], set[str]]:
    public, private = set(), set()
    target = public
    for line in SNAPSHOT.read_text(encoding='utf-8').splitlines():
        if line == '// ===BEGIN PRIVATE DOMAINS===':
            target = private
        elif line and not line.startswith('//'):
            marker = '!' if line.startswith('!') else '*.' if line.startswith('*.') else ''
            suffix = idna.encode(line[len(marker):], uts46=True).decode('ascii')
            target.add(marker + suffix)
    return public, private


def extract_registered_domains(hostname: str, *, allow_test: bool = False) -> tuple[str, str]:
    """Return the site and registration boundaries for the normalized hostname."""
    labels = hostname.split('.')
    public, private = suffix_rules()
    if labels[-1] not in public and not (allow_test and labels[-1] == 'test'):
        # Some recognized TLDs appear as wildcard rules only (for example .ck).
        if '*.' + labels[-1] not in public:
            raise ValueError('unknown public suffix')
    registered = suffix_length(labels, public, set())
    site = suffix_length(labels, public, private)
    if len(labels) <= registered:
        raise ValueError('hostname is a public suffix')
    if len(labels) <= site:
        # The private platform's own hostname is still a valid domain to investigate.
        site = registered
    return '.'.join(labels[-site - 1:]), '.'.join(labels[-registered - 1:])


def suffix_length(labels: list[str], public: set[str], private: set[str]) -> int:
    # Start at the longest candidate. An exception strips its leftmost label.
    best = 1
    for index in range(len(labels)):
        suffix = '.'.join(labels[index:])
        size = len(labels) - index
        if '!' + suffix in public or '!' + suffix in private:
            return size - 1
        if suffix in public or suffix in private:
            best = max(best, size)
        if index > 0 and ('*.' + suffix in public or '*.' + suffix in private):
            best = max(best, size + 1)
    return best
