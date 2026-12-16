from dataclasses import dataclass
from datetime import datetime

from .dns_analysis import DNSRecord, has_mail
from .domains import Similarity
from .rdap import Registration, utc_date
from .threat_feeds import Indicator


WEIGHTS = {
    'lookalike': 35, 'brand_match': 30, 'typo': 28, 'close_spelling': 18,
    'keywords': 12, 'recent_registration': 14, 'mail': 8,
    'feed_active_host': 55, 'feed_host': 35, 'feed_historical_url': 25,
    'feed_address': 10, 'corroborated_advisory': 40,
}
RECENT_DAYS = 30


@dataclass(frozen=True)
class Signal:
    code: str
    points: int
    detail: str


@dataclass(frozen=True)
class Risk:
    score: int
    level: str
    signals: list[Signal]


def assess(similarity: Similarity, registration: Registration, mx: DNSRecord,
           observed_at: datetime, *, tenant: bool = False, indicators: tuple[Indicator, ...] = (),
           corroborated_advisory: bool = False) -> Risk:
    intelligence = intelligence_signal(indicators, corroborated_advisory)
    if similarity.same_site:
        signals = [Signal('same_site', 0, 'Shares the supplied legitimate site boundary.')]
        if intelligence:
            signals.append(intelligence)
        return risk_from_signals(signals)

    # Spelling, typos and confusables are different descriptions of the same evidence.
    candidates = []
    if similarity.lookalike:
        candidates.append(Signal('lookalike', WEIGHTS['lookalike'],
                                 f'Brand label matches after {similarity.lookalike} substitutions.'))
    if similarity.brand_in_label:
        candidates.append(Signal('brand_match', WEIGHTS['brand_match'], 'Brand appears in the site label.'))
    if similarity.typo:
        candidates.append(Signal('typo', WEIGHTS['typo'], f'Brand label edit pattern: {similarity.typo}.'))
    if similarity.similarity >= 0.75:
        candidates.append(Signal('close_spelling', WEIGHTS['close_spelling'],
                                 f'Normalized Levenshtein similarity: {similarity.similarity:.0%}.'))

    signals = []
    if candidates:
        signals.append(max(candidates, key=lambda signal: signal.points))
        if similarity.keywords:
            signals.append(Signal('keywords', WEIGHTS['keywords'],
                                  'Brand-like label with ' + ', '.join(similarity.keywords) + '.'))
        if has_mail(mx):
            signals.append(Signal('mail', WEIGHTS['mail'], 'Brand-like host publishes mail exchangers.'))

    registered = utc_date(registration.registered)
    if registered and not tenant:
        age = (observed_at - registered).days
        if 0 <= age < RECENT_DAYS:
            signals.append(Signal('recent_registration', WEIGHTS['recent_registration'],
                                  f'Registry creation date was {age} days before observation.'))

    if intelligence:
        signals.append(intelligence)
    return risk_from_signals(signals)


def intelligence_signal(indicators: tuple[Indicator, ...], corroborated_advisory: bool) -> Signal | None:
    signals = []
    for match in indicators:
        if match.scope == 'address':
            code = 'feed_address'
            detail = 'A resolved IP overlaps feed intelligence. Addresses can be shared or reassigned.'
        elif match.activity in ('offline', 'unknown'):
            code = 'feed_historical_url'
            detail = 'A feed lists a URL on this host as offline or of unknown activity.'
        elif match.activity == 'online' or (match.confidence or 0) >= 75:
            code = 'feed_active_host'
            detail = 'The exact hostname has a feed entry marked online or assigned high confidence.'
        else:
            code = 'feed_host'
            detail = 'A feed lists the exact hostname or a URL on it.'
        signals.append(Signal(code, WEIGHTS[code], detail))
    if corroborated_advisory:
        code = 'corroborated_advisory'
        signals.append(Signal(code, WEIGHTS[code], 'Two publishers document the exact hostname as an IOC.'))
    return max(signals, key=lambda signal: signal.points, default=None)


def risk_from_signals(signals: list[Signal]) -> Risk:
    score = min(100, sum(signal.points for signal in signals))
    level = 'high' if score >= 55 else 'moderate' if score >= 25 else 'low'
    return Risk(score, level, signals)
