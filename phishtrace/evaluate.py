"""Run the fixed historical name-only benchmark and synthetic evidence ablations."""

import argparse
import csv
from dataclasses import asdict, dataclass
from datetime import date
from pathlib import Path
from time import perf_counter

from . import demo
from .dns_analysis import DNSRecord
from .domains import compare, parse_brand, parse_domain
from .investigation import investigate
from .rdap import Registration
from .reporting import json_report
from .scoring import assess
from .threat_feeds import Indicator


DATA = Path(__file__).with_name('data')
THRESHOLDS = (20, 25, 35, 55, 70)
SOURCES = ('DNS', 'RDAP', 'certificates', 'URLhaus', 'ThreatFox', 'public advisories')


@dataclass(frozen=True)
class Case:
    brand: str
    candidate: str
    label: int
    label_group: str
    source_url: str
    published_on: str
    reviewed_on: str

    @property
    def hostname(self) -> str:
        return self.candidate.replace('[.]', '.')


def load_cases(path: Path) -> list[Case]:
    with path.open(encoding='utf-8', newline='') as source:
        rows = [Case(brand=row['brand'], candidate=row['candidate'], label=int(row['label']),
                     label_group=row['label_group'], source_url=row['source_url'],
                     published_on=row['published_on'], reviewed_on=row['reviewed_on'])
                for row in csv.DictReader(source)]
    if not rows or {case.label for case in rows} != {0, 1}:
        raise ValueError(f'{path.name} needs both positive and negative labels.')
    for case in rows:
        date.fromisoformat(case.reviewed_on)
        if case.published_on:
            date.fromisoformat(case.published_on)
    return rows


def confusion(labels: list[int], scores: list[int], threshold: int) -> dict:
    pairs = list(zip(labels, scores, strict=True))
    tp = sum(label == 1 and score >= threshold for label, score in pairs)
    tn = sum(label == 0 and score < threshold for label, score in pairs)
    fp = sum(label == 0 and score >= threshold for label, score in pairs)
    fn = sum(label == 1 and score < threshold for label, score in pairs)
    return {
        'threshold': threshold, 'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
        'precision': tp / (tp + fp) if tp + fp else None,
        'recall': tp / (tp + fn) if tp + fn else None,
        'f1': 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
        'false_positive_rate': fp / (fp + tn) if fp + tn else None,
    }


def experiment(name: str, cases: list[Case], scores: list[int], runtime_ms: float, coverage: dict) -> dict:
    labels = [case.label for case in cases]
    return {'name': name, 'cases': len(cases), 'positives': sum(labels), 'runtime_ms': round(runtime_ms, 3),
            'metrics': [confusion(labels, scores, threshold) for threshold in THRESHOLDS],
            'coverage': coverage,
            'predictions': [asdict(case) | {'score': score} for case, score in zip(cases, scores, strict=True)]}


def historical_benchmark() -> dict:
    cases = load_cases(DATA / 'evaluation_historical.csv')
    if any(not case.source_url for case in cases):
        raise ValueError('Historical labels must have public source citations.')
    start = perf_counter()
    scores = []
    for case in cases:
        brand, candidate = parse_brand(case.brand), parse_domain(case.hostname)
        scores.append(assess(compare(brand, candidate), Registration('not_collected'),
                             DNSRecord('not_collected'), demo.OBSERVED_AT).score)
    return experiment('Historical · name-only', cases, scores, (perf_counter() - start) * 1_000,
                      dict.fromkeys(SOURCES, 0))


def score_synthetic(cases: list[Case], findings: list[dict], *, use_feeds: bool) -> list[int]:
    scores = []
    for case, finding in zip(cases, findings, strict=True):
        brand = parse_brand(case.brand, allow_test=True)
        domain = parse_domain(case.hostname, allow_test=True)
        indicators = tuple(Indicator(**item) for query in finding['threat_feeds']
                           for item in query['matches']) if use_feeds else ()
        scores.append(assess(compare(brand, domain), Registration(**finding['registration']),
                             DNSRecord(**finding['dns']['MX']), demo.OBSERVED_AT, indicators=indicators).score)
    return scores


def synthetic_benchmarks() -> tuple[list[dict], float]:
    cases = load_cases(DATA / 'evaluation_synthetic.csv')
    if {case.brand for case in cases} != {demo.BRAND} or tuple(case.hostname for case in cases) != demo.CANDIDATES:
        raise ValueError('Synthetic labels must correspond to the bundled demo candidates in order.')
    brand = parse_brand(demo.BRAND, allow_test=True)
    domains = [parse_domain(case.hostname, allow_test=True) for case in cases]
    start = perf_counter()
    report = investigate(brand, domains, offline=True, discover=True)
    pipeline_ms = (perf_counter() - start) * 1_000
    findings = report['findings']
    core_coverage = dict.fromkeys(SOURCES, 0)
    core_coverage['DNS'] = sum(any(row['status'] in {'found', 'nxdomain', 'no_record'}
                                   for row in finding['dns'].values()) for finding in findings)
    core_coverage['RDAP'] = sum(finding['registration']['status'] in {'found', 'not_found'} for finding in findings)
    feed_coverage = core_coverage | {source: sum(any(query['source'] == source
                                and query['status'] in {'matched', 'no_match'} for query in finding['threat_feeds'])
                                for finding in findings) for source in ('URLhaus', 'ThreatFox')}
    full_coverage = feed_coverage | {
        'certificates': sum(finding['certificates']['status'] in {'found', 'no_match'} for finding in findings),
        'public advisories': len(findings),
    }
    versions = []
    for name, with_feeds, coverage in (('Synthetic · heuristics', False, core_coverage),
                                       ('Synthetic · feed-assisted', True, feed_coverage)):
        start = perf_counter()
        scores = score_synthetic(cases, findings, use_feeds=with_feeds)
        versions.append(experiment(name, cases, scores, (perf_counter() - start) * 1_000, coverage))
    versions.append(experiment('Synthetic · full evidence', cases, [f['risk']['score'] for f in findings],
                               pipeline_ms, full_coverage))
    return versions, pipeline_ms


def render_evaluation(experiments: list[dict], duration: float) -> str:
    lines = ['# PhishTrace evaluation', '',
             'Historical labels come from published decisions and documented control domains. Historical scoring '
             'uses names only, with feeds, advisory matching and current infrastructure excluded. The separate '
             'synthetic scenarios exercise enrichment and cannot estimate production accuracy.', '',
             f'Offline demo investigation runtime: {duration:.3f} ms on this machine.', '']
    for item in experiments:
        lines += [f"## {item['name']}", '',
                  f"{item['cases']} cases, {item['positives']} positives, {item['runtime_ms']:.3f} ms.", '',
                  '| Threshold | TP | FP | TN | FN | Precision | Recall | F1 | FPR |',
                  '|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
        for row in item['metrics']:
            values = [row[key] for key in ('threshold', 'tp', 'fp', 'tn', 'fn', 'precision', 'recall', 'f1',
                                           'false_positive_rate')]
            formatted = ['—' if value is None else f'{value:.3f}' if isinstance(value, float) else str(value)
                         for value in values]
            lines.append('| ' + ' | '.join(formatted) + ' |')
        coverage = ', '.join(f'{source} {count}/{item["cases"]}' for source, count in item['coverage'].items())
        lines += ['', f'Coverage (available positive or negative responses included in this experiment): {coverage}.', '']
    return '\n'.join(lines) + '\n'


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=Path('reports/evaluation'))
    args = parser.parse_args(argv)
    historical = historical_benchmark()
    synthetic, runtime = synthetic_benchmarks()
    experiments = [historical, *synthetic]
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'evaluation.json').write_text(json_report({
        'mode': 'offline', 'experiments': experiments, 'demo_investigation_ms': round(runtime, 3),
    }), encoding='utf-8')
    (args.out / 'evaluation.md').write_text(render_evaluation(experiments, runtime), encoding='utf-8')
    print(f'Wrote evaluation.json and evaluation.md to {args.out}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
