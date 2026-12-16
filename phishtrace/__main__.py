import argparse
from pathlib import Path

from . import demo
from .domains import parse_brand, parse_candidates
from .investigation import investigate
from .reporting import write_reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Assess manually supplied domains with passive public evidence.')
    parser.add_argument('--brand', help='Brand name or legitimate domain')
    parser.add_argument('candidates', metavar='DOMAIN', nargs='*', help='Candidate hostname')
    parser.add_argument('--demo', action='store_true', help='Use the bundled synthetic investigation')
    parser.add_argument('--discover', action='store_true', help='List certificate names below the legitimate domain')
    parser.add_argument('--advisories', type=Path, action='append', default=[], metavar='JSON',
                        help='Import a curated public dark web advisory file')
    parser.add_argument('--out', type=Path, default=Path('reports'), help='Directory for JSON and Markdown reports')
    args = parser.parse_args(argv)
    if args.demo and (args.brand is not None or args.candidates):
        parser.error('--demo supplies its own brand and domains')
    if not args.demo and (args.brand is None or not (args.candidates or args.discover)):
        parser.error('supply --brand and candidate domains or --discover, or use --demo')
    candidates = demo.CANDIDATES if args.demo else args.candidates
    try:
        brand = parse_brand(demo.BRAND if args.demo else args.brand, allow_test=args.demo)
        domains = parse_candidates(candidates, allow_test=args.demo)
        if args.discover and not brand.site_domain:
            raise ValueError('--discover requires a legitimate domain for --brand')
        report = investigate(brand, domains, offline=args.demo, discover=args.discover or args.demo,
                             advisory_files=tuple(args.advisories))
    except (OSError, ValueError) as error:
        parser.error(str(error))
    try:
        json_path, md_path = write_reports(report, args.out)
    except OSError as error:
        parser.exit(1, f'Could not write reports: {error}\n')
    for finding in report['findings']:
        risk = finding['risk']
        print(f"{finding['domain']['hostname']}: {risk['score']}/100 ({risk['level']})")
    if discovery := report['certificate_discovery']:
        print(f"Certificate discovery: {discovery['status']} ({len(discovery['discovered'])} names)")
    print(f'Saved {json_path} and {md_path}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
