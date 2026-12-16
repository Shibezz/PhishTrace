import json
from pathlib import Path


def inline(value) -> str:
    if value is None or value == '':
        return 'Unavailable'
    # Keep external values on one line and inside a literal Markdown code span.
    literal = str(value).translate({ord('`'): 'ˋ'})
    literal = ''.join(char if char.isprintable() else ' ' for char in literal)
    return f'`{literal}`'


def markdown(report: dict) -> str:
    summary = report['summary']
    lines = [
        '# PhishTrace investigation', '',
        f"- Brand: {inline(report['brand']['given'])}",
        f"- Observation time (UTC): {inline(report['observed_at'])}",
        f"- Data mode: {inline(report['mode'])}",
        f"- DNS source: {inline(report['dns_source'])}", '',
        f"**Summary:** {summary['high']} high, {summary['moderate']} moderate, {summary['low']} low.", '',
    ]
    if report['mode'] == 'synthetic_demo':
        lines += ['All infrastructure and registration observations below are synthetic fixtures.', '']

    for finding in report['findings']:
        domain, similarity = finding['domain'], finding['similarity']
        risk, registration = finding['risk'], finding['registration']
        lines += [
            f"## {inline(domain['hostname'])}", '',
            f"- Risk: **{risk['level']} ({risk['score']}/100)**",
            f"- Site boundary: {inline(domain['site_domain'])}",
            f"- Registry-level domain: {inline(domain['registration_domain'])}",
            f"- Compared label: {inline(domain['label'])}",
            f"- Name similarity: {similarity['similarity']:.0%} (edit distance {similarity['distance']})",
            f"- Typo pattern: {similarity['typo'] or 'none detected'}",
            f"- IDN: {'yes' if similarity['is_idn'] else 'no'}",
            f"- Character lookalike: {similarity['lookalike'] or 'none detected'}",
            f"- Keywords: {', '.join(similarity['keywords']) or 'none detected'}", '',
            '### Scoring evidence', '',
        ]
        lines += [f"- +{signal['points']} — {signal['detail']}" for signal in risk['signals']]
        if not risk['signals']:
            lines.append('- No scored signals observed.')

        lines += ['', '### DNS', '']
        for kind, record in finding['dns'].items():
            values = ', '.join(inline(value) for value in record['values'])
            tail = f' — {values}' if values else ''
            lines.append(f"- {kind}: {inline(record['status'])}{tail}")

        lines += ['', '### Registration', '',
                  f"- Lookup status: {inline(registration['status'])}",
                  f"- Source: {inline(registration['source'])}",
                  f"- Created: {inline(registration['registered'])}",
                  f"- Registration age in days: {inline(finding['registration_age_days'])}",
                  f"- Expires: {inline(registration['expires'])}",
                  f"- Last changed: {inline(registration['changed'])}",
                  f"- Registrar: {inline(registration['registrar'])}",
                  f"- Registry status: {inline(', '.join(registration['domain_status']))}", '']
        append_intelligence(lines, finding)

    if discovery := report['certificate_discovery']:
        lines += ['## Certificate discovery', '',
                  f"- Source: {inline(discovery['source'])}", f"- Query: {inline(discovery['query'])}",
                  f"- Status: {inline(discovery['status'])}"]
        lines.extend(f'- Logged hostname: {inline(host)}' for host in discovery['discovered'])
        lines.append('')

    lines += ['## Public dark web advisory matches', '']
    if not report['advisory_matches']:
        lines += ['No exact matches in the curated advisory records.', '']
    for match in report['advisory_matches']:
        lines += [f"- {inline(match['value'])} · {inline(match['match_type'])} · {inline(match['status'])}",
                  f"  - Topic: {inline(match['topic'])}"]
        for entry in match['sources']:
            lines += [f"  - {inline(entry['publisher'])} ({inline(entry['published'])}) · {inline(entry['source_url'])}",
                      f"    - {inline(entry['summary'])}"]
        for entry in match['related_onion_references']:
            lines += [f"  - Related onion reference: {inline(entry['value'])} · {inline(entry['source_url'])}"]
    lines += ['', '## Shared infrastructure and indicators', '']
    if not report['relationships']:
        lines.append('No overlap was observed among the submitted hostnames.')
    for match in report['relationships']:
        hosts = ', '.join(inline(host) for host in match['hosts'])
        lines.append(f"- {inline(match['kind'])} {inline(match['value'])} — {hosts}")
    lines.append('')

    lines += ['## Defensive follow-up', '',
              '- Review elevated findings against known legitimate domains and independently verified evidence.',
              '', '## Limitations', '']
    lines.extend(f'- {limit}' for limit in report['limitations'])
    return '\n'.join(lines) + '\n'


def append_intelligence(lines: list[str], finding: dict) -> None:
    ct = finding['certificates']
    lines += ['### Certificate transparency', '',
              f"- {inline(ct['status'])} · {inline(ct['source'])} · {inline(ct['query'])}"]
    for entry in ct['certificates']:
        names = ', '.join(inline(name) for name in entry['names'])
        lines += [f"- Record {inline(entry['record_id'])} · Issuer {inline(entry['issuer'])} · "
                  f"Logged {inline(entry['logged_at'])}",
                  f"  - Validity: {inline(entry['valid_from'])} to {inline(entry['valid_until'])}",
                  f'  - Names: {names}']
    lines += ['', '### Threat feeds', '']
    for query in finding['threat_feeds']:
        lines.append(f"- {inline(query['source'])} · {inline(query['target'])} · {inline(query['status'])}")
        lines.append(f"  - Source: {inline(query['endpoint'])}")
        for match in query['matches']:
            lines += [f"  - {inline(match['kind'])} {inline(match['value'])} · Scope {inline(match['scope'])}",
                      f"    - Record {inline(match['record_id'])} · {inline(match['classification'])} · "
                      f"First seen {inline(match['first_seen'])} · Confidence {inline(match['confidence'])} · "
                      f"Activity {inline(match['activity'])}"]
    lines.append('')


def json_report(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + '\n'


def write_reports(report: dict, directory: Path) -> tuple[Path, Path]:
    json_text = json_report(report)
    markdown_text = markdown(report)
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / 'investigation.json'
    md_path = directory / 'investigation.md'
    json_path.write_text(json_text, encoding='utf-8')
    md_path.write_text(markdown_text, encoding='utf-8')
    return json_path, md_path
