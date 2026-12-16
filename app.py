import streamlit as st

from phishtrace import demo
from phishtrace.domains import parse_brand, parse_candidates
from phishtrace.investigation import investigate
from phishtrace.reporting import json_report, markdown


def render_evidence(finding: dict) -> None:
    domain, similarity, risk = finding['domain'], finding['similarity'], finding['risk']
    score, name, site = st.columns([1, 1, 2])
    score.metric('Risk score', f"{risk['score']}/100")
    name.metric('Name similarity', f"{similarity['similarity']:.0%}")
    site.metric('Site boundary', domain['site_domain'])
    if risk['signals']:
        st.dataframe([{'Signal': item['detail'], 'Points': item['points']} for item in risk['signals']],
                     hide_index=True, use_container_width=True)
    else:
        st.caption('No scored signals observed.')

    dns, registration, certificates, feeds = st.tabs(['DNS', 'Registration', 'Certificates', 'Threat feeds'])
    with dns:
        st.dataframe([{'Record': kind, 'Status': row['status'], 'Values': ', '.join(row['values'])}
                      for kind, row in finding['dns'].items()], hide_index=True, use_container_width=True)
    with registration:
        entry = finding['registration']
        values = {'Lookup status': entry['status'], 'Registrar': entry['registrar'], 'Created': entry['registered'],
                  'Age in days': finding['registration_age_days'], 'Last changed': entry['changed'],
                  'Expires': entry['expires'], 'Registry status': ', '.join(entry['domain_status']),
                  'Source': entry['source']}
        st.dataframe([{'Field': key, 'Value': str(value) if value not in (None, '') else 'Unavailable'}
                      for key, value in values.items()], hide_index=True, use_container_width=True)
    with certificates:
        entry = finding['certificates']
        st.text(f"{entry['source']} · {entry['status']}")
        if entry['certificates']:
            st.dataframe([{'ID': cert['record_id'], 'Names': ', '.join(cert['names']), 'Issuer': cert['issuer'],
                           'Logged': cert['logged_at'], 'From': cert['valid_from'], 'Through': cert['valid_until']}
                          for cert in entry['certificates']], hide_index=True, use_container_width=True)
    with feeds:
        queries = finding['threat_feeds']
        st.dataframe([{'Source': item['source'], 'Target': item['target'], 'Status': item['status']}
                      for item in queries], hide_index=True, use_container_width=True)
        matches = [{'Source': query['source'], 'Indicator': item['value'], 'Scope': item['scope'],
                    'Classification': item['classification'], 'First seen': item['first_seen'],
                    'Confidence': item['confidence'], 'Activity': item['activity']}
                   for query in queries for item in query['matches']]
        if matches:
            st.dataframe(matches, hide_index=True, use_container_width=True)


def render_report(report: dict) -> None:
    mode = 'Synthetic demo' if report['mode'] == 'synthetic_demo' else 'Live investigation'
    st.caption(f"{mode} · {report['brand']['given']} · {report['observed_at'][:10]} UTC")
    for column, (level, count) in zip(st.columns(3), report['summary'].items()):
        column.metric(f'{level.title()} risk', count)

    overview, relationships, alerts = st.tabs(['Findings', 'Infrastructure & discovery', 'Public advisories'])
    with overview:
        findings = report['findings']
        if findings:
            st.dataframe([{'Hostname': item['domain']['hostname'], 'Score': item['risk']['score'],
                           'Level': item['risk']['level'].title()} for item in findings],
                         hide_index=True, use_container_width=True)
            selected = st.selectbox('Inspect hostname', [item['domain']['hostname'] for item in findings])
            render_evidence(next(item for item in findings if item['domain']['hostname'] == selected))
        else:
            st.info('This report contains certificate discovery results. Submit a hostname to score it.')
    with relationships:
        st.subheader('Shared observations')
        if report['relationships']:
            st.dataframe([{'Type': entry['kind'], 'Value': entry['value'], 'Hostnames': ', '.join(entry['hosts'])}
                          for entry in report['relationships']], hide_index=True, use_container_width=True)
            st.caption('Shared observations can reflect common hosting or service providers.')
        else:
            st.text('No shared observations in this report.')
        if discovery := report['certificate_discovery']:
            st.subheader('Certificate discovery')
            st.text(f"{discovery['source']} · {discovery['query']} · {discovery['status']}")
            if discovery['discovered']:
                st.dataframe({'Logged hostname': discovery['discovered']}, hide_index=True, use_container_width=True)
    with alerts:
        st.caption('Public secondary sources. Read each source in context before acting on an indicator.')
        if not report['advisory_matches']:
            st.text('No exact matches in the curated records.')
        for match in report['advisory_matches']:
            st.text(f"{match['value']} · {match['match_type']} · {match['status']}")
            rows = [
                {'Publisher': entry['publisher'], 'Published': entry['published'], 'Source': entry['source_url'],
                 'Notes': entry['summary']} for entry in match['sources']
            ]
            st.dataframe(rows, hide_index=True, use_container_width=True)
            for reference in match['related_onion_references']:
                st.text(f"Related reference: {reference['value']} · {reference['source_url']}")

    primary, secondary = st.columns(2)
    primary.download_button('Download JSON', json_report(report), 'phishtrace-investigation.json', 'application/json')
    secondary.download_button('Download Markdown', markdown(report), 'phishtrace-investigation.md', 'text/markdown')
    with st.expander('Investigation limits'):
        for limit in report['limitations']:
            st.text(limit)


def main() -> None:
    st.set_page_config(page_title='PhishTrace', layout='wide')
    st.title('PhishTrace')
    st.caption('Brand impersonation and domain threat intelligence')
    with st.sidebar:
        st.header('Investigation')
        live = st.radio('Mode', ['Offline demo', 'Live investigation']) == 'Live investigation'
        if live:
            with st.form('investigation'):
                raw_brand = st.text_input('Brand or legitimate domain')
                raw_hosts = st.text_area('Candidate hostnames', placeholder='One per line, or separated by commas')
                discover = st.checkbox('Discover names from certificate logs')
                submitted = st.form_submit_button('Run investigation', type='primary')
            if submitted:
                try:
                    brand = parse_brand(raw_brand)
                    hosts = parse_candidates(raw_hosts.replace(',', ' ').split())
                    if discover and not brand.site_domain:
                        raise ValueError('Enter a legitimate domain to discover certificate names.')
                    if not hosts and not discover:
                        raise ValueError('Enter a candidate hostname or enable certificate discovery.')
                    with st.spinner('Collecting public evidence…'):
                        st.session_state.report = investigate(brand, hosts, discover=discover)
                except (ValueError, OSError) as error:
                    st.error(str(error))
        else:
            st.caption('Explore a synthetic investigation without network access.')
            if st.button('Load demo', type='primary') or 'report' not in st.session_state:
                st.session_state.report = investigate(parse_brand(demo.BRAND, allow_test=True),
                                                      parse_candidates(demo.CANDIDATES, allow_test=True),
                                                      offline=True, discover=True)
    if 'report' in st.session_state:
        render_report(st.session_state.report)


if __name__ == '__main__':
    main()
