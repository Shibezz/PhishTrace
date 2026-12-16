import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

import requests

from phishtrace.evaluate import confusion, historical_benchmark, synthetic_benchmarks


class EvaluationTests(unittest.TestCase):
    def test_confusion_counts_and_undefined_precision(self):
        labels, scores = [1, 1, 0, 0], [80, 40, 50, 0]
        result = confusion(labels, scores, 50)
        self.assertEqual((result['tp'], result['fp'], result['tn'], result['fn']), (1, 1, 1, 1))
        self.assertEqual((result['precision'], result['recall'], result['f1'], result['false_positive_rate']),
                         (0.5, 0.5, 0.5, 0.5))
        self.assertIsNone(confusion(labels, scores, 100)['precision'])

    def test_historical_labels_are_cited_and_score_without_enrichment(self):
        with patch.object(requests.Session, 'request') as request:
            run = historical_benchmark()
        request.assert_not_called()
        self.assertEqual(run['cases'], 16)
        self.assertEqual(set(run['coverage'].values()), {0})
        self.assertTrue(all(item['source_url'].startswith('https://') for item in run['predictions']))
        result = next(row for row in run['metrics'] if row['threshold'] == 25)
        self.assertEqual((result['tp'], result['fp'], result['tn'], result['fn']), (4, 2, 6, 4))

    def test_synthetic_ablation_changes_only_the_evidence(self):
        with patch.object(requests.Session, 'request') as request:
            runs, _ = synthetic_benchmarks()
        request.assert_not_called()
        scores = [[row['score'] for row in item['predictions']] for item in runs]
        self.assertEqual(scores, [[0, 64, 35, 0], [0, 89, 45, 0], [0, 89, 75, 0]])
        self.assertEqual([run['coverage']['ThreatFox'] for run in runs], [0, 4, 4])


@unittest.skipUnless(importlib.util.find_spec('streamlit'), 'optional dashboard dependencies are not installed')
class DashboardTests(unittest.TestCase):
    def test_demo_evidence_and_downloads_remain_available_after_interaction(self):
        from streamlit.testing.v1 import AppTest

        path = Path(__file__).resolve().parents[1] / 'app.py'
        with patch.object(requests.Session, 'request') as request:
            app = AppTest.from_file(str(path), default_timeout=15).run()
            self.assertFalse(app.exception)
            app.selectbox[0].select('example-verify.test').run()
            self.assertFalse(app.exception)
        request.assert_not_called()
        self.assertEqual({metric.label: metric.value for metric in app.metric}['Risk score'], '89/100')
        self.assertEqual(len(app.get('download_button')), 2)

    def test_live_form_validates_and_renders_mocked_investigation(self):
        from streamlit.testing.v1 import AppTest

        path = Path(__file__).resolve().parents[1] / 'app.py'
        app = AppTest.from_file(str(path), default_timeout=15).run()
        app.radio[0].set_value('Live investigation').run()
        app.button[0].click().run()
        self.assertTrue(app.error)
        with patch.dict('os.environ', {'ABUSE_CH_AUTH_KEY': ''}), patch.object(
                requests.Session, 'request', side_effect=requests.ConnectionError):
            app.text_input[0].set_value('example.org')
            app.text_area[0].set_value('www.example.org,WWW.EXAMPLE.ORG.')
            app.button[0].click().run()
        self.assertFalse(app.exception)
        self.assertFalse(app.error)
        self.assertEqual(app.selectbox[0].options, ['www.example.org'])
