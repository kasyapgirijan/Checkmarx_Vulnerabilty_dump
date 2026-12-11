import csv
import tempfile
import unittest
from pathlib import Path

from export_legal_sbom import LEGAL_COLUMNS, export_csv


class LegalCsvTests(unittest.TestCase):
    def test_headers_nulls_and_quoted_notice(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'report.csv'
            row = dict(project='=project', IsDirect='false', Copyright='Owner, Inc.\n© 2026')
            self.assertEqual(export_csv([[row.get(k) for k in LEGAL_COLUMNS]], path), 1)
            with path.open(encoding='utf-8-sig', newline='') as stream:
                reader = csv.DictReader(stream)
                self.assertEqual(reader.fieldnames, LEGAL_COLUMNS)
                saved, = reader
            self.assertEqual(saved['Copyright'], row['Copyright'])
            self.assertEqual(saved['project'], "'=project")
            self.assertEqual((saved['IsDirect'], saved['ReleaseDate']), ('false', ''))

    def test_interrupted_query_preserves_previous_report(self):
        def interrupted():
            yield ['first']
            raise RuntimeError('query failed')

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'report.csv'
            self.assertEqual(export_csv([], path), 0)
            previous = path.read_bytes()
            with self.assertRaises(RuntimeError):
                export_csv(interrupted(), path)
            self.assertEqual(path.read_bytes(), previous)
            self.assertEqual(list(path.parent.iterdir()), [path])
