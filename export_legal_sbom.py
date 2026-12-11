"""Export the latest saved Legal SBOM for every project and branch to one CSV."""
import argparse
import csv
import os
import sys
import tempfile
from pathlib import Path

from checkmarx_db import DatabaseError, describe, load_db_settings
from checkmarx_exposure import DEFAULT_CONFIG, LEGAL_COLUMNS, spreadsheet_safe


SELECT_PACKAGES = """
    SELECT project, project_id, applications, branch, scan_id, package_id, package_name,
           version, lower(trim(is_direct)) AS is_direct, licenses, copyright, release_date, purl, inventory_source
    FROM {}
    WHERE %s OR lower(trim(is_direct)) = 'true'
    ORDER BY project, project_id, branch, package_name, version, package_id, purl
"""


def package_rows(config, *, all_dependencies=False):
    settings, schema = load_db_settings(config)
    try:
        import psycopg
        from psycopg import sql
    except ImportError:
        raise DatabaseError('Install PostgreSQL support: python -m pip install -r requirements-db.txt') from None

    settings.setdefault('connect_timeout', '15')
    try:
        with psycopg.connect(**settings, application_name='export_legal_sbom') as conn:
            conn.read_only = True
            with conn.cursor(name='legal_packages') as cur:
                cur.execute(sql.SQL(SELECT_PACKAGES).format(sql.Identifier(schema, 'vw_current_legal_sbom')),
                            (all_dependencies,))
                yield from cur
    except psycopg.errors.UndefinedTable:
        raise DatabaseError(f'Legal SBOM view unavailable in schema {schema}. Check the schema and '
                            'initialize the inventory using checkmarx_exposure.py --db --legal-sbom.') from None
    except psycopg.Error as exc:
        raise DatabaseError(describe(exc)) from None


def export_csv(rows, output):
    """Replace the previous report only after the complete result has been written."""
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8-sig', newline='', delete=False,
                                         dir=output.parent, prefix='.legal_sbom-', suffix='.tmp') as stream:
            tmp = Path(stream.name)
            writer = csv.writer(stream)
            writer.writerow(LEGAL_COLUMNS)
            count = 0
            for row in rows:
                writer.writerow([spreadsheet_safe(value) for value in row])
                count += 1
        os.replace(tmp, output)
        return count
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=DEFAULT_CONFIG, help='INI containing [postgres]')
    parser.add_argument('--out', type=Path, default=Path('legal_sbom.csv'), help='Destination CSV')
    parser.add_argument('--all-dependencies', action='store_true',
                        help='Include indirect and unknown dependencies (default: confirmed direct only)')
    args = parser.parse_args(argv)
    output = args.out.expanduser()
    if output.resolve() == args.config.expanduser().resolve():
        parser.error('Choose a CSV destination separate from the configuration file')
    count = export_csv(package_rows(args.config, all_dependencies=args.all_dependencies), output)
    print(f'Saved {count} package rows to {output.resolve()}')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (DatabaseError, OSError) as exc:
        print('ERROR: ' + str(exc), file=sys.stderr)
        sys.exit(1)
