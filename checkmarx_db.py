"""Incremental PostgreSQL store for checkmarx_exposure.py (needs psycopg 3; see README.md).

All engines (SCA, containers, SAST, KICS/IaC, secrets) share one findings table; engine-specific
fields are in its details column, and the vw_sca, vw_containers, vw_sast, vw_iac and vw_secrets
views show the columns that apply to each. Each run loads only completed scans that are newer than the last one applied for the same
project, branch and engine. Findings are upserted on (project_id, branch, engine,
finding_key). A finding is marked fixed when a newer completed scan of that branch and
engine no longer contains it, and reopened if it comes back. A scan whose engine did not
complete, or whose report had no vulnerability section, never closes findings.
"""
import configparser
import json
from datetime import datetime, timezone
from pathlib import Path

from checkmarx_categories import categorize, cwe_text

SETTING_KEYS = ('host', 'port', 'dbname', 'user', 'password', 'sslmode', 'sslrootcert', 'connect_timeout')
DEFAULT_SCHEMA = 'checkmarx'
SEVERITY_RANK = {'critical': 5, 'high': 4, 'medium': 3, 'low': 2, 'info': 1, 'none': 0}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    run_id bigserial PRIMARY KEY,
    started_at timestamptz NOT NULL,
    finished_at timestamptz,
    summary jsonb
);
CREATE TABLE IF NOT EXISTS projects (
    project_id text PRIMARY KEY,
    name text,
    product text,
    applications text,
    application_ids jsonb,
    tags jsonb,
    groups jsonb,
    main_branch text,
    repo_url text,
    last_seen_at timestamptz,
    last_run_id bigint
);
CREATE TABLE IF NOT EXISTS scans (
    scan_id text PRIMARY KEY,
    project_id text NOT NULL,
    branch text,
    created_at timestamptz,
    status text,
    status_details jsonb,
    engines jsonb,
    tags jsonb,
    last_seen_at timestamptz
);
CREATE TABLE IF NOT EXISTS legal_sbom_scans (
    scan_id text PRIMARY KEY REFERENCES scans(scan_id),
    project_id text NOT NULL,
    branch text NOT NULL,
    scan_created_at timestamptz,
    package_rows jsonb NOT NULL CHECK (jsonb_typeof(package_rows) = 'array')
);
CREATE INDEX IF NOT EXISTS legal_sbom_branch_idx
    ON legal_sbom_scans (project_id, branch, scan_created_at DESC NULLS LAST, scan_id DESC);
CREATE OR REPLACE VIEW vw_current_legal_sbom AS
    SELECT latest.project_id, p.name AS project, p.applications, latest.branch,
           latest.scan_id, latest.scan_created_at, r."Id" AS package_id, r."Name" AS package_name,
           r."Version" AS version, r."Purl" AS purl, r."IsDirect" AS is_direct,
           r."Licenses" AS licenses, r."Copyright" AS copyright, r."ReleaseDate" AS release_date,
           r."InventorySource" AS inventory_source
    FROM (SELECT DISTINCT ON (project_id, branch) *
          FROM legal_sbom_scans
          ORDER BY project_id, branch, scan_created_at DESC NULLS LAST, scan_id DESC) latest
    LEFT JOIN projects p ON p.project_id = latest.project_id
    CROSS JOIN LATERAL jsonb_to_recordset(latest.package_rows) AS r(
        "Id" text, "Name" text, "Version" text, "Purl" text, "IsDirect" text,
        "Licenses" text, "Copyright" text, "ReleaseDate" text, "InventorySource" text);
CREATE TABLE IF NOT EXISTS scan_loads (
    scan_id text NOT NULL,
    engine text NOT NULL,
    project_id text NOT NULL,
    branch text NOT NULL,
    scan_created_at timestamptz,
    vulnerability_section text,
    finding_count integer,
    closed_findings boolean NOT NULL,
    loaded_at timestamptz NOT NULL,
    run_id bigint,
    PRIMARY KEY (scan_id, engine)
);
CREATE TABLE IF NOT EXISTS findings (
    project_id text NOT NULL,
    branch text NOT NULL,
    engine text NOT NULL,
    finding_key text NOT NULL,
    vulnerability text,
    aliases text,
    package text,
    versions text,
    ecosystem text,
    purl text,
    image_name text,
    image_tags text,
    severity text,
    cvss_score text,
    triage_state text,
    result_status text,
    recommendation text,
    status text NOT NULL CHECK (status IN ('open', 'fixed')),
    first_seen_at timestamptz,
    first_seen_scan_id text,
    last_seen_at timestamptz,
    last_seen_scan_id text,
    fixed_at timestamptz,
    fixed_in_scan_id text,
    reopened_count integer NOT NULL DEFAULT 0,
    details jsonb,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (project_id, branch, engine, finding_key)
);
ALTER INDEX IF EXISTS findings_status_idx RENAME TO idx_findings_status;
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings (status);
ALTER INDEX IF EXISTS findings_vulnerability_idx RENAME TO idx_findings_vulnerability;
CREATE INDEX IF NOT EXISTS idx_findings_vulnerability ON findings (vulnerability);
CREATE TABLE IF NOT EXISTS finding_events (
    event_id bigserial PRIMARY KEY,
    project_id text NOT NULL,
    branch text NOT NULL,
    engine text NOT NULL,
    finding_key text NOT NULL,
    event text NOT NULL CHECK (event IN ('new', 'fixed', 'reopened')),
    scan_id text,
    occurred_at timestamptz,
    run_id bigint
);
ALTER INDEX IF EXISTS finding_events_finding_idx RENAME TO idx_finding_events_finding;
CREATE TABLE IF NOT EXISTS packages (
    project_id text NOT NULL,
    branch text NOT NULL,
    package_key text NOT NULL,
    ecosystem text,
    package text,
    version text,
    purl text,
    scope text,
    dependency_type text,
    introduced_by text,
    status text NOT NULL CHECK (status IN ('present', 'removed')),
    first_seen_at timestamptz,
    first_seen_scan_id text,
    last_seen_at timestamptz,
    last_seen_scan_id text,
    removed_at timestamptz,
    removed_in_scan_id text,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (project_id, branch, package_key)
);
ALTER INDEX IF EXISTS packages_name_idx RENAME TO idx_packages_package;
CREATE INDEX IF NOT EXISTS idx_packages_package ON packages (ecosystem, package);
"""

PACKAGE_COLUMNS = ['ecosystem', 'package', 'version', 'purl', 'scope', 'dependency_type', 'introduced_by']
DEPENDENCY_RANK = {'direct': 2, 'transitive': 1}

# Columns added after the first release: ADD COLUMN IF NOT EXISTS upgrades existing databases in place.
MIGRATIONS_SQL = """
ALTER TABLE runs ADD COLUMN IF NOT EXISTS status text;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS error text;
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings (severity);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings (project_id);
CREATE INDEX IF NOT EXISTS idx_packages_project ON packages (project_id);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS project_name text;
ALTER TABLE packages ADD COLUMN IF NOT EXISTS project_name text;
ALTER TABLE finding_events ADD COLUMN IF NOT EXISTS project_name text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS category text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cwe text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS file_path text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS line text;
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings (category);
CREATE INDEX IF NOT EXISTS idx_findings_engine ON findings (engine);
-- 'excluded': still reported, but triaged out of the kept states (--keep-states).
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_status_check;
ALTER TABLE findings ADD CONSTRAINT findings_status_check CHECK (status IN ('open', 'fixed', 'excluded'));
ALTER TABLE finding_events DROP CONSTRAINT IF EXISTS finding_events_event_check;
ALTER TABLE finding_events ADD CONSTRAINT finding_events_event_check
    CHECK (event IN ('new', 'fixed', 'reopened', 'excluded', 'included'));
-- finding_id: one numeric id per finding, the link from finding_events.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema()
                   AND table_name = 'findings' AND column_name = 'finding_id') THEN
        ALTER TABLE findings ADD COLUMN finding_id bigint GENERATED BY DEFAULT AS IDENTITY;
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_finding_id ON findings (finding_id);
ALTER TABLE finding_events ADD COLUMN IF NOT EXISTS finding_id bigint;
UPDATE finding_events e SET finding_id = f.finding_id FROM findings f
WHERE e.finding_id IS NULL AND (e.project_id, e.branch, e.engine, e.finding_key)
                             = (f.project_id, f.branch, f.engine, f.finding_key);
DROP INDEX IF EXISTS idx_finding_events_finding;
CREATE INDEX IF NOT EXISTS idx_finding_events_finding_id ON finding_events (finding_id);
-- branch_state was a table; the last loaded scan per branch and engine now comes from scan_loads
-- (vw_branch_state). Rows only branch_state knew about are copied over before it is dropped.
DO $$ BEGIN
    IF to_regclass('branch_state') IS NOT NULL THEN
        INSERT INTO scan_loads (scan_id, engine, project_id, branch, scan_created_at, closed_findings, loaded_at)
        SELECT last_scan_id, engine, project_id, branch, last_scan_created_at, false, updated_at FROM branch_state
        ON CONFLICT (scan_id, engine) DO NOTHING;
        DROP TABLE branch_state;
    END IF;
END $$;
"""

# The project name is copied onto findings, packages and finding_events so each table reads
# on its own (the projects table stays the source; a renamed project is updated everywhere).
NAME_TABLES = ('findings', 'packages', 'finding_events')
BACKFILL_SQL = """
UPDATE {table} t SET project_name = p.name FROM projects p
WHERE t.project_id = p.project_id AND t.project_name IS DISTINCT FROM p.name
"""

# Views are dropped and recreated on every run: CREATE OR REPLACE VIEW fails once a table
# under a view gains a column. The vw_ names are what Power BI or other reports should use.
VIEW_NAMES = ('open_findings', 'current_packages', 'vw_unique_open_findings', 'vw_category_summary', 'vw_sca', 'vw_containers', 'vw_sast',
              'vw_iac', 'vw_secrets', 'vw_branch_state', 'vw_open_findings', 'vw_current_packages', 'vw_findings')
COMMON_VIEW_COLUMNS = ('finding_id, project, product, applications, project_id, branch, status, severity, category, '
                       'cwe, vulnerability')
TRACKING_VIEW_COLUMNS = ('triage_state, result_status, first_seen_at, last_seen_at, last_seen_scan_id, fixed_at, '
                         'reopened_count, details')
# One view per engine with the columns that apply to it (all statuses; filter on status = 'open').
ENGINE_VIEWS = {
    'vw_sca': ('sca', 'aliases, package, versions, ecosystem, purl, cvss_score, recommendation'),
    'vw_containers': ('containers', 'aliases, image_name, image_tags, package, versions, cvss_score, recommendation'),
    'vw_sast': ('sast', "file_path, line, details->>'language' AS language"),
    'vw_iac': ('kics', "file_path, line, details->>'platform' AS platform, details->>'group' AS iac_group, "
                       "recommendation AS expected_value"),
    'vw_secrets': ('secrets', 'file_path, line'),
}
VIEWS_SQL = (''.join(f'DROP VIEW IF EXISTS {name};\n' for name in VIEW_NAMES) + """
CREATE VIEW vw_findings AS
    SELECT p.name AS project, p.product, p.applications, f.*
    FROM findings f LEFT JOIN projects p USING (project_id);
CREATE VIEW vw_open_findings AS
    SELECT * FROM vw_findings WHERE status = 'open';
CREATE VIEW vw_current_packages AS
    SELECT p.name AS project, p.product, p.applications, k.*
    FROM packages k LEFT JOIN projects p USING (project_id)
    WHERE k.status = 'present';
CREATE VIEW vw_branch_state AS
    SELECT DISTINCT ON (project_id, branch, engine) project_id, branch, engine,
           scan_id AS last_scan_id, scan_created_at AS last_scan_created_at, loaded_at
    FROM scan_loads ORDER BY project_id, branch, engine, scan_created_at DESC NULLS LAST, loaded_at DESC;
CREATE VIEW vw_category_summary AS
    SELECT project, project_id, branch, engine, category, severity,
           count(*) FILTER (WHERE status = 'open') AS open_findings,
           count(*) FILTER (WHERE status = 'fixed') AS fixed_findings,
           count(*) FILTER (WHERE status = 'excluded') AS excluded_findings
    FROM vw_findings GROUP BY project, project_id, branch, engine, category, severity;
CREATE VIEW vw_unique_open_findings AS
    SELECT project, project_id, product, applications, engine, finding_key,
           max(vulnerability) AS vulnerability, max(category) AS category, max(cwe) AS cwe,
           (array_agg(severity ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END DESC))[1] AS severity,
           string_agg(DISTINCT triage_state, '; ') AS triage_state,
           max(package) AS package, string_agg(DISTINCT NULLIF(versions, ''), '; ') AS versions,
           max(ecosystem) AS ecosystem, max(image_name) AS image_name,
           max(file_path) AS file_path, max(line) AS line,
           string_agg(DISTINCT branch, '; ' ORDER BY branch) AS branches, count(*) AS branch_count,
           min(first_seen_at) AS first_seen_at, max(last_seen_at) AS last_seen_at
    FROM vw_findings WHERE status = 'open'
    GROUP BY project, project_id, product, applications, engine, finding_key;
""" + ''.join(f"CREATE VIEW {name} AS\n    SELECT {COMMON_VIEW_COLUMNS}, {extra}, {TRACKING_VIEW_COLUMNS}\n"
              f"    FROM vw_findings WHERE engine = '{engine}';\n"
              for name, (engine, extra) in ENGINE_VIEWS.items()))

# Session-level advisory lock so two loads into the same schema never interleave.
LOCK_SQL = "SELECT pg_try_advisory_lock(hashtext('checkmarx_exposure:' || %s))"

FINDING_COLUMNS = ['vulnerability', 'aliases', 'package', 'versions', 'ecosystem', 'purl', 'image_name',
                   'image_tags', 'severity', 'cvss_score', 'triage_state', 'result_status', 'recommendation',
                   'category', 'cwe', 'file_path', 'line', 'details']
CODE_ENGINES = ('sast', 'kics', 'secrets')


class DatabaseError(Exception):
    """A PostgreSQL problem; the message never includes the password."""


def load_db_settings(path):
    """[postgres] section of an INI file -> (connection keywords, schema). Empty values are left
    out, so libpq's PGPASSWORD / PGHOST environment variables and ~/.pgpass still apply."""
    path = Path(path).expanduser()
    if not path.is_file():
        raise DatabaseError('PostgreSQL config file does not exist')
    parser = configparser.ConfigParser(interpolation=None)
    try:
        with path.open(encoding='utf-8-sig') as f:
            parser.read_file(f)
    except (configparser.Error, OSError, UnicodeError):
        # Parser errors can quote whole lines, including the password.
        raise DatabaseError('Cannot read PostgreSQL config: check file permissions and INI syntax') from None
    if not parser.has_section('postgres'):
        raise DatabaseError(f'{path.name} has no [postgres] section; add one (see postgres.example.ini)')
    section = dict(parser['postgres'])
    if 'database' in section:  # The key name Jira_extract uses; libpq calls it dbname.
        if section.get('dbname', '').strip():
            raise DatabaseError('Set either database or dbname in [postgres], not both')
        section['dbname'] = section.pop('database')
    unknown = sorted(set(section) - set(SETTING_KEYS) - {'schema'})
    if unknown:
        raise DatabaseError('Unknown PostgreSQL setting(s): ' + ', '.join(unknown))
    settings = {k: section[k].strip() for k in SETTING_KEYS if section.get(k, '').strip()}
    if settings.get('password', '').startswith(('YOUR_', 'CHANGE_ME')):
        raise DatabaseError('Replace the password placeholder in your PostgreSQL config, or leave it empty')
    return settings, section.get('schema', '').strip() or DEFAULT_SCHEMA


def to_time(value):
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def jsonb(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def worst(values):
    values = [v for v in values if v]
    return max(values, key=lambda s: SEVERITY_RANK.get(str(s).lower(), -1), default='unknown')


def joined(values):
    return '; '.join(sorted({str(v) for v in values if v not in (None, '')}))


def finding_key(row, engine):
    """Stable identity of a finding across scans of one project, branch and engine.

    SAST, KICS, secrets: Checkmarx similarity id, else query name + file + line.
    SCA: vulnerability + ecosystem + package name, without the version, so upgrading to a
    version that is still vulnerable keeps the same finding (versions are a column).
    Containers: vulnerability + image name (without tag) + image file + package, so a new
    image tag from the next build does not look like a fix plus a new finding.
    """
    if engine == 'containers':
        parts = [row.get('vulnerability'), row.get('image_name'), row.get('image_file_path'), row.get('package')]
    elif engine in CODE_ENGINES:
        # Checkmarx's similarity id survives code moving between lines; fall back to name + location.
        if row.get('similarity_id'):
            return f"sim:{row['similarity_id']}"
        parts = [row.get('vulnerability'), row.get('file_path'), row.get('line')]
    else:
        package = row.get('package') or 'ref:' + str(row.get('component_ref') or '')
        parts = [row.get('vulnerability'), row.get('ecosystem'), package]
    return '|'.join(str(p or '') for p in parts)


def normalize(rows, engine):
    """Exporter rows of one scan -> {finding_key: record}, merging rows with the same key."""
    groups = {}
    for row in rows:
        groups.setdefault(finding_key(row, engine), []).append(row)
    records = {}
    for key, items in groups.items():
        first = items[0]
        sca = engine == 'sca'
        purl, ecosystem = (joined(r.get('purl') for r in items), first.get('ecosystem', '')) if sca else ('', '')
        versions = joined(r.get('version') for r in items)
        triage, result_status = joined(r.get('triage_state') for r in items), joined(r.get('result_status') for r in items)
        image_tags, cvss = joined(r.get('image_tag') for r in items), joined(r.get('cvss_score') for r in items)
        recommendation = joined(r.get('recommendation') or r.get('expected_value') for r in items)
        found = [to_time(r.get('first_found_at')) for r in items if r.get('first_found_at')]
        records[key] = {
            'vulnerability': first.get('vulnerability', ''), 'aliases': joined(r.get('aliases') for r in items),
            'package': first.get('package', ''), 'versions': versions, 'ecosystem': ecosystem, 'purl': purl,
            'image_name': first.get('image_name', ''), 'image_tags': image_tags,
            'severity': worst(r.get('severity') for r in items), 'cvss_score': cvss,
            'triage_state': triage, 'result_status': result_status, 'recommendation': recommendation,
            'category': first.get('category', ''), 'cwe': joined(r.get('cwe') for r in items),
            'file_path': joined(r.get('file_path') for r in items), 'line': joined(r.get('line') for r in items),
            'details': jsonb(items if len(items) > 1 else first),
            'first_found_at': min((t for t in found if t), default=None)}
    return records


def package_inventory(rows):
    """packages.csv rows of one scan -> {package_key: record}; the same package version listed
    more than once (several manifests) is merged, and direct wins over transitive."""
    records = {}
    for row in rows:
        name = row.get('package') or 'ref:' + str(row.get('component_ref') or '')
        key = '|'.join(str(x or '') for x in (row.get('ecosystem'), name, row.get('version')))
        record = records.setdefault(key, {'ecosystem': row.get('ecosystem', ''), 'package': row.get('package', ''),
                                          'version': row.get('version', ''), 'purl': set(), 'scope': set(),
                                          'dependency_type': 'unknown', 'introduced_by': set()})
        record['purl'].add(row.get('purl'))
        record['scope'].add(row.get('scope'))
        kind = row.get('dependency_type') or 'unknown'
        if DEPENDENCY_RANK.get(kind, 0) > DEPENDENCY_RANK.get(record['dependency_type'], 0):
            record['dependency_type'] = kind
        record['introduced_by'].update(x for x in str(row.get('introduced_by') or '').split('; ') if x)
    for record in records.values():
        record['purl'], record['scope'] = joined(record['purl']), joined(record['scope'])
        record['introduced_by'] = ('' if record['dependency_type'] == 'direct'
                                   else '; '.join(sorted(record['introduced_by'])))
    return records


class Store:
    def __init__(self, conn, schema, full=False):
        self.conn, self.schema, self.full = conn, schema, full
        self.run_id = None
        self.counts = {'scans_loaded': 0, 'new': 0, 'fixed': 0, 'reopened': 0, 'excluded': 0, 'included': 0,
                       'packages_added': 0, 'packages_removed': 0}

    @classmethod
    def connect(cls, config_path, full=False, status=None):
        settings, schema = load_db_settings(config_path)
        status = status or (lambda text: None)
        try:
            import psycopg
        except ImportError:
            raise DatabaseError('PostgreSQL loading needs psycopg: pip install -r requirements-db.txt') from None
        settings.setdefault('connect_timeout', '15')
        status('Connecting to PostgreSQL...')
        try:
            conn = psycopg.connect(**settings, application_name='checkmarx_exposure')
        except psycopg.Error as exc:
            raise DatabaseError(describe(exc)) from None
        store = cls(conn, schema, full)
        try:
            with store.transaction() as cur:
                cur.execute(LOCK_SQL, (schema,))
                if not cur.fetchone()[0]:
                    raise DatabaseError(f'Another Checkmarx load into schema {schema} is already running')
            status('Initializing database schema and views...')
            store.migrate()
        except BaseException:
            conn.close()
            raise
        return store

    def migrate(self):
        from psycopg import sql
        with self.transaction() as cur:
            cur.execute(sql.SQL('CREATE SCHEMA IF NOT EXISTS {}').format(sql.Identifier(self.schema)))
            cur.execute(sql.SQL('SET search_path TO {}').format(sql.Identifier(self.schema)))
            cur.execute(SCHEMA_SQL)
            cur.execute(MIGRATIONS_SQL)
            for table in NAME_TABLES:
                cur.execute(BACKFILL_SQL.format(table=table))
            self._backfill_categories(cur)
            cur.execute(VIEWS_SQL)
        # search_path set inside a committed transaction stays for the session.

    @staticmethod
    def _backfill_categories(cur):
        """Category and CWE for findings loaded before those columns existed (runs once per row)."""
        cur.execute('SELECT finding_id, engine, vulnerability, details FROM findings WHERE category IS NULL')
        updates = []
        for finding_id, engine, vulnerability, details in cur.fetchall():
            items = details if isinstance(details, list) else [details or {}]
            cwe = cwe_text([i.get('cwe') or i.get('cweId') for i in items if isinstance(i, dict)])
            names = [vulnerability] + [i.get('description') for i in items if isinstance(i, dict)]
            updates.append((categorize(cwe, *names, engine=engine), cwe, finding_id))
        if updates:
            cur.executemany('UPDATE findings SET category = %s, cwe = %s WHERE finding_id = %s', updates)

    def transaction(self):
        return _Transaction(self.conn)

    def close(self):
        self.conn.close()

    def start_run(self, now):
        with self.transaction() as cur:
            cur.execute("INSERT INTO runs (started_at, status) VALUES (%s, 'RUNNING') RETURNING run_id", (now,))
            self.run_id = cur.fetchone()[0]

    def finish_run(self, summary):
        status = 'PARTIAL' if summary.get('incomplete') else 'SUCCESS'
        summary = {**summary, 'database': dict(self.counts)}
        with self.transaction() as cur:
            cur.execute("UPDATE runs SET finished_at = now(), status = %s, error = NULL, summary = %s::jsonb "
                        "WHERE run_id = %s", (status, jsonb(summary), self.run_id))
        return summary['database']

    def fail_run(self, error):
        """Record a failed run (best effort: the database itself may be what failed).

        Scans committed before the failure stay loaded; the next run continues after them.
        """
        if self.run_id is None:
            return
        try:
            self.conn.rollback()
            with self.transaction() as cur:
                cur.execute("UPDATE runs SET finished_at = now(), status = 'FAILED', error = %s, "
                            "summary = %s::jsonb WHERE run_id = %s",
                            (str(error)[:5000], jsonb({'database': self.counts}), self.run_id))
        except Exception:  # noqa: BLE001 - never hide the original error
            pass

    def save_project(self, project, context):
        with self.transaction() as cur:
            cur.execute("""
                INSERT INTO projects (project_id, name, product, applications, application_ids, tags, groups,
                                      main_branch, repo_url, last_seen_at, last_run_id)
                VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s, now(), %s)
                ON CONFLICT (project_id) DO UPDATE SET name = EXCLUDED.name, product = EXCLUDED.product,
                    applications = EXCLUDED.applications, application_ids = EXCLUDED.application_ids,
                    tags = EXCLUDED.tags, groups = EXCLUDED.groups, main_branch = EXCLUDED.main_branch,
                    repo_url = EXCLUDED.repo_url, last_seen_at = now(), last_run_id = EXCLUDED.last_run_id
                """, (str(project['id']), project.get('name', ''), context.get('product', ''),
                      context.get('applications', ''), context.get('application_ids_json') or '[]',
                      jsonb(project.get('tags')), jsonb(project.get('groups')), project.get('mainBranch', ''),
                      project.get('repoUrl', ''), self.run_id))
            self._copy_project_name(cur, str(project['id']))

    def _copy_project_name(self, cur, project_id):
        """Write projects.name onto this project's findings, packages and events (new rows, renames)."""
        for table in NAME_TABLES:
            cur.execute(BACKFILL_SQL.format(table=table) + ' AND t.project_id = %s', (project_id,))

    def save_scans(self, project_id, scans):
        if not scans:
            return
        with self.transaction() as cur:
            cur.executemany("""
                INSERT INTO scans (scan_id, project_id, branch, created_at, status, status_details, engines, tags,
                                   last_seen_at)
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, now())
                ON CONFLICT (scan_id) DO UPDATE SET status = EXCLUDED.status,
                    status_details = EXCLUDED.status_details, engines = EXCLUDED.engines, tags = EXCLUDED.tags,
                    last_seen_at = now()
                """, [(str(s['id']), str(project_id), s.get('branch') or '(unknown)', to_time(s.get('createdAt')),
                       s.get('status', ''), jsonb(s.get('statusDetails')), jsonb(s.get('engines')),
                       jsonb(s.get('tags'))) for s in scans])

    def has_legal_snapshot(self, scan_id):
        with self.transaction() as cur:
            cur.execute('SELECT EXISTS (SELECT 1 FROM legal_sbom_scans WHERE scan_id = %s)', (scan_id,))
            return cur.fetchone()[0]

    def legal_rows(self, scan_id):
        with self.transaction() as cur:
            cur.execute('SELECT package_rows FROM legal_sbom_scans WHERE scan_id = %s', (scan_id,))
            snapshot = cur.fetchone()
            return snapshot[0] if snapshot else None

    def save_legal_rows(self, context, scan, rows):
        with self.transaction() as cur:
            cur.execute("""
                INSERT INTO legal_sbom_scans (scan_id, project_id, branch, scan_created_at, package_rows)
                VALUES (%s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (scan_id) DO UPDATE SET package_rows = EXCLUDED.package_rows
                """, (scan['id'], context['project_id'], context['branch'], to_time(scan.get('createdAt')),
                      jsonb(rows)))

    def branch_state(self, project_id):
        """{(branch, engine): (last_scan_id, last_scan_created_at)} for one project."""
        with self.transaction() as cur:
            cur.execute('SELECT branch, engine, last_scan_id, last_scan_created_at FROM vw_branch_state '
                        'WHERE project_id = %s', (str(project_id),))
            return {(b, e): (sid, created) for b, e, sid, created in cur.fetchall()}

    def pending(self, state, branch, engine, completed):
        """Completed scans (newest first) -> scans to load, oldest first.

        No state yet: only the newest scan, as the baseline (loading the whole history would
        export every retained scan). Otherwise every completed scan newer than the last one
        applied, so fixed dates follow the scan that first showed the fix.
        """
        if not completed:
            return []
        if self.full:  # --full: reload the newest completed scan even if it is already loaded.
            return [completed[0]]
        last = state.get((branch, engine))
        if last is None:
            return [completed[0]]
        last_id, last_created = last
        if last_created is None:  # Undated baseline: only move on when the newest scan differs.
            return [] if str(completed[0]['id']) == last_id else [completed[0]]
        newer = [s for s in completed if str(s['id']) != last_id
                 and (to_time(s.get('createdAt')) or last_created) > last_created]
        return list(reversed(newer))

    def load_scan(self, project_id, branch, engine, scan, rows, section, packages=None, dismissed=None):
        """Apply one completed scan's findings in a single transaction.

        Findings are only closed when the scan carried a vulnerability section; otherwise the
        absence of a finding says nothing about whether it was fixed. With packages (SCA), the
        package inventory of the branch is replaced by this scan's: new versions are added and
        packages no longer listed are marked removed.

        dismissed: rows of this scan left out by triage (--keep-states). They are never added; a
        finding already stored becomes status 'excluded' (not 'fixed': it is still there), and goes
        back to 'open' if it is later triaged into a kept state.
        """
        closes = section == 'present'
        created = to_time(scan.get('createdAt')) or datetime.now(timezone.utc)
        scan_id, pid = str(scan['id']), str(project_id)
        records = normalize(rows, engine)
        where = (pid, branch, engine)
        excluded = {k: v for k, v in normalize(dismissed or [], engine).items() if k not in records}
        new, reopened, fixed, included, newly_excluded = [], [], [], [], []
        with self.transaction() as cur:
            cur.execute('SELECT finding_key, status FROM findings WHERE project_id = %s AND branch = %s '
                        'AND engine = %s FOR UPDATE', where)
            existing = dict(cur.fetchall())
            for key, rec in records.items():
                values = [rec[c] for c in FINDING_COLUMNS]
                if key not in existing:
                    new.append((*where, key, *values, rec['first_found_at'] or created, scan_id, created, scan_id))
                else:
                    if existing[key] == 'fixed':
                        reopened.append(key)
                    elif existing[key] == 'excluded':
                        included.append(key)
                    cur.execute(f"""
                        UPDATE findings SET {', '.join(f'{c} = %s' for c in FINDING_COLUMNS)},
                            status = 'open', last_seen_at = %s, last_seen_scan_id = %s,
                            fixed_at = NULL, fixed_in_scan_id = NULL,
                            reopened_count = reopened_count + CASE WHEN status = 'fixed' THEN 1 ELSE 0 END,
                            updated_at = now()
                        WHERE project_id = %s AND branch = %s AND engine = %s AND finding_key = %s
                        """, (*values, created, scan_id, *where, key))
            if new:
                cur.executemany(f"""
                    INSERT INTO findings (project_id, branch, engine, finding_key, {', '.join(FINDING_COLUMNS)},
                        status, first_seen_at, first_seen_scan_id, last_seen_at, last_seen_scan_id, updated_at)
                    VALUES ({', '.join(['%s'] * (4 + len(FINDING_COLUMNS)))}, 'open', %s, %s, %s, %s, now())
                    """, new)
            for key, rec in excluded.items():
                if key not in existing:
                    continue  # Never stored, and not a true positive: leave it out.
                if existing[key] != 'excluded':
                    newly_excluded.append(key)
                cur.execute(f"""
                    UPDATE findings SET {', '.join(f'{c} = %s' for c in FINDING_COLUMNS)},
                        status = 'excluded', last_seen_at = %s, last_seen_scan_id = %s,
                        fixed_at = NULL, fixed_in_scan_id = NULL, updated_at = now()
                    WHERE project_id = %s AND branch = %s AND engine = %s AND finding_key = %s
                    """, ([rec[c] for c in FINDING_COLUMNS] + [created, scan_id, *where, key]))
            if closes:
                fixed = [k for k, status in existing.items()
                         if status == 'open' and k not in records and k not in excluded]
                if fixed:
                    cur.executemany("""
                        UPDATE findings SET status = 'fixed', fixed_at = %s, fixed_in_scan_id = %s, updated_at = now()
                        WHERE project_id = %s AND branch = %s AND engine = %s AND finding_key = %s
                        """, [(created, scan_id, *where, k) for k in fixed])
            events = ([(row[3], 'new') for row in new] + [(k, 'reopened') for k in reopened]
                      + [(k, 'fixed') for k in fixed] + [(k, 'included') for k in included]
                      + [(k, 'excluded') for k in newly_excluded])
            if events:
                cur.execute('SELECT finding_key, finding_id FROM findings WHERE project_id = %s AND branch = %s '
                            'AND engine = %s', where)
                ids = dict(cur.fetchall())
                cur.executemany("""
                    INSERT INTO finding_events (finding_id, project_id, branch, engine, finding_key, event, scan_id,
                                                occurred_at, run_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """, [(ids.get(k), *where, k, event, scan_id, created, self.run_id) for k, event in events])
            if packages is not None:
                self._load_packages(cur, where[:2], scan_id, created, package_inventory(packages))
            self._copy_project_name(cur, pid)
            cur.execute("""
                INSERT INTO scan_loads (scan_id, engine, project_id, branch, scan_created_at, vulnerability_section,
                                        finding_count, closed_findings, loaded_at, run_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, now(), %s)
                ON CONFLICT (scan_id, engine) DO UPDATE SET vulnerability_section = EXCLUDED.vulnerability_section,
                    finding_count = EXCLUDED.finding_count, closed_findings = EXCLUDED.closed_findings,
                    loaded_at = now(), run_id = EXCLUDED.run_id
                """, (scan_id, engine, pid, branch, created, section, len(records), closes, self.run_id))
        self.counts['scans_loaded'] += 1
        self.counts['new'] += len(new)
        self.counts['reopened'] += len(reopened)
        self.counts['fixed'] += len(fixed)
        self.counts['excluded'] += len(newly_excluded)
        self.counts['included'] += len(included)
        return {'new': len(new), 'reopened': len(reopened), 'fixed': len(fixed), 'excluded': len(newly_excluded),
                'included': len(included)}


    def _load_packages(self, cur, where, scan_id, created, records):
        cur.execute('SELECT package_key, status FROM packages WHERE project_id = %s AND branch = %s FOR UPDATE',
                    where)
        existing = dict(cur.fetchall())
        values = [(*where, key, *(rec[c] for c in PACKAGE_COLUMNS), created, scan_id, created, scan_id)
                  for key, rec in records.items()]
        if values:
            cur.executemany(f"""
                INSERT INTO packages (project_id, branch, package_key, {', '.join(PACKAGE_COLUMNS)}, status,
                    first_seen_at, first_seen_scan_id, last_seen_at, last_seen_scan_id, updated_at)
                VALUES ({', '.join(['%s'] * (3 + len(PACKAGE_COLUMNS)))}, 'present', %s, %s, %s, %s, now())
                ON CONFLICT (project_id, branch, package_key) DO UPDATE SET
                    {', '.join(f'{c} = EXCLUDED.{c}' for c in PACKAGE_COLUMNS)}, status = 'present',
                    last_seen_at = EXCLUDED.last_seen_at, last_seen_scan_id = EXCLUDED.last_seen_scan_id,
                    removed_at = NULL, removed_in_scan_id = NULL, updated_at = now()
                """, values)
        removed = [k for k, status in existing.items() if status == 'present' and k not in records]
        if removed:
            cur.executemany("""
                UPDATE packages SET status = 'removed', removed_at = %s, removed_in_scan_id = %s, updated_at = now()
                WHERE project_id = %s AND branch = %s AND package_key = %s
                """, [(created, scan_id, *where, k) for k in removed])
        self.counts['packages_added'] += sum(1 for k in records if existing.get(k) != 'present')
        self.counts['packages_removed'] += len(removed)


def describe(exc):
    """First line of a psycopg error (server messages do not contain the password)."""
    text = str(exc).strip().splitlines()
    return 'PostgreSQL: ' + (text[0][:300] if text else type(exc).__name__)


class _Transaction:
    """Commit on success, roll back on error, and turn psycopg errors into DatabaseError."""

    def __init__(self, conn):
        self.conn = conn

    def __enter__(self):
        self.cur = self.conn.cursor()
        return self.cur

    def __exit__(self, exc_type, exc, tb):
        import psycopg
        self.cur.close()
        if exc_type is None:
            try:
                self.conn.commit()
            except psycopg.Error as error:
                self.conn.rollback()
                raise DatabaseError(describe(error)) from None
            return False
        self.conn.rollback()
        if isinstance(exc, psycopg.Error):
            raise DatabaseError(describe(exc)) from None
        return False
