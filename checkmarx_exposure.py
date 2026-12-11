#!/usr/bin/env python3
"""Export Checkmarx One SCA and Container Security evidence. Python 3.10+, requests. See README.md."""
import argparse
import base64
import configparser
import contextlib
import csv
import json
import os
import re
import shutil
import ssl
import sys
import tempfile
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import InsecureRequestWarning
from urllib3.util.retry import Retry

from checkmarx_categories import categorize, cwe_text

try:  # Optional PostgreSQL store (--db); CSV-only use needs neither it nor psycopg.
    import checkmarx_db
except ImportError:
    checkmarx_db = None

DEFAULT_CONFIG = Path(__file__).resolve().with_name('config.ini')
CONNECT_TIMEOUT, READ_TIMEOUT = 15, 120
PAGE_SIZE = 100
POLL_INTERVAL = 5  # Seconds; matches Checkmarx ast-cli export polling.
EXPORT_ENDPOINT = '/api/sca/export/requests'
RESULTS_ENDPOINT = '/api/results'  # All engines' results; ast-cli reads container findings here.
RESULTS_PAGE_SIZE = 10000  # ast-cli's page length for /api/results.
# --scan-types values -> engine names in scan statusDetails (ast-cli maps container-security too).
SCAN_TYPES = {'sca': 'sca', 'containers': 'containers', 'container': 'containers',
              'container-security': 'containers', 'sast': 'sast', 'kics': 'kics', 'iac': 'kics',
              'iac-security': 'kics', 'secrets': 'secrets', 'secret-detection': 'secrets'}
# Engines whose findings come from /api/results: names in scan statusDetails, and result "type" values.
# Secret detection runs as a micro-engine; its names are taken from ast-cli and not yet seen on a live tenant.
RESULT_ENGINES = {
    'containers': {'status': ('containers',), 'types': ('containers',)},
    'sast': {'status': ('sast',), 'types': ('sast',)},
    'kics': {'status': ('kics', 'iac-security'), 'types': ('kics', 'iac-security')},
    'sca': {'status': ('sca',), 'types': ('sca',)},  # Only for triage states; findings come from CycloneDX.
    'secrets': {'status': ('microengines', 'secrets', 'sscs-secret-detection', '2ms'),
                'types': ('sscs-secret-detection', 'secret-detection', 'secrets')},
}
CODE_ENGINES = ('sast', 'kics', 'secrets')
# Checkmarx One triage states (the same for every engine; tenants can add custom states):
#   TO_VERIFY                 default for every new result: not triaged yet
#   PROPOSED_NOT_EXPLOITABLE  someone proposed it as a false positive, awaiting approval
#   NOT_EXPLOITABLE           triaged as a false positive
#   CONFIRMED                 triaged as a real issue
#   URGENT                    triaged as a real issue that needs fixing first
# By default everything except the false-positive states is loaded (untriaged TO_VERIFY and
# custom states included); --keep-states CONFIRMED,URGENT keeps verified true positives only.
# Compared after triage_key(), so NotExploitable, NOT_EXPLOITABLE and not exploitable are the same.
DEFAULT_KEEP_STATES = 'all'
DEFAULT_EXCLUDE_STATES = 'NOT_EXPLOITABLE,PROPOSED_NOT_EXPLOITABLE'
# CycloneDX analysis states, used for SCA only when /api/results has no state for a finding.
CYCLONEDX_STATES = {'exploitable': 'CONFIRMED', 'in_triage': 'TO_VERIFY', 'not_affected': 'NOT_EXPLOITABLE',
                    'false_positive': 'NOT_EXPLOITABLE', 'resolved': 'NOT_EXPLOITABLE',
                    'resolved_with_pedigree': 'NOT_EXPLOITABLE'}
REDIRECTS = (301, 302, 303, 307, 308)
SEVERITY_RANK = {'critical': 5, 'high': 4, 'medium': 3, 'low': 2, 'info': 1, 'none': 0}
ECOSYSTEM_ALIASES = {'node': 'npm', 'nodejs': 'npm', 'python': 'pypi'}
# Expected, recoverable failures for a single project/scan; anything else is a bug.
RECOVERABLE = (requests.RequestException, KeyError, ValueError, TypeError)
ENV_KEYS = {'base_url': 'CX_BASE_URL', 'token_url': 'CX_TOKEN_URL', 'api_key': 'CX_API_KEY',
            'client_id': 'CX_CLIENT_ID', 'client_secret': 'CX_CLIENT_SECRET',
            'verify_ssl': 'CX_VERIFY_SSL'}


class ExportError(Exception):
    pass


def safe_error(exc):
    # requests exception text can contain signed URLs or tokens; never log/CSV it.
    if isinstance(exc, ExportError) or (checkmarx_db and isinstance(exc, checkmarx_db.DatabaseError)):
        return str(exc)
    if isinstance(exc, requests.ConnectionError):  # Includes SSLError and ProxyError.
        # Keep host and the underlying reason (needed to diagnose TLS/proxy problems),
        # but drop request paths, query strings and proxy credentials.
        text = re.sub(r'url: \S+', 'url: <redacted>', str(exc))
        text = re.sub(r'\?[^\s\'"]*', '', text)
        text = re.sub(r'//[^/\s@]+@', '//', text)
        return f'{type(exc).__name__}: {text[:400]}'
    if isinstance(exc, OSError) and not isinstance(exc, requests.RequestException):
        # Local file errors (existing --out folder, missing CSV) carry no secrets; keep the reason.
        detail = ': '.join(str(x) for x in (exc.strerror, exc.filename) if x)
        return f'{type(exc).__name__}: {detail}' if detail else type(exc).__name__
    return type(exc).__name__


def https_url(value):
    u = urlsplit(value)
    if u.scheme != 'https' or not u.netloc or u.username or u.password or u.fragment:
        raise ExportError('Expected an HTTPS URL without embedded credentials or fragment')
    return value.rstrip('/')


def relaxed_tls_context():
    """No certificate/hostname checks, for TLS-inspecting proxies.

    Protocol version and cipher defaults are kept (TLS 1.2+), so turning off certificate
    checks does not also allow downgraded or broken encryption.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.options |= getattr(ssl, 'OP_LEGACY_SERVER_CONNECT', 0x4)  # Older proxies.
    return ctx


class RelaxedTLSAdapter(HTTPAdapter):
    def __init__(self, **kwargs):
        self.ssl_context = relaxed_tls_context()
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs['ssl_context'] = self.ssl_context
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, proxy, **kwargs):
        kwargs['ssl_context'] = self.ssl_context
        return super().proxy_manager_for(proxy, **kwargs)


def session(verify=True):
    s = requests.Session()
    # POSTs are deliberately not retried here: they can create duplicate export jobs.
    retry = Retry(total=4, backoff_factor=1, status_forcelist=[429, 502, 503, 504],
                  allowed_methods=['GET'], respect_retry_after_header=True)
    s.mount('https://', RelaxedTLSAdapter(max_retries=retry) if verify is False
            else HTTPAdapter(max_retries=retry))
    return s


def tls_verify(value):
    """verify_ssl setting -> requests verify value: True, False or a CA bundle path."""
    value = (value or '').strip()
    if value.lower() in ('', 'true', 'yes', 'on', '1'):
        return True
    if value.lower() in ('false', 'no', 'off', '0'):
        return False
    path = Path(value).expanduser()
    if not path.is_file():
        raise ExportError('verify_ssl must be true, false or the path to a CA bundle (PEM) file')
    return str(path)


def tls_mode(verify):
    return 'enabled' if verify is True else 'disabled' if verify is False else 'custom_ca_bundle'


def decode_json(content, label):
    # Checkmarx export files may start with a UTF-8 BOM (ast-cli strips it too).
    try:
        return json.loads(content.decode('utf-8-sig') if isinstance(content, bytes) else content)
    except (ValueError, UnicodeError):
        raise ExportError(f'{label}: invalid JSON') from None


def checked_json(response, label):
    if not 200 <= response.status_code < 300:
        raise ExportError(f'{label}: HTTP {response.status_code}')
    return decode_json(response.content, label)


def load_settings(config_path=None):
    """Read local INI settings; non-empty environment values override file values."""
    path = Path(config_path).expanduser() if config_path is not None else DEFAULT_CONFIG
    values = {}
    if path.exists():
        parser = configparser.ConfigParser(interpolation=None)
        try:
            with path.open(encoding='utf-8-sig') as config_file:
                parser.read_file(config_file)
            if not parser.has_section('checkmarx'):
                raise ExportError('Config must contain a [checkmarx] section')
            values = dict(parser['checkmarx'])
        except (configparser.Error, OSError, UnicodeError):
            # Parser errors can include full lines containing secrets.
            raise ExportError('Cannot read config: check file permissions and INI syntax') from None
    elif config_path is not None:
        raise ExportError('Specified config file does not exist')
    result = {key: (os.getenv(env) or values.get(key, '')).strip() for key, env in ENV_KEYS.items()}
    for key in ('base_url', 'token_url'):
        if not result[key]:
            raise ExportError(f'Missing {key}: set it in config.ini or {ENV_KEYS[key]}')
    if not result['api_key'] and not (result['client_id'] and result['client_secret']):
        raise ExportError('Set api_key in config.ini (or CX_API_KEY), or provide client_id and client_secret')
    if result['api_key'].startswith('YOUR_'):
        raise ExportError('Replace the api_key placeholder in your local config.ini')
    result['verify_ssl'] = tls_verify(result['verify_ssl'])
    return result


def token_client_id(api_key, fallback=''):
    """ast-cli uses the API key's azp claim as client_id; else the configured one, else ast-app."""
    try:
        payload = api_key.split('.')[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
        azp = claims.get('azp')
    except (ValueError, IndexError, TypeError, AttributeError):
        azp = None
    return azp or fallback or 'ast-app'


def retry_after(response, default):
    """Seconds to wait from a Retry-After header (seconds form), capped at one minute."""
    try:
        return min(60.0, max(0.0, float(response.headers.get('Retry-After', default))))
    except (TypeError, ValueError, AttributeError):
        return default


class Client:
    def __init__(self, config_path=None, insecure=False):
        settings = load_settings(config_path)
        # Passed on every request: a session-level verify=False is silently
        # overridden by REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE in requests.
        self.verify = False if insecure else settings['verify_ssl']
        if self.verify is False:
            warnings.simplefilter('ignore', InsecureRequestWarning)
            print('WARNING: SSL checks are disabled (verify_ssl = false); the API key and results '
                  'are exposed to anyone able to intercept this network traffic.', file=sys.stderr)
        self.base = https_url(settings['base_url'])
        self.token_url = https_url(settings['token_url'])
        self.api_key = settings['api_key']
        self.client_id = settings['client_id']
        self.secret = settings['client_secret']
        self.http = session(self.verify)
        self.download = session(self.verify)  # Never receives a Checkmarx Authorization header.
        self.token = ''
        self.expires = 0
        self.on_wait = None  # Optional callback(text) while polling; used for progress output.

    def _waiting(self, text):
        if getattr(self, 'on_wait', None):
            self.on_wait(text)

    def authenticate(self):
        if self.api_key:
            # The API key is a long-lived offline refresh token; it is reused for every
            # renewal, as ast-cli does, rather than replaced by a session-bound token.
            # The key's own azp claim wins: a client_id left in the config for the
            # client-credentials flow must not break API key authentication.
            data = dict(grant_type='refresh_token', refresh_token=self.api_key,
                        client_id=token_client_id(self.api_key, self.client_id))
        else:
            data = dict(grant_type='client_credentials', client_id=self.client_id, client_secret=self.secret)
        response = self.http.post(self.token_url, data=data, allow_redirects=False, verify=self.verify,
                                  timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
        result = checked_json(response, 'Authentication')
        if not result.get('access_token'):
            raise ExportError('Authentication: no access token returned')
        self.token = result['access_token']
        self.expires = time.monotonic() + max(1, float(result.get('expires_in', 300)) - 30)

    def send(self, method, path, **kwargs):
        """Authenticated request to the configured Checkmarx origin; returns the raw response."""
        for attempt in range(2):
            if time.monotonic() >= self.expires:
                self.authenticate()
            response = self.http.request(method, self.base + path, allow_redirects=False, verify=self.verify,
                                         headers={'Authorization': 'Bearer ' + self.token},
                                         timeout=(CONNECT_TIMEOUT, READ_TIMEOUT), **kwargs)
            if response.status_code != 401 or attempt:
                return response
            self.expires = 0  # Token revoked or expired early: renew once and retry.
        raise AssertionError('unreachable')

    def api(self, method, path, **kwargs):
        return checked_json(self.send(method, path, **kwargs), path)

    def pages(self, path, key, **params):
        offset, seen = 0, set()
        while True:
            result = self.api('GET', path, params={**params, 'limit': PAGE_SIZE, 'offset': offset})
            batch = result.get(key)
            if not isinstance(batch, list):
                raise ExportError(f'{path}: missing {key} array')
            if not batch:
                return
            fresh = [item for item in batch if item['id'] not in seen]
            if not fresh:
                # Server ignored the offset; stop instead of looping forever.
                raise ExportError(f'{path}: pagination returned only repeated IDs')
            # Records created during paging shift later pages; skip the repeats.
            for item in fresh:
                seen.add(item['id'])
                yield item
            offset += len(batch)
            total = result.get('filteredTotalCount', result.get('totalCount'))
            if isinstance(total, int) and offset >= total:
                return

    def export(self, scan_id, fmt, timeout):
        """Generate an SCA export and return the original file bytes."""
        start = time.monotonic()
        deadline = start + timeout
        export_id = self._request_export(scan_id, fmt, deadline)
        while True:
            self._waiting(f'waiting for {fmt} report ({int(time.monotonic() - start)}s)')
            response = self.send('GET', EXPORT_ENDPOINT, params={'exportId': export_id})
            # A freshly created export can briefly be unknown (404) to the status endpoint.
            if response.status_code != 404:
                result = checked_json(response, 'Export status')
                state = str(result.get('exportStatus', '')).lower()
                if state == 'completed':
                    return self._download(export_id)
                if state == 'failed':
                    detail = str(result.get('errorMessage') or '')[:200]
                    raise ExportError('Report generation failed' + (': ' + detail if detail else ''))
                if state not in ('pending', 'exporting'):
                    raise ExportError('Unexpected export status')
            if time.monotonic() >= deadline:
                raise ExportError('Report generation timed out')
            time.sleep(POLL_INTERVAL)

    def results(self, scan_id, result_type=None):
        """result_type: one type, a collection of types, or None for every result."""
        wanted = {result_type} if isinstance(result_type, str) else set(result_type) if result_type else None
        """Results of a scan from /api/results, paged the way ast-cli does (offset = page number).

        With result_type, only results of that type are kept in memory, but every result is
        still counted so a short read can be detected against totalCount.
        """
        page, seen, results, received, total = 0, set(), [], 0, None
        while True:
            self._waiting(f'reading results page {page + 1}')
            body = self.api('GET', RESULTS_ENDPOINT, params={
                'scan-id': scan_id, 'limit': RESULTS_PAGE_SIZE, 'sort': '-severity', 'offset': page})
            batch = body.get('results')
            if batch is None:
                batch = []  # Checkmarx omits the array when a scan has no results.
            if not isinstance(batch, list):
                raise ExportError(f'{RESULTS_ENDPOINT}: unexpected results schema')
            if isinstance(body.get('totalCount'), int):
                total = body['totalCount']
            fresh = [r for r in batch if r.get('id') not in seen or not r.get('id')]
            if batch and not fresh:
                raise ExportError(f'{RESULTS_ENDPOINT}: pagination returned only repeated IDs')
            for r in fresh:
                seen.add(r.get('id'))
                received += 1
                if wanted is None or str(r.get('type', '')).lower() in wanted:
                    results.append(r)
            if total is not None and received >= total:
                return results
            if len(batch) < RESULTS_PAGE_SIZE:
                # A short or empty page ends the data. Fewer results than totalCount means the
                # server capped or dropped pages: fail rather than report partial evidence as complete.
                if total is not None and received < total:
                    raise ExportError(f'{RESULTS_ENDPOINT}: received {received} of {total} results')
                return results
            page += 1

    def _request_export(self, scan_id, fmt, deadline):
        payload = {'ScanID': scan_id, 'FileFormat': fmt, 'ExportParameters': {
            'hideDevAndTestDependencies': False, 'showOnlyEffectiveLicenses': False,
            'excludePackages': False, 'excludeLicenses': False,
            'excludeVulnerabilities': False, 'excludePolicies': False}}
        ambiguous_errors = 0
        while True:
            response = self.send('POST', EXPORT_ENDPOINT, json=payload)
            # Checkmarx also uses 400 during report preparation. Distinguish a persistent
            # unclassified rejection from an explicit temporary state.
            if response.status_code not in (400, 429) or time.monotonic() >= deadline:
                job = checked_json(response, 'Export request')
                if not job.get('exportId'):
                    raise ExportError('Export request: no exportId returned')
                return job['exportId']
            if response.status_code == 429:
                self._waiting('rate limited by Checkmarx, retrying')
                delay = retry_after(response, POLL_INTERVAL)
            else:
                reason = response.content[:4096].lower()
                transient = any(marker in reason for marker in (
                    b'not ready', b'not yet', b'in progress', b'processing', b'not available yet'))
                if not transient:
                    ambiguous_errors += 1
                    if ambiguous_errors >= 3:
                        raise ExportError(f'{fmt}: HTTP 400 on three export requests; check scan eligibility '
                                          'and report parameters')
                self._waiting(f'{fmt}: HTTP 400, retrying export request')
                delay = POLL_INTERVAL
            remaining = deadline - time.monotonic()
            if delay >= remaining:
                raise ExportError(f'{fmt}: export request retry exceeds timeout (HTTP {response.status_code})')
            time.sleep(delay)

    def _download(self, export_id):
        path = f'{EXPORT_ENDPOINT}/{quote(str(export_id), safe="")}/download'
        response = self.send('GET', path)
        if response.status_code in REDIRECTS:
            location = urljoin(self.base + path, response.headers.get('Location', ''))
            if location.startswith(self.base + '/'):
                response = self.send('GET', location[len(self.base):])
            else:
                # Other hosts (e.g. signed storage URLs) never receive API credentials.
                response = self.download.get(https_url(location), allow_redirects=False, verify=self.verify,
                                             timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
        if response.status_code != 200:
            raise ExportError(f'Report download: HTTP {response.status_code}')
        return response.content


def field(obj, name, default=''):
    return next((v for k, v in obj.items() if k.lower() == name.lower()), default)


def engine_completed(scan, engine):
    names = RESULT_ENGINES.get(engine, {}).get('status', (engine,))
    return any(str(field(d, 'name')).lower() in names and
               str(field(d, 'status')).lower() == 'completed'
               for d in scan.get('statusDetails') or [])


def sca_completed(scan):
    return engine_completed(scan, 'sca')


def parse_date(value):
    try:
        date = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return date if date.tzinfo else date.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError, AttributeError):
        return datetime.min.replace(tzinfo=timezone.utc)


def branch_of(scan):
    return scan.get('branch') or '(unknown)'


def newest_first(scans):
    return sorted(scans, key=lambda s: parse_date(s.get('createdAt')), reverse=True)


def choose_scans(scans, branch=None, engine='sca'):
    """Per branch: (branch, newest scan, newest scan whose engine completed, or None)."""
    groups = {}
    for scan in scans:
        if branch is None or branch_of(scan) == branch:
            groups.setdefault(branch_of(scan), []).append(scan)
    chosen = []
    for name, items in sorted(groups.items()):
        items = newest_first(items)
        chosen.append((name, items[0], next((s for s in items if engine_completed(s, engine)), None)))
    return chosen


def all_scan_selections(scans):
    """Every scan, newest first, with its branch's newest scan for comparison."""
    latest = {name: newest for name, newest, _ in choose_scans(scans)}
    return [(branch_of(s), latest[branch_of(s)], s) for s in newest_first(scans)]


def components(items):
    for c in items:
        yield c
        yield from components(c.get('components') or [])


INTRODUCED_BY_LIMIT = 5  # Direct dependencies named per transitive package; the rest are counted.


def dependency_graph(bom, by_ref):
    """{component ref: (dependency_type, introduced_by)} from the CycloneDX dependencies section.

    Roots are the SBOM's own component (metadata.component) and any graph node that is not a
    package, such as a manifest or project node. Packages a root depends on are direct; every
    other package that something depends on is transitive, and introduced_by names the direct
    dependencies it is reached through. A package nothing depends on is treated as direct.
    Without a dependencies section every package is unknown.
    """
    edges = bom.get('dependencies')
    if not isinstance(edges, list) or not edges:
        return {}
    children, parents = {}, {}
    for edge in edges:
        if not isinstance(edge, dict) or not edge.get('ref'):
            continue
        for child in edge.get('dependsOn') or []:
            children.setdefault(edge['ref'], set()).add(child)
            parents.setdefault(child, set()).add(edge['ref'])
    root = ((bom.get('metadata') or {}).get('component') or {}).get('bom-ref')
    roots = {r for r in children if r not in by_ref} | ({root} if root else set())
    direct = {ref for ref in by_ref if ref not in parents or parents[ref] & roots}
    # Follow each direct package downstream once. Long chains otherwise walk the
    # same ancestors once per package. Stop at other direct packages and graph roots.
    origins = {}
    for ref in direct:
        package = by_ref[ref]
        label = package['package'] + ('@' + package['version'] if package['version'] else '')
        pending = list(children.get(ref, ()))
        seen = {ref}
        while pending:
            child = pending.pop()
            if child in seen or child in direct or child in roots:
                continue
            seen.add(child)
            if child in by_ref:
                origins.setdefault(child, set()).add(label)
            pending.extend(children.get(child, ()))
    result = {}
    for ref in by_ref:
        if ref in direct:
            result[ref] = ('direct', '')
            continue
        names = sorted(origins.get(ref, ()))
        extra = len(names) - INTRODUCED_BY_LIMIT
        result[ref] = ('transitive', '; '.join(names[:INTRODUCED_BY_LIMIT]) + (f'; +{extra} more' if extra > 0 else ''))
    return result


LEGAL_COLUMNS = ['project', 'project_id', 'applications', 'branch', 'scan_id', 'Id', 'Name',
                 'Version', 'IsDirect', 'Licenses', 'Copyright', 'ReleaseDate', 'Purl', 'InventorySource']


def legal_package_rows(report, context):
    data = {key.lower(): value for key, value in report.items()} if isinstance(report, dict) else {}
    packages = data.get('packages')
    if not isinstance(packages, list):
        raise ExportError('ScanReportJson: missing Packages array for legal inventory')
    for package in packages:
        if not isinstance(package, dict):
            raise ExportError('ScanReportJson: invalid package record')
        fields = {key.lower(): value for key, value in package.items()}
        row = {key: context.get(key, '') for key in LEGAL_COLUMNS[:5]}
        for key in LEGAL_COLUMNS[5:-1]:
            value = fields.get(key.lower())
            if key == 'IsDirect' and value is None:
                value = fields.get('isdirectdependency')
            if key == 'IsDirect' and value is None:
                value = 'unknown'
            if isinstance(value, (dict, list, bool)):
                value = json.dumps(value, ensure_ascii=False)
            row[key] = value
        row['InventorySource'] = 'scan_report'
        yield row


def combined_legal_rows(packages, report_rows, context):
    """Preserve both inventories. Enrich only unambiguous component matches within this scan."""
    from collections import defaultdict
    index = defaultdict(list)
    rows = []
    for package in packages:
        row = {key: context.get(key, '') for key in LEGAL_COLUMNS[:5]}
        row.update(Id=package['component_ref'], Name=package['package'], Version=package['version'],
                   Purl=package['purl'], IsDirect=package['is_direct'], Licenses=package['license_details_json'],
                   Copyright=package['copyright'], ReleaseDate=package['release_date'], InventorySource='cyclonedx')
        pos = len(rows)
        rows.append(row)
        for identity in {row['Purl'], row['Id']} - {''}:
            index[('id', identity)].append(pos)
        if row['Name'] and row['Version']:
            index[(package['ecosystem'], row['Name'], row['Version'])].append(pos)
    for report in report_rows:
        name = report.get('Name') or ''
        ecosystem = (report.get('Id') or '').partition('-')[0].lower()
        if ecosystem == 'maven':
            name = name.replace(':', '/')
        candidates = set()
        for identity in (report.get('Purl'), report.get('Id')):
            candidates.update(index.get(('id', identity), ()))
        if not candidates:
            candidates.update(index.get((ecosystem, name, report.get('Version')), ()))
        if len(candidates) == 1:
            pos = next(iter(candidates))
            if rows[pos]['InventorySource'] == 'cyclonedx':
                rows[pos].update({k: v for k, v in report.items() if v not in (None, '', 'unknown', '[]')})
                rows[pos]['InventorySource'] = 'both'
                continue
        rows.append(report)
    return rows


def legal_fields(component):
    choices = component.get('licenses') or []
    licenses = [choice['license'] for choice in choices if choice.get('license')]
    evidence = component.get('evidence') or {}
    notices = [component.get('copyright')] + [
        item.get('text') for item in evidence.get('copyright') or []]
    return {
        'release_date': (component.get('releaseDate') or
                         (component.get('releaseNotes') or {}).get('timestamp', '')),
        'license_expression': '\n'.join(c['expression'] for c in choices if c.get('expression')),
        'license_ids': '; '.join(c['id'] for c in licenses if c.get('id')),
        'license_names': '; '.join(c['name'] for c in licenses if c.get('name')),
        'license_urls': '\n'.join(c['url'] for c in licenses if c.get('url')),
        'license_details_json': json.dumps(choices, ensure_ascii=False) if choices else '',
        'copyright': '\n'.join(dict.fromkeys(text for text in notices if text)),
    }


def flatten(bom, context):
    if bom.get('bomFormat') != 'CycloneDX' or not isinstance(bom.get('components'), list):
        raise ExportError('Unexpected SBOM schema: expected CycloneDX components array')
    packages, findings, by_ref = [], [], {}
    for c in components(bom['components']):
        purl = c.get('purl', '')
        ref = c.get('bom-ref', '')
        row = {**context, 'component_ref': ref, 'version': c.get('version', ''),
               'package': '/'.join(filter(None, [c.get('group'), c.get('name')])),
               'ecosystem': purl[4:].split('/', 1)[0] if purl.startswith('pkg:') else 'unknown',
               'purl': purl, 'scope': c.get('scope', ''), 'component_type': c.get('type', ''),
               'runtime_verified': 'not_assessed'}
        row.update(legal_fields(c))
        packages.append(row)
        if ref:
            by_ref[ref] = row
    graph = dependency_graph(bom, by_ref)
    for row in packages:
        row['dependency_type'], row['introduced_by'] = graph.get(row['component_ref'], ('unknown', ''))
    # Only root-reachable nodes give affirmative evidence of directness.
    root = ((bom.get('metadata') or {}).get('component') or {}).get('bom-ref')
    edges = {edge['ref']: edge.get('dependsOn') or [] for edge in bom.get('dependencies') or []
             if isinstance(edge, dict) and edge.get('ref')}
    direct_refs = set(edges.get(root, []))
    reachable, pending = set(), list(direct_refs)
    while pending:
        ref = pending.pop()
        if ref not in reachable:
            reachable.add(ref)
            pending.extend(edges.get(ref, []))
    for row in packages:
        ref = row['component_ref']
        row['is_direct'] = 'true' if ref in direct_refs else 'false' if ref in reachable else 'unknown'
    vulnerabilities = bom.get('vulnerabilities', [])
    if not isinstance(vulnerabilities, list):
        raise ExportError('Unexpected vulnerabilities schema')
    unresolved = 0
    for v in vulnerabilities:
        ratings = v.get('ratings') or []
        severity = max((str(r.get('severity') or 'unknown').lower() for r in ratings),
                       key=lambda s: SEVERITY_RANK.get(s, -1), default='unknown')
        details = {'vulnerability': v.get('id', ''),
                   'aliases': ';'.join(r.get('id', '') for r in v.get('references') or []),
                   'severity': severity, 'ratings_json': json.dumps(ratings, ensure_ascii=False),
                   'cwe': cwe_text(v.get('cwes') or []),
                   'category': categorize(v.get('cwes') or [], v.get('description'), v.get('detail')),
                   'triage_state': (v.get('analysis') or {}).get('state', ''),
                   'recommendation': v.get('recommendation', ''),
                   'source_url': (v.get('source') or {}).get('url', '')}
        for affected in v.get('affects') or [{'ref': ''}]:
            ref = affected.get('ref', '')
            package = by_ref.get(ref)
            if package is None:
                unresolved += 1
                package = {**context, 'component_ref': ref, 'ecosystem': 'unknown',
                           'runtime_verified': 'not_assessed'}
            findings.append({**package, **details, 'engine': 'sca',
                             'affected_versions_json': json.dumps(affected.get('versions', [])),
                             'package_link_status': 'matched' if ref in by_ref else 'unresolved'})
    status = 'present' if 'vulnerabilities' in bom else 'not_provided'
    return packages, findings, status, unresolved


def triage_key(state):
    """'NotExploitable', 'NOT_EXPLOITABLE', 'not exploitable' -> 'not_exploitable'."""
    text = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', str(state or '').strip())
    return re.sub(r'[^a-z0-9]+', '_', text.lower()).strip('_')


def state_list(text):
    """'CONFIRMED, Urgent' -> {'confirmed', 'urgent'}; 'all' -> None; 'none' or '' -> empty set."""
    keys = {triage_key(x) for x in str(text or '').split(',') if x.strip()}
    if 'all' in keys:
        return None
    return keys - {'none'}


def triage_filter(keep='all', exclude=''):
    """(--keep-states, --exclude-states) -> (keep set or None for any state, exclude set)."""
    return state_list(keep), state_list(exclude) or set()


def split_by_triage(rows, triage):
    """-> (rows to load, rows left out by triage). A row with no state counts as TO_VERIFY."""
    keep, exclude = triage
    if keep is None and not exclude:
        return list(rows), []
    kept, excluded = [], []
    for row in rows:
        state = triage_key(row.get('triage_state') or 'TO_VERIFY')
        (kept if (keep is None or state in keep) and state not in exclude else excluded).append(row)
    return kept, excluded


def sca_package_key(name, version):
    """'org.apache.logging.log4j:log4j-core' or '.../log4j-core' + version -> comparable key."""
    return re.sub(r'[:/]', '/', str(name or '').strip().lower()), str(version or '').strip().lower()


def sca_states(results):
    """SCA results from /api/results -> {(vulnerability, package_key): state}. These are the states
    set in Checkmarx (CycloneDX exports may not carry them)."""
    states = {}
    for r in results:
        if str(r.get('type', '')).lower() != 'sca':
            continue
        data = r.get('data') or {}
        paths = ((data.get('scaPackageData') or {}).get('dependencyPaths') or [[{}]])
        node = paths[0][0] if paths and paths[0] and isinstance(paths[0][0], dict) else {}
        name, version = node.get('name'), node.get('version')
        if not name:  # packageIdentifier: Maven-com.example:lib-1.2.3
            ident = str(data.get('packageIdentifier') or '')
            ident = ident.split('-', 1)[1] if '-' in ident else ident
            name, _, version = ident.rpartition('-')
        vuln = (r.get('vulnerabilityDetails') or {}).get('cveName') or r.get('id') or ''
        if r.get('state'):
            states[(str(vuln).upper(), sca_package_key(name, version))] = r['state']
    return states


def apply_sca_states(rows, states):
    """Set triage_state on SCA rows: Checkmarx state when known, else the CycloneDX analysis state
    translated to Checkmarx names, else TO_VERIFY. The original CycloneDX value stays in analysis_state."""
    for row in rows:
        package = row.get('package') or ''
        key = sca_package_key(package, row.get('version'))
        if row.get('ecosystem') == 'maven' and '/' in package:
            key = sca_package_key(package.replace('/', ':'), row.get('version'))
        state = states.get((str(row.get('vulnerability', '')).upper(), key))
        row['analysis_state'] = row.get('triage_state', '')
        row['triage_state'] = state or CYCLONEDX_STATES.get(triage_key(row['analysis_state']), 'TO_VERIFY')
    return rows


def code_findings(results, context, engine):
    """SAST, KICS (IaC) and secret-detection rows from /api/results, one per finding."""
    rows = []
    types = RESULT_ENGINES[engine]['types']
    for r in results:
        if str(r.get('type', '')).lower() not in types:
            continue
        data = r.get('data') or {}
        details = r.get('vulnerabilityDetails') or {}
        nodes = data.get('nodes') or []
        first = nodes[0] if nodes and isinstance(nodes[0], dict) else {}
        name = data.get('queryName') or data.get('ruleName') or r.get('id', '')
        group = data.get('group') or data.get('category') or ''
        cwe = cwe_text(details.get('cweId') or data.get('cweId') or data.get('cwe'))
        rows.append({**context, 'engine': engine, 'result_id': r.get('id', ''),
                     'similarity_id': r.get('similarityId', ''), 'vulnerability': name,
                     'category': (f'IaC: {group}' if engine == 'kics' and group and not cwe
                                  else categorize(cwe, name, group, r.get('description'), engine=engine)),
                     'group': group, 'cwe': cwe, 'severity': str(r.get('severity') or 'unknown').lower(),
                     'triage_state': r.get('state', ''), 'result_status': r.get('status', ''),
                     'language': data.get('languageName', ''), 'platform': data.get('platform', ''),
                     'file_path': first.get('fileName') or data.get('fileName') or data.get('filename') or '',
                     'line': first.get('line') or data.get('line') or '',
                     'issue_type': data.get('issueType', ''), 'expected_value': data.get('expectedValue', ''),
                     'actual_value': data.get('value') or data.get('actualValue') or '',
                     'first_found_at': r.get('firstFoundAt', ''), 'found_at': r.get('foundAt', ''),
                     'description': r.get('description', '')})
    return rows


def container_findings(results, context):
    """Container Security rows (result type "containers") from /api/results, one per finding."""
    rows = []
    for r in results:
        if str(r.get('type', '')).lower() != 'containers':
            continue
        data = r.get('data') or {}
        details = r.get('vulnerabilityDetails') or {}
        recommended = data.get('recommendedVersion')
        rows.append({**context, 'engine': 'containers', 'result_id': r.get('id', ''),
                     'similarity_id': r.get('similarityId', ''), 'image_name': data.get('imageName', ''), 'image_tag': data.get('imageTag', ''),
                     'image_file_path': data.get('imageFilePath', ''), 'image_origin': data.get('imageOrigin', ''),
                     'package': data.get('packageName', ''), 'version': data.get('packageVersion', ''),
                     'package_identifier': data.get('packageIdentifier', ''),
                     'vulnerability': details.get('cveName') or data.get('queryName') or '',
                     'aliases': data.get('queryName', '') if details.get('cveName') else '',
                     'cwe': cwe_text(details.get('cweId')), 'cvss_score': details.get('cvssScore', ''),
                     'category': categorize(details.get('cweId'), data.get('queryName'), r.get('description')),
                     'severity': str(r.get('severity') or 'unknown').lower(),
                     'triage_state': r.get('state', ''), 'result_status': r.get('status', ''),
                     'first_found_at': r.get('firstFoundAt', ''), 'found_at': r.get('foundAt', ''),
                     'recommendation': recommended if isinstance(recommended, str) else
                     (encoded(recommended) if recommended else ''),
                     'description': r.get('description', ''), 'runtime_verified': 'not_assessed'})
    return rows


META = ['application_ids_json', 'application_names_json', 'application_tags_json', 'application_mapping_status', 'project_tags_json', 'scan_tags_json']
BASE = META + ['product', 'product_mapping', 'project', 'applications', 'project_id', 'branch', 'scan_id', 'scan_date', 'scan_age_days']
PKG = BASE + ['component_ref', 'package', 'version', 'ecosystem', 'purl', 'scope', 'component_type', 'dependency_type', 'introduced_by', 'runtime_verified']
PKG += ['release_date', 'is_direct', 'license_expression', 'license_ids', 'license_names',
        'license_urls', 'license_details_json', 'copyright']
# findings.csv: one row per finding from every engine. Columns that do not apply to an engine are
# empty: package columns for SAST/IaC/secrets, file and line for SCA and containers.
FIND = BASE + ['engine', 'vulnerability', 'aliases', 'category', 'cwe', 'severity', 'cvss_score', 'triage_state', 'analysis_state', 'result_status',
               'component_ref', 'package', 'version', 'ecosystem', 'purl', 'scope', 'component_type', 'dependency_type', 'introduced_by', 'package_link_status',
               'image_name', 'image_tag', 'image_file_path', 'image_origin', 'package_identifier',
               'language', 'platform', 'group', 'file_path', 'line', 'issue_type', 'expected_value', 'actual_value',
               'recommendation', 'result_id', 'similarity_id', 'first_found_at', 'found_at', 'ratings_json', 'affected_versions_json', 'source_url', 'description', 'runtime_verified']
COVER = BASE + ['scan_type', 'scan_role', 'status', 'latest_scan_id', 'latest_scan_status', 'newer_scan_than_selected', 'vulnerability_section', 'package_count', 'finding_count', 'excluded_findings', 'unresolved_links', 'runtime_verified', 'error']
PROJECT_FIELDS = ['project_id', 'project', 'applications', 'product', 'product_mapping', 'main_branch', 'repo_url', 'groups_json'] + META
LINK_FIELDS = ['application_id', 'application', 'project_id', 'project', 'application_tags_json', 'project_tags_json']
SCAN_FIELDS = BASE + ['status', 'status_details_json', 'engines_json']
APP_FIELDS = ['application_id', 'application', 'tags_json', 'project_ids_json', 'description', 'criticality']


def spreadsheet_safe(value):
    # Prevent spreadsheet formula execution when imported into Excel.
    if isinstance(value, str) and value.lstrip().startswith(('=', '+', '-', '@', '\t', '\r')):
        return "'" + value
    return value


class CsvWriter:
    """Streams rows to disk so large tenants are not held in memory."""

    def __init__(self, path, fields, escape=True):
        self.escape = spreadsheet_safe if escape else (lambda value: value)
        self.file = path.open('w', encoding='utf-8-sig', newline='')
        self.writer = csv.DictWriter(self.file, fieldnames=fields, extrasaction='ignore')
        self.writer.writeheader()
        self.count = 0
        self.engines = {}  # Rows per engine, for rows that carry one.

    def write(self, rows):
        for row in rows:
            self.writer.writerow({k: self.escape(v) for k, v in row.items()})
            self.count += 1
            if row.get('engine'):
                self.engines[row['engine']] = self.engines.get(row['engine'], 0) + 1

    def close(self):
        self.file.close()


def write_csv(path, rows, fields, escape=True):
    writer = CsvWriter(path, fields, escape)
    try:
        writer.write(rows)
    finally:
        writer.close()


def finding_filter(args):
    """Build the matches.csv predicate once (ecosystem AND package AND CVE)."""
    ecosystems = {x.strip().lower() for x in (args.ecosystems or '').split(',') if x.strip()}
    ecosystems = {ECOSYSTEM_ALIASES.get(x, x) for x in ecosystems}
    package = (args.package or '').lower()
    cve = (args.cve or '').lower()

    def matches(row):
        ids = [row.get('vulnerability', '')] + row.get('aliases', '').split(';')
        return ((not ecosystems or row.get('ecosystem') in ecosystems) and
                (not package or package in row.get('package', '').lower()) and
                (not cve or cve in (x.lower() for x in ids)))
    return matches


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


class ApplicationIndex:
    def __init__(self, applications, complete=True):
        self.complete = complete
        self.by_id = {a['id']: a for a in applications}
        self.by_project = {}
        for a in applications:
            for pid in a.get('projectIds') or []:
                self.by_project.setdefault(pid, set()).add(a['id'])
        self.all_have_project_ids = all('projectIds' in a for a in applications)


def application_context(project, index):
    ids = sorted(set(project.get('applicationIds') or []) | index.by_project.get(project['id'], set()))
    apps = {i: index.by_id[i] for i in ids if i in index.by_id}
    complete = index.complete and len(apps) == len(ids)
    # Absence of association fields is a schema gap, not proof of no association.
    schema_known = 'applicationIds' in project or (index.complete and index.all_have_project_ids)
    status = ('resolved' if ids else 'unassigned') if complete and schema_known else 'partial_or_unknown'
    # Readable names for spreadsheets; the *_json columns stay authoritative (names can repeat).
    names = sorted(str(a.get('name') or i) for i, a in apps.items())
    return {'applications': '; '.join(names),
            'application_ids_json': encoded(ids),
            'application_names_json': encoded({i: a.get('name', '') for i, a in apps.items()}),
            'application_tags_json': encoded({i: a.get('tags') for i, a in apps.items()}),
            'application_mapping_status': status,
            'project_tags_json': encoded(project.get('tags'))}


def project_filter(args, apps):
    """Project selection: each option type must match (AND); repeats of one option are alternatives (OR)."""
    def fold(values):
        return [v.strip().lower() for v in values or [] if v.strip()]
    tags = [tuple(t.split('=', 1)) if '=' in t else (t, None) for t in fold(args.tag)]
    wanted_apps, groups = fold(args.application), fold(args.group)
    ids = set(project_ids(args))

    def tag_match(project):
        have = {str(k).lower(): str(v or '').lower() for k, v in (project.get('tags') or {}).items()}
        return any(k in have and (v is None or have[k] == v) for k, v in tags)

    def app_match(project):
        ids = set(project.get('applicationIds') or []) | apps.by_project.get(project['id'], set())
        names = {str(i).lower() for i in ids} | {str(apps.by_id[i].get('name', '')).lower() for i in ids if i in apps.by_id}
        return bool(names & set(wanted_apps))

    def matches(project):
        return ((not ids or str(project['id']).lower() in ids) and
                (not args.project or args.project.lower() in project['name'].lower()) and
                (not tags or tag_match(project)) and
                (not wanted_apps or app_match(project)) and
                (not groups or bool({str(g).lower() for g in project.get('groups') or []} & set(groups))))
    return matches


def project_ids(args):
    """--project-id values (repeatable, comma-separated), lower-cased."""
    return [x.strip().lower() for v in getattr(args, 'project_id', None) or [] for x in v.split(',') if x.strip()]


def load_project_ids(path):
    """Project IDs from a CSV: the project_id (or id) column if there is a header, else the first column."""
    with path.open(encoding='utf-8-sig', newline='') as f:
        rows = [[cell.strip() for cell in row] for row in csv.reader(f)]
    rows = [r for r in rows if any(r)]
    column = 0
    if rows:
        names = [c.lower().replace(' ', '_') for c in rows[0]]
        header = next((n for n in ('project_id', 'projectid', 'id') if n in names), None)
        if header:
            column, rows = names.index(header), rows[1:]
    return [r[column] for r in rows if len(r) > column and r[column]]


def file_stem(identifier):
    # Sanitize IDs for local filenames; the actual ID is preserved in CSV context.
    return ''.join(ch if ch.isalnum() or ch in '-_' else '_' for ch in str(identifier))


def load_product_map(path):
    if not path:
        return {}
    with path.open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        if not {'project_id', 'product'} <= set(reader.fieldnames or []):
            raise ExportError('Product map must have project_id and product columns')
        # Short rows give None for missing cells; rows without an ID or product are skipped.
        rows = (((r['project_id'] or '').strip(), (r['product'] or '').strip()) for r in reader)
        return {pid: product for pid, product in rows if pid and product}


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', help='Output folder (must not exist). Default checkmarx-output, or '
                                 'checkmarx-output/<UTC time> with --db')
    p.add_argument('--config', type=Path, help='INI path; default config.ini beside this script. Non-empty CX_* environment variables override it')
    p.add_argument('--insecure', action='store_true',
                   help='Turn off all SSL checks for this run (same as verify_ssl = false)')
    p.add_argument('--project', help='Case-insensitive project name substring')
    p.add_argument('--project-id', action='append', metavar='ID[,ID...]',
                   help='Exact Checkmarx project ID; repeat or comma-separate for several')
    p.add_argument('--project-ids-file', type=Path, metavar='FILE.csv',
                   help='CSV of project IDs (project_id/id column, or first column without a header)')
    p.add_argument('--scan-types', default='sca', metavar='TYPES',
                   help='Comma-separated results to export: sca, containers, sast, kics (or iac), secrets. Default sca')
    p.add_argument('--tag', action='append', metavar='KEY[=VALUE]',
                   help='Project tag key, or exact key=value; repeat for alternatives (case-insensitive)')
    p.add_argument('--application', action='append', metavar='NAME_OR_ID',
                   help='Exact application name or ID; repeat for alternatives (case-insensitive)')
    p.add_argument('--group', action='append', metavar='GROUP',
                   help='Project group as returned by the API; repeat for alternatives (case-insensitive)')
    p.add_argument('--branch', help='Exact branch; default: latest completed scan of each type for each observed branch')
    p.add_argument('--ecosystems', default='', help='Comma-separated purl ecosystems; npm,pypi (or nodejs,python). Default all')
    p.add_argument('--package', help='Package name substring')
    p.add_argument('--cve', help='Exact vulnerability ID or alias')
    p.add_argument('--stale-days', type=int, default=30)
    p.add_argument('--export-timeout', type=int, default=600, help='Seconds allowed per report export')
    p.add_argument('--product-map', type=Path, help='CSV with project_id,product columns')
    p.add_argument('--legal-sbom', action='store_true', help='Export legal_sbom.csv from SCA package report records')
    p.add_argument('--raw-scan-report', action='store_true', help='Also download original ScanReportJson for review')
    p.add_argument('--raw-csv', action='store_true',
                   help="Write values exactly as returned. By default, cells starting with = + - @ get a leading ' "
                        'so Excel cannot run them as formulas (this also changes scoped npm names like @scope/pkg)')
    p.add_argument('--db', nargs='?', const='', metavar='POSTGRES.ini',
                   help='Also load findings into PostgreSQL incrementally. Alone, it reads the [postgres] section '
                        'of the --config file; or give a separate INI (see postgres.example.ini)')
    p.add_argument('--full', action='store_true',
                   help='With --db: reload the newest completed scan of every branch even if already loaded')
    p.add_argument('--no-files', action='store_true',
                   help='With --db: do not keep the CSV and raw files, only load the database')
    p.add_argument('--exclude-states', default=DEFAULT_EXCLUDE_STATES, metavar='STATES',
                   help=f'Comma-separated triage states left out (default {DEFAULT_EXCLUDE_STATES}: false '
                        'positives). "none" leaves nothing out')
    p.add_argument('--keep-states', default=DEFAULT_KEEP_STATES, metavar='STATES',
                   help='Comma-separated triage states to load, for example CONFIRMED,URGENT for verified true '
                        'positives only. Default all (every state not in --exclude-states)')
    p.add_argument('--no-progress', action='store_true', help='Do not show the progress bar on stderr')
    p.add_argument('--dump-all', action='store_true',
                   help='All retained scans and their completed reports; project filters allowed, branch/finding filters not')
    args = p.parse_args(argv)
    requested = [x.strip().lower() for x in args.scan_types.split(',') if x.strip()]
    unknown = [x for x in requested if x not in SCAN_TYPES]
    if not requested or unknown:
        p.error('--scan-types takes sca, containers, sast, kics (iac) and/or secrets')
    args.engines = list(dict.fromkeys(SCAN_TYPES[x] for x in requested))
    args.triage = triage_filter(args.keep_states, args.exclude_states)
    if args.project_ids_file:
        try:
            from_file = load_project_ids(args.project_ids_file)
        except (OSError, UnicodeError, csv.Error):
            p.error('--project-ids-file cannot be read; check the path and that it is a UTF-8 CSV')
        if not from_file:
            p.error('--project-ids-file contains no project IDs')
        args.project_id = (args.project_id or []) + from_file
    if args.dump_all:
        if any([args.branch, args.ecosystems, args.package, args.cve]):
            p.error('--dump-all cannot be combined with --branch or finding filters')
        args.raw_scan_report = True
    if args.db is not None and args.dump_all:
        p.error('--db cannot be combined with --dump-all; the database keeps history across runs instead')
    if args.full and args.db is None:
        p.error('--full needs --db')
    if args.no_files and args.db is None:
        p.error('--no-files needs --db, otherwise nothing would be saved')
    if args.no_files and args.out:
        p.error('--no-files cannot be combined with --out')
    if args.out is None:
        args.out = ('checkmarx-output/' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') if args.db is not None
                    else 'checkmarx-output')
    if args.stale_days < 0 or args.export_timeout <= 0:
        p.error('stale-days must be >= 0 and export-timeout > 0')
    return args


def duration(seconds):
    seconds = int(seconds)
    if seconds >= 3600:
        return f'{seconds // 3600}h{seconds % 3600 // 60:02d}m'
    return f'{seconds // 60}m{seconds % 60:02d}s' if seconds >= 60 else f'{seconds}s'


class Progress:
    """Progress across projects on stderr, so stdout and the CSV files stay clean.

    On a terminal it redraws one line: a bar, projects done, elapsed time, an estimate of the
    time left, and what is running now. When stderr is redirected (CI, log files) it prints
    one plain line per step instead, without control characters.
    """
    WIDTH = 24
    MIN_REDRAW = 0.2  # Seconds between redraws for frequent updates such as export polling.

    def __init__(self, total, stream=None, enabled=True):
        self.stream = stream or sys.stderr
        self.enabled = enabled
        try:
            self.tty = enabled and self.stream.isatty()
        except (AttributeError, ValueError):
            self.tty = False
        self.total, self.done = max(total, 0), 0
        self.start = time.monotonic()
        self.name = self.detail = ''
        self.last_draw, self.drawn, self.last_len = 0.0, False, 0

    def project(self, index, name):
        self.done, self.name, self.detail = index - 1, name, ''
        if self.enabled and not self.tty:
            self._line(f'[{index}/{self.total}] {name}')
        self._draw(force=True)

    def step(self, detail):
        """A new unit of work inside the current project (always shown)."""
        self.detail = detail
        if self.enabled and not self.tty:
            self._line(f'    {detail}')
        self._draw(force=True)

    def wait(self, detail):
        """A status update while one step runs; only redrawn on a terminal."""
        self.detail = detail
        self._draw()

    def finish(self):
        self.done, self.name, self.detail = self.total, '', 'done'
        self._draw(force=True)
        if self.enabled and not self.tty:
            self._line(f'Finished {self.total} project(s) in {duration(time.monotonic() - self.start)}')
        self.close()

    def close(self):
        """Move past the redrawn line so later output starts on a fresh line."""
        if self.tty and self.drawn:
            self.drawn = False
            self.stream.write('\n')
            self.stream.flush()

    def render(self, width=100):
        elapsed = time.monotonic() - self.start
        fraction = self.done / self.total if self.total else 1.0
        filled = int(self.WIDTH * fraction)
        bar = '#' * filled + '-' * (self.WIDTH - filled)
        text = f'[{bar}] {fraction:4.0%} {self.done}/{self.total} projects | {duration(elapsed)}'
        if 0 < self.done < self.total:
            text += f' | ~{duration(elapsed / self.done * (self.total - self.done))} left'
        current = ': '.join(x for x in (self.name, self.detail) if x)
        if current:
            text += ' | ' + current
        return text if len(text) <= width else text[:max(width - 3, 0)] + '...'

    def _draw(self, force=False):
        if not self.tty:
            return
        now = time.monotonic()
        if not force and now - self.last_draw < self.MIN_REDRAW:
            return
        self.last_draw, self.drawn = now, True
        width = shutil.get_terminal_size((100, 20)).columns - 1
        text = self.render(width)
        # Pad over the previous line instead of ANSI clear codes, which older Windows consoles print.
        self.stream.write('\r' + text.ljust(self.last_len))
        self.last_len = len(text)
        self.stream.flush()

    def _line(self, text):
        self.stream.write(text + '\n')
        self.stream.flush()


class Exporter:
    def __init__(self, client, args, out, csvs, progress=None, store=None):
        self.client, self.args, self.out, self.csv = client, args, out, csvs
        self.store = store
        self.progress = progress or Progress(0, enabled=False)
        self.raw = out / 'raw'
        self.now = datetime.now(timezone.utc)
        self.matches = finding_filter(args)
        # --ecosystems describes purl ecosystems, which container results do not carry.
        self.container_matches = finding_filter(argparse.Namespace(ecosystems='', package=args.package, cve=args.cve))
        # package_matches.csv: the inventory filtered by --ecosystems and --package (a CVE does not apply).
        self.package_matches = (finding_filter(argparse.Namespace(ecosystems=args.ecosystems, package=args.package,
                                                                  cve=None))
                                if args.ecosystems or args.package else None)
        self.coverage, self.project_rows = [], []
        self._results = (None, [])

    def run_project(self, project, product_map, apps):
        pid = project['id']
        context = {'product': product_map.get(pid, project['name']),
                   'product_mapping': 'explicit' if pid in product_map else 'project_name_fallback',
                   'project': project['name'], 'project_id': pid, **application_context(project, apps)}
        self.project_rows.append({**context, 'main_branch': project.get('mainBranch', ''),
                                  'groups_json': encoded(project.get('groups')),
                                  'repo_url': project.get('repoUrl', '')})
        self.csv['application_projects'].write(
            {'project_id': pid, 'project': project['name'], 'application_id': aid,
             'application': apps.by_id.get(aid, {}).get('name', ''),
             'application_tags_json': encoded(apps.by_id.get(aid, {}).get('tags')),
             'project_tags_json': context['project_tags_json']}
            for aid in json.loads(context['application_ids_json']))
        if self.store:
            self.store.save_project(project, context)
        try:
            self.progress.step('listing scans')
            scans = self.fetch_scans(pid, context)
        except (ExportError, *RECOVERABLE) as exc:
            self.coverage.append({**context, 'status': 'scan_list_error', 'error': safe_error(exc)})
            return
        if self.store:
            self.store.save_scans(pid, scans)
            return self.run_project_incremental(pid, context, scans)
        for engine in self.args.engines:
            current = {name: chosen['id'] for name, _, chosen in choose_scans(scans, engine=engine) if chosen}
            selections = (all_scan_selections(scans) if self.args.dump_all
                          else choose_scans(scans, self.args.branch, engine))
            if not selections:
                self.coverage.append({**context, 'scan_type': engine, 'branch': self.args.branch or '',
                                      'status': 'no_scans_in_scope'})
            for number, (branch, latest, scan) in enumerate(selections, 1):
                if self.args.dump_all:
                    # The branch's newest completed scan is current. With none completed, the newest
                    # scan stands in, so the missing evidence is still flagged as a coverage gap.
                    role = 'current' if scan['id'] == current.get(branch, latest['id']) else 'historical'
                else:
                    role = 'current'  # The one selection per branch, even when nothing completed.
                self.progress.step(f'{engine} {number}/{len(selections)} branch {branch}'
                                   + (f' scan {scan["id"]}' if scan else ' (no completed scan)'))
                self.coverage.append(self.export_scan({**context, 'scan_type': engine, 'branch': branch,
                    'scan_role': role, 'latest_scan_id': latest['id'], 'latest_scan_status': latest.get('status', ''),
                    'runtime_verified': 'not_assessed'}, latest, scan, engine))

    def run_project_incremental(self, pid, context, scans):
        """--db: per branch and engine, export only completed scans the database has not applied yet."""
        state = self.store.branch_state(pid)
        for engine in self.args.engines:
            selections = choose_scans(scans, self.args.branch, engine)
            if not selections:
                self.coverage.append({**context, 'scan_type': engine, 'branch': self.args.branch or '',
                                      'status': 'no_scans_in_scope'})
            for branch, latest, chosen in selections:
                completed = [s for s in newest_first(scans) if branch_of(s) == branch and engine_completed(s, engine)]
                todo = self.store.pending(state, branch, engine, completed)
                base = {**context, 'scan_type': engine, 'branch': branch, 'latest_scan_id': latest['id'],
                        'latest_scan_status': latest.get('status', ''), 'runtime_verified': 'not_assessed'}
                if not todo:
                    # Nothing new: the chosen scan (if any) is already in the database.
                    self.progress.step(f'{engine} branch {branch}: '
                                       + ('already loaded' if chosen else 'no completed scan'))
                    self.coverage.append(self.export_scan({**base, 'scan_role': 'current'}, latest, chosen,
                                                          engine, skip=True))
                    continue
                for number, scan in enumerate(todo, 1):
                    role = 'current' if scan['id'] == chosen['id'] else 'historical'
                    self.progress.step(f'{engine} branch {branch}: new scan {number}/{len(todo)} {scan["id"]}')
                    row = self.export_scan({**base, 'scan_role': role}, latest, scan, engine)
                    self.coverage.append(row)
                    if row['status'] == 'export_error':
                        # Keep the branch watermark behind the failed scan so the next run retries it.
                        break

    def fetch_scans(self, pid, context):
        scans = []
        with (self.raw / f'scans-{quote(str(pid), safe="")}.jsonl').open('w', encoding='utf-8') as raw:
            for record in self.client.pages('/api/scans', 'scans', **{'project-id': pid}):
                scans.append(record)
                raw.write(encoded(record) + '\n')
                self.csv['scans'].write([{**context, 'scan_id': record['id'], 'branch': record.get('branch', ''),
                    'scan_date': record.get('createdAt', ''), 'status': record.get('status', ''),
                    'scan_tags_json': encoded(record.get('tags')),
                    'status_details_json': encoded(record.get('statusDetails')),
                    'engines_json': encoded(record.get('engines'))}])
        return scans

    def export_scan(self, c, latest, scan, engine='sca', skip=False):
        if not scan or not engine_completed(scan, engine):
            return {**c, 'scan_id': scan.get('id', '') if scan else '',
                    'scan_date': scan.get('createdAt', '') if scan else '',
                    'scan_tags_json': encoded(scan.get('tags')) if scan else '',
                    'status': f'no_confirmed_completed_{engine}'}
        age = (self.now - parse_date(scan.get('createdAt'))).total_seconds() / 86400
        age_valid = bool(scan.get('createdAt')) and 0 <= age < 365000
        c.update(scan_tags_json=encoded(scan.get('tags')), scan_id=scan['id'], scan_date=scan.get('createdAt', ''),
                 scan_age_days=round(age, 1) if age_valid else '',
                 newer_scan_than_selected=latest['id'] != scan['id'])
        fresh = 'exported' if age_valid and age <= self.args.stale_days else 'stale_or_unknown_date'
        if skip and engine == 'sca' and 'legal_sbom' in self.csv:
            if self.args.no_files and self.store.has_legal_snapshot(scan['id']):
                return {**c, 'status': 'already_loaded' if fresh == 'exported' else fresh,
                        'vulnerability_section': 'present'}
            cached = None if self.args.no_files else self.store.legal_rows(scan['id'])
            if cached is not None:
                self.csv['legal_sbom'].write(cached)
                return {**c, 'status': 'already_loaded' if fresh == 'exported' else fresh,
                        'vulnerability_section': 'present'}
            try:
                content = self.client.export(scan['id'], 'ScanReportJson', self.args.export_timeout)
                reports = list(legal_package_rows(decode_json(content, 'ScanReportJson'), c))
                bom = self.client.export(scan['id'], 'CycloneDxJson', self.args.export_timeout)
                pkgs = flatten(decode_json(bom, 'CycloneDX'), c)[0]
                rows = combined_legal_rows(pkgs, reports, c)
                self.store.save_legal_rows(c, scan, rows)
                self.csv['legal_sbom'].write(rows)
            except (ExportError, *RECOVERABLE) as exc:
                return {**c, 'status': 'export_error', 'error': safe_error(exc)}
        if skip:  # --db: this scan was applied by an earlier run.
            c.update(status='already_loaded' if fresh == 'exported' else fresh, vulnerability_section='present')
            return c
        if engine == 'containers':
            return self.export_containers(c, scan, fresh)
        if engine in CODE_ENGINES:
            return self.export_code(c, scan, fresh, engine)
        stem = file_stem(scan['id'])
        errors, loaded = [], None
        pkgs, reports = [], []
        try:
            content = self.client.export(scan['id'], 'CycloneDxJson', self.args.export_timeout)
            (self.raw / f'{stem}.cdx.json').write_bytes(content)  # Original evidence, unmodified.
            pkgs, vulns, section, unresolved = flatten(decode_json(content, 'CycloneDX'),
                                                       {k: c.get(k, '') for k in BASE})
            self.csv['packages'].write(pkgs)
            if vulns:
                vulns = apply_sca_states(vulns, self.sca_triage(scan['id']))
            vulns, dismissed = split_by_triage(vulns, self.args.triage)
            self.csv['findings'].write(vulns)
            self.csv['matches'].write(r for r in vulns if self.matches(r))
            if self.package_matches:
                self.csv['package_matches'].write(r for r in pkgs if self.package_matches(r))
            c.update(status=fresh, vulnerability_section=section, package_count=len(pkgs), finding_count=len(vulns),
                     excluded_findings=len(dismissed), unresolved_links=unresolved)
            loaded = {'rows': vulns, 'section': section, 'packages': pkgs, 'dismissed': dismissed}
        except (ExportError, *RECOVERABLE) as exc:
            errors.append('CycloneDxJson: ' + safe_error(exc))
        if self.args.raw_scan_report or 'legal_sbom' in self.csv:
            try:
                content = self.client.export(scan['id'], 'ScanReportJson', self.args.export_timeout)
                if self.args.raw_scan_report:
                    (self.raw / f'{stem}.scan-report.json').write_bytes(content)
                if 'legal_sbom' in self.csv:
                    reports = list(legal_package_rows(decode_json(content, 'ScanReportJson'), c))
            except (ExportError, *RECOVERABLE) as exc:
                errors.append('ScanReportJson: ' + safe_error(exc))
        if 'legal_sbom' in self.csv:
            rows = combined_legal_rows(pkgs, reports, c)
            self.csv['legal_sbom'].write(rows)
            if self.store:
                if errors:
                    return {**c, 'status': 'export_error', 'error': '; '.join(errors)}
                self.store.save_legal_rows(c, scan, rows)
        if loaded and self.store:
            # Outside the try: a database failure stops the run instead of passing as an export error.
            self.store.load_scan(c['project_id'], c['branch'], 'sca', scan, **loaded)
        if errors:
            c.update(status='export_error', error='; '.join(errors))
        return c

    def sca_triage(self, scan_id):
        """Checkmarx triage states of a scan's SCA results. A failure stops this scan's export:
        without the states, true positives cannot be told apart."""
        try:
            return sca_states(self.scan_results(scan_id, 'sca'))
        except (ExportError, *RECOVERABLE) as exc:
            raise ExportError('SCA triage states (/api/results): ' + safe_error(exc)) from None

    def scan_results(self, scan_id, engine):
        """/api/results for one scan, fetched once for every requested result engine."""
        if self._results[0] != scan_id:
            types = {t for e in self.args.engines if e in RESULT_ENGINES for t in RESULT_ENGINES[e]['types']}
            self._results = (scan_id, self.client.results(scan_id, types))
        types = RESULT_ENGINES[engine]['types']
        return [r for r in self._results[1] if str(r.get('type', '')).lower() in types]

    def export_code(self, c, scan, fresh, engine):
        try:
            results = self.scan_results(scan['id'], engine)
            (self.raw / f'{file_stem(scan["id"])}.{engine}.json').write_text(
                encoded({'scanId': scan['id'], 'results': results}), encoding='utf-8')
            rows, dismissed = split_by_triage(code_findings(results, {k: c.get(k, '') for k in BASE}, engine),
                                              self.args.triage)
            self.csv['findings'].write(rows)
            c.update(status=fresh, vulnerability_section='present', finding_count=len(rows),
                     excluded_findings=len(dismissed), unresolved_links=0)
        except (ExportError, *RECOVERABLE) as exc:
            c.update(status='export_error', error=f'{engine} results: ' + safe_error(exc))
            return c
        if self.store:
            self.store.load_scan(c['project_id'], c['branch'], engine, scan, rows, 'present', dismissed=dismissed)
        return c

    def export_containers(self, c, scan, fresh):
        try:
            containers = self.scan_results(scan['id'], 'containers')
            # Original container result records, unmodified; other engines' results are left out.
            (self.raw / f'{file_stem(scan["id"])}.containers.json').write_text(
                encoded({'scanId': scan['id'], 'results': containers}), encoding='utf-8')
            rows, dismissed = split_by_triage(container_findings(containers, {k: c.get(k, '') for k in BASE}),
                                              self.args.triage)
            self.csv['findings'].write(rows)
            self.csv['matches'].write(r for r in rows if self.container_matches(r))
            c.update(status=fresh, vulnerability_section='present', finding_count=len(rows),
                     excluded_findings=len(dismissed),
                     package_count=len({(r['image_name'], r['image_tag'], r['package'], r['version']) for r in rows}),
                     unresolved_links=0)
        except (ExportError, *RECOVERABLE) as exc:
            c.update(status='export_error', error='Containers results: ' + safe_error(exc))
            return c
        if self.store:
            self.store.load_scan(c['project_id'], c['branch'], 'containers', scan, rows, 'present', dismissed=dismissed)
        return c


def coverage_gap(row):
    """Whether a coverage row should make the run exit 2 (needs review)."""
    if row.get('status') == 'export_error' or row.get('status') == 'scan_list_error':
        return True
    if row.get('scan_role') == 'historical':
        return False  # Older scans in --dump-all are evidence, not current exposure.
    return (row.get('status') not in ('exported', 'already_loaded') or row.get('vulnerability_section') != 'present'
            or bool(row.get('unresolved_links')) or bool(row.get('newer_scan_than_selected')))


def main(argv=None):
    args = parse_args(argv)
    client = Client(args.config, insecure=args.insecure)
    product_map = load_product_map(args.product_map)
    with contextlib.ExitStack() as outer:
        store = None
        if args.db is not None:
            if checkmarx_db is None:
                raise ExportError('--db needs checkmarx_db.py next to this script')
            # Like Jira_extract, the [postgres] section can live in the main config file.
            db_config = args.db or args.config or DEFAULT_CONFIG
            store = checkmarx_db.Store.connect(
                db_config, full=args.full,
                status=lambda text: None if args.no_progress else print(text, file=sys.stderr, flush=True))
            outer.callback(store.close)
        if args.no_files:
            # Files are still produced (they are the export's working set) but removed at the end.
            out = Path(outer.enter_context(tempfile.TemporaryDirectory(prefix='checkmarx-'))) / 'run'
        else:
            out = Path(args.out)
        try:
            return export_run(args, client, product_map, out, store)
        except BaseException as exc:
            if store:  # Like jira_sync_state: the run is marked FAILED with the reason.
                store.fail_run(safe_error(exc) if isinstance(exc, Exception) else type(exc).__name__)
            raise


def export_run(args, client, product_map, out, store=None):
    out.mkdir(parents=True, exist_ok=False)  # Separate evidence per run; do not mix old/new exports.
    (out / 'raw').mkdir()
    def status(text):
        if not args.no_progress:
            print(text, file=sys.stderr, flush=True)

    metadata_errors, applications = [], []
    status('Listing applications...')
    try:
        applications.extend(client.pages('/api/applications', 'applications'))
        apps = ApplicationIndex(applications)
    except (ExportError, *RECOVERABLE) as exc:
        if args.application:
            raise ExportError('Cannot filter by --application: application list unavailable '
                              f'({safe_error(exc)})') from None
        # Project export continues; mappings are then flagged partial_or_unknown.
        metadata_errors.append({'stage': 'applications', 'error': safe_error(exc)})
        apps = ApplicationIndex([a for a in applications if 'id' in a], complete=False)
    selected = project_filter(args, apps)
    status('Listing projects...')
    projects = [x for x in client.pages('/api/projects', 'projects') if selected(x)]
    status(f'{len(projects)} project(s) in scope; scan types: {", ".join(args.engines)}')
    if not projects:
        raise ExportError('No visible projects matched; check filters and account permissions')
    missing = sorted(set(project_ids(args)) - {str(x['id']).lower() for x in projects})
    if missing:
        # Mistyped, deleted, outside the API identity's permissions, or excluded by other filters.
        print(f'WARNING: {len(missing)} --project-id value(s) not exported: {", ".join(missing)}', file=sys.stderr)
        metadata_errors.append({'stage': 'project_ids', 'error': 'Not visible or excluded by other filters',
                                'project_ids': missing})
    (out / 'raw' / 'applications.json').write_text(encoded(applications), encoding='utf-8')
    (out / 'raw' / 'projects.json').write_text(encoded(projects), encoding='utf-8')
    write_csv(out / 'applications.csv', (dict(application_id=a['id'], application=a.get('name', ''),
        tags_json=encoded(a.get('tags')), project_ids_json=encoded(a.get('projectIds')),
        description=a.get('description', ''), criticality=a.get('criticality', ''))
        for a in apps.by_id.values()), APP_FIELDS, escape=not args.raw_csv)

    with contextlib.ExitStack() as stack:
        csvs = {}
        for name, fields in [('application_projects', LINK_FIELDS), ('scans', SCAN_FIELDS),
                             ('packages', PKG), ('package_matches', PKG), ('findings', FIND), ('matches', FIND)]:
            csvs[name] = CsvWriter(out / f'{name}.csv', fields, escape=not args.raw_csv)
            stack.callback(csvs[name].close)
        if getattr(args, 'legal_sbom', False):
            csvs['legal_sbom'] = CsvWriter(out / 'legal_sbom.csv', LEGAL_COLUMNS, escape=not args.raw_csv)
            stack.callback(csvs['legal_sbom'].close)
        progress = Progress(len(projects), enabled=not args.no_progress)
        stack.callback(progress.close)  # Ends the bar's line even if the run stops with an error.
        client.on_wait = progress.wait
        if store:
            store.start_run(datetime.now(timezone.utc))
        exporter = Exporter(client, args, out, csvs, progress, store)
        for index, project in enumerate(projects, 1):
            progress.project(index, project['name'])
            exporter.run_project(project, product_map, apps)
        progress.finish()
    write_csv(out / 'projects.csv', exporter.project_rows, PROJECT_FIELDS, escape=not args.raw_csv)
    write_csv(out / 'coverage.csv', exporter.coverage, COVER, escape=not args.raw_csv)

    summary = {'generated_at': exporter.now.isoformat(), 'visible_projects_in_scope': len(projects),
               'scan_types': args.engines,
               'packages': csvs['packages'].count, 'finding_rows': csvs['findings'].count,
               'finding_rows_by_engine': dict(csvs['findings'].engines),
               'filters': {'ecosystems': args.ecosystems, 'package': args.package, 'cve': args.cve,
                           'keep_states': sorted(args.triage[0]) if args.triage[0] is not None else 'all',
                           'exclude_states': sorted(args.triage[1])},
               'project_filters': {'project_id': project_ids(args) or None, 'project': args.project, 'tag': args.tag, 'application': args.application,
                                   'group': args.group, 'branch': args.branch},
               'scope': ('All retained scans; completed reports per scan type' if args.dump_all
                         else 'Latest confirmed completed scan per scan type and observed branch'),
               'metadata_errors': metadata_errors, 'visible_applications': len(applications),
               'scan_records': csvs['scans'].count,
               'metadata_time_basis': 'Application associations and project/application tags are current at export, not historical',
               'tls_verification': tls_mode(client.verify),
               'runtime_assessment': 'Not performed; npm/pypi presence does not identify deployed runtimes',
               'limitations': ['Not a production deployment inventory', 'No new scans or vulnerability recalculation are triggered',
                               'No matches does not establish absence of exposure', 'Missing vulnerability section is unknown coverage']}
    incomplete = (bool(metadata_errors) or any(coverage_gap(r) for r in exporter.coverage)
                  or any(r['application_mapping_status'] == 'partial_or_unknown' for r in exporter.project_rows))
    summary['incomplete'] = incomplete
    if store:
        summary['database'] = store.finish_run(summary)
    (out / 'run.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    if store:
        db = summary['database']
        print(f'Database: {db["scans_loaded"]} new scan load(s), {db["new"]} new, {db["fixed"]} fixed, '
              f'{db["reopened"]} reopened, {db["excluded"]} excluded by triage finding(s).')
    if args.no_files:
        print('Files were not kept (--no-files).')
    else:
        engines = ', '.join(f'{e} {n}' for e, n in sorted(csvs['findings'].engines.items()))
        print(f'Saved {csvs["packages"].count} packages, {csvs["findings"].count} finding rows'
              f'{f" ({engines})" if engines else ""}. '
              f'Review coverage.csv. Output: {out.resolve()}')
    return 2 if incomplete else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ExportError, requests.RequestException, KeyError, ValueError, OSError,
            *((checkmarx_db.DatabaseError,) if checkmarx_db else ())) as exc:
        print('ERROR: ' + safe_error(exc), file=sys.stderr)
        sys.exit(1)
