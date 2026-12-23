#!/usr/bin/env python3
"""One connected-host entry point producing one signed offline archive. Never run by runtime."""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

import sys
_script_dir = Path(__file__).resolve().parent
_archive_module = next((candidate for candidate in (
    _script_dir.parent / 'apps/api/koda_tracker/archive_formats.py',
    _script_dir / 'archive_formats.py',
    _script_dir.parent / 'source/apps/api/koda_tracker/archive_formats.py',
) if candidate.is_file()), None)
if _archive_module is None:
    raise RuntimeError('archive format helpers are missing from this distribution')
sys.path.insert(0, str(_archive_module.parent))
from archive_formats import FORMATS, create_archive, output_format

HERE = Path(__file__).resolve().parent
OPTIONAL = {'vulnrichment', 'csaf', 'vex', 'ubuntu-oval', 'cpe-dictionary', 'cpe-match', 'cwe', 'spdx', 'package-metadata', 'kisa'}
# The Tracker's own scanner version. A database written by another Grype release
# is rewritten by that scanner while staging and then fails its signed manifest.
GRYPE_VERSION = os.environ.get('KODA_GRYPE_VERSION') or '0.115.0'
COLLECTED = 'collected.json'


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b''): value.update(data)
    return value.hexdigest()


def build(source, output, signing_key, *, version, data_date, grype_date=None, required_kinds=(), archive_format=None, openssl_binary='openssl'):
    source, output, signing_key = map(Path, (source, output, signing_key))
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', version) or version in {'.', '..'}:
        raise ValueError('invalid version')
    dt.date.fromisoformat(data_date)
    dt.date.fromisoformat(grype_date or data_date)
    selected_format = output_format(output, archive_format)
    if output.exists(): raise ValueError('output already exists')
    if not signing_key.is_file(): raise ValueError('a signing private key is required')
    if source.resolve() == signing_key.resolve() or source.resolve() in signing_key.resolve().parents:
        raise ValueError('signing private key must be outside all collected source directories')
    if source.is_symlink() or any(path.is_symlink() for path in source.rglob('*')): raise ValueError('source symlinks are not allowed')
    if source.resolve() in output.resolve().parents: raise ValueError('output must be outside the source directory')
    output.parent.mkdir(parents=True, exist_ok=True)
    builder = module('component_builder', 'build-data-update.py')
    stages = module('unified_sidecars', 'stage-intelligence.py')
    with tempfile.TemporaryDirectory(prefix='.unified-build-', dir=output.parent) as temporary:
        temporary = Path(temporary)
        root = temporary / 'unified'; root.mkdir()
        # Existing validated builders define the same component formats as the runtime.
        for kind, directory, stamp in (('grype-db', source / 'grype-db', grype_date or data_date), ('vuln-data', source / 'vuln-data', data_date)):
            archive = builder.build(kind, directory, temporary / (kind + '.tar.gz'), version, stamp)
            part = temporary / kind; part.mkdir()
            with tarfile.open(archive) as handle: handle.extractall(part, filter='data')
            values = dict(line.split('=', 1) for line in (part / 'metadata.env').read_text().splitlines())
            if kind == 'grype-db':
                metadata = values
                for candidate in (part / 'grype-db').rglob('*'):
                    if candidate.is_file() and candidate.name not in {'vulnerability.db', 'import.json'}:
                        raise ValueError('unexpected file in Grype DB cache; refuse collecting keys or local files')
            else: metadata.update(values)
            for path in part.iterdir():
                if path.name not in {'metadata.env', 'manifest.sha256'}:
                    if path.is_dir(): shutil.copytree(path, root / path.name)
                    else: shutil.copy2(path, root / path.name)
            # Keep a multi-gigabyte database once after its verified component
            # has been copied into the final signed payload.
            shutil.rmtree(part)
            archive.unlink()
        if 'EPSS_SNAPSHOT' not in metadata: raise ValueError('unified packages require an approved EPSS snapshot')
        kinds = set()
        reference_dates = {}
        if (root / 'intelligence.json').is_file():
            document = stages.parser.load_intelligence(root)
            kinds = set(document['datasets'])
            reference_dates = {kind: [{'sourceId': item['id'], 'dataDate': item.get('dataDate'), 'sha256': item.get('sha256')} for item in dataset['sources']] for kind, dataset in document['datasets'].items()}
        required = set(required_kinds) - {'epss'}  # always mandatory, checked above
        if required - kinds: raise ValueError('missing required reference kinds: ' + ', '.join(sorted(required - kinds)))
        created = dt.datetime.now(dt.timezone.utc).isoformat()
        metadata.update(DATASET_TYPE='unified', BUNDLE_VERSION=version, CREATED_AT=created,
                        GRYPE_DB_VERSION=version, VULN_DATA_VERSION=version)
        (root / 'collection.json').write_text(json.dumps({
            'format': 'koda-unified-collection-v1', 'createdAt': created, 'version': version,
            'requiredKinds': ['grype-db', 'nvd', 'kev', 'epss', *sorted(required)],
            'includedKinds': ['grype-db', 'nvd', 'kev', 'epss', *sorted(kinds - {'epss'})],
            'missingOptionalKinds': sorted(OPTIONAL - kinds),
            'dataDates': {key: value for key, value in metadata.items() if key.endswith('_DATE')},
            'referenceDates': reference_dates,
        }, ensure_ascii=False, indent=2) + '\n')
        (root / 'metadata.env').write_text(''.join(f'{key}={value}\n' for key, value in sorted(metadata.items())))
        files = sorted(path for path in root.rglob('*') if path.is_file())
        manifest = root / 'manifest.sha256'
        manifest.write_text(''.join(f'{digest(path)}  {path.relative_to(root).as_posix()}\n' for path in files))
        subprocess.run([openssl_binary, 'dgst', '-sha256', '-sign', str(signing_key), '-out', str(root / 'manifest.sha256.sig'), str(manifest)], check=True, capture_output=True)
        create_archive(root, output, archive_format=selected_format)
    return output


def data_store(path):
    """The saved-data folder reused across runs; a new folder means this run collects everything."""
    store = path.expanduser().resolve()
    if store.is_dir():
        print('Using saved vulnerability data: ' + str(store), flush=True)
    else:
        store.mkdir(parents=True)
        print(f'Created {store}; this first run collects every feed in full (use --data-dir for another saved folder)', flush=True)
    return store


def acquire(args, destination):
    if not args.koda_repo: raise ValueError('--koda-repo is required for connected NVD/KEV collection')
    found = json.loads(subprocess.check_output([args.grype_binary, 'version', '-o', 'json'], text=True)).get('version')
    if found != GRYPE_VERSION: raise ValueError(f'Grype {GRYPE_VERSION} is required for this Tracker release, found {found}')
    cache = data_store(args.cache)
    # grype db update downloads only when a newer DB than the saved one is published.
    saved = cache / 'grype-db'
    env = {**os.environ, 'GRYPE_DB_CACHE_DIR': str(saved), 'GRYPE_DB_AUTO_UPDATE': 'true', 'GRYPE_CHECK_FOR_APP_UPDATE': 'false'}
    subprocess.run([args.grype_binary, 'db', 'update'], env=env, check=True)
    status = json.loads(subprocess.check_output([args.grype_binary, 'db', 'status', '-o', 'json'], env=env, text=True))
    if status.get('valid') is not True: raise ValueError('downloaded Grype DB is invalid')
    args.grype_date = str(status.get('built') or status.get('builtAt') or '')[:10]
    dt.date.fromisoformat(args.grype_date)
    (destination / 'grype-db/6').mkdir(parents=True)
    for name in ('vulnerability.db', 'import.json'):
        shutil.copy2(saved / '6' / name, destination / 'grype-db/6' / name)
    subprocess.run(['bash', str(args.koda_repo.resolve() / 'platforms/linux/package-offline.sh'), '--refresh', '--data-cache-only'],
                   env={**os.environ, 'KODA_OFFLINE_CACHE_DIR': str(cache), 'KODA_EPSS_SNAPSHOT': '', 'KODA_INTELLIGENCE_SNAPSHOT': ''}, check=True)
    shutil.copytree(cache / 'assets/vuln-data', destination / 'vuln-data')
    for name in ('epss.csv', 'epss.csv.gz'):
        (destination / 'vuln-data' / name).unlink(missing_ok=True)
    collector = module('unified_collector', 'collect-offline-intelligence.py')
    if args.epss:
        shutil.copyfile(args.epss, destination / 'vuln-data/epss.csv.gz' if args.epss.suffix == '.gz' else destination / 'vuln-data/epss.csv')
    else:
        raw = collector.fetch_url('https://epss.empiricalsecurity.com/epss_scores-current.csv.gz', collector.HOSTS)
        (destination / 'vuln-data/epss.csv.gz').write_bytes(raw)
    if args.intelligence_spec:
        target = destination / 'references'
        collector.collect(json.loads(args.intelligence_spec.read_text()), target, fetch=True, base=args.intelligence_spec.parent, allow_hosts=getattr(args, 'allow_host', ()))
        shutil.copy2(target / 'intelligence.json', destination / 'vuln-data/intelligence.json')
        shutil.copytree(target / 'intelligence-sources', destination / 'vuln-data/intelligence-sources', dirs_exist_ok=True)
    try:
        module('kisa_collector', 'kisa_advisories.py').add_kisa(destination / 'vuln-data', cache / 'kisa')
    except Exception as exc:  # optional source unless required: the archive records kisa as missing
        if 'kisa' in args.require_kind: raise ValueError('KISA advisories were not collected: ' + str(exc)) from exc
        print('KISA advisories skipped: ' + str(exc), flush=True)


def collect_only(args, destination):
    """Collect into a new folder without any signing key; sign it later with --source."""
    destination = destination.expanduser().absolute()
    if destination.exists() or destination.is_symlink(): raise ValueError('collection folder already exists: ' + str(destination))
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.unified-collect-', dir=destination.parent) as temp:
        source = Path(temp) / 'source'; source.mkdir()
        acquire(args, source)
        # Reject an unusable download now, not after the signing key is attached.
        epss = next(path for path in (source / 'vuln-data').glob('epss.csv*'))
        module('unified_sidecars', 'stage-intelligence.py').parser.normalize_source('epss', epss.read_bytes(), {'id': 'epss'})
        index = source / 'vuln-data/intelligence.json'
        kinds = {'epss'} | (set(json.loads(index.read_text())['datasets']) if index.is_file() else set())
        missing = set(args.require_kind) - kinds
        if missing: raise ValueError('missing required reference kinds: ' + ', '.join(sorted(missing)))
        (source / COLLECTED).write_text(json.dumps({'dataDate': dt.datetime.now(dt.timezone.utc).date().isoformat(),
                                                    'grypeDate': args.grype_date, 'kinds': sorted(kinds)}, indent=2) + '\n')
        # Only a complete collection ever gets the final name.
        source.rename(destination)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='signed archive to create (required unless --collect-only)')
    parser.add_argument('--collect-only', type=Path, metavar='DIR', help='collect online into this new folder without a signing key; package and sign it later with --source DIR')
    parser.add_argument('--format', choices=FORMATS, dest='archive_format', help='archive format; inferred from --output extension when omitted')
    parser.add_argument('--signing-key', type=Path, help='private RSA key, never included in the archive (required unless --collect-only)')
    parser.add_argument('--source', type=Path, help='approved local directory containing grype-db/ and vuln-data/; without this, collect online')
    parser.add_argument('--data-date', help='required when packaging approved local sources; read from the folder when --collect-only created it')
    parser.add_argument('--grype-date', help='original Grype DB build date for local sources')
    parser.add_argument('--version', default=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    parser.add_argument('--koda-repo', type=Path)
    parser.add_argument('--grype-binary', default='grype')
    parser.add_argument('--data-dir', '--cache', dest='cache', type=Path, default=Path.home() / 'Documents' / 'security-data',
                        help='saved vulnerability data reused between runs; NVD, Grype DB and KISA only download what changed')
    parser.add_argument('--epss', type=Path, help='approved FIRST snapshot instead of connected download')
    parser.add_argument('--intelligence-spec', type=Path, help='existing collector source specification for scoped reference datasets')
    parser.add_argument('--allow-host', action='append', default=[], help='explicit approved vendor HTTPS hostname for reference collection')
    parser.add_argument('--profile', choices=['core', 'full'], default='core', help='full requires every supported reference kind; core reports optional omissions')
    parser.add_argument('--require-kind', action='append', default=[], help='fail if a requested reference kind was not collected')
    args = parser.parse_args()
    if any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', host) for host in args.allow_host):
        parser.error('--allow-host requires a hostname, not a URL or credentials')
    if args.profile == "full": args.require_kind = sorted(OPTIONAL | set(args.require_kind))
    if args.collect_only:
        if args.source or args.output or args.signing_key: parser.error('--collect-only cannot be combined with --source, --output or --signing-key')
    elif not args.output or not args.signing_key: parser.error('--output and --signing-key are required')
    try:
        if args.collect_only:
            print('Collected without signing: ' + str(collect_only(args, args.collect_only)))
            return
        if args.source:
            if (args.source / COLLECTED).is_file():
                collected = json.loads((args.source / COLLECTED).read_text())
                args.data_date = args.data_date or collected.get('dataDate'); args.grype_date = args.grype_date or collected.get('grypeDate')
            if not args.data_date or not args.grype_date: parser.error('--source requires --data-date and --grype-date')
            if args.epss or args.intelligence_spec: parser.error('with --source place approved EPSS/references inside vuln-data/')
            output = build(args.source, args.output, args.signing_key, version=args.version, data_date=args.data_date, grype_date=args.grype_date, required_kinds=args.require_kind, archive_format=args.archive_format)
        else:
            with tempfile.TemporaryDirectory(prefix='koda-connected-collect-') as temp:
                source = Path(temp)
                acquire(args, source)
                output = build(source, args.output, args.signing_key, version=args.version,
                               data_date=dt.datetime.now(dt.timezone.utc).date().isoformat(), grype_date=args.grype_date, required_kinds=args.require_kind, archive_format=args.archive_format)
        print('Created signed unified archive: ' + str(output))
        print('SHA-256: ' + digest(output))
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, str(exc) + '\n')

if __name__ == '__main__': main()
