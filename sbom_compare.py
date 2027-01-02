"""Compare two local CycloneDX JSON component inventories offline."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import stat
import sys
import re

VERSION = '0.13.0'
LIMIT = 16 << 20
MAX_COMPONENTS = 50_000
MAX_DEPTH = 32
MAX_EDGES = 100_000
MAX_HASHES = 100_000
MAX_LICENSES = 100_000
MAX_REFERENCES = 100_000
MAX_PROPERTIES = 100_000
HASH_LENGTHS = {'MD5': (32,), 'SHA-1': (40,), 'SHA-256': (64,),
                'SHA-384': (96,), 'SHA-512': (128,), 'SHA3-256': (64,),
                'SHA3-384': (96,), 'SHA3-512': (128,), 'BLAKE2b-256': (64,),
                'BLAKE2b-384': (96,), 'BLAKE2b-512': (128,),
                'BLAKE3': (32, 40, 64, 96, 128),
                'Streebog-256': (64,), 'Streebog-512': (128,)}

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result

def reject_constant(_):
    raise ValueError('invalid JSON number')

def is_reparse(info):
    return bool(getattr(info, 'st_file_attributes', 0) & 0x400)

def read_document(path):
    path = Path(os.path.abspath(path))
    if os.name == 'nt' and path.drive.startswith(chr(92) * 2):
        raise ValueError('UNC/device paths are unsupported')
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or is_reparse(info):
            raise ValueError('ordinary parent directories required')
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or is_reparse(before) or before.st_size > LIMIT:
        raise ValueError('not an ordinary file within the 16 MiB limit')
    flags = os.O_RDONLY | getattr(os,'O_NOFOLLOW',0) | getattr(os,'O_NONBLOCK',0) | getattr(os,'O_BINARY',0)
    with os.fdopen(os.open(path,flags),'rb') as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or is_reparse(opened) or opened.st_size > LIMIT
                or (opened.st_dev, opened.st_ino, opened.st_size)
                != (before.st_dev, before.st_ino, before.st_size)
                or (os.name != "nt" and (opened.st_mtime_ns, opened.st_ctime_ns)
                    != (before.st_mtime_ns, before.st_ctime_ns))):
            raise ValueError('input changed or is too large')
        payload = stream.read(LIMIT + 1)
        after = os.fstat(stream.fileno())
        if len(payload)>LIMIT or len(payload)!=opened.st_size or (after.st_size,after.st_mtime_ns,after.st_ctime_ns)!=(opened.st_size,opened.st_mtime_ns,opened.st_ctime_ns):
            raise ValueError('input changed or is too large')
    doc = json.loads(payload.decode('utf-8-sig'),object_pairs_hook=unique,parse_constant=reject_constant)
    if type(doc) is not dict or doc.get('bomFormat')!='CycloneDX' or doc.get('specVersion') not in ('1.4','1.5','1.6','1.7'):
        raise ValueError('expected CycloneDX JSON 1.4 through 1.7')
    return doc

def field(row,key,required=False):
    if key not in row and not required:
        return None
    value = row.get(key)
    if not isinstance(value,str) or not value.strip() or len(value)>1024 or any(ord(c)<32 or 127<=ord(c)<=159 or 0xD800<=ord(c)<=0xDFFF for c in value):
        raise ValueError(f'invalid component {key}')
    return value

def identity(row):
    kind = field(row,'type',True)
    name = field(row,'name',True)
    group = field(row,'group')
    version = field(row,'version')
    purl = field(row,'purl')
    if purl is None:
        return ('coordinates',kind,group or '',name), version
    head, frag, fragment = purl.partition('#')
    path, query, qualifiers = head.partition('?')
    base, at, embedded = path.partition('@')
    ecosystem, sep, pkg = base[4:].partition('/')
    if not base.startswith('pkg:') or not ecosystem or not sep or not pkg or base.endswith('/') or (at and (not embedded or '@' in embedded)) or (query and not qualifiers) or (frag and not fragment) or any(c.isspace() for c in purl):
        raise ValueError('invalid package URL structure')
    return ('purl',base+query+qualifiers+frag+fragment), version or (embedded if at else None)

def component_rows(doc, *, with_parent=False):
    entries = doc.get('components',[])
    if type(entries) is not list:
        raise ValueError('components must be an array')
    stack = [(iter(entries),1,None)]
    total = 0
    while stack:
        iterator, depth, parent = stack[-1]
        try:
            row = next(iterator)
        except StopIteration:
            stack.pop()
            continue
        total += 1
        if total>MAX_COMPONENTS or depth>MAX_DEPTH or type(row) is not dict:
            raise ValueError('invalid component or component limit exceeded')
        yield (parent, row) if with_parent else row
        children = row.get('components',[])
        if type(children) is not list:
            raise ValueError('nested components must be an array')
        if children:
            stack.append((iter(children),depth+1,row if with_parent else None))
def inventory(doc):
    counts = Counter(identity(row) for row in component_rows(doc))
    result = {}
    for (key,version), count in counts.items():
        result.setdefault(key,{})[version] = count
    return result

def dependency_edges(doc):
    """Resolve explicit dependsOn edges to comparable component identities."""
    rows = doc.get('dependencies')
    if type(rows) is not list or len(rows) > MAX_COMPONENTS + 1:
        raise ValueError('dependency graph missing, invalid or too large')
    refs = {}
    identities = set()

    def register(row, root=False):
        ref = field(row, 'bom-ref')
        if ref is None:
            return
        key, version = identity(row)
        node = ('application' if root else 'component', key, version)
        if ref in refs or node in identities:
            raise ValueError('ambiguous dependency node')
        refs[ref] = node
        identities.add(node)

    metadata = doc.get('metadata', {})
    if type(metadata) is not dict:
        raise ValueError('invalid metadata')
    if 'component' in metadata:
        root = metadata['component']
        if type(root) is not dict:
            raise ValueError('invalid application metadata')
        register(root, root=True)
    for row in component_rows(doc):
        register(row)

    edges, seen = set(), set()
    total = 0
    for row in rows:
        if type(row) is not dict:
            raise ValueError('invalid dependency row')
        source = field(row, 'ref', True)
        targets = row.get('dependsOn', [])
        if source not in refs or source in seen or type(targets) is not list:
            raise ValueError('unknown or duplicate dependency source')
        seen.add(source)
        total += len(targets)
        if total > MAX_EDGES:
            raise ValueError('dependency edge limit exceeded')
        for target in targets:
            if not isinstance(target, str) or target not in refs:
                raise ValueError('unknown dependency target')
            edge = (refs[source], refs[target])
            if edge in edges:
                raise ValueError('duplicate dependency edge')
            edges.add(edge)
    return edges


def edge_diff(before, after):
    def serial(node):
        scope, key, version = node
        return {'scope': scope, 'identity': list(key), 'version': version}

    def ordered(edges):
        rows = [{'from': serial(source), 'to': serial(target)} for source, target in edges]
        return sorted(rows, key=lambda r: json.dumps(r, sort_keys=True, ensure_ascii=True))

    return {'added': ordered(after - before), 'removed': ordered(before - after)}



def containment_inventory(doc):
    """Count direct nesting declarations, not executable dependency edges."""
    return Counter((identity(parent) if parent is not None else None, identity(row))
                   for parent, row in component_rows(doc, with_parent=True))


def containment_diff(before, after):
    def serial(node):
        if node is None:
            return None
        key, version = node
        return {'identity': list(key), 'version': version}

    changes = {'added': [], 'removed': [], 'count_changed': []}
    for parent, child in before.keys() | after.keys():
        old, new = before[parent, child], after[parent, child]
        if old == new:
            continue
        bucket = 'added' if not old else 'removed' if not new else 'count_changed'
        changes[bucket].append({'parent': serial(parent), 'child': serial(child),
                                'before_count': old, 'after_count': new})
    for rows in changes.values():
        rows.sort(key=lambda row: json.dumps(row, sort_keys=True, ensure_ascii=True))
    return {'counts': {key: len(rows) for key, rows in changes.items()},
            'changes': changes}


def hash_inventory(doc):
    """Collect declared hash-set variants per exact component identity/version."""
    result = {}
    total = 0
    for row in component_rows(doc):
        hashes = row.get('hashes', [])
        if type(hashes) is not list:
            raise ValueError('invalid component hashes')
        total += len(hashes)
        if total > MAX_HASHES:
            raise ValueError('component hash limit exceeded')
        pairs = set()
        for entry in hashes:
            if type(entry) is not dict or set(entry) != {'alg', 'content'}:
                raise ValueError('invalid component hash entry')
            alg, digest = entry['alg'], entry['content']
            if (type(alg) is not str or alg not in HASH_LENGTHS
                    or (alg.startswith('Streebog-') and doc['specVersion'] != '1.7')
                    or type(digest) is not str or len(digest) not in HASH_LENGTHS[alg]
                    or re.fullmatch('[0-9a-fA-F]+', digest) is None):
                raise ValueError('invalid component hash algorithm or digest')
            pairs.add((alg, digest.lower()))
        result.setdefault(identity(row), Counter())[tuple(sorted(pairs))] += 1
    return result


def hash_diff(before, after):
    """Compare reported evidence only for identity/version pairs present on both sides."""
    def variants(counter):
        return [{'hashes': [{'alg': alg, 'content': digest} for alg, digest in signature],
                 'count': count}
                for signature, count in sorted(counter.items())]

    rows = []
    shared = before.keys() & after.keys()
    covered = 0
    for key, version in sorted(shared, key=lambda pair: (pair[0], pair[1] is not None, pair[1] or '')):
        old, new = before[(key, version)], after[(key, version)]
        if not any(old) and not any(new):
            continue
        covered += 1
        if old != new:
            rows.append({'identity': list(key), 'version': version,
                         'before_variants': variants(old), 'after_variants': variants(new)})
    return {'count': len(rows), 'shared_pairs': len(shared), 'covered_pairs': covered,
            'changes': rows}


SCOPES = ('required', 'optional', 'excluded')


def scope_inventory(doc):
    """Count effective declared scopes per exact component identity/version."""
    result = {}
    for row in component_rows(doc):
        scope = row.get('scope', 'required')
        if type(scope) is not str or scope not in SCOPES:
            raise ValueError('invalid component scope')
        result.setdefault(identity(row), Counter())[scope] += 1
    return result


def scope_diff(before, after):
    """Compare scope histograms only for pairs that occur in both inventories."""
    rows = []
    shared = before.keys() & after.keys()
    for key, version in sorted(shared, key=lambda pair: (pair[0], pair[1] is not None, pair[1] or '')):
        old, new = before[(key, version)], after[(key, version)]
        if old != new:
            rows.append({'identity': list(key), 'version': version,
                         'before_scopes': {scope: old[scope] for scope in SCOPES},
                         'after_scopes': {scope: new[scope] for scope in SCOPES}})
    return {'count': len(rows), 'shared_pairs': len(shared), 'changes': rows}


def supplier_inventory(doc):
    """Collect declared supplier names; never read contact data or URLs."""
    result = {}
    for row in component_rows(doc):
        supplier = row.get('supplier', {})
        if type(supplier) is not dict:
            raise ValueError('invalid component supplier')
        name = field(supplier, 'name')
        result.setdefault(identity(row), Counter())[name] += 1
    return result


def supplier_diff(before, after):
    """Show same-version supplier changes without inventing a supplier identity."""
    def names(counts):
        return [{'name': name, 'count': count}
                for name, count in sorted(counts.items(),
                                          key=lambda item: (item[0] is not None, item[0] or ''))]

    shared = before.keys() & after.keys()
    rows, covered = [], 0
    for key, version in sorted(shared, key=lambda pair: (pair[0], pair[1] is not None, pair[1] or '')):
        old, new = before[key, version], after[key, version]
        if not (any(name is not None for name in old) or any(name is not None for name in new)):
            continue
        covered += 1
        if old != new:
            rows.append({'identity': list(key), 'version': version,
                         'before_suppliers': names(old), 'after_suppliers': names(new)})
    return {'count': len(rows), 'shared_pairs': len(shared), 'covered_pairs': covered,
            'changes': rows}


def license_inventory(doc):
    """Collect exact declared ID/name/expression sets, not license text or URLs."""
    result = {}
    total = 0
    for row in component_rows(doc):
        choices = row.get('licenses', [])
        if type(choices) is not list:
            raise ValueError('invalid component licenses')
        total += len(choices)
        if total > MAX_LICENSES:
            raise ValueError('license declaration limit exceeded')
        labels = set()
        for choice in choices:
            if type(choice) is not dict or (('license' in choice) == ('expression' in choice)):
                raise ValueError('invalid license choice')
            if 'expression' in choice:
                labels.add(('expression', field(choice, 'expression', True)))
            else:
                license_row = choice['license']
                if type(license_row) is not dict or (('id' in license_row) == ('name' in license_row)):
                    raise ValueError('invalid license declaration')
                kind = 'id' if 'id' in license_row else 'name'
                labels.add((kind, field(license_row, kind, True)))
        result.setdefault(identity(row), Counter())[tuple(sorted(labels))] += 1
    return result


def license_diff(before, after):
    def variants(counts):
        return [{'declarations': [{'kind': kind, 'value': value} for kind, value in signature],
                 'count': count} for signature, count in sorted(counts.items())]

    shared = before.keys() & after.keys()
    rows, covered = [], 0
    for key, version in sorted(shared, key=lambda p: (p[0], p[1] is not None, p[1] or '')):
        old, new = before[key, version], after[key, version]
        if not any(old) and not any(new):
            continue
        covered += 1
        if old != new:
            rows.append({'identity': list(key), 'version': version,
                         'before_variants': variants(old), 'after_variants': variants(new)})
    return {'count': len(rows), 'shared_pairs': len(shared), 'covered_pairs': covered,
            'changes': rows}


def reference_type_inventory(doc):
    """Count declared external-reference types, ignoring URLs and all other fields."""
    result, total = {}, 0
    for row in component_rows(doc):
        references = row.get('externalReferences', [])
        if type(references) is not list:
            raise ValueError('invalid component external references')
        total += len(references)
        if total > MAX_REFERENCES:
            raise ValueError('external reference count limit exceeded')
        types = Counter()
        for ref in references:
            if type(ref) is not dict:
                raise ValueError('invalid external reference declaration')
            types[field(ref, 'type', True)] += 1
        result.setdefault(identity(row), Counter())[tuple(sorted(types.items()))] += 1
    return result


def reference_type_diff(before, after):
    def variants(counts):
        return [{'types': [{'type': kind, 'count': count} for kind, count in signature],
                 'occurrences': occurrences} for signature, occurrences in sorted(counts.items())]

    shared = before.keys() & after.keys()
    rows, covered = [], 0
    for key, version in sorted(shared, key=lambda p: (p[0], p[1] is not None, p[1] or '')):
        old, new = before[key, version], after[key, version]
        if not any(old) and not any(new):
            continue
        covered += 1
        if old != new:
            rows.append({'identity': list(key), 'version': version,
                         'before_variants': variants(old), 'after_variants': variants(new)})
    return {'count': len(rows), 'shared_pairs': len(shared), 'covered_pairs': covered,
            'changes': rows}


def property_name_inventory(doc):
    """Count declared component property names, ignoring values and all other fields."""
    result, total = {}, 0
    for row in component_rows(doc):
        properties = row.get('properties', [])
        if type(properties) is not list:
            raise ValueError('invalid component properties')
        total += len(properties)
        if total > MAX_PROPERTIES:
            raise ValueError('property count limit exceeded')
        names = Counter()
        for prop in properties:
            if type(prop) is not dict:
                raise ValueError('invalid property declaration')
            names[field(prop, 'name', True)] += 1
        result.setdefault(identity(row), Counter())[tuple(sorted(names.items()))] += 1
    return result


def property_name_diff(before, after):
    def variants(counts):
        return [{'names': [{'name': kind, 'count': count} for kind, count in signature],
                 'occurrences': occurrences} for signature, occurrences in sorted(counts.items())]

    shared = before.keys() & after.keys()
    rows, covered = [], 0
    for key, version in sorted(shared, key=lambda p: (p[0], p[1] is not None, p[1] or '')):
        old, new = before[key, version], after[key, version]
        if not any(old) and not any(new):
            continue
        covered += 1
        if old != new:
            rows.append({'identity': list(key), 'version': version,
                         'before_variants': variants(old), 'after_variants': variants(new)})
    return {'count': len(rows), 'shared_pairs': len(shared), 'covered_pairs': covered,
            'changes': rows}


def version_evidence_inventory(doc):
    """Retain exact explicit and raw PURL version declarations per occurrence."""
    result = {}
    for row in component_rows(doc):
        pair = identity(row)  # validates the same fields and PURL structure as default mode
        explicit, purl = field(row, 'version'), field(row, 'purl')
        raw = None
        if purl is not None:
            path = purl.partition('#')[0].partition('?')[0]
            _, sep, embedded = path.partition('@')
            if sep:
                raw = embedded
        result.setdefault(pair, Counter())[(explicit, raw)] += 1
    return result


def version_evidence_diff(before, after):
    def order(signature):
        return tuple((value is not None, value or '') for value in signature)

    def variants(counts):
        return [{'explicit_version': explicit, 'purl_version_raw': raw,
                 'occurrences': counts[explicit, raw]}
                for explicit, raw in sorted(counts, key=order)]

    def disagreement(counts):
        return any(explicit is not None and raw is not None and explicit != raw
                   for explicit, raw in counts)

    shared = before.keys() & after.keys()
    rows, covered = [], 0
    raw_disagreements = {'before': 0, 'after': 0}
    for key, version in sorted(shared, key=lambda p: (p[0], p[1] is not None, p[1] or '')):
        old, new = before[key, version], after[key, version]
        if not any(explicit is not None or raw is not None
                   for counts in (old, new) for explicit, raw in counts):
            continue
        covered += 1
        raw_disagreements['before'] += disagreement(old)
        raw_disagreements['after'] += disagreement(new)
        if old != new:
            rows.append({'identity': list(key), 'version': version,
                         'before_variants': variants(old), 'after_variants': variants(new)})
    return {'count': len(rows), 'shared_pairs': len(shared), 'covered_pairs': covered,
            'raw_disagreement_pairs': raw_disagreements, 'changes': rows}


def component_type_inventory(doc):
    """Compare declared type labels, retaining occurrence counts for shared pairs."""
    result = {}
    for row in component_rows(doc):
        result.setdefault(identity(row), Counter())[field(row, 'type', True)] += 1
    return result


def component_type_diff(before, after):
    shared = before.keys() & after.keys()
    changes = []
    for key, version in sorted(shared, key=lambda p: (p[0], p[1] is not None, p[1] or '')):
        old, new = before[key, version], after[key, version]
        if old != new:
            changes.append({'identity': list(key), 'version': version,
                            'before_types': dict(sorted(old.items())), 'after_types': dict(sorted(new.items()))})
    return {'count': len(changes), 'shared_pairs': len(shared), 'changes': changes}


def sorted_versions(versions):
    return sorted(versions,key=lambda v:(v is not None,v or ''))

def diff(before,after):
    changes = {key:[] for key in ('added','removed','version_changed')}
    duplicates = {key:[] for key in ('before','after')}
    for key in sorted(before.keys() | after.keys()):
        old,new = before.get(key,{}),after.get(key,{})
        a,b = sorted_versions(old),sorted_versions(new)
        if a!=b:
            bucket = 'added' if not old else 'removed' if not new else 'version_changed'
            changes[bucket].append({'identity':list(key),'before_versions':a,'after_versions':b})
        for side,data in (('before',old),('after',new)):
            for version in sorted_versions(data):
                if data[version]>1:
                    duplicates[side].append({'identity':list(key),'version':version,'count':data[version]})
    return {'schema':1,'status':'different' if any(changes.values()) else 'match','counts':{k:len(v) for k,v in changes.items()},'changes':changes,'duplicates':duplicates}

def occurrence_diff(before, after):
    """Compare counts of each exact component identity/version pair."""
    rows = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key, {}), after.get(key, {})
        for version in sorted_versions(old.keys() | new.keys()):
            a, b = old.get(version, 0), new.get(version, 0)
            if a != b:
                rows.append({'identity': list(key), 'version': version,
                             'before_count': a, 'after_count': b})
    return {'count': len(rows), 'changes': rows}


def inventory_coverage(inv):
    """Count evidence presence for all occurrences, without exposing identity values."""
    counts = dict.fromkeys(('occurrences', 'identities', 'identity_version_pairs',
                            'purl_occurrences', 'coordinate_occurrences',
                            'missing_version_occurrences', 'purl_missing_version_occurrences',
                            'duplicate_occurrences'), 0)
    counts['identities'] = len(inv)
    for key, versions in inv.items():
        counts['identity_version_pairs'] += len(versions)
        for version, count in versions.items():
            counts['occurrences'] += count
            counts['duplicate_occurrences'] += count - 1
            if key[0] == 'purl':
                counts['purl_occurrences'] += count
                if version is None:
                    counts['purl_missing_version_occurrences'] += count
            else:
                counts['coordinate_occurrences'] += count
            if version is None:
                counts['missing_version_occurrences'] += count
    return counts


def summary(report):
    """Return counts only, never identifiers, versions, or paths."""
    result = {'schema': report['schema'], 'status': report['status'],
              'summary_only': True, 'counts': report['counts'],
              'duplicate_groups': {k: len(v) for k, v in report['duplicates'].items()}}
    if 'inventory_coverage' in report:
        result['inventory_coverage'] = report['inventory_coverage']
    if 'dependencies' in report:
        result['dependencies'] = {'counts': report['dependencies']['counts']}
    if 'occurrences' in report:
        result['occurrences'] = {'count': report['occurrences']['count']}
    if 'hashes' in report:
        result['hashes'] = {k: report['hashes'][k] for k in ('count', 'shared_pairs', 'covered_pairs')}
    if 'scopes' in report:
        result['scopes'] = {k: report['scopes'][k] for k in ('count', 'shared_pairs')}
    if 'containment' in report:
        result['containment'] = {'counts': report['containment']['counts']}
    if 'licenses' in report:
        result['licenses'] = {k: report['licenses'][k] for k in ('count', 'shared_pairs', 'covered_pairs')}
    if 'reference_types' in report:
        result['reference_types'] = {k: report['reference_types'][k] for k in ('count', 'shared_pairs', 'covered_pairs')}
    if 'property_names' in report:
        result['property_names'] = {k: report['property_names'][k] for k in ('count', 'shared_pairs', 'covered_pairs')}
    if 'component_types' in report:
        result['component_types'] = {k: report['component_types'][k] for k in ('count', 'shared_pairs')}
    if 'version_evidence' in report:
        result['version_evidence'] = {k: report['version_evidence'][k] for k in ('count', 'shared_pairs', 'covered_pairs', 'raw_disagreement_pairs')}
    if 'suppliers' in report:
        result['suppliers'] = {k: report['suppliers'][k] for k in ('count', 'shared_pairs', 'covered_pairs')}
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--version',action='version',version=VERSION)
    ap.add_argument('before',type=Path)
    ap.add_argument('after',type=Path)
    ap.add_argument('--format',choices=('text','json'),default='text')
    ap.add_argument('--dependencies', action='store_true',
                    help='also compare explicit, resolved CycloneDX dependsOn edges')
    ap.add_argument('--occurrences', action='store_true',
                    help='also compare exact occurrence counts by identity and version')
    ap.add_argument('--hashes', action='store_true',
                    help='also compare declared hash evidence for shared identity/version pairs')
    ap.add_argument('--scopes', action='store_true',
                    help='also compare effective declared component scope counts for shared pairs')
    ap.add_argument('--suppliers', action='store_true',
                    help='also compare declared component supplier names for shared pairs')
    ap.add_argument('--containment', action='store_true',
                    help='also compare direct component nesting and top-level occurrence counts')
    ap.add_argument('--licenses', action='store_true',
                    help='also compare declared license ID, name and expression evidence for shared pairs')
    ap.add_argument('--reference-types', action='store_true',
                    help='also compare declared external-reference type counts for shared pairs, not URLs')
    ap.add_argument('--property-names', action='store_true',
                    help='also compare declared component property name counts for shared pairs, not values')
    ap.add_argument('--version-evidence', action='store_true',
                    help='also compare explicit and raw PURL version declarations for shared pairs')
    ap.add_argument('--component-types', action='store_true',
                    help='also compare declared component type occurrence counts for shared pairs')
    ap.add_argument('--inventory-coverage', action='store_true',
                    help='report aggregate identity and effective-version coverage for both documents')
    ap.add_argument('--summary-only', action='store_true',
                    help='omit all component identifiers, versions and digest values from the report')
    args = ap.parse_args(argv)
    try:
        before, after = read_document(args.before), read_document(args.after)
        old, new = inventory(before), inventory(after)
        report = diff(old, new)
        if args.inventory_coverage:
            report['inventory_coverage'] = {'before': inventory_coverage(old), 'after': inventory_coverage(new)}
        if args.occurrences:
            report['occurrences'] = occurrence_diff(old, new)
            if report['occurrences']['count']:
                report['status'] = 'different'
        if args.hashes:
            report['hashes'] = hash_diff(hash_inventory(before), hash_inventory(after))
            if report['hashes']['count']:
                report['status'] = 'different'
        if args.scopes:
            report['scopes'] = scope_diff(scope_inventory(before), scope_inventory(after))
            if report['scopes']['count']:
                report['status'] = 'different'
        if args.suppliers:
            report['suppliers'] = supplier_diff(supplier_inventory(before), supplier_inventory(after))
            if report['suppliers']['count']:
                report['status'] = 'different'
        if args.licenses:
            report['licenses'] = license_diff(license_inventory(before), license_inventory(after))
            if report['licenses']['count']:
                report['status'] = 'different'
        if args.reference_types:
            report['reference_types'] = reference_type_diff(reference_type_inventory(before), reference_type_inventory(after))
            if report['reference_types']['count']:
                report['status'] = 'different'
        if args.property_names:
            report['property_names'] = property_name_diff(property_name_inventory(before), property_name_inventory(after))
            if report['property_names']['count']:
                report['status'] = 'different'
        if args.version_evidence:
            report['version_evidence'] = version_evidence_diff(version_evidence_inventory(before), version_evidence_inventory(after))
            if report['version_evidence']['count']:
                report['status'] = 'different'
        if args.component_types:
            report['component_types'] = component_type_diff(component_type_inventory(before), component_type_inventory(after))
            if report['component_types']['count']:
                report['status'] = 'different'
        if args.containment:
            report['containment'] = containment_diff(containment_inventory(before), containment_inventory(after))
            if any(report['containment']['counts'].values()):
                report['status'] = 'different'
        if args.dependencies:
            changes = edge_diff(dependency_edges(before), dependency_edges(after))
            report['dependencies'] = {'counts': {k: len(v) for k, v in changes.items()},
                                      'changes': changes}
            if any(changes.values()):
                report['status'] = 'different'
    except (OSError,ValueError,RecursionError):
        reason = 'invalid, too large, unsupported or unreadable SBOM input'
        if args.dependencies:
            reason += '; graph mode also requires valid, resolvable dependency rows'
        if args.hashes:
            reason += '; hash mode also requires valid component hash declarations'
        if args.scopes:
            reason += '; scope mode also requires valid component scope declarations'
        if args.suppliers:
            reason += '; supplier mode also requires valid declared supplier names'
        if args.licenses:
            reason += '; license mode also requires valid label declarations'
        if args.reference_types:
            reason += '; reference-type mode also requires valid declared reference type labels'
        if args.property_names:
            reason += '; property-name mode also requires valid declared property name labels'
        if args.format=='json':
            print(json.dumps({'schema':1,'status':'incomplete','reason':reason}))
        else:
            print('sbom-compare: '+reason,file=sys.stderr)
        return 2
    if args.summary_only:
        report = summary(report)
    if args.format=='json':
        print(json.dumps(report,indent=2,sort_keys=True,ensure_ascii=True))
    elif args.summary_only:
        print(report['status'].upper())
        for key, count in report['counts'].items():
            print(f'{key}: {count}')
        for side, count in report['duplicate_groups'].items():
            print(f'{side} duplicate identity/version groups: {count}')
        if args.dependencies:
            for key, count in report['dependencies']['counts'].items():
                print(f'dependency {key}: {count}')
        if args.containment:
            for key, count in report['containment']['counts'].items():
                print(f'containment {key}: {count}')
        if args.occurrences:
            print(f'occurrence changes: {report["occurrences"]["count"]}')
        if args.hashes:
            print(f'hash evidence changes: {report["hashes"]["count"]}')
            print(f'hash coverage: {report["hashes"]["covered_pairs"]}/{report["hashes"]["shared_pairs"]} shared identity/version pairs')
        if args.scopes:
            print(f'scope changes: {report["scopes"]["count"]}/{report["scopes"]["shared_pairs"]} shared identity/version pairs')
        if args.suppliers:
            print(f'supplier changes: {report["suppliers"]["count"]}/{report["suppliers"]["covered_pairs"]} covered shared identity/version pairs')
        if args.licenses:
            print(f'license declaration changes: {report["licenses"]["count"]}/{report["licenses"]["covered_pairs"]} covered shared identity/version pairs')
        if args.reference_types:
            print(f'reference type changes: {report["reference_types"]["count"]}/{report["reference_types"]["covered_pairs"]} covered shared identity/version pairs')
        if args.property_names:
            print(f'property name changes: {report["property_names"]["count"]}/{report["property_names"]["covered_pairs"]} covered shared identity/version pairs')
        if args.component_types:
            print(f'component type changes: {report["component_types"]["count"]}/{report["component_types"]["shared_pairs"]} shared identity/version pairs')
        if args.version_evidence:
            evidence = report['version_evidence']
            print(f'version evidence changes: {evidence["count"]}/{evidence["covered_pairs"]} covered shared identity/version pairs')
            print(f'raw version disagreement pairs: before {evidence["raw_disagreement_pairs"]["before"]}, after {evidence["raw_disagreement_pairs"]["after"]}')
    else:
        print(report['status'].upper())
        for bucket,rows in report['changes'].items():
            for row in rows:
                print(f'{bucket}: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.dependencies:
            for bucket, edges in report['dependencies']['changes'].items():
                for edge in edges:
                    print(f'dependency {bucket}: {json.dumps(edge, sort_keys=True, ensure_ascii=True)}')
        if args.containment:
            for bucket, rows in report['containment']['changes'].items():
                for row in rows:
                    print(f'containment {bucket}: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.occurrences:
            for row in report['occurrences']['changes']:
                print(f'occurrence changed: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.hashes:
            print(f'hash coverage: {report["hashes"]["covered_pairs"]}/{report["hashes"]["shared_pairs"]} shared identity/version pairs')
            for row in report['hashes']['changes']:
                print(f'hash evidence changed: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.scopes:
            print(f'scope changes: {report["scopes"]["count"]}/{report["scopes"]["shared_pairs"]} shared identity/version pairs')
            for row in report['scopes']['changes']:
                print(f'scope changed: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.suppliers:
            print(f'supplier coverage: {report["suppliers"]["covered_pairs"]}/{report["suppliers"]["shared_pairs"]} shared identity/version pairs')
            for row in report['suppliers']['changes']:
                print(f'supplier changed: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.licenses:
            print(f'license coverage: {report["licenses"]["covered_pairs"]}/{report["licenses"]["shared_pairs"]} shared identity/version pairs')
            for row in report['licenses']['changes']:
                print(f'license declaration changed: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.reference_types:
            print(f'reference type coverage: {report["reference_types"]["covered_pairs"]}/{report["reference_types"]["shared_pairs"]} shared identity/version pairs')
            for row in report['reference_types']['changes']:
                print(f'reference type changed: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.property_names:
            print(f'property name coverage: {report["property_names"]["covered_pairs"]}/{report["property_names"]["shared_pairs"]} shared identity/version pairs')
            for row in report['property_names']['changes']:
                print(f'property name changed: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.component_types:
            for row in report['component_types']['changes']:
                print(f'component type changed: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.version_evidence:
            evidence = report['version_evidence']
            print(f'version evidence coverage: {evidence["covered_pairs"]}/{evidence["shared_pairs"]} shared identity/version pairs')
            print(f'raw version disagreement pairs: before {evidence["raw_disagreement_pairs"]["before"]}, after {evidence["raw_disagreement_pairs"]["after"]}')
            for row in evidence['changes']:
                print(f'version evidence changed: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        for side,rows in report['duplicates'].items():
            print(f'{side} duplicate identity/version groups: {len(rows)}')
    if args.format == 'text' and args.inventory_coverage:
        for side, counts in report['inventory_coverage'].items():
            print(f'{side} inventory coverage: ' + '; '.join(f'{key}={value}' for key, value in counts.items()))
    return 0 if report['status']=='match' else 1

if __name__=='__main__':
    raise SystemExit(main())
