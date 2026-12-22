"""Compare two local CycloneDX JSON component inventories offline."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import stat
import sys

VERSION = '0.3.0'
LIMIT = 16 << 20
MAX_COMPONENTS = 50_000
MAX_DEPTH = 32
MAX_EDGES = 100_000

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result

def reject_constant(_):
    raise ValueError('invalid JSON number')

def read_document(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > LIMIT:
        raise ValueError('not an ordinary file within the 16 MiB limit')
    flags = os.O_RDONLY | getattr(os,'O_NOFOLLOW',0) | getattr(os,'O_NONBLOCK',0) | getattr(os,'O_BINARY',0)
    with os.fdopen(os.open(path,flags),'rb') as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev,opened.st_ino)!=(before.st_dev,before.st_ino) or opened.st_size > LIMIT:
            raise ValueError('input changed or is too large')
        payload = stream.read(LIMIT + 1)
        after = os.fstat(stream.fileno())
        if len(payload)>LIMIT or len(payload)!=opened.st_size or (after.st_size,after.st_mtime_ns)!=(opened.st_size,opened.st_mtime_ns):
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

def component_rows(doc):
    entries = doc.get('components',[])
    if type(entries) is not list:
        raise ValueError('components must be an array')
    stack = [(iter(entries),1)]
    total = 0
    while stack:
        iterator, depth = stack[-1]
        try:
            row = next(iterator)
        except StopIteration:
            stack.pop()
            continue
        total += 1
        if total>MAX_COMPONENTS or depth>MAX_DEPTH or type(row) is not dict:
            raise ValueError('invalid component or component limit exceeded')
        yield row
        children = row.get('components',[])
        if type(children) is not list:
            raise ValueError('nested components must be an array')
        if children:
            stack.append((iter(children),depth+1))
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


def summary(report):
    """Return counts only, never identifiers, versions, or paths."""
    result = {'schema': report['schema'], 'status': report['status'],
              'summary_only': True, 'counts': report['counts'],
              'duplicate_groups': {k: len(v) for k, v in report['duplicates'].items()}}
    if 'dependencies' in report:
        result['dependencies'] = {'counts': report['dependencies']['counts']}
    if 'occurrences' in report:
        result['occurrences'] = {'count': report['occurrences']['count']}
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
    ap.add_argument('--summary-only', action='store_true',
                    help='omit all component identifiers and versions from the report')
    args = ap.parse_args(argv)
    try:
        before, after = read_document(args.before), read_document(args.after)
        old, new = inventory(before), inventory(after)
        report = diff(old, new)
        if args.occurrences:
            report['occurrences'] = occurrence_diff(old, new)
            if report['occurrences']['count']:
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
        if args.occurrences:
            print(f'occurrence changes: {report["occurrences"]["count"]}')
    else:
        print(report['status'].upper())
        for bucket,rows in report['changes'].items():
            for row in rows:
                print(f'{bucket}: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        if args.dependencies:
            for bucket, edges in report['dependencies']['changes'].items():
                for edge in edges:
                    print(f'dependency {bucket}: {json.dumps(edge, sort_keys=True, ensure_ascii=True)}')
        if args.occurrences:
            for row in report['occurrences']['changes']:
                print(f'occurrence changed: {json.dumps(row,sort_keys=True,ensure_ascii=True)}')
        for side,rows in report['duplicates'].items():
            print(f'{side} duplicate identity/version groups: {len(rows)}')
    return 0 if report['status']=='match' else 1

if __name__=='__main__':
    raise SystemExit(main())
