#!/usr/bin/env python3
"""Opt-in offline build. No downloads, installation, or protocol execution."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import zipfile

HERE = Path(__file__).resolve().parent
# Patch logic is shared with the CI firmware build (ci/sing_box_patch.py).
sys.path.insert(0, str(HERE.parents[1] / 'ci'))
import sing_box_patch  # noqa: E402
from sing_box_source import load_selected_pin, manifest_digests, patch_source, source_build_version  # noqa: E402

COMMIT = 'c005f35300ce76427dc285481ec5695f5b179cd2'
SOURCE_SHA = '1c4d2b3bf261a8d98e1b026be0bbcddbcb3f53bbca77eb15e8f25f7d4e602e59'
VERSION = '1.14.4-flr-random-sni.1'
CAPABILITY = 'hysteria2-random-sni-per-quic-dial-v1'
TAGS = 'with_quic,with_wireguard,with_utls,with_gvisor'


def sha(data):
    return sing_box_patch.sha(data)


def tree_sha(root):
    return sing_box_patch.tree_sha(root)


def prepare(archive, workspace, pin=None):
    source_sha = pin['source_sha256'] if pin else SOURCE_SHA
    commit = pin['upstream_commit'] if pin else COMMIT
    custom_version = pin['version'] if pin else VERSION
    if archive.stat().st_size > sing_box_patch.MAX_ARCHIVE:
        raise ValueError('source archive size bound')
    data = archive.read_bytes()
    if sha(data) != source_sha:
        raise ValueError('source archive SHA256 mismatch')
    if pin is None:
        patch = sing_box_patch.load_patch(HERE, commit)
    if workspace.exists():
        raise ValueError('build workspace must not already exist')
    workspace.mkdir(parents=True, mode=0o700)
    workspace.chmod(0o700)
    try:
        root = sing_box_patch.extract_source(data, commit, workspace)
    except Exception:
        # Archive validation happens before any file is written; drop the empty dir.
        if not any(workspace.iterdir()):
            workspace.rmdir()
        raise
    evidence = patch_source(pin, root, HERE.parents[1]) if pin else sing_box_patch.apply_patch(root, patch)
    receipt = {'format':'flr-custom-client-build-v1',
               'upstream_version':pin['upstream_version'] if pin else '1.14.4',
               'custom_version':custom_version, 'source_commit':commit, 'source_sha256':source_sha,
               'original_tree_sha256':evidence['original_tree_sha256'],
               'patch_manifest_sha256':evidence['manifest_sha256'],
               'payload_sha256':evidence['payload_sha256'],
               'patched_tree_sha256':evidence['patched_tree_sha256'], 'capabilities':[CAPABILITY],
               'builder_sha256':sha(Path(__file__).read_bytes()),
               'offline_tests_passed':False, 'hardware_tested':False,
               'tls_or_quic_executed':False, 'artifacts':{}}
    return root, receipt


def run(go, root, env, args, timeout=1200):
    result = subprocess.run([str(go)] + args, cwd=root, env=env,
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        # Build inputs contain no operational profiles, names or credentials.
        raise ValueError('offline Go command failed: ' + ' '.join(args) + '\n' + result.stderr[-16000:])
    return result.stdout


def module_escape(value):
    return ''.join('!' + c.lower() if 'A' <= c <= 'Z' else c for c in value)


def module_evidence(go, root, env, cache):
    """Verify one linked module set for the GOOS/GOARCH already in `env`.

    `go mod verify` attempts to load uncached unused graph modules. This checks
    every selected module's ZIP h1 plus the extracted files instead, offline.
    """
    output = run(go, root, env, ['list','-mod=readonly','-deps','-json','-tags',TAGS,'./cmd/sing-box'])
    decoder = json.JSONDecoder()
    modules = {}
    while output.strip():
        item, end = decoder.raw_decode(output.lstrip())
        output = output.lstrip()[end:]
        module = item.get('Module', {})
        if module.get('Replace'):
            raise ValueError('unexpected module replacement')
        if module.get('Version'):
            modules[(module['Path'], module['Version'])] = module
    sums = {}
    for line in (root/'go.sum').read_text().splitlines():
        name, version, digest = line.split()
        sums[(name, version)] = digest
    evidence = []
    for (name, version), module in sorted(modules.items()):
        archive = cache/'cache/download'/module_escape(name)/'@v'/(module_escape(version)+'.zip')
        if not archive.is_file():
            raise ValueError('linked module archive missing from approved cache: '+name+'@'+version)
        directory = Path(module['Dir'])
        if cache.resolve() not in directory.resolve().parents or directory.is_symlink():
            raise ValueError('module directory outside approved cache')
        prefix = name+'@'+version+'/'
        files = {}
        with zipfile.ZipFile(archive) as source:
            for item in source.infolist():
                if item.is_dir():
                    continue
                path = PurePosixPath(item.filename)
                if not item.filename.startswith(prefix) or '..' in path.parts or path.is_absolute():
                    raise ValueError('unsafe module ZIP')
                if item.filename in files:
                    raise ValueError('duplicate module ZIP entry')
                files[item.filename] = source.read(item)
        lines = ''.join(sha(content)+'  '+path+'\n' for path, content in sorted(files.items()))
        digest = 'h1:'+base64.b64encode(hashlib.sha256(lines.encode()).digest()).decode()
        if sums.get((name, version)) != digest:
            raise ValueError('module ZIP go.sum mismatch: '+name)
        expected = {path[len(prefix):]:content for path, content in files.items()}
        present = {p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file()}
        if present != set(expected):
            raise ValueError('module cache file inventory mismatch: '+name)
        for relative, content in expected.items():
            path = directory/relative
            if path.is_symlink() or path.read_bytes() != content:
                raise ValueError('modified extracted module: '+name+'/'+relative)
        evidence.append({'path':name,'version':version,'go_sum':digest,'archive_sha256':sha(archive.read_bytes())})
    if not evidence:
        raise ValueError('linked dependency evidence missing')
    return evidence


def verify_modules(go, root, env, cache, targets):
    """Audit the linked modules of the host and of every build target.

    Cross-target builds can link platform-only modules that the host audit
    never sees, so each target is audited under its own GOOS/GOARCH before
    any compilation. Evidence stays bound to the host or target that linked
    it, plus a union view for quick comparison across targets.
    """
    evidence = {'host': module_evidence(go, root, env, cache)}
    for target in targets:
        system, arch = target.split('/')
        target_env = {**env, 'GOOS': system, 'GOARCH': arch}
        evidence[target] = module_evidence(go, root, target_env, cache)
    union = {}
    for binding, modules in evidence.items():
        for module in modules:
            key = (module['path'], module['version'])
            entry = union.setdefault(key, {k: module[k] for k in ('path','version','go_sum','archive_sha256')})
            if entry['go_sum'] != module['go_sum'] or entry['archive_sha256'] != module['archive_sha256']:
                raise ValueError('linked module evidence differs between host and target: '+module['path'])
            entry.setdefault('targets', []).append(binding)
    return {'by_target': evidence, 'union': sorted(union.values(), key=lambda m: (m['path'], m['version']))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--workdir', type=Path, required=True)
    parser.add_argument('--go', type=Path)
    parser.add_argument('--module-cache', type=Path)
    parser.add_argument('--selection-dir', type=Path, help='CI artifact directory containing selection.json')
    parser.add_argument('--targets', default='linux/arm64')
    parser.add_argument('--gocache', type=Path,
                        help='existing build cache to reuse instead of a fresh workdir/gocache')
    parser.add_argument('--prepare-only', action='store_true')
    args = parser.parse_args()
    if not args.prepare_only and (not args.go or not args.module_cache):
        parser.error('--go and --module-cache are mandatory for an offline build')
    pin = None
    if args.selection_dir:
        reference = json.loads((HERE.parents[1]/'build/versions.lock.json').read_text())['sing_box']
        pin = load_selected_pin(reference, args.selection_dir)
    root, receipt = prepare(args.archive.resolve(), args.workdir.resolve(), pin)
    if not args.prepare_only:
        dependencies = manifest_digests(root)
        go, cache = args.go.resolve(), args.module_cache.resolve()
        gocache = args.gocache.resolve() if args.gocache else args.workdir.resolve()/'gocache'
        env = {**os.environ, 'GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local',
               'GOENV':'off','GOFLAGS':'','GO111MODULE':'on','CGO_ENABLED':'0',
               'GOMODCACHE':str(cache),'GOCACHE':str(gocache),
               'GOWORK':'off','GOPRIVATE':'','GONOPROXY':'','GONOSUMDB':''}
        # Reset externally supplied cross-compilation settings before host tests.
        env.pop('GOOS', None)
        env.pop('GOARCH', None)
        env.pop('GOEXPERIMENT', None)
        version = run(go, root, env, ['version'], timeout=10).strip()
        compiler = re.fullmatch(r'go version go([0-9]+\.[0-9]+\.[0-9]+) [a-z0-9]+/[a-z0-9]+', version)
        if not compiler:
            raise ValueError('existing stable Go compiler required')
        receipt['go_version'] = version
        if pin and 'recipe_revision' in pin:
            receipt['custom_version'] = source_build_version(
                pin['upstream_version'], pin['recipe_revision'], compiler[1])
        targets = []
        for target in args.targets.split(','):
            if target not in {'linux/arm64','linux/amd64','darwin/arm64','darwin/amd64'}:
                raise ValueError('unsupported explicit build target')
            targets.append(target)
        receipt['linked_modules'] = verify_modules(go, root, env, cache, targets)
        # Run only the offline tests authored here, never upstream protocol tests.
        run(go, root, env, ['test','-mod=readonly','-tags',TAGS,'./protocol/hysteria2','-run','^TestFLR','-count=1'])
        receipt['offline_tests_passed'] = True
        receipt['tags'] = TAGS.split(',')
        receipt['cgo_enabled'] = False
        for target in targets:
            system, arch = target.split('/')
            version = receipt['custom_version']
            out = args.workdir.resolve()/('sing-box-'+version+'-'+system+'-'+arch)
            build_env = {**env,'GOOS':system,'GOARCH':arch}
            run(go, root, build_env, ['build','-mod=readonly','-trimpath','-buildvcs=false','-tags',TAGS,
                '-ldflags','-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version='+version,
                '-o',str(out),'./cmd/sing-box'])
            receipt['artifacts'][target] = {'sha256':sha(out.read_bytes()),'size':out.stat().st_size,'filename':out.name}
        if manifest_digests(root) != dependencies:
            raise ValueError('build changed dependency manifests')
        if tree_sha(root) != receipt['patched_tree_sha256']:
            raise ValueError('build changed patched source tree')
    (args.workdir/'receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'receipt':str(args.workdir/'receipt.json'),'artifacts':receipt['artifacts'],
                      'offline_tests_passed':receipt['offline_tests_passed']}))

if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
