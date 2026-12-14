"""Administrative HAL bootstrap from an operator computer or work orchestrator.

This installs source and build dependencies on a fresh Linux execution VM over
SSH. It does not configure service identities, approve evidence or deploy an
agent. It is deliberately not exposed through the workload HTTP interface.
"""
import hashlib
from pathlib import Path, PurePosixPath
import re
import shlex
import tarfile
import tempfile
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler

from .common import digest, parse, require
from .install import (EXCLUDED, SOURCE_DIRS, execution_base_commands, inventory,
                      package, python_setup_commands, remote_command)

MAX_ARCHIVE = 128 * 1024 * 1024
MAX_UNPACKED = 512 * 1024 * 1024
REQUIRED_SOURCE = {
    'fleet.py', 'build.py', 'Cargo.toml', 'Cargo.lock', 'requirements-signing.txt',
    'src/main.rs', 'src/runner_main.rs', 'hal_fleet/gvisor.py',
    'hal_fleet/worker_image.py', 'tests/test_docker_workers.py',
    'guest/Cargo.toml', 'orchestrator/Cargo.toml',
}


def https_url(value):
    url = urlsplit(value)
    require(url.scheme == 'https' and url.hostname and not url.username
            and not url.password and not url.fragment
            and not any(ord(c) < 33 or ord(c) == 127 for c in value),
            'Source URL must use HTTPS without embedded credentials or a fragment')
    return value


class HTTPSRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # urllib otherwise permits an HTTPS download to redirect to HTTP.
        return super().redirect_request(req, fp, code, msg, headers, https_url(newurl))


def pinned_source(output, expected_sha256, source_url=None, source_archive=None):
    require(isinstance(expected_sha256, str) and re.fullmatch(r'[0-9a-f]{64}', expected_sha256),
            '--source-sha256 must be the approved archive SHA-256 (64 lowercase hex characters)')
    require(bool(source_url) != bool(source_archive), 'Choose one source URL or archive')
    if source_url:
        stream = build_opener(HTTPSRedirects()).open(https_url(source_url), timeout=30)
    else:
        stream = Path(source_archive).open('rb')
    total, checksum = 0, hashlib.sha256()
    with stream, Path(output).open('xb') as destination:
        while True:
            data = stream.read(1024 * 1024)
            if not data:
                break
            total += len(data)
            require(total <= MAX_ARCHIVE, 'HAL source archive exceeds 128 MiB')
            checksum.update(data)
            destination.write(data)
    require(checksum.hexdigest() == expected_sha256,
            'HAL source SHA-256 mismatch; no files were sent to the execution VM')


def validate_source(archive):
    """Accept only the secret-free layout produced by fleet.py package.

    Validate before sending anything over SSH. No extractall() on the controller;
    links, devices, traversal and private/runtime directories are forbidden.
    """
    require(Path(archive).stat().st_size <= MAX_ARCHIVE, 'HAL source archive exceeds 128 MiB')
    seen, files, total = set(), set(), 0
    try:
        with tarfile.open(archive, 'r:gz') as bundle:
            for entry in bundle:
                name = entry.name.rstrip('/') if entry.isdir() else entry.name
                path = PurePosixPath(name)
                require(name == path.as_posix() and not path.is_absolute()
                        and '..' not in path.parts and '\\' not in name
                        and not any(ord(c) < 32 or ord(c) == 127 for c in name), 'Unsafe source archive path')
                require(path.parts and path.parts[0] == 'hal-on-demand',
                        'Use a source archive made with fleet.py package')
                require(name not in seen and len(seen) < 100000, 'Duplicate or excessive archive entries')
                seen.add(name)
                require((entry.isfile() or entry.isdir()) and not entry.issparse(),
                        'Source archive may contain only regular files and directories')
                if len(path.parts) == 1:
                    require(entry.isdir(), 'Invalid source archive root')
                    continue
                relative = PurePosixPath(*path.parts[1:])
                require(not any(p in EXCLUDED | {'dist', '.ssh', '.aws'} or p.startswith('.venv')
                                for p in relative.parts), 'Source archive contains private or generated state')
                require(relative.suffix not in ('.pem', '.key', '.token', '.crt', '.p12', '.pfx', '.pyc')
                        and not any(p == '.env' or p.startswith('.env.') for p in relative.parts),
                        'Source archive contains credential/environment files')
                require(relative.parts[0] in SOURCE_DIRS or
                        (len(relative.parts) == 1 and entry.isfile() and
                         (relative.suffix in ('.py', '.md', '.txt', '.toml', '.lock') or
                          relative.name in ('.gitignore', '.dockerignore', '.gitattributes', 'workloads.json'))),
                        'Unexpected source archive layout')
                require(entry.size <= 32 * 1024 * 1024 and not entry.mode & 0o7000,
                        'Oversized source file or unsafe archive permissions')
                total += entry.size
                require(total <= MAX_UNPACKED, 'Unpacked HAL source exceeds 512 MiB')
                if entry.isfile():
                    files.add(relative.as_posix())
        require(REQUIRED_SOURCE <= files, 'Incomplete HAL source archive; use fleet.py package')
        require(not any(parent.as_posix() in files for name in files for parent in PurePosixPath(name).parents),
                'Conflicting file and directory paths in source archive')
    except (tarfile.TarError, EOFError) as exc:
        raise ValueError('Invalid HAL source tar.gz archive') from exc


def bootstrap_command(prefix, source_sha256, install_dependencies):
    prefix = str(prefix)
    path = PurePosixPath(prefix)
    require(prefix not in ('', '.', '/') and '..' not in path.parts and '~' not in prefix
            and not any(ord(c) < 32 or ord(c) == 127 for c in prefix),
            'Use a remote directory path without ~, parent traversal or control characters')
    require(re.fullmatch(r'[0-9a-f]{64}', source_sha256), 'Invalid source SHA-256')
    # One SSH process holds the lock across extraction, build and acceptance
    # checks. A failed bootstrap can be resumed before any service is configured.
    return '\n'.join([
        'set -eu', 'umask 077',
        'test "$(uname -s)" = Linux || { echo "HAL bootstrap requires Linux" >&2; exit 1; }',
        'sudo -n true',
        'if sudo systemctl cat hal-fleet-execution.service >/dev/null 2>&1; then',
        '  echo "Execution service already installed; use the existing maintenance/deploy procedure" >&2; exit 1',
        'fi',
        'hal_prefix=' + shlex.quote(prefix),
        'test ! -L "$hal_prefix"',
        'mkdir -p -- "$hal_prefix"',
        'cd -- "$hal_prefix"',
        'mkdir .hal-base-install.lock || { echo "HAL bootstrap already in progress; inspect it first" >&2; exit 1; }',
        'hal_lock="$PWD/.hal-base-install.lock"',
        'trap \'rmdir -- "$hal_lock"\' EXIT',
        'if test -e hal-on-demand || test -L hal-on-demand; then',
        '  test ! -L hal-on-demand && test -f hal-on-demand/.hal-base-bootstrap || {',
        '    echo "Existing directory was not created by install-hal; choose another --prefix" >&2; exit 1; }',
        'else mkdir hal-on-demand; fi',
        'cd hal-on-demand',
        'for hal_private in state tls; do',
        '  if test -e "$hal_private" || test -L "$hal_private"; then',
        '    echo "Configured execution state exists; bootstrap refuses to overwrite it" >&2; exit 1',
        '  fi',
        'done',
        'touch .hal-base-bootstrap',
        'cat > .hal-base-source.tar.gz',
        "printf '%s  %s\\n' " + source_sha256 + ' .hal-base-source.tar.gz | sha256sum --check --status',
        'tar -xzmf .hal-base-source.tar.gz --strip-components=1 --no-same-owner',
        *python_setup_commands('execution', install_dependencies),
        *execution_base_commands(install_dependencies),
        "printf '%s\\n' " + source_sha256 + ' > .hal-base-source.sha256',
    ])


def install_hal(root, inventory_path, ssh_key, install_dependencies=False, prefix='hal-fleet',
                source_url=None, source_archive=None, source_sha256=None):
    require(not (source_url and source_archive), 'Choose one source URL or archive')
    require(bool(source_url or source_archive) == bool(source_sha256),
            '--source-url/--source-archive requires --source-sha256; omit both to use this local checkout')
    info = inventory(inventory_path)
    key = Path(ssh_key).expanduser().resolve()
    require(key.is_file(), 'SSH private key file does not exist')
    with tempfile.TemporaryDirectory(prefix='hal-base-') as temporary:
        archive = Path(temporary) / 'source.tar.gz'
        if source_url or source_archive:
            pinned_source(archive, source_sha256, source_url, source_archive)
        else:
            package(root, archive)
        validate_source(archive)
        raw = archive.read_bytes()
        sha256 = digest(raw)
        command = bootstrap_command(prefix, sha256, install_dependencies)
        print('Installing the native HAL base on ' + info['vms']['execution']['ip'] +
              '; source SHA-256: ' + sha256, flush=True)
        remote_command(info, key, 'execution', command, data=raw, strict=True)
        base = str(PurePosixPath(prefix) / 'hal-on-demand')
        build = parse(remote_command(info, key, 'execution',
                      'cat -- ' + shlex.quote(base + '/dist/build.json'), capture=True, strict=True))
        return dict(status='hal_base_installed', execution_host=info['vms']['execution']['ip'],
                    remote_directory=base, source_sha256=sha256, build=build,
                    source='https' if source_url else ('archive' if source_archive else 'local-checkout'),
                    agent_deployed=False, attestation_verified=False,
                    next='Configure execution TLS and trusted orchestrator key, then verify attestation with agent-deploy.')
