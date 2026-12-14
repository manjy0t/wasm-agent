#!/usr/bin/env python3
"""HAL bootstrap safety and flow tests; no real SSH, package install or VM changes."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.request import Request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import fleet
from hal_fleet import hal_base
from hal_fleet.common import Error, digest
from hal_fleet.install import package


class HalBaseFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='hal-base-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        for name in hal_base.REQUIRED_SOURCE:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('reviewed source\n')
        self.archive = self.root / 'source.tar.gz'
        package(self.source, self.archive)
        self.sha256 = digest(self.archive.read_bytes())
        self.inventory = self.root / 'inventory.json'
        self.inventory.write_text(json.dumps({'vms': {
            role: {'ip': '192.0.2.' + str(i), 'ssh_user': 'ubuntu'}
            for i, role in enumerate(('identity', 'files', 'execution', 'management'), 1)}}))
        self.key = self.root / 'ssh-key'
        self.key.write_text('test fixture, never read or uploaded')


class SourceTest(HalBaseFixture):
    def test_existing_package_layout_is_supported(self):
        hal_base.validate_source(self.archive)
        # Also validate the actual repository to catch additions to packaging.
        actual = self.root / 'actual.tar.gz'
        package(ROOT, actual)
        hal_base.validate_source(actual)

    def test_malformed_incomplete_and_unsafe_archives_are_rejected(self):
        for name, kind, mode in (
            ('../escape.py', tarfile.REGTYPE, 0o644),
            ('/hal-on-demand/build.py', tarfile.REGTYPE, 0o644),
            ('hal-on-demand/src/../../escape.py', tarfile.REGTYPE, 0o644),
            ('hal-on-demand/src/alias.rs', tarfile.SYMTYPE, 0o644),
            ('hal-on-demand/src/link.rs', tarfile.LNKTYPE, 0o644),
            ('hal-on-demand/src/device', tarfile.CHRTYPE, 0o644),
            ('hal-on-demand/state/owner.json', tarfile.REGTYPE, 0o600),
            ('hal-on-demand/tls/execution.key', tarfile.REGTYPE, 0o600),
            ('hal-on-demand/.ssh/authorized_keys', tarfile.REGTYPE, 0o600),
            ('hal-on-demand/src/.env', tarfile.REGTYPE, 0o600),
            ('hal-on-demand/src/evil.rs', tarfile.REGTYPE, 0o4755),
            ('hal-on-demand/build.py', tarfile.REGTYPE, 0o644),  # duplicate
        ):
            with self.subTest(name=name):
                path = self.root / 'bad.tar.gz'
                with tarfile.open(self.archive) as source, tarfile.open(path, 'w:gz') as target:
                    for entry in source:
                        target.addfile(entry, source.extractfile(entry))
                    extra = tarfile.TarInfo(name)
                    extra.type, extra.mode = kind, mode
                    extra.linkname = '/tmp/outside'
                    target.addfile(extra)
                with self.assertRaises((Error, ValueError)):
                    hal_base.validate_source(path)
        path.write_bytes(b'not a tar')
        with self.assertRaisesRegex(ValueError, 'Invalid HAL source'):
            hal_base.validate_source(path)
        with tarfile.open(path, 'w:gz') as target:
            target.addfile(tarfile.TarInfo('hal-on-demand/build.py'))
        with self.assertRaisesRegex(Error, 'Incomplete'):
            hal_base.validate_source(path)

    def test_download_checks_https_redirects_hash_and_size(self):
        raw = self.archive.read_bytes()
        destination = self.root / 'download.tar.gz'
        with patch.object(hal_base, 'build_opener') as opener:
            opener.return_value.open.return_value = io.BytesIO(raw)
            hal_base.pinned_source(destination, self.sha256, source_url='https://releases.example/source.tar.gz')
            self.assertEqual(destination.read_bytes(), raw)
            opener.return_value.open.assert_called_once_with('https://releases.example/source.tar.gz', timeout=30)
        for value in ('http://example.test/a', 'file:///tmp/a', 'https://user:pass@example.test/a'):
            with self.subTest(url=value), self.assertRaises(Error):
                hal_base.https_url(value)
        with self.assertRaises(Error):
            hal_base.HTTPSRedirects().redirect_request(
                Request('https://example.test/a'), None, 302, 'Found', {}, 'http://example.test/a')
        for expected, limit, error in (('0' * 64, hal_base.MAX_ARCHIVE, 'mismatch'),
                                       (self.sha256, 1, 'exceeds')):
            destination.unlink()
            with patch.object(hal_base, 'MAX_ARCHIVE', limit), self.assertRaisesRegex(Error, error):
                hal_base.pinned_source(destination, expected, source_archive=self.archive)

    def test_bad_pin_never_contacts_execution(self):
        with patch.object(hal_base, 'remote_command') as ssh, self.assertRaisesRegex(Error, 'mismatch'):
            hal_base.install_hal(self.source, self.inventory, self.key,
                                 source_archive=self.archive, source_sha256='0' * 64)
        ssh.assert_not_called()

    def test_only_execution_is_contacted_and_existing_deploy_is_not_called(self):
        for source in ({}, {'source_archive': self.archive, 'source_sha256': self.sha256},
                       {'source_url': 'https://releases.example/source.tar.gz', 'source_sha256': self.sha256}):
            with self.subTest(source=source), patch.object(hal_base, 'remote_command') as ssh, \
                    patch.object(hal_base, 'build_opener') as opener, \
                    patch('hal_fleet.install.deploy') as deploy, redirect_stdout(io.StringIO()):
                opener.return_value.open.return_value = io.BytesIO(self.archive.read_bytes())
                ssh.side_effect = [None, '{"rustc": "fixture", "hal-agent-runner": {"sha256": "fixture"}}']
                result = hal_base.install_hal(self.source, self.inventory, self.key, **source)
                self.assertEqual(result['status'], 'hal_base_installed')
                self.assertFalse(result['agent_deployed'])
                self.assertFalse(result['attestation_verified'])
                self.assertEqual(len(ssh.call_args_list), 2)
                for call in ssh.call_args_list:
                    self.assertEqual(call.args[2], 'execution')
                    self.assertTrue(call.kwargs['strict'])
                raw = ssh.call_args_list[0].kwargs['data']
                self.assertEqual(digest(raw), result['source_sha256'])
                self.assertNotIn(b'test fixture, never read or uploaded', raw)
                deploy.assert_not_called()

    def test_cli_passes_download_and_destination_options(self):
        args = ['fleet.py', 'install-hal', '--inventory', str(self.inventory), '--ssh-key', str(self.key),
                '--source-url', 'https://example.test/base.tar.gz', '--source-sha256', self.sha256,
                '--prefix', 'base-copy', '--install-dependencies']
        with patch.object(sys, 'argv', args), patch.object(hal_base, 'install_hal', return_value={}) as install, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(fleet.main(), 0)
        install.assert_called_once_with(ROOT, self.inventory, self.key, True, 'base-copy',
                                        'https://example.test/base.tar.gz', None, self.sha256)


@unittest.skipUnless(os.name == 'posix', 'Remote bootstrap executes a Linux/POSIX shell')
class RemoteBootstrapTest(HalBaseFixture):
    # Execute the real extraction/guards in a temp directory. Replace only Linux
    # service/build operations, so failure ordering and shell quoting are tested.
    STUBS = '''
uname() { echo Linux; }
sudo() {
  case "$*" in
    '-n true') return 0 ;;
    'systemctl cat hal-fleet-execution.service') return "${HAL_TEST_SERVICE_STATUS:-1}" ;;
    *) return 99 ;;
  esac
}
'''

    def run_remote(self, *, payload=None, failure=False, service=False):
        prefix = self.root / "remote path's $name; literal"
        archive = self.archive.read_bytes()
        with patch.object(hal_base, 'python_setup_commands', return_value=['printf python >> build-order']), \
                patch.object(hal_base, 'execution_base_commands',
                             return_value=['exit 17'] if failure else ['printf native >> build-order']):
            command = hal_base.bootstrap_command(str(prefix), digest(archive), False)
        check = ('import hashlib,sys; from pathlib import Path; expected,path=sys.stdin.read().split(); '
                 'sys.exit(0 if hashlib.sha256(Path(path).read_bytes()).hexdigest()==expected else 1)')
        checksum_stub = 'sha256sum() { ' + shlex.quote(sys.executable) + ' -c ' + shlex.quote(check) + '; }\n'
        result = subprocess.run(['/bin/sh', '-c', self.STUBS + checksum_stub + command],
                                input=archive if payload is None else payload, capture_output=True,
                                env=dict(os.environ, HAL_TEST_SERVICE_STATUS='0' if service else '1'))
        return result, prefix / 'hal-on-demand'

    def test_success_and_resume_preserve_directory_and_build_in_order(self):
        result, base = self.run_remote()
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual((base / 'build-order').read_text(), 'pythonnative')
        self.assertEqual((base / 'build.py').read_text(), 'reviewed source\n')
        self.assertFalse((base.parent / '.hal-base-install.lock').exists())
        result, _ = self.run_remote()
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual((base / 'build-order').read_text(), 'pythonnativepythonnative')

    def test_rejects_installed_service_or_configured_state(self):
        result, base = self.run_remote(service=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(base.exists())
        self.run_remote()
        (base / 'state').mkdir()
        (base / 'state/key.json').write_text('must stay intact')
        result, _ = self.run_remote()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((base / 'state/key.json').read_text(), 'must stay intact')
        self.assertEqual((base / 'build-order').read_text(), 'pythonnative')

    def test_rejects_unknown_existing_directory_or_concurrent_install(self):
        _, base = self.run_remote()
        (base / '.hal-base-bootstrap').unlink()
        result, _ = self.run_remote()
        self.assertNotEqual(result.returncode, 0)
        (base / '.hal-base-bootstrap').touch()
        (base.parent / '.hal-base-install.lock').mkdir()
        result, _ = self.run_remote()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((base / 'build-order').read_text(), 'pythonnative')

    def test_transfer_corruption_and_build_failure_stop_without_success_marker(self):
        result, base = self.run_remote(payload=b'changed bytes')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((base / 'build.py').exists())
        result, _ = self.run_remote(failure=True)
        self.assertEqual(result.returncode, 17)
        self.assertFalse((base / '.hal-base-source.sha256').exists())
        self.assertFalse((base.parent / '.hal-base-install.lock').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
