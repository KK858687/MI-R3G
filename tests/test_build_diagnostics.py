"""Isolated tests for build.sh's inline collector; never run prepare or a build."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


BUILD_SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'build.sh'
SCRIPT = BUILD_SCRIPT.read_text(encoding='utf-8')
COLLECTOR = re.search(
    r'    python3 - "\$PROJECT_ROOT" "\$BUILD_DIR" "\$DIAGNOSTICS" "\$rc" '
    r'"\$VERIFIED" "\$STARTED" <<\'PY\'\n(.*?)\nPY\n', SCRIPT, re.S,
).group(1)
NAMED_METADATA = {
    'tmp/.packageinfo': ('packageinfo', 24),
    'tmp/.config-package.in': ('config-package.in', 24),
    'tmp/.config-target.in': ('config-target.in', 32),
    'tmp/.config-feeds.in': ('config-feeds.in', 1),
    'tmp/.targetinfo': ('targetinfo', 4),
    'Config.in': ('Config.in', 1),
    'config/Config-build.in': ('Config-build.in', 1),
    'config/Config-devel.in': ('Config-devel.in', 1),
    'config/Config-images.in': ('Config-images.in', 1),
    'config/Config-kernel.in': ('Config-kernel.in', 1),
    'scripts/package-metadata.pl': ('package-metadata.pl', 1),
    'scripts/metadata.pm': ('metadata.pm', 1),
    'scripts/target-metadata.pl': ('target-metadata.pl', 1),
    'include/toplevel.mk': ('toplevel.mk', 1),
    'include/scan.mk': ('scan.mk', 1),
    'include/package-dumpinfo.mk': ('package-dumpinfo.mk', 1),
}


class BuildDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='r3g-collector-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project = self.root / 'project'
        self.build = self.root / 'build'
        self.out = self.root / 'diagnostics'
        for path in (self.project, self.build, self.out):
            path.mkdir()
        self.put(self.project, 'config/sources.lock.json', b'{"pin":"unchanged"}\n')
        self.put(self.project, 'config/r3g.config', b'CONFIG_TARGET_ramips=y\n')
        self.put(self.build, '.config', b'CONFIG_PACKAGE_r3g-ui=y\n')
        self.put(self.build, '.r3g-build/prepared.json', b'{"prepared":"original"}\n')
        self.put(self.build, '.r3g-build/config-verification.json', b'{"original":true}\n')
        self.put(self.build, '.r3g-build/feeds.actual.buildinfo', b'feed original\n')
        self.put(self.build, '.r3g-build/source-revision.txt', b'original revision\n')
        self.put(self.out, 'build.log', b'original build log\n')
        self.put(self.out, 'artifact-verification.json', b'{"original_artifact_report":true}\n')

    @staticmethod
    def put(root, relative, data):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def link(self, target, link, directory=False):
        link.parent.mkdir(parents=True, exist_ok=True)
        try:
            link.symlink_to(target, target_is_directory=directory)
        except (OSError, NotImplementedError) as exc:
            self.skipTest('host symlinks unavailable: ' + str(exc))

    def collect(self, rc=79, verified=0, build=None):
        # -I ignores host PYTHONPATH/site customizations; arguments are only temp paths.
        return subprocess.run(
            [sys.executable, '-I', '-c', COLLECTOR, str(self.project),
             str(build or self.build), str(self.out), str(rc), str(verified),
             '2027-01-01T00:00:00Z'],
            capture_output=True, text=True, timeout=30,
        )

    def manifest(self):
        return json.loads((self.out / 'graph-metadata-manifest.json').read_text(encoding='utf-8'))

    def records(self):
        return {item['source_relative_path']: item for item in self.manifest()['files']}

    def result(self):
        return json.loads((self.out / 'build-result.json').read_text(encoding='utf-8'))

    def assert_budget_case(self, relative, length, copied):
        # Sparse fixture creation is allowed; both collector and assertions hash
        # the real bytes read, including holes and nonzero first/last markers.
        path = self.build / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as handle:
            handle.write(b'synthetic-metadata-boundary\n')
            handle.truncate(length)
            handle.seek(length - 1)
            handle.write(b'!')
        with path.open('rb') as handle:
            original_hash = hashlib.file_digest(handle, 'sha256').hexdigest()
        completed = self.collect()
        self.assertEqual(completed.returncode, 0 if copied else 1, completed.stderr)
        records = self.records()
        self.assertEqual(set(records), set(NAMED_METADATA))
        self.assertEqual(len(records), 16)
        self.assertEqual(sum(item['max_bytes'] for item in records.values()), 96 * 1024**2)
        item = records[relative]
        name, mib = NAMED_METADATA[relative]
        self.assertEqual(item['max_bytes'], mib * 1024**2)
        self.assertEqual(item['destination_relative_path'], 'graph-metadata/' + name)
        self.assertEqual(item['length'], length)
        destination = self.out / item['destination_relative_path']
        if copied:
            self.assertEqual(item['status'], 'copied')
            self.assertEqual(item['sha256'], original_hash)
            self.assertEqual(destination.stat().st_size, length)
            with destination.open('rb') as handle:
                self.assertEqual(hashlib.file_digest(handle, 'sha256').hexdigest(), original_hash)
            self.assertEqual(self.manifest()['collection_errors'], [])
        else:
            self.assertEqual(item['status'], 'omitted')
            self.assertEqual(item['reason'], 'size_limit')
            self.assertIsNone(item['sha256'])
            self.assertFalse(destination.exists())
            self.assertEqual(len(self.manifest()['collection_errors']), 1)
            self.assertEqual(self.manifest()['collection_errors'][0]['source_relative_path'], relative)
        self.assertEqual(path.stat().st_size, length)
        with path.open('rb') as handle:
            self.assertEqual(hashlib.file_digest(handle, 'sha256').hexdigest(), original_hash)
        self.assertFalse(self.manifest()['named_capture_complete'])
        self.assertFalse(self.manifest()['full_graph_verified'])
        self.assertEqual(self.result()['exit_code'], 79)
        self.assertFalse(self.result()['artifacts_verified'])

    def test_fixed_sixteen_name_ninety_six_mib_budget(self):
        self.assertEqual(len(NAMED_METADATA), 16)
        self.assertEqual(sum(mib for _, mib in NAMED_METADATA.values()), 96)
        revised = {'tmp/.packageinfo': 24, 'tmp/.config-package.in': 24,
                   'tmp/.config-target.in': 32, 'tmp/.targetinfo': 4}
        self.assertEqual({name: mib for name, (_, mib) in NAMED_METADATA.items() if name in revised}, revised)
        self.assertEqual(sum(mib == 1 for _, mib in NAMED_METADATA.values()), 12)

    def test_packageinfo_exact_twenty_four_mib_copied(self):
        self.assert_budget_case('tmp/.packageinfo', 24 * 1024**2, copied=True)

    def test_packageinfo_twenty_four_mib_plus_one_omitted(self):
        self.assert_budget_case('tmp/.packageinfo', 24 * 1024**2 + 1, copied=False)

    def test_config_package_exact_twenty_four_mib_copied(self):
        self.assert_budget_case('tmp/.config-package.in', 24 * 1024**2, copied=True)

    def test_config_package_twenty_four_mib_plus_one_omitted(self):
        self.assert_budget_case('tmp/.config-package.in', 24 * 1024**2 + 1, copied=False)

    def test_config_target_exact_thirty_two_mib_copied(self):
        self.assert_budget_case('tmp/.config-target.in', 32 * 1024**2, copied=True)

    def test_config_target_thirty_two_mib_plus_one_omitted(self):
        self.assert_budget_case('tmp/.config-target.in', 32 * 1024**2 + 1, copied=False)

    def test_targetinfo_exact_four_mib_copied(self):
        self.assert_budget_case('tmp/.targetinfo', 4 * 1024**2, copied=True)

    def test_targetinfo_four_mib_plus_one_omitted(self):
        self.assert_budget_case('tmp/.targetinfo', 4 * 1024**2 + 1, copied=False)

    def test_config_target_build218_measured_size_copied_synthetic_only(self):
        # Reproduce the observed size, not the missing upstream file's contents.
        self.assert_budget_case('tmp/.config-target.in', 28156980, copied=True)

    def test_exact_fixed_allowlist_bytes_hashes_and_no_full_graph_claim(self):
        originals = {}
        for relative in NAMED_METADATA:
            data = ('synthetic only: ' + relative + ' 中文\n').encode('utf-8') + b'\x00\xff'
            originals[relative] = self.put(self.build, relative, data).read_bytes()
        completed = self.collect()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        manifest = self.manifest()
        self.assertEqual(manifest['source_root'], 'BUILD_DIR')
        self.assertTrue(manifest['named_capture_complete'])
        self.assertFalse(manifest['full_graph_verified'])
        records = self.records()
        self.assertEqual(set(records), set(NAMED_METADATA))
        self.assertEqual(sum(item['max_bytes'] for item in records.values()), 96 * 1024**2)
        self.assertEqual(len({item['destination_relative_path'] for item in records.values()}), 16)
        for relative, (name, mib) in NAMED_METADATA.items():
            item = records[relative]
            self.assertEqual(item['destination_relative_path'], 'graph-metadata/' + name)
            self.assertEqual(item['max_bytes'], mib * 1024**2)
            self.assertEqual(item['status'], 'copied')
            self.assertEqual(item['length'], len(originals[relative]))
            self.assertEqual(item['sha256'], hashlib.sha256(originals[relative]).hexdigest())
            self.assertEqual((self.out / item['destination_relative_path']).read_bytes(), originals[relative])
            self.assertEqual((self.build / relative).read_bytes(), originals[relative])

    def test_missing_inputs_recorded_without_fabricated_empty_files(self):
        completed = self.collect()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertFalse(self.manifest()['named_capture_complete'])
        self.assertFalse((self.out / 'graph-metadata').exists())
        self.assertEqual(set(self.records()), set(NAMED_METADATA))
        for item in self.records().values():
            self.assertEqual(item['status'], 'missing')
            self.assertIsNone(item['length'])
            self.assertIsNone(item['sha256'])

    def test_preserves_existing_provenance_config_target_metadata_and_logs(self):
        for name in ('config.buildinfo', 'feeds.buildinfo', 'version.buildinfo', 'profiles.json', 'test.manifest'):
            self.put(self.build, 'bin/targets/ramips/mt7621/' + name, name.encode('ascii'))
        self.put(self.build, 'logs/subdir/compile.txt', b'compile trace\n')
        self.put(self.build, '.r3g-build/logs/defconfig.log', b'recursive dependency\n')
        self.assertEqual(self.collect().returncode, 0)
        pairs = [
            (self.project, 'config/sources.lock.json', 'sources.lock.json'),
            (self.project, 'config/r3g.config', 'r3g.config'),
            (self.build, '.config', 'build.config'),
            (self.build, '.r3g-build/prepared.json', 'sources.actual.json'),
            (self.build, '.r3g-build/config-verification.json', 'config-verification.json'),
            (self.build, '.r3g-build/feeds.actual.buildinfo', 'feeds.actual.buildinfo'),
            (self.build, '.r3g-build/source-revision.txt', 'source-revision.txt'),
            (self.build, 'logs/subdir/compile.txt', 'openwrt-logs/subdir/compile.txt'),
            (self.build, '.r3g-build/logs/defconfig.log', 'prepare-logs/defconfig.log'),
        ]
        for name in ('config.buildinfo', 'feeds.buildinfo', 'version.buildinfo', 'profiles.json', 'test.manifest'):
            pairs.append((self.build, 'bin/targets/ramips/mt7621/' + name, name))
        for root, relative, name in pairs:
            self.assertEqual((root / relative).read_bytes(), (self.out / name).read_bytes())
        self.assertEqual((self.out / 'build.log').read_bytes(), b'original build log\n')
        self.assertEqual((self.out / 'artifact-verification.json').read_bytes(), b'{"original_artifact_report":true}\n')

    def test_no_arbitrary_tree_keys_rootfs_raw_bin_or_dynamic_config_sources(self):
        secret = b'NEVER-COPY-THIS-SYNTHETIC-SECRET'
        for name in ('tmp/private.key', 'tmp/.packageinfo.extra', 'private.key',
                     'rootfs/etc/shadow', 'bin/targets/ramips/mt7621/firmware.bin',
                     'bin/targets/ramips/mt7621/signing.key', 'package/random/Config.in',
                     'feeds/random/Makefile', 'config/not-allowlisted.in'):
            self.put(self.build, name, secret)
        self.put(self.build, 'Config.in', b'source "config/not-allowlisted.in"\n')
        self.assertEqual(self.collect().returncode, 0)
        for path in self.out.rglob('*'):
            if path.is_file():
                self.assertNotIn(secret, path.read_bytes(), str(path))
        self.assertEqual(list((self.out / 'graph-metadata').iterdir()), [self.out / 'graph-metadata/Config.in'])

    def test_oversize_named_file_is_omitted_without_empty_copy(self):
        path = self.build / 'tmp/.packageinfo'
        path.parent.mkdir()
        with path.open('wb') as handle:
            handle.truncate(32 * 1024**2 + 1)
        self.assertEqual(self.collect().returncode, 1)
        item = self.records()['tmp/.packageinfo']
        self.assertEqual(item['status'], 'omitted')
        self.assertEqual(item['reason'], 'size_limit')
        self.assertEqual(item['length'], 32 * 1024**2 + 1)
        self.assertIsNone(item['sha256'])
        self.assertFalse((self.out / item['destination_relative_path']).exists())
        self.assertFalse(self.manifest()['named_capture_complete'])
        self.assertTrue(self.manifest()['collection_errors'])
        self.assertEqual(self.result()['exit_code'], 79)
        self.assertFalse(self.result()['artifacts_verified'])

    def test_leaf_symlink_is_rejected_even_with_valid_outside_content(self):
        source = self.put(self.root, 'outside-packageinfo', b'secret outside')
        self.link(source, self.build / 'tmp/.packageinfo')
        self.assertEqual(self.collect().returncode, 1)
        self.assertEqual(self.records()['tmp/.packageinfo']['status'], 'rejected')
        self.assertFalse((self.out / 'graph-metadata/packageinfo').exists())

    def test_broken_leaf_symlink_is_rejected_not_reported_missing(self):
        self.link(self.root / 'does-not-exist', self.build / 'tmp/.packageinfo')
        self.assertEqual(self.collect().returncode, 1)
        self.assertEqual(self.records()['tmp/.packageinfo']['status'], 'rejected')

    def test_parent_symlink_outside_build_is_rejected(self):
        outside = self.root / 'outside'
        self.put(outside, '.packageinfo', b'outside graph')
        self.put(outside, '.config-package.in', b'outside config')
        self.link(outside, self.build / 'tmp', directory=True)
        self.assertEqual(self.collect().returncode, 1)
        for relative in ('tmp/.packageinfo', 'tmp/.config-package.in'):
            self.assertEqual(self.records()[relative]['status'], 'rejected')
        self.assertFalse((self.out / 'graph-metadata').exists())

    def test_parent_symlink_inside_build_is_also_rejected(self):
        real = self.build / 'real-tmp'
        self.put(real, '.packageinfo', b'inside but symlinked')
        self.link(real, self.build / 'tmp', directory=True)
        self.assertEqual(self.collect().returncode, 1)
        self.assertEqual(self.records()['tmp/.packageinfo']['status'], 'rejected')

    def test_symlinked_build_root_is_rejected(self):
        alias = self.root / 'build-alias'
        self.put(self.build, 'tmp/.packageinfo', b'not via root link')
        self.link(self.build, alias, directory=True)
        self.assertEqual(self.collect(build=alias).returncode, 1)
        self.assertEqual(self.records()['tmp/.packageinfo']['status'], 'rejected')
        self.assertFalse((self.out / 'build.config').exists())
        self.assertEqual(self.result()['exit_code'], 79)

    def test_named_directory_rejected_instead_of_copied(self):
        (self.build / 'tmp/.packageinfo').mkdir(parents=True)
        self.assertEqual(self.collect().returncode, 1)
        self.assertEqual(self.records()['tmp/.packageinfo']['status'], 'rejected')
        self.assertFalse((self.out / 'graph-metadata/packageinfo').exists())

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'host has no POSIX FIFO')
    def test_fifo_rejected_without_blocking(self):
        (self.build / 'tmp').mkdir()
        os.mkfifo(self.build / 'tmp/.packageinfo')
        self.assertEqual(self.collect().returncode, 1)
        self.assertEqual(self.records()['tmp/.packageinfo']['status'], 'rejected')

    def test_legacy_provenance_parent_symlink_not_followed(self):
        # Replace only this synthetic prepared directory, never host /etc.
        for path in (self.build / '.r3g-build').iterdir():
            path.unlink()
        (self.build / '.r3g-build').rmdir()
        outside = self.root / 'outside-prepared'
        self.put(outside, 'prepared.json', b'outside prepared data')
        self.link(outside, self.build / '.r3g-build', directory=True)
        self.assertEqual(self.collect().returncode, 1)
        self.assertFalse((self.out / 'sources.actual.json').exists())
        self.assertEqual((self.out / 'build.config').read_bytes(), (self.build / '.config').read_bytes())
        self.assertTrue(self.manifest()['collection_errors'])

    def test_target_parent_symlink_does_not_copy_bin_metadata(self):
        outside = self.root / 'outside-bin'
        self.put(outside, 'config.buildinfo', b'outside target')
        self.put(outside, 'test.manifest', b'outside manifest')
        self.link(outside, self.build / 'bin/targets/ramips/mt7621', directory=True)
        self.assertEqual(self.collect().returncode, 1)
        self.assertFalse((self.out / 'config.buildinfo').exists())
        self.assertFalse((self.out / 'test.manifest').exists())

    def test_log_nested_symlink_is_not_traversed_and_other_log_survives(self):
        outside = self.root / 'outside-logs'
        self.put(outside, 'private.log', b'outside log secret')
        self.link(outside, self.build / 'logs/nested-link', directory=True)
        self.put(self.build, 'logs/ordinary.log', b'ordinary log')
        self.assertEqual(self.collect().returncode, 1)
        self.assertFalse((self.out / 'openwrt-logs/nested-link').exists())
        self.assertEqual((self.out / 'openwrt-logs/ordinary.log').read_bytes(), b'ordinary log')

    def test_copy_collision_is_explicit_and_does_not_lose_other_metadata(self):
        data = b'synthetic package graph'
        self.put(self.build, 'tmp/.packageinfo', data)
        self.put(self.build, 'tmp/.config-package.in', b'next entry survives')
        self.put(self.out, 'graph-metadata/packageinfo', b'preexisting evidence')
        completed = self.collect()
        self.assertEqual(completed.returncode, 1)
        self.assertIn('FileExistsError', completed.stderr)
        record = self.records()['tmp/.packageinfo']
        self.assertEqual(record['status'], 'error')
        self.assertEqual(record['sha256'], hashlib.sha256(data).hexdigest())
        self.assertEqual(record['length'], len(data))
        self.assertEqual((self.out / 'graph-metadata/packageinfo').read_bytes(), b'preexisting evidence')
        self.assertEqual(self.records()['tmp/.config-package.in']['status'], 'copied')
        self.assertEqual((self.out / 'sources.actual.json').read_bytes(), (self.build / '.r3g-build/prepared.json').read_bytes())
        self.assertEqual(self.result()['exit_code'], 79)

    def test_destination_directory_symlink_rejected(self):
        outside = self.root / 'outside-dest'
        outside.mkdir()
        self.link(outside, self.out / 'graph-metadata', directory=True)
        self.put(self.build, 'tmp/.packageinfo', b'must not write outside')
        self.assertEqual(self.collect().returncode, 1)
        self.assertEqual(self.records()['tmp/.packageinfo']['status'], 'rejected')
        self.assertEqual(list(outside.iterdir()), [])

    def test_manifest_collision_not_overwritten_or_reported_success(self):
        self.put(self.out, 'graph-metadata-manifest.json', b'preexisting manifest')
        completed = self.collect()
        self.assertEqual(completed.returncode, 1)
        self.assertIn('graph-metadata-manifest.json', completed.stderr)
        self.assertEqual((self.out / 'graph-metadata-manifest.json').read_bytes(), b'preexisting manifest')
        self.assertEqual(self.result()['exit_code'], 79)

    def test_result_collision_is_explicit_and_cannot_replace_existing_record(self):
        self.put(self.out, 'build-result.json', b'preexisting result evidence')
        completed = self.collect()
        self.assertEqual(completed.returncode, 1)
        self.assertIn('build-result.json', completed.stderr)
        self.assertEqual((self.out / 'build-result.json').read_bytes(), b'preexisting result evidence')
        self.assertTrue(self.manifest()['collection_errors'])

    def test_metadata_destination_file_symlink_does_not_overwrite_outside(self):
        outside = self.put(self.root, 'outside-destination', b'outside must survive')
        self.link(outside, self.out / 'graph-metadata/packageinfo')
        self.put(self.build, 'tmp/.packageinfo', b'new synthetic metadata')
        self.assertEqual(self.collect().returncode, 1)
        self.assertEqual(self.records()['tmp/.packageinfo']['status'], 'error')
        self.assertEqual(outside.read_bytes(), b'outside must survive')
        self.assertEqual(self.result()['exit_code'], 79)

    def test_legacy_destination_collision_records_error_and_keeps_failure_result(self):
        self.put(self.out, 'sources.actual.json', b'prior evidence')
        completed = self.collect(rc=42, verified=1)
        self.assertEqual(completed.returncode, 1)
        self.assertEqual((self.out / 'sources.actual.json').read_bytes(), b'prior evidence')
        self.assertIn('.r3g-build/prepared.json', completed.stderr)
        self.assertEqual(self.result()['exit_code'], 42)
        self.assertFalse(self.result()['artifacts_verified'])

    def test_result_preserves_original_failure_even_if_verified_was_one(self):
        self.assertEqual(self.collect(rc=143, verified=1).returncode, 0)
        result = self.result()
        self.assertEqual(result['exit_code'], 143)
        self.assertFalse(result['artifacts_verified'])
        self.assertFalse(result['runtime_tested'])
        self.assertFalse(result['official_stable_guarantee'])

    def test_success_result_still_requires_verified_one(self):
        self.assertEqual(self.collect(rc=0, verified=0).returncode, 0)
        self.assertFalse(self.result()['artifacts_verified'])

    def test_success_result_retains_verified_semantics(self):
        self.assertEqual(self.collect(rc=0, verified=1).returncode, 0)
        self.assertTrue(self.result()['artifacts_verified'])

    def test_shell_trap_exit_github_output_and_build_gates_remain_explicit(self):
        # Shell is not executed here (Windows may have no Bash). This static
        # assertion complements the isolated Python result/error-path tests.
        wrapper = SCRIPT.split('collect_diagnostics() {', 1)[1].split('\ndisk_budget()', 1)[0]
        self.assertIn('    local rc=$?\n    trap - EXIT INT TERM\n    set +e\n', wrapper)
        self.assertIn('    local diagnostics_rc=$?\n', wrapper)
        self.assertIn('preserving original build exit $rc.', wrapper)
        self.assertIn('if [[ $VERIFIED == 1 && $rc == 0 ]]; then', wrapper)
        self.assertIn("echo 'verified=true' >> \"$GITHUB_OUTPUT\"", wrapper)
        self.assertIn("echo 'verified=false' >> \"$GITHUB_OUTPUT\"", wrapper)
        self.assertTrue(wrapper.rstrip().endswith("trap 'exit 143' TERM"))
        self.assertIn('    exit "$rc"\n}\ntrap collect_diagnostics EXIT', wrapper)
        self.assertIn("trap 'exit 130' INT", wrapper)
        tail = SCRIPT.split('\ndisk_budget()', 1)[1]
        self.assertIn('bash "$PROJECT_ROOT/scripts/prepare.sh" "$BUILD_DIR"', tail)
        self.assertIn('flock -n 9 ||', tail)
        self.assertIn('make -C "$BUILD_DIR" -j"$JOBS" V=s BUILD_LOG=1', tail)
        self.assertLess(tail.index('scripts/verify-artifacts.py'), tail.index('\nVERIFIED=1\n'))


if __name__ == '__main__':
    unittest.main()
