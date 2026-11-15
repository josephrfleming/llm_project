import base64
import hashlib
import json
import unittest
from unittest.mock import patch
import zipfile
from launcher import ROOT,VENDOR
from launcher.binding import check_source,check_dependencies,source_inventory,pin,V002_ZIP,V002_SOURCE
from launcher.storage import read_json,read_bytes,new_run_directory,digest
from launcher.publication import stage,selected_paths
from launcher import credentials,engine
from launcher.protocol import specification,cells
from efs_bridge import wire,accounting
from .helpers import path

class PackageTests(unittest.TestCase):
    def test_v002_archive_and_169_baseline_files_preserved(self):
        check=check_dependencies();self.assertEqual(check['v002_zip_sha256'],V002_ZIP)
        count=sum(1 for p in (VENDOR/'baseline_009').rglob('*') if p.is_file())
        self.assertEqual(count,169)
        with zipfile.ZipFile(ROOT/'checkpoint/EFS_PROVIDER_BRIDGE_V002.zip') as z:
            for p in (VENDOR/'baseline_009').rglob('*'):
                if p.is_file():self.assertEqual(p.read_bytes(),z.read('EFS_PROVIDER_BRIDGE_V002/'+p.relative_to(VENDOR).as_posix()))

    def test_source_lock_covers_current_source_exactly(self):
        self.assertEqual(check_source()['source_inventory_sha256'],pin(source_inventory()))

    def test_source_lock_mismatch_rejected(self):
        from launcher import binding
        real=binding.read_json
        def changed(p):
            value=real(p)
            if p.name=='SOURCE_LOCK.json':value['source_inventory_sha256']='0'*64
            return value
        with patch('launcher.binding.read_json',side_effect=changed):
            with self.assertRaises(ValueError):check_source()

    def test_prepare_protocol_preserves_money_and_request_bounds(self):
        spec=specification();p=spec['policy']
        self.assertEqual(accounting.reservation_usd(p),'0.213216')
        self.assertEqual(p['new_admission_cap_usd'],'11.00');self.assertEqual(p['max_generation_requests'],48)
        self.assertEqual(p['historical_hold_usd'],'23.28');self.assertEqual(p['unresolved_historical_usage'],['004'])
        self.assertEqual(p['request_seconds'],90);self.assertEqual(p['trajectory_seconds'],360);self.assertEqual(p['whole_run_seconds'],5400)
        self.assertEqual(spec['automatic_retries'],0);self.assertEqual(spec['count_requests'],0)

    def test_all_initial_requests_preserve_pinned_provider_shape(self):
        for cell in cells():
            iface=engine.make_interface(cell['scenario']);prepared=wire.prepare(iface,wire.initial_history(iface))
            req=wire.request_value(prepared)
            self.assertEqual(req['model'],'gpt-5.4-mini-2026-03-17');self.assertIs(req['store'],False)
            self.assertIs(req['stream'],False);self.assertIs(req['parallel_tool_calls'],False)
            self.assertEqual(req['service_tier'],'default');self.assertEqual(req['max_output_tokens'],2048)
            self.assertTrue(all(x['strict'] is False for x in req['tools']))

    def test_publication_allowlist_excludes_run_state_and_archive(self):
        paths=selected_paths()
        self.assertIn('launcher/authority.py',paths)
        self.assertFalse(any(x.startswith(('scratch/','checkpoint/','evidence/')) for x in paths))
        self.assertFalse(any(x.endswith(('.zip','auth.json','.pcap')) for x in paths))

    def test_stage_checkpoint_has_no_git_or_network_actions(self):
        result=stage(path('publication'))
        self.assertEqual(result['github_writes'],0);self.assertEqual(result['git_commands_executed'],0)
        with zipfile.ZipFile(result['zip_path']) as z:
            self.assertEqual(len(z.namelist()),len(selected_paths()))
            self.assertFalse(any('/scratch/' in n or '/checkpoint/' in n for n in z.namelist()))

    def test_missing_terminal_refuses_secret_without_env_fallback(self):
        with patch('launcher.credentials.os.open',side_effect=OSError('NO_TERMINAL')):
            with self.assertRaises(OSError):credentials.tty_line('secret',secret=True)

    def test_nonterminal_descriptor_is_not_accepted(self):
        with patch('launcher.credentials.os.open',return_value=55),patch('launcher.credentials.os.close'),\
             patch('launcher.credentials.os.isatty',return_value=False):
            with self.assertRaises(ValueError):credentials.tty_line('secret',secret=True)

    def test_key_prompt_restores_terminal_echo_on_failure(self):
        attrs=[0,0,0,8,0,0,[]]
        with patch('launcher.credentials.os.open',return_value=55),patch('launcher.credentials.os.close'),\
             patch('launcher.credentials.os.isatty',return_value=True),patch('launcher.credentials.os.write'),\
             patch('launcher.credentials.os.read',return_value=b''),\
             patch('launcher.credentials.select.select',return_value=([55],[],[])),\
             patch('launcher.credentials.termios.tcgetattr',return_value=attrs),\
             patch('launcher.credentials.termios.tcsetattr') as restore:
            with self.assertRaises(ValueError):credentials.tty_line('secret',secret=True)
            self.assertEqual(restore.call_count,2)

    def test_expired_consumption_cannot_open_credential_terminal(self):
        with patch('launcher.credentials.time.monotonic_ns',return_value=20), \
             patch('launcher.credentials.os.open') as opened:
            with self.assertRaisesRegex(ValueError,'TERMINAL_DEADLINE_EXPIRED'):
                credentials.tty_line('secret',secret=True,deadline_ns=20)
        opened.assert_not_called()

    def test_terminal_readiness_does_not_allow_read_after_deadline(self):
        attrs=[0,0,0,8,0,0,[]]
        with patch('launcher.credentials.time.monotonic_ns',side_effect=[10,10,20]), \
             patch('launcher.credentials.os.open',return_value=55),patch('launcher.credentials.os.close'), \
             patch('launcher.credentials.os.isatty',return_value=True),patch('launcher.credentials.os.write'), \
             patch('launcher.credentials.os.read') as read, \
             patch('launcher.credentials.select.select',return_value=([55],[],[])), \
             patch('launcher.credentials.termios.tcgetattr',return_value=attrs), \
             patch('launcher.credentials.termios.tcsetattr') as restore:
            with self.assertRaisesRegex(ValueError,'TERMINAL_DEADLINE_EXPIRED'):
                credentials.tty_line('secret',secret=True,deadline_ns=20)
        read.assert_not_called();self.assertEqual(restore.call_count,2)
