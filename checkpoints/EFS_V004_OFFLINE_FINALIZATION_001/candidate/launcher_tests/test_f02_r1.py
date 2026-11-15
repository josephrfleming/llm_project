"""F02-R1 actual-signal regressions. Only synthetic PTYs and temporary authority.
Unchanged reviewer helper replays are distinct from expanded authored probes.
No real secret is entered; a newline may release a synthetic read boundary.
"""
import hashlib
import inspect
import signal
import unittest
import zipfile
from launcher import ROOT,VENDOR,VERSION
from launcher import credentials
from launcher.binding import check_dependencies
from launcher_tests.test_f01_f03 import run_helper

class RepeatedCancellationTests(unittest.TestCase):
    def check_case(self,mode,*,original=False,negative_echo=False):
        r=run_helper('reviewer_pty_boundary_v002.py' if original else 'pty_cleanup_boundary.py',mode)
        self.assertEqual(r['secret_bytes_submitted'],0)
        self.assertTrue(r['synthetic_consumption_unchanged']);self.assertTrue(r['reconsume_blocked'])
        self.assertFalse(r['production_authority_accessed'])
        self.assertIs(r['echo_after'],not negative_echo)
        c=r['child'];self.assertIsNotNone(c)
        self.assertIs(c['echo_in_child_after'],not negative_echo)
        self.assertTrue(c['handlers_restored']);self.assertTrue(c['mask_restored'])
        self.assertTrue(c['descriptors']);self.assertTrue(all(x['closed'] for x in c['descriptors']))
        if 'repeat' in mode or mode.startswith(('timeout_entry_','normal_entry_','read_error_entry_')):
            self.assertTrue(c['trace_injected'])
        if mode.startswith('entry_repeat_') or mode.startswith(('normal_entry_','timeout_entry_','read_error_entry_')):
            self.assertFalse({int(signal.SIGTERM),int(signal.SIGHUP),int(signal.SIGINT)}.issubset(c['mask_at_injection']))
        if mode.startswith('masked_repeat_'):
            self.assertTrue({int(signal.SIGTERM),int(signal.SIGHUP),int(signal.SIGINT)}.issubset(c['mask_at_injection']))
        if mode.startswith(('normal_entry_','after_read_')):
            self.assertEqual(c['exception']['type'],'PromptInterrupted')
        if mode=='no_deadline_TERM':
            self.assertLess(c['elapsed_seconds'],2.0)
        if mode=='originally_blocked_TERM':
            self.assertIn(int(signal.SIGTERM),c['pending_signals'])
            self.assertEqual(c['exception']['type'],'ValueError')
        return r

    def test_original_reviewer_entry_repeat_TERM(self):self.check_case('entry_repeat_TERM',original=True)
    def test_original_reviewer_entry_repeat_HUP(self):self.check_case('entry_repeat_HUP',original=True)
    def test_original_reviewer_masked_repeat_TERM(self):self.check_case('masked_repeat_TERM',original=True)
    def test_original_reviewer_masked_repeat_HUP(self):self.check_case('masked_repeat_HUP',original=True)
    def test_entry_repeat_TERM(self):self.check_case('entry_repeat_TERM')
    def test_entry_repeat_HUP(self):self.check_case('entry_repeat_HUP')
    def test_masked_repeat_TERM(self):self.check_case('masked_repeat_TERM')
    def test_masked_repeat_HUP(self):self.check_case('masked_repeat_HUP')
    def test_handler_entry_repeat_TERM(self):self.check_case('handler_entry_repeat_TERM')
    def test_handler_entry_repeat_HUP(self):self.check_case('handler_entry_repeat_HUP')
    def test_timeout_entry_TERM(self):self.check_case('timeout_entry_TERM')
    def test_timeout_entry_HUP(self):self.check_case('timeout_entry_HUP')
    def test_normal_entry_TERM(self):self.check_case('normal_entry_TERM')
    def test_normal_entry_HUP(self):self.check_case('normal_entry_HUP')
    def test_read_error_entry_TERM(self):self.check_case('read_error_entry_TERM')
    def test_read_error_entry_HUP(self):self.check_case('read_error_entry_HUP')
    def test_after_read_TERM(self):self.check_case('after_read_TERM')
    def test_after_read_HUP(self):self.check_case('after_read_HUP')
    def test_no_deadline_TERM(self):self.check_case('no_deadline_TERM')
    def test_originally_blocked_TERM(self):self.check_case('originally_blocked_TERM')
    def test_cleanup_mask_failure(self):self.check_case('cleanup_mask_failure')
    def test_newline_failure(self):self.check_case('newline_failure')
    def test_restore_failure_retains_negative_echo_observation(self):self.check_case('restore_failure',negative_echo=True)
    def test_default_pending_TERM_delivered_after_echo_restoration(self):
        r=run_helper('pty_cleanup_boundary.py','default_masked_repeat_TERM')
        self.assertTrue(r['echo_after']);self.assertIsNone(r['child'])
        self.assertEqual(r['wait_status'],int(signal.SIGTERM))
        self.assertTrue(r['synthetic_consumption_unchanged']);self.assertTrue(r['reconsume_blocked'])
    def test_default_pending_HUP_delivered_after_echo_restoration(self):
        r=run_helper('pty_cleanup_boundary.py','default_masked_repeat_HUP')
        self.assertTrue(r['echo_after']);self.assertIsNone(r['child'])
        self.assertEqual(r['wait_status'],int(signal.SIGHUP))
        self.assertTrue(r['synthetic_consumption_unchanged']);self.assertTrue(r['reconsume_blocked'])

    def test_readiness_flushed_before_read_TERM(self):self.check_case('read_flush_TERM')
    def test_readiness_flushed_before_read_HUP(self):self.check_case('read_flush_HUP')

class PreservationAndInputTests(unittest.TestCase):
    def test_entire_active_vendor_matches_v002_locked_bytes(self):
        with zipfile.ZipFile(ROOT/'preserved/EFS_V002_CORRECTION_REVIEW_001.zip') as outer:
            import io
            original=outer.read('EFS_V002_CORRECTION_REVIEW_001/inputs/EFS_LIVE_VALIDATION_LAUNCHER_V002.zip')
        self.assertEqual(hashlib.sha256(original).hexdigest(),'878674fe39f947d6908cfc180678d3e19a9b95957777b27e6bfc1e53fb35b3b4')
        with zipfile.ZipFile(io.BytesIO(original)) as z:
            names=[n for n in z.namelist() if '/vendor/bridge_v002/' in n and not n.endswith('/')]
            self.assertEqual(len(names),204)
            for n in names:self.assertEqual((ROOT/n.split('/',1)[1]).read_bytes(),z.read(n))

    def test_parent_protection_function_unchanged_from_v002(self):
        import ast,io
        with zipfile.ZipFile(ROOT/'preserved/EFS_V002_CORRECTION_REVIEW_001.zip') as outer:
            old=outer.read('EFS_V002_CORRECTION_REVIEW_001/inputs/EFS_LIVE_VALIDATION_LAUNCHER_V002.zip')
        with zipfile.ZipFile(io.BytesIO(old)) as z:
            source=z.read('EFS_LIVE_VALIDATION_LAUNCHER_V002/launcher/credentials.py').decode()
        node=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=='protect_process')
        self.assertEqual(ast.get_source_segment(source,node),inspect.getsource(credentials.protect_process).strip())

    def test_complete_v002_owner_receipt_cannot_certify_v003(self):
        import json
        from launcher.authority import validate_receipt
        r=json.loads((ROOT/'preserved/TEST_RESULTS(3).json').read_bytes())
        self.assertEqual(r['version'],'2.0.0-f01-f03-candidate.1')
        with self.assertRaises(ValueError):validate_receipt(r)

    def test_successful_synthetic_input_and_public_prompt_restore_state(self):
        from unittest.mock import patch
        old={s:signal.getsignal(s) for s in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP)}
        mask=signal.pthread_sigmask(signal.SIG_BLOCK,set())
        for secret in (False,True):
            with self.subTest(secret=secret),patch.object(credentials.os,'open',return_value=55), \
                 patch.object(credentials.os,'isatty',return_value=True),patch.object(credentials.os,'write'), \
                 patch.object(credentials.os,'read',side_effect=[b'F',b'A',b'K',b'E',b'\n']), \
                 patch.object(credentials.os,'close') as close, \
                 patch.object(credentials.select,'select',return_value=([55],[],[])), \
                 patch.object(credentials.termios,'tcgetattr',return_value=[0,0,0,8,0,0,[]]), \
                 patch.object(credentials.termios,'tcsetattr') as restore:
                self.assertEqual(credentials.tty_line('synthetic',secret=secret),'FAKE')
                self.assertEqual(restore.call_count,2 if secret else 0);close.assert_called_once_with(55)
            self.assertEqual({s:signal.getsignal(s) for s in old},old)
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK,set()),mask)

    def test_invalid_synthetic_input_still_rejected_after_poll(self):
        from unittest.mock import patch
        for value in (b'\x80',b' '):
            with self.subTest(value=value),patch.object(credentials.os,'open',return_value=55), \
                 patch.object(credentials.os,'isatty',return_value=True),patch.object(credentials.os,'write'), \
                 patch.object(credentials.os,'read',side_effect=[value,b'\n']), \
                 patch.object(credentials.os,'close') as close, \
                 patch.object(credentials.select,'select',return_value=([55],[],[])), \
                 patch.object(credentials.termios,'tcgetattr',return_value=[0,0,0,8,0,0,[]]), \
                 patch.object(credentials.termios,'tcsetattr') as restore:
                with self.assertRaises((UnicodeError,ValueError)):credentials.tty_line('synthetic',secret=True)
                close.assert_called_once_with(55);self.assertEqual(restore.call_count,2)

    def test_stale_readiness_eagain_retries_only_prompt_and_rechecks_deadline(self):
        from unittest.mock import patch
        with patch.object(credentials.os,'open',return_value=55) as opened, \
             patch.object(credentials.os,'isatty',return_value=True),patch.object(credentials.os,'write'), \
             patch.object(credentials.os,'read',side_effect=BlockingIOError()) as read, \
             patch.object(credentials.os,'close') as close, \
             patch.object(credentials.select,'select',return_value=([55],[],[])), \
             patch.object(credentials.time,'monotonic_ns',side_effect=[1,1,1,3]), \
             patch.object(credentials.termios,'tcgetattr',return_value=[0,0,0,8,0,0,[]]), \
             patch.object(credentials.termios,'tcsetattr') as restore:
            with self.assertRaisesRegex(ValueError,'TERMINAL_DEADLINE_EXPIRED'):
                credentials.tty_line('synthetic',secret=True,deadline_ns=2)
            self.assertTrue(opened.call_args.args[1] & credentials.os.O_NONBLOCK)
            read.assert_called_once_with(55,1);close.assert_called_once_with(55)
            self.assertEqual(restore.call_count,2)
