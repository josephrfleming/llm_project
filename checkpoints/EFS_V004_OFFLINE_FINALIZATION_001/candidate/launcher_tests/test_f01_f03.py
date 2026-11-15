"""F01-F03 regressions, synthetic state/PTYs only; never a live grant.

Original P01 generic-exec behavior is a diagnostic, not an acceptance demand
that Linux preserve dumpability. P14's actual worker boundary is the target.
"""
import ast
import ctypes
from copy import deepcopy
import errno
import hashlib
import inspect
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import unittest
from unittest.mock import Mock,patch
import zipfile

from launcher import ROOT,VENDOR,VERSION
from launcher import credentials,engine
from launcher.binding import source_inventory,check_source,check_dependencies
from launcher.storage import canonical,digest,read_json
from launcher.protocol import cells,specification
from launcher_tests.helpers import path,bundle,store_for
from efs_bridge import fixtures,wire,observations
from launcher_tests.test_engine import transport_for
from bridge_tests.test_observations import record


def run_helper(script,*args):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(ROOT/'repair_tools'/script),str(ROOT),*args],
                     input='',capture_output=True,text=True,timeout=14,env={})
    if p.returncode!=0:
        raise AssertionError('Synthetic helper failed: '+p.stderr[-3000:])
    value=json.loads(p.stdout)
    output=path('repair-observation').with_suffix('.json')
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
    return value


class WorkerHardeningTests(unittest.TestCase):
    def probe(self,mode):return run_helper('exec_boundary_probe.py','parent',mode)

    def test_generic_exec_reset_retained_as_expected_diagnostic(self):
        r=self.probe('generic')
        self.assertNotEqual(r['parent']['uid'],0)
        self.assertEqual(r['parent']['dumpable'],0)
        self.assertEqual(r['child']['before']['dumpable'],1)
        self.assertEqual(r['child']['before']['core_limits'],[0,0])

    def test_actual_worker_main_after_exec_protected_before_first_read(self):
        r=self.probe('boundary');w=r['child']
        self.assertEqual(w['before']['dumpable'],1)
        self.assertNotEqual(w['at_first_config_read']['uid'],0)
        self.assertEqual(w['at_first_config_read']['dumpable'],0)
        self.assertEqual(w['at_first_config_read']['core_limits'],[0,0])
        self.assertEqual(w['exchange_calls'],0);self.assertIs(w['credential_read'],False)
        self.assertEqual(w['events'][0],{'type':'stage','name':'READY'})
        self.assertEqual(w['returncode'],2)

    def test_actual_worker_script_eof_without_credentials_after_ready(self):
        r=self.probe('actual-script')
        self.assertNotEqual(r['parent']['uid'],0)
        self.assertEqual(r['worker']['returncode'],2)
        self.assertEqual(r['worker']['frames'],[{'type':'stage','name':'READY'},
                                               {'type':'error','code':'WORKER_IO_FAILURE'}])
        self.assertEqual(r['credential_bytes_supplied'],0)

    def check_failed_protection(self,mode):
        w=self.probe(mode)['child']
        self.assertEqual(w['at_first_config_read'],{})
        self.assertEqual(w['exchange_calls'],0)
        self.assertFalse(any(e.get('name')=='READY' for e in w['events']))
        self.assertEqual(w['returncode'],2)

    def test_worker_prctl_set_failure_precedes_configuration(self):self.check_failed_protection('set-failure')
    def test_worker_dumpability_readback_mismatch_precedes_configuration(self):self.check_failed_protection('get-mismatch')
    def test_worker_core_set_failure_precedes_configuration(self):self.check_failed_protection('core-failure')
    def test_worker_core_readback_mismatch_precedes_configuration(self):self.check_failed_protection('core-mismatch')

    def test_worker_deadline_crossing_during_protection_prevents_ready_or_read(self):
        w=self.probe('deadline-after-protection')['child']
        self.assertEqual(w['returncode'],3);self.assertEqual(w['at_first_config_read'],{})
        self.assertEqual(w['exchange_calls'],0)
        self.assertEqual(w['events'],[{'type':'error','code':'WORKER_DEADLINE'}])

    def test_parent_process_checks_dumpability_readback(self):
        fake=Mock();fake.prctl.side_effect=[0,1]
        with patch.object(credentials.os,'getuid',return_value=1000),\
             patch.object(credentials.resource,'setrlimit'),\
             patch.object(credentials.ctypes,'CDLL',return_value=fake):
            with self.assertRaisesRegex(ValueError,'DUMPABILITY_VERIFY_FAILED'):credentials.protect_process()


class TerminalCleanupTests(unittest.TestCase):
    def check_signal(self,kind):
        r=run_helper('pty_probe.py',kind)
        self.assertTrue(r['echo_after']);self.assertIsNotNone(r['child'])
        self.assertTrue(r['child']['handlers_restored']);self.assertTrue(r['child']['mask_restored'])
        self.assertTrue(r['synthetic_consumption_unchanged']);self.assertTrue(r['second_consumption_blocked'])
        self.assertEqual(r['secret_bytes_submitted'],0);self.assertFalse(r['production_authority_touched'])
        if not kind.startswith('EARLY_'):
            self.assertTrue(r['prompt_observed']);self.assertFalse(r['echo_while_prompting'])
        self.assertIn(r['child']['exception'],('PromptInterrupted','KeyboardInterrupt','ValueError'))

    def test_sigterm_restores_echo_and_keeps_consumption(self):self.check_signal('SIGTERM')
    def test_sighup_restores_echo_and_keeps_consumption(self):self.check_signal('SIGHUP')
    def test_sigint_restores_echo_and_keeps_consumption(self):self.check_signal('SIGINT')
    def test_timeout_restores_echo_and_keeps_consumption(self):self.check_signal('TIMEOUT')
    def test_early_sigterm_after_echo_change_restores_terminal(self):self.check_signal('EARLY_SIGTERM')
    def test_early_sighup_after_echo_change_restores_terminal(self):self.check_signal('EARLY_SIGHUP')
    def test_late_sigterm_before_read_restores_terminal(self):self.check_signal('LATE_SIGTERM')
    def test_late_sighup_before_read_restores_terminal(self):self.check_signal('LATE_SIGHUP')

    def test_terminal_restore_failure_still_closes_fd_and_restores_handlers(self):
        old={s:signal.getsignal(s) for s in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP)}
        mask=signal.pthread_sigmask(signal.SIG_BLOCK,set())
        with patch.object(credentials.os,'open',return_value=55),\
             patch.object(credentials.os,'isatty',return_value=True),\
             patch.object(credentials.os,'write'),patch.object(credentials.os,'read',return_value=b''),\
             patch.object(credentials.select,'select',return_value=([55],[],[])),\
             patch.object(credentials.os,'close') as close,\
             patch.object(credentials.termios,'tcgetattr',return_value=[0,0,0,8,0,0,[]]),\
             patch.object(credentials.termios,'tcsetattr',side_effect=[None,OSError('SYNTHETIC_RESTORE_FAILURE')]):
            with self.assertRaises(OSError):credentials.tty_line('synthetic',secret=True)
        close.assert_called_once_with(55)
        self.assertEqual({s:signal.getsignal(s) for s in old},old)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK,set()),mask)

    def test_terminal_open_failure_restores_handlers_and_mask(self):
        old={s:signal.getsignal(s) for s in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP)}
        mask=signal.pthread_sigmask(signal.SIG_BLOCK,set())
        with patch.object(credentials.os,'open',side_effect=OSError('SYNTHETIC_NO_TTY')):
            with self.assertRaises(OSError):credentials.tty_line('synthetic',secret=True)
        self.assertEqual({s:signal.getsignal(s) for s in old},old)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK,set()),mask)

    def test_second_signal_during_cleanup_cannot_interrupt_echo_restoration(self):
        # Handler calls are suppressed by the mask during cleanup; a pure seam
        # observes the mask without actually killing the test runner.
        calls=[];realmask=signal.pthread_sigmask
        def setting(fd,how,attrs):
            calls.append(set(realmask(signal.SIG_BLOCK,set())))
        with patch.object(credentials.os,'open',return_value=55),\
             patch.object(credentials.os,'isatty',return_value=True),\
             patch.object(credentials.os,'write'),patch.object(credentials.os,'read',return_value=b''),\
             patch.object(credentials.select,'select',return_value=([55],[],[])),\
             patch.object(credentials.os,'close'),\
             patch.object(credentials.termios,'tcgetattr',return_value=[0,0,0,8,0,0,[]]),\
             patch.object(credentials.termios,'tcsetattr',side_effect=setting):
            with self.assertRaises(ValueError):credentials.tty_line('synthetic',secret=True)
        self.assertEqual(len(calls),2)
        self.assertTrue({signal.SIGTERM,signal.SIGHUP,signal.SIGINT}.issubset(calls[-1]))


class ClassificationTests(unittest.TestCase):
    def test_every_mapper_emitted_classification_has_named_aggregate(self):
        # Fail on a newly introduced dynamic finish(kind) instead of silently
        # ignoring it. This is producer vocabulary coverage, not every path.
        tree=ast.parse(inspect.getsource(wire.classify));names=set()
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='finish':
                self.assertIsInstance(node.args[0],ast.Constant)
                self.assertIsInstance(node.args[0].value,str)
                names.add(node.args[0].value)
        self.assertGreaterEqual(len(names),24)
        self.assertTrue(names.issubset(observations._KNOWN_CLASSES),names-observations._KNOWN_CLASSES)
        for name in sorted(names):
            with self.subTest(kind=name):
                value=record();value['request_observations'][0]['classification']=name
                summary=observations.observation_summary(value)
                self.assertEqual(summary['classification_counts'],{name:1})

    def test_unknown_classification_remains_generic_not_exported(self):
        value=record();sentinel='PRIVATE_PROVIDER_VALUE_UNKNOWN_CLASS'
        value['request_observations'][0]['classification']=sentinel
        summary=observations.observation_summary(value)
        self.assertEqual(summary['classification_counts'],{'OTHER_OR_NOT_CLASSIFIED':1})
        self.assertNotIn(sentinel,json.dumps(summary))

    def test_returned_settings_mismatch_one_attempt_halt_named_count(self):
        cell,replies=fixtures.fixture('invocation_RAW');replies=deepcopy(replies)
        v=json.loads(replies[0]['body']);v['store']=True;replies[0]['body']=canonical(v)
        out=path('repaired-returned-settings')
        result=engine.run([cell],transport_for(replies),out)
        found=engine.inspect(out,result['manifest_sha256']);report=engine.public_report(found)
        self.assertEqual(len(found['request_observations']),1)
        self.assertEqual(found['cells'][0]['terminal'],'RETURNED_SETTINGS_MISMATCH')
        self.assertEqual(report['observations']['classification_counts'],{'RETURNED_SETTINGS_MISMATCH':1})
        self.assertEqual(report['observations']['request_records']['admitted_requests'],1)
        self.assertFalse(report['reservations_released'])

    def test_mapper_missing_classes_now_explicit(self):
        self.assertTrue({'RETURNED_SETTINGS_MISMATCH','COMMENTARY_WITHOUT_FINAL','FINAL_SIZE_LIMIT'}<=observations._KNOWN_CLASSES)


class RepairScopeTests(unittest.TestCase):
    def test_active_dependency_identity_is_not_old_v002_identity(self):
        d=check_dependencies()
        self.assertFalse(d['active_dependency_is_pristine_v002'])
        self.assertNotEqual(d['active_bridge_source_inventory_sha256'],d['v002_source_inventory_sha256'])

    def test_unchanged_experiment_functions_and_authority_namespace(self):
        from launcher import EXERCISE
        with zipfile.ZipFile(ROOT/'preserved/EFS_LIVE_VALIDATION_LAUNCHER_V001.zip') as z:
            for name in ('launcher/authority.py','launcher/engine.py','launcher/protocol.py','launcher/state.py',
                         'launcher/storage.py','launcher/transport.py','run_launcher.py',
                         'vendor/bridge_v002/efs_bridge/wire.py','vendor/bridge_v002/efs_bridge/accounting.py',
                         'vendor/bridge_v002/efs_bridge/https_transport.py'):
                self.assertEqual((ROOT/name).read_bytes(),z.read('EFS_LIVE_VALIDATION_LAUNCHER_V001/'+name))
        self.assertEqual(EXERCISE,'EFS_INTEROPERABILITY_12CELL_001')

    def test_original_source_archive_and_reviewer_evidence_preserved(self):
        pins={'EFS_LIVE_VALIDATION_LAUNCHER_V001.zip':'c221c175d3744e9986beb4cf9b04df158dc8b0ccc6e310368ad2b0f3349f7946',
              'EFS_SUPPLEMENTARY_SOURCE_REVIEW_001.zip':'f3e68160c3e30f93ee3b4e3233940f15a0aff65385b6ad7071f7e07e20bbd2d0'}
        for name,pin in pins.items():
            self.assertEqual(hashlib.sha256((ROOT/'preserved'/name).read_bytes()).hexdigest(),pin)

    def test_original_launcher_tests_retained_with_declared_poll_fixture(self):
        with zipfile.ZipFile(ROOT/'preserved/EFS_LIVE_VALIDATION_LAUNCHER_V001.zip') as z:
            original=[n for n in z.namelist() if '/launcher_tests/' in n and not n.endswith('/')]
            for name in original:
                rel=name.split('/',1)[1]
                expected=z.read(name)
                if rel=='launcher_tests/test_package.py':
                    needle=b"patch('launcher.credentials.os.read',return_value=b''),\\\n"
                    addition=b"             patch('launcher.credentials.select.select',return_value=([55],[],[])),\\\n"
                    expected=expected.replace(needle,needle+addition)
                self.assertEqual((ROOT/rel).read_bytes(),expected)

    def test_original_v001_receipt_rejected_by_new_source_and_version(self):
        from launcher.authority import validate_receipt
        with zipfile.ZipFile(ROOT/'preserved/EFS_LIVE_VALIDATION_LAUNCHER_V001.zip') as z:
            names=[n for n in z.namelist() if n.endswith('TEST_RESULTS.json') and 'V002' not in n.split('/')[-1]]
        # The retained owner upload is not needed: a complete constructed old
        # receipt cannot pass the exact new source/version/plan checks.
        r={'schema':'efs-launcher-tests/1','version':'1.0.0-candidate.1','passed':True,
           'source_inventory_sha256':'87154b60eebc4df8aa1d9a5075ec3b41be951b1ea97815fb3afa72fc00a4caf0'}
        with self.assertRaises(ValueError):validate_receipt(r)

    def test_no_network_guard_survives_exec(self):
        code="""import ctypes,errno,json,os
c=ctypes.CDLL(None,use_errno=True);rows=[]
for family in (2,10,1):
 ctypes.set_errno(0);fd=c.socket(family,1,0);err=ctypes.get_errno()
 if fd>=0:os.close(fd)
 rows.append([family,fd,err])
print(json.dumps(rows))
"""
        p=subprocess.run([sys.executable,'-I','-B','-S','-c',code],capture_output=True,text=True,env={},timeout=3)
        self.assertEqual(p.returncode,0)
        self.assertEqual(json.loads(p.stdout),[[2,-1,errno.EPERM],[10,-1,errno.EPERM],[1,-1,errno.EPERM]])
