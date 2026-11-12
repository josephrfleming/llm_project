import os
import unittest
from unittest.mock import patch
from launcher.state import StateStore
from launcher.storage import new_run_directory,canonical
from .helpers import path

class StateTests(unittest.TestCase):
    def setUp(self):
        self.parent=new_run_directory(path('state-tests'));self.s=StateStore(self.parent/'state').create()
    def test_exclusive_records_cannot_be_overwritten(self):
        self.s.write('CONSUMED.json',{'n':1})
        with self.assertRaises(FileExistsError):self.s.write('CONSUMED.json',{'n':2})
        self.assertEqual(self.s.read('CONSUMED.json'),{'n':1})
    def test_symlink_state_directory_rejected(self):
        target=self.parent/'link';target.symlink_to(self.s.path,target_is_directory=True)
        with self.assertRaises(ValueError):StateStore(target).create()
    def test_symlink_record_rejected_and_blocks_exists(self):
        self.s.write('TARGET.json',{})
        (self.s.path/'CONSUMED.json').symlink_to(self.s.path/'TARGET.json')
        self.assertTrue(self.s.exists('CONSUMED.json'))
        with self.assertRaises(ValueError):self.s.read('CONSUMED.json')
    def test_hardlinked_record_rejected(self):
        self.s.write('TARGET.json',{})
        os.link(self.s.path/'TARGET.json',self.s.path/'CONSUMED.json')
        with self.assertRaises(ValueError):self.s.read('CONSUMED.json')
    def test_group_readable_file_rejected(self):
        self.s.write('TARGET.json',{});os.chmod(self.s.path/'TARGET.json',0o640)
        with self.assertRaises(ValueError):self.s.read('TARGET.json')
    def test_nonprivate_state_directory_rejected(self):
        os.chmod(self.s.path,0o755)
        with self.assertRaises(ValueError):self.s.read('TARGET.json')
    def test_duplicate_json_keys_rejected(self):
        p=self.s.path/'TARGET.json';p.write_bytes(b'{"n":1,"n":2}');os.chmod(p,0o600)
        with self.assertRaises(ValueError):self.s.read('TARGET.json')
    def test_unsafe_names_and_large_records_rejected(self):
        for name in ('../GRANT.json','x/GRANT.json','GRANT','x\\GRANT.json'):
            with self.subTest(name=name),self.assertRaises(ValueError):self.s.write(name,{})
        with self.assertRaises(ValueError):self.s.write('BIG.json',{'s':'x'*(3*1024*1024)})
    def test_short_writes_are_completed(self):
        real=os.write
        def short(fd,data):return real(fd,data[:3])
        with patch('launcher.state.os.write',side_effect=short):self.s.write('TARGET.json',{'n':'many bytes'})
        self.assertEqual(self.s.read('TARGET.json'),{'n':'many bytes'})
    def test_partial_write_is_retained_and_cannot_be_overwritten(self):
        def fail(fd,raw):os.write(fd,b'{');raise OSError('INJECTED_PARTIAL')
        with patch('launcher.state._full_write',side_effect=fail):
            with self.assertRaises(OSError):self.s.write('CONSUMED.json',{'n':1})
        self.assertTrue(self.s.exists('CONSUMED.json'))
        with self.assertRaises(FileExistsError):self.s.write('CONSUMED.json',{})
