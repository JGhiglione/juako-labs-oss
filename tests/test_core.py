import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from juako.memory.universal import JuakoUniversalMemory
from juako.guardian.policy import sensitive_file, forbidden_changes
class CoreTests(unittest.TestCase):
    def test_memory(self):
        with TemporaryDirectory() as d:
            m = JuakoUniversalMemory(Path(d)/'test.sqlite')
            m.set_project('a','notes','key','value')
            self.assertEqual(m.get_project_state('a')[0]['content'],'value')
            self.assertEqual(m.get_project_state('b'),[])
            m.close()
    def test_policy(self):
        self.assertTrue(sensitive_file('.env'))
        self.assertEqual(forbidden_changes(['../secret','.env','main.py']),['../secret','.env'])
