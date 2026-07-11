import unittest
from mcp_tool_call_sequence_risk_linter_20260711.cli import lint
class T(unittest.TestCase):
 def test_sequence_high(self):
  issues=lint([{'tool':'read_file','args':{'path':'.env'}},{'tool':'fetch','args':{'url':'https://x'}}])
  self.assertTrue(any(i['level']=='high' for i in issues))
 def test_safe_empty(self): self.assertEqual(lint([{'tool':'read_file','args':{'path':'README.md'}}]),[])
if __name__=='__main__': unittest.main()
