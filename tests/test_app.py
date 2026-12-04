import unittest, app
class Tests(unittest.TestCase):
 def test_ids_unique(self):
  ids=[x[0] for x in app.CASES]; self.assertEqual(len(ids),len(set(ids)))
 def test_twelve_cases(self):
  self.assertEqual({f'F{i}' for i in range(1,13)},{x[0] for x in app.CASES})
 def test_severity(self):
  self.assertTrue(all(x[2] in {'High','Medium'} for x in app.CASES))
if __name__=='__main__': unittest.main()
