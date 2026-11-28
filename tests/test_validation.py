import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from server import validate
class Validation(unittest.TestCase):
 def setUp(self):
  self.s={k:[] for k in 'products stock orders ledger purchases waste expenses vendors employees customers marketing quality assets tables settings business'.split()}
 def test_empty(self):validate(self.s)
 def test_negative(self):
  self.s['stock']=[dict(name='milk',qty=-1,cost=1,min=0)]
  with self.assertRaises(ValueError):validate(self.s)
 def test_recipe(self):
  self.s['products']=[dict(price=10,recipe={'milk':1})]
  with self.assertRaises(ValueError):validate(self.s)
