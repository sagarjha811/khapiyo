import unittest,sys,copy
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from server import cancel_order,protect_orders
class Cancel(unittest.TestCase):
 def setUp(self):
  self.s=dict(orders=[dict(id='1',status='Preparing',paid=False,table='T',total=100,cost=20,lines=[dict(qty=2,recipe={'milk':3})])],stock=[dict(name='milk',qty=4)],ledger=[],waste=[],tables=[dict(name='T',status='Occupied')]);self.d=dict(id='1',reason='test',disposition='restore')
 def test_restore(self):
  cancel_order(self.s,self.d);self.assertEqual(self.s['stock'][0]['qty'],10);self.assertEqual(self.s['tables'][0]['status'],'Available');self.assertRaises(ValueError,cancel_order,self.s,self.d)
 def test_waste(self):
  self.d['disposition']='waste';cancel_order(self.s,self.d);self.assertEqual(self.s['stock'][0]['qty'],4);self.assertEqual(self.s['waste'][0]['qty'],6)
 def test_paid(self):
  self.s['orders'][0]['paid']=True;self.assertRaises(ValueError,cancel_order,self.s,self.d);self.d['refundConfirmed']=True;cancel_order(self.s,self.d);self.assertEqual(self.s['orders'][0]['cancellation']['refundAmount'],100)
 def test_ready(self):
  self.s['orders'][0]['status']='Ready';self.assertRaises(ValueError,cancel_order,self.s,self.d)
 def test_protect(self):
  old=copy.deepcopy(self.s);self.s['orders']=[];self.assertRaises(ValueError,protect_orders,old,self.s)
