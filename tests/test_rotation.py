import unittest
from rotationproof.core import verify_quorum,proposal_digest,ApprovalError
P={"workflow_id":"WF-SYN-1","operation":"ROTATE_LABEL_ONLY","key_label":"KEY-LABEL-SYN","created_at":10,"expires_at":100,"revoked":False}
def approvals():
 d=proposal_digest(P)
 return [{"approver":"A-SYN","proposal_digest":d,"approved_at":20,"nonce":"N-A"},{"approver":"B-SYN","proposal_digest":d,"approved_at":21,"nonce":"N-B"}]
def run(p=P,a=None,now=30,q=2,used=None,allowed=None):
 return verify_quorum(p,approvals() if a is None else a,allowed or {"A-SYN","B-SYN","C-SYN"},q,now,20,set() if used is None else used)
class RotationTests(unittest.TestCase):
 def test_quorum_met(self): self.assertEqual(run()["decision"],"QUORUM_MET_SYNTHETIC")
 def test_insufficient(self):
  with self.assertRaises(ApprovalError): run(a=approvals()[:1])
 def test_stale_approval(self):
  with self.assertRaises(ApprovalError): run(now=50)
 def test_future_approval(self):
  a=approvals(); a[0]["approved_at"]=31
  with self.assertRaises(ApprovalError): run(a=a)
 def test_wrong_digest(self):
  a=approvals(); a[0]["proposal_digest"]="f"*64
  with self.assertRaises(ApprovalError): run(a=a)
 def test_duplicate_approver(self):
  a=approvals(); a[1]["approver"]="A-SYN"
  with self.assertRaises(ApprovalError): run(a=a)
 def test_unknown_approver(self):
  a=approvals(); a[0]["approver"]="DAVID-REAL"
  with self.assertRaises(ApprovalError): run(a=a)
 def test_replayed_nonce(self):
  with self.assertRaises(ApprovalError): run(used={"N-A"})
 def test_duplicate_nonce(self):
  a=approvals(); a[1]["nonce"]="N-A"
  with self.assertRaises(ApprovalError): run(a=a)
 def test_proposal_expired(self):
  with self.assertRaises(ApprovalError): run(now=100)
 def test_proposal_revoked(self):
  p=dict(P,revoked=True)
  with self.assertRaises(ApprovalError): run(p=p)
 def test_proposal_schema_strict(self):
  p=dict(P,private_key="never")
  with self.assertRaises(ApprovalError): run(p=p)
 def test_quorum_invalid(self):
  with self.assertRaises(ApprovalError): run(q=0)
if __name__=="__main__": unittest.main()
