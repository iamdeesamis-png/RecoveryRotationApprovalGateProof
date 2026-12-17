"""Quorum evaluator. Approver labels are synthetic and unauthenticated."""
import hashlib,json
class ApprovalError(ValueError): pass
def canonical(x): return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)
def proposal_digest(proposal): return hashlib.sha256(canonical(proposal).encode()).hexdigest()
def verify_quorum(proposal,approvals,allowed_approvers,quorum,now,max_age,consumed_nonces):
    if set(proposal)!={"workflow_id","operation","key_label","created_at","expires_at","revoked"}: raise ApprovalError("invalid proposal schema")
    if proposal["revoked"]: raise ApprovalError("workflow revoked")
    if now < proposal["created_at"] or now >= proposal["expires_at"]: raise ApprovalError("proposal stale or expired")
    if not isinstance(quorum,int) or quorum<1: raise ApprovalError("invalid quorum")
    pd=proposal_digest(proposal); seen=set(); nonces=set()
    for a in approvals:
        if set(a)!={"approver","proposal_digest","approved_at","nonce"}: raise ApprovalError("invalid approval schema")
        who=a["approver"]; nonce=a["nonce"]
        if who not in allowed_approvers: raise ApprovalError("unknown approver")
        if who in seen: raise ApprovalError("duplicate approver")
        if a["proposal_digest"]!=pd: raise ApprovalError("stale or mismatched approval")
        if a["approved_at"]>now or now-a["approved_at"]>max_age: raise ApprovalError("stale approval")
        if not nonce or nonce in consumed_nonces or nonce in nonces: raise ApprovalError("approval replay")
        seen.add(who); nonces.add(nonce)
    if len(seen)<quorum: raise ApprovalError("insufficient quorum")
    consumed_nonces.update(nonces)
    return {"decision":"QUORUM_MET_SYNTHETIC","approval_count":len(seen),"quorum":quorum,"proposal_digest":pd,"real_keys_used":False,"real_acceptance":False}
