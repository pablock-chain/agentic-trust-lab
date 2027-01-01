"""Offline reference model, NOT an A2A/x402 SDK or payment implementation."""
import hashlib
import hmac
import json
import sqlite3

def canonical(value):
    # Closed, ASCII-only fixture schema; not a general RFC 8785 implementation.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def authorize(secret, intent):
    return hmac.new(secret, canonical(intent), hashlib.sha256).hexdigest()

class SimulatedFacilitator:
    """Independent synthetic ledger; submit can settle and then lose its reply."""
    def __init__(self):
        self.transfers = {}
    def submit(self, purchase_id, terms_hash, lose_response=False):
        if purchase_id in self.transfers:
            raise RuntimeError("duplicate submission to simulated facilitator")
        tx = digest({"purchase": purchase_id, "terms": terms_hash})
        self.transfers[purchase_id] = {"tx": tx, "terms_hash": terms_hash}
        if lose_response:
            raise TimeoutError("synthetic response lost after settlement")
        return self.transfers[purchase_id]
    def lookup(self, purchase_id):
        # Model only: absence does NOT prove non-settlement.
        return self.transfers.get(purchase_id)

class Lab:
    def __init__(self, path, facilitator, secret, cap=100, max_depth=3):
        self.db = sqlite3.connect(path)
        self.facilitator, self.secret = facilitator, secret
        self.cap, self.max_depth = cap, max_depth
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS purchases(
          id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, payer TEXT NOT NULL,
          amount INTEGER NOT NULL, status TEXT NOT NULL, tx TEXT);
        CREATE TABLE IF NOT EXISTS events(
          seq INTEGER PRIMARY KEY, data TEXT NOT NULL, hash TEXT NOT NULL);
        """)
    def close(self):
        self.db.close()
    def event(self, purchase_id, outcome, **details):
        row = self.db.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev = (row[0]+1, row[1]) if row else (1, "GENESIS")
        body = {"seq":seq,"previous":prev,"purchase_id":purchase_id,"action":outcome,**details}
        self.db.execute("INSERT INTO events VALUES(?,?,?)",(seq,canonical(body).decode(),digest(body)))
    def execute(self, intent, approval, *, lose_response=False, crash_before_submit=False):
        # Logical purchase ID must survive retry; request terms are bound to approval.
        pid, fp = intent["purchase_id"], digest(intent)
        if not hmac.compare_digest(authorize(self.secret, intent), approval):
            with self.db: self.event(pid,"DENY",reason="approval_mismatch")
            return "DENIED_APPROVAL"
        if type(intent["amount"]) is not int or intent["amount"] <= 0 or type(intent["depth"]) is not int or not 0 <= intent["depth"] <= self.max_depth:
            with self.db: self.event(pid,"DENY",reason="bounds")
            return "DENIED_BOUNDS"
        # Serialize reserve/check across workers using a durable DB transaction.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT fingerprint,status,tx FROM purchases WHERE id=?",(pid,)).fetchone()
            if row:
                if row[0] != fp:
                    result = "DENIED_CONFLICT"
                else:
                    result = row[1]
                self.event(pid,"RETRY",result=result,fingerprint=fp)
                self.db.commit()
                return result
            reserved = self.db.execute("SELECT COALESCE(SUM(amount),0) FROM purchases WHERE payer=?",(intent["payer"],)).fetchone()[0]
            if reserved + intent["amount"] > self.cap:
                self.event(pid,"DENY",reason="budget")
                self.db.commit()
                return "DENIED_BUDGET"
            # Persist ambiguity BEFORE any external side effect.
            self.db.execute("INSERT INTO purchases VALUES(?,?,?,?,?,NULL)",
                            (pid,fp,intent["payer"],intent["amount"],"UNKNOWN"))
            self.event(pid,"RESERVED",fingerprint=fp,policy_version="lab-v1",amount=intent["amount"])
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise
        if crash_before_submit:
            return "UNKNOWN"
        try:
            reply = self.facilitator.submit(pid,fp,lose_response=lose_response)
        except TimeoutError:
            with self.db: self.event(pid,"HOLD",reason="response_timeout",settlement="UNKNOWN")
            return "UNKNOWN"
        return self._record(pid,fp,reply)
    def _record(self,pid,fp,receipt):
        if not receipt or receipt["terms_hash"] != fp:
            with self.db: self.event(pid,"HOLD",reason="no_matching_evidence",settlement="UNKNOWN")
            return "UNKNOWN"
        with self.db:
            self.db.execute("UPDATE purchases SET status='SETTLED',tx=? WHERE id=? AND fingerprint=?",
                            (receipt["tx"],pid,fp))
            self.event(pid,"RECONCILED",settlement="SETTLED",tx=receipt["tx"],fingerprint=fp)
        return "SETTLED"
    def reconcile(self,pid):
        row = self.db.execute("SELECT fingerprint,status FROM purchases WHERE id=?",(pid,)).fetchone()
        if not row:
            return "NOT_FOUND"
        if row[1] == "SETTLED":
            return "SETTLED"
        return self._record(pid,row[0],self.facilitator.lookup(pid))
    def export(self):
        return [{"body": json.loads(data), "hash": h} for data,h in
                self.db.execute("SELECT data,hash FROM events ORDER BY seq")]

def verify_export(records, expected_head):
    prev = "GENESIS"
    for i, record in enumerate(records, 1):
        body = record["body"]
        if body["seq"] != i or body["previous"] != prev or digest(body) != record["hash"]:
            return False
        prev = record["hash"]
    # Requires an independently retained trusted checkpoint for truncation detection.
    return hmac.compare_digest(prev, expected_head)
