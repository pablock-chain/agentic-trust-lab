"""Offline reference control: atomic root-scope reservations and delegation lineage.
Not a payment SDK. Caller identity, outcomes and root authority are trusted fixtures.
"""
import hashlib
import json
import sqlite3

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

def digest(x):
    return hashlib.sha256(canonical(x)).hexdigest()

class Guard:
    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS scopes(
          id TEXT PRIMARY KEY, root_agent TEXT NOT NULL, budget INTEGER NOT NULL,
          asset TEXT NOT NULL, max_depth INTEGER NOT NULL,
          threshold INTEGER NOT NULL, failures INTEGER NOT NULL DEFAULT 0,
          tripped INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS holds(
          scope TEXT NOT NULL, id TEXT NOT NULL, parent TEXT,
          caller TEXT NOT NULL, recipient TEXT NOT NULL, amount INTEGER NOT NULL,
          fingerprint TEXT NOT NULL, depth INTEGER NOT NULL,
          status TEXT NOT NULL, evidence TEXT,
          PRIMARY KEY(scope,id), FOREIGN KEY(scope) REFERENCES scopes(id));
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL);
        """)
    def close(self):
        self.db.close()
    def create_scope(self, scope, root_agent, budget, asset="TEST", max_depth=3, threshold=2):
        if any(type(x) is not int or x < 1 for x in (budget,max_depth,threshold)):
            raise ValueError("invalid scope bounds")
        with self.db:
            self.db.execute("INSERT INTO scopes(id,root_agent,budget,asset,max_depth,threshold) VALUES(?,?,?,?,?,?)",
                            (scope,root_agent,budget,asset,max_depth,threshold))
    def event(self, scope, id, action, **data):
        last=self.db.execute("SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        seq,prev=(last["seq"]+1,last["hash"]) if last else (1,"GENESIS")
        body={"seq":seq,"previous":prev,"scope":scope,"execution":id,"action":action,**data}
        self.db.execute("INSERT INTO events VALUES(?,?,?)",(seq,canonical(body).decode(),digest(body)))
    def reserve(self, scope, execution, parent, caller, recipient, amount, asset, intent):
        """One logical reservation before any side effect. scope/identity authenticated upstream."""
        self.db.execute("BEGIN IMMEDIATE")
        def finish(result, **details):
            self.event(scope,execution,result,**details)
            self.db.commit()
            return result
        try:
            s=self.db.execute("SELECT * FROM scopes WHERE id=?",(scope,)).fetchone()
            if s is None:
                return finish("DENY_UNKNOWN_SCOPE")
            if type(amount) is not int or amount <= 0 or asset != s["asset"]:
                return finish("DENY_TERMS")
            binding={"scope":scope,"execution":execution,"parent":parent,"caller":caller,
                     "recipient":recipient,"amount":amount,"asset":asset,"intent":intent}
            fingerprint=digest(binding)
            existing=self.db.execute("SELECT * FROM holds WHERE scope=? AND id=?",(scope,execution)).fetchone()
            if existing is not None:
                result="EXISTING_"+existing["status"] if existing["fingerprint"]==fingerprint else "DENY_CONFLICT"
                return finish(result, fingerprint=fingerprint)
            if s["tripped"]:
                return finish("DENY_CIRCUIT_OPEN",fingerprint=fingerprint)
            ancestors={s["root_agent"]}
            depth=1
            if parent is None:
                if caller != s["root_agent"]:
                    return finish("DENY_CALLER")
            else:
                p=self.db.execute("SELECT * FROM holds WHERE scope=? AND id=?",(scope,parent)).fetchone()
                if p is None or p["recipient"]!=caller or p["status"] not in ("RESERVED","SETTLED"):
                    return finish("DENY_PARENT")
                depth=p["depth"]+1
                while p is not None:
                    ancestors.add(p["recipient"])
                    p=self.db.execute("SELECT * FROM holds WHERE scope=? AND id=?",(scope,p["parent"])).fetchone() if p["parent"] is not None else None
            if depth>s["max_depth"]:
                return finish("DENY_DEPTH",depth=depth)
            if recipient in ancestors:
                return finish("DENY_CYCLE",depth=depth)
            used=self.db.execute("SELECT COALESCE(SUM(amount),0) AS total FROM holds WHERE scope=? AND status IN ('RESERVED','UNKNOWN','SETTLED')",(scope,)).fetchone()["total"]
            if used+amount>s["budget"]:
                return finish("DENY_BUDGET",reserved=used,amount=amount)
            self.db.execute("INSERT INTO holds VALUES(?,?,?,?,?,?,?,?,?,NULL)",
                            (scope,execution,parent,caller,recipient,amount,fingerprint,depth,"RESERVED"))
            return finish("RESERVED",fingerprint=fingerprint,parent=parent,depth=depth,amount=amount)
        except BaseException:
            self.db.rollback()
            raise
    def outcome(self, scope, execution, state, evidence=None):
        """Trusted fixture reconciliation. UNKNOWN cannot release budget; no auto reset."""
        if state not in ("SETTLED","UNKNOWN","FAILED_PROVEN"):
            raise ValueError("invalid outcome")
        if state != "UNKNOWN" and not evidence:
            raise ValueError("terminal evidence reference required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT * FROM holds WHERE scope=? AND id=?",(scope,execution)).fetchone()
            if row is None:
                raise KeyError("not reserved")
            if row["status"] in ("SETTLED","FAILED_PROVEN") or row["status"]==state:
                self.db.commit()
                return row["status"]
            self.db.execute("UPDATE holds SET status=?,evidence=? WHERE scope=? AND id=?",(state,evidence,scope,execution))
            if state=="UNKNOWN":
                self.db.execute("UPDATE scopes SET failures=failures+1, tripped=CASE WHEN failures+1>=threshold THEN 1 ELSE tripped END WHERE id=?",(scope,))
            self.event(scope,execution,"OUTCOME",state=state,evidence=evidence)
            self.db.commit()
            return state
        except BaseException:
            self.db.rollback()
            raise
    def exposure(self, scope):
        return self.db.execute("SELECT COALESCE(SUM(amount),0) AS total FROM holds WHERE scope=? AND status IN ('RESERVED','UNKNOWN','SETTLED')",(scope,)).fetchone()["total"]
    def export(self):
        return [{"body":json.loads(r["body"]),"hash":r["hash"]} for r in self.db.execute("SELECT body,hash FROM events ORDER BY seq")]

def verify_export(records, trusted_head):
    prev="GENESIS"
    for seq,r in enumerate(records,1):
        if r["body"]["seq"]!=seq or r["body"]["previous"]!=prev or digest(r["body"])!=r["hash"]:
            return False
        prev=r["hash"]
    return prev==trusted_head
