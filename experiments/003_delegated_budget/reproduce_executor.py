"""Execute the unmodified PR #90 server with controlled SDK-boundary doubles.
No real SDK, facilitator, wallet, network, or payment. See README.
"""
import argparse
import asyncio
import hashlib
import importlib.util
import logging
import re
import sys
import tempfile
import types
from pathlib import Path
from types import SimpleNamespace as NS
from reproduce_upstream import load_policy
from guard import Guard, verify_export, digest

SERVER_BLOB = "62d938f516b9fe5af25cc2e8d055061973d72096"

class Model(NS):
    def model_dump_json(self, **kw): return '{"synthetic":true}'

class Updater:
    def __init__(self,*args): pass
    async def submit(self): pass
    async def start_work(self): pass

class Utils:
    def get_payment_status(self,task): return "submitted"
    get_payment_status_from_task=get_payment_status
    get_payment_status_from_message=get_payment_status
    def get_payment_payload(self,task): return task.payload
    get_payment_payload_from_message=get_payment_payload
    def record_payment_verified(self,task): return task
    def record_payment_success(self,task,response): return task
    def record_payment_failure(self,task,code,response): return task

class Base:
    def __init__(self,delegate,config):
        self._delegate=delegate
        self.utils=Utils()

def load_server(path,policy_path):
    data=path.read_bytes()
    blob=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
    if blob!=SERVER_BLOB: raise ValueError(f"Unexpected server blob: {blob}")
    policy=load_policy(policy_path)
    for name in ("fixture_a2a.executors","fixture_a2a.executors.base","a2a","a2a.server","a2a.server.tasks"):
        mod=types.ModuleType(name); mod.__path__=[]; sys.modules[name]=mod
    sys.modules["fixture_a2a.executors.base"].x402BaseExecutor=Base
    sys.modules["a2a.server.tasks"].TaskUpdater=Updater
    m=sys.modules["fixture_a2a.types"]
    for name in ("AgentExecutor","RequestContext","EventQueue","SettleResponse","x402ExtensionConfig","Task","TaskStatus","x402PaymentRequiredResponse","VerifyResponse"):
        setattr(m,name,Model)
    m.PaymentStatus=NS(PAYMENT_SUBMITTED="submitted")
    m.TaskState=NS(working="working",input_required="input_required")
    m.x402ErrorCode=NS(**{x:x for x in ("INVALID_SIGNATURE","POLICY_REJECTED","INSUFFICIENT_FUNDS","SETTLEMENT_FAILED")})
    m.x402PaymentRequiredException=type("PaymentRequired",(Exception,),{})
    name="fixture_a2a.executors.server"
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec); sys.modules[name]=module
    spec.loader.exec_module(module)
    return policy,module

class Queue:
    def __init__(self, fail_second=False):
        self.n=0; self.fail_second=fail_second
    async def enqueue_event(self,task):
        self.n+=1
        if self.fail_second and self.n==2: raise RuntimeError("synthetic event failure")

class Delegate:
    def __init__(self, mode):
        self.calls=[]; self.mode=mode
    async def execute(self,ctx,queue):
        self.calls.append(ctx.task_id)
        if self.mode=="delegate-error": raise RuntimeError("synthetic delegate error")

def runner(policy,server):
    class ObservedPolicy(policy.BoundedSpendPolicy):
        def __init__(self):
            super().__init__(hourly_max=10,clock=lambda:100.0)
            self.decisions=[]; self.records=[]
        def check(self,p,r):
            d=super().check(p,r); self.decisions.append((p.id,d.allowed)); return d
        def record_settlement(self,p,r,success):
            self.records.append((p.id,success)); super().record_settlement(p,r,success)

    class ReservationPolicy(policy.SpendingPolicy):
        """Reference adapter: synthetic identity, exact terms, conservative false."""
        def __init__(self,g): self.g=g; self.decisions=[]; self.records=[]
        def check(self,p,r):
            raw=r.max_amount_required
            if not isinstance(raw,str) or not re.fullmatch(r"[1-9][0-9]{0,17}",raw):
                decision="DENY_TERMS"
            else:
                bound_intent=digest({"intent":p.intent,"scheme":r.scheme,"network":r.network})
                decision=self.g.reserve("root",p.id,p.parent,p.caller,r.pay_to,int(raw),r.asset,bound_intent)
            p.reservation_granted=decision=="RESERVED"
            self.decisions.append((p.id,decision))
            return policy.PolicyDecision.allow() if decision=="RESERVED" else policy.PolicyDecision.deny(decision)
        def record_settlement(self,p,r,success):
            self.records.append((p.id,success))
            if success:
                self.g.outcome("root",p.id,"SETTLED","fixture:facilitator-success:"+p.id)
            else:
                self.g.outcome("root",p.id,"UNKNOWN")

    class Executor(server.x402ServerExecutor):
        def __init__(self,pol,mode="success",gate=None):
            self.delegate=Delegate(mode); super().__init__(self.delegate,Model(),pol)
            self.mode=mode; self.gate=gate; self.verified=[]; self.settled=[]; self.entered=asyncio.Queue()
            self.failures=[]
        async def verify_payment(self,p,r):
            self.verified.append(p.id); self.entered.put_nowait(p.id)
            if self.gate is not None: await self.gate.wait()
            if self.mode=="verify-error": raise RuntimeError("synthetic verify failure")
            return Model(is_valid=self.mode!="verify-denied",invalid_reason="fixture")
        async def settle_payment(self,p,r):
            p.settlement_attempted=True
            self.settled.append(p.id)
            if self.mode=="settle-error": raise TimeoutError("synthetic timeout")
            if self.mode=="settle-cancel": raise asyncio.CancelledError
            return Model(success=self.mode!="settle-denied",error_reason="fixture")
        async def _fail_payment(self,task,code,reason,queue):
            self.failures.append((task.id,code))
            await super()._fail_payment(task,code,reason,queue)
        def context(self,id,amount="6",caller="A"):
            p=Model(id=id,caller=caller,parent=None,intent="report",scheme="exact",network="fixture")
            req=Model(pay_to="B",max_amount_required=amount,asset="TEST",scheme="exact",network="fixture")
            task=Model(id=id,payload=p,status=Model(message=None),metadata={})
            self._payment_requirements_store[id]=[req]
            return Model(current_task=task,message=task,task_id=id,context_id="fixture-context")
        async def call(self,id,amount="6",caller="A",fail_second=False):
            ctx=self.context(id,amount,caller)
            try:
                await self.execute(ctx,Queue(fail_second))
            finally:
                # A controlled live process can distinguish no settlement call from
                # an attempted settlement. On process loss, no finally => hold remains.
                if isinstance(self._policy,ReservationPolicy):
                    p=ctx.current_task.payload
                    # Per-invocation grant, never inferred from another retry.
                    if getattr(p,"reservation_granted",False):
                        row=self._policy.g.db.execute("SELECT status FROM holds WHERE scope='root' AND id=?",(id,)).fetchone()
                        if row["status"]=="RESERVED":
                            if getattr(p,"settlement_attempted",False): self._policy.g.outcome("root",id,"UNKNOWN")
                            else: self._policy.g.outcome("root",id,"FAILED_PROVEN","fixture:no-settlement-call:"+id)

    async def scenarios():
        p=ObservedPolicy(); e=Executor(p)
        await e.call("one"); await e.call("two")
        assert p.decisions==[("one",True),("two",False)] and e.settled==["one"]
        print("01 sequential control: 1 settlement call, second denied")
        p=ObservedPolicy(); gate=asyncio.Event(); e=Executor(p,gate=gate)
        a=asyncio.create_task(e.call("one"))
        assert await asyncio.wait_for(e.entered.get(),2)=="one"
        b=asyncio.create_task(e.call("two"))
        assert await asyncio.wait_for(e.entered.get(),2)=="two"
        gate.set(); await asyncio.gather(a,b)
        assert p.decisions==[("one",True),("two",True)] and len(e.settled)==2
        assert sum(a for _,a in p._state["B"].settled)==12
        print("02 concurrent executor: both admitted; synthetic recorded total=12, cap=10")
        for i,mode in enumerate(("verify-denied","verify-error","delegate-error","settle-denied","settle-error","settle-cancel"),3):
            p=ObservedPolicy(); e=Executor(p,mode)
            try: await e.call("one")
            except asyncio.CancelledError:
                assert mode=="settle-cancel"
            expected=[("one",False)] if mode in ("settle-denied","settle-error") else []
            assert p.records==expected
            assert bool(e.settled)==mode.startswith("settle")
            print(f"{i:02} {mode}: settlement_calls={len(e.settled)}, policy_records={p.records}")
        p=ObservedPolicy(); e=Executor(p)
        await e.call("one",fail_second=True)
        assert p.records==[("one",True),("one",False)]
        print("09 event delivery failure after successful settlement: policy records True then False")
        with tempfile.TemporaryDirectory() as d:
            g=Guard(Path(d)/"guard.sqlite"); g.create_scope("root","A",10)
            try:
                p=ReservationPolicy(g); gate=asyncio.Event(); e=Executor(p,gate=gate)
                a=asyncio.create_task(e.call("one"))
                assert await asyncio.wait_for(e.entered.get(),2)=="one"
                await asyncio.wait_for(e.call("two"),2)
                assert p.decisions==[("one","RESERVED"),("two","DENY_BUDGET")]
                gate.set(); await a
                assert e.settled==["one"] and g.exposure("root")==6
                print("10 candidate concurrent adapter: one admitted, one denied; exposure=6")
                await e.call("one"); await e.call("one",amount="7"); await e.call("unauthorized",caller="X",amount="1")
                assert p.decisions[-3:]==[("one","EXISTING_SETTLED"),("one","DENY_CONFLICT"),("unauthorized","DENY_CALLER")]
                assert e.settled==["one"]
                print("11 repeat, changed terms and unauthorized caller: no additional settlement call")
                evidence=g.export()
                assert verify_export(evidence,evidence[-1]["hash"])
                assert not verify_export(evidence[:-1],evidence[-1]["hash"])
                print("12 candidate evidence chain: valid; truncation rejected with trusted head")
            finally: g.close()
        for i,mode in enumerate(("verify-denied","verify-error","delegate-error","settle-denied","settle-error","settle-cancel","success"),13):
            with tempfile.TemporaryDirectory() as d:
                g=Guard(Path(d)/"guard.sqlite"); g.create_scope("root","A",10)
                try:
                    p=ReservationPolicy(g); e=Executor(p,mode)
                    try: await e.call("one",fail_second=mode=="success")
                    except asyncio.CancelledError: assert mode=="settle-cancel"
                    row=g.db.execute("SELECT status FROM holds WHERE id='one'").fetchone()
                    expected="FAILED_PROVEN" if mode in ("verify-denied","verify-error","delegate-error") else "SETTLED" if mode=="success" else "UNKNOWN"
                    assert row["status"]==expected
                    assert g.exposure("root")==(0 if expected=="FAILED_PROVEN" else 6)
                    print(f"{i:02} candidate {mode}: {expected}, exposure={g.exposure('root')}")
                finally: g.close()
        with tempfile.TemporaryDirectory() as d:
            g=Guard(Path(d)/"guard.sqlite"); g.create_scope("root","A",10)
            try:
                p=ReservationPolicy(g); gate=asyncio.Event(); e=Executor(p,"verify-error",gate)
                a=asyncio.create_task(e.call("one"))
                assert await asyncio.wait_for(e.entered.get(),2)=="one"
                await asyncio.wait_for(e.call("one"),2)
                assert p.decisions==[("one","RESERVED"),("one","EXISTING_RESERVED")]
                gate.set(); await a
                assert not e.settled and g.exposure("root")==0
                print("20 simultaneous same-ID retry: cannot dispatch or interfere with first invocation's cleanup")
                await e.call("malformed",amount="not-an-integer")
                assert p.decisions[-1]==("malformed","DENY_TERMS") and e.verified==["one"]
                print("21 malformed amount: candidate rejects before verification")
            finally: g.close()
        print("21/21 scenarios passed (original executor control flow; simulated SDK/facilitator boundaries)")
    asyncio.run(scenarios())

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--policy",type=Path,required=True)
    p.add_argument("--server",type=Path,required=True)
    a=p.parse_args()
    logging.disable(logging.CRITICAL)
    runner(*load_server(a.server.resolve(),a.policy.resolve()))
