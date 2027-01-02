"""Offline optional profile verifier. Python 3 + OpenSSL 3.5+."""
import base64
import json
import re
import sys
from pathlib import Path
from datetime import datetime
from collections import Counter
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import keccak, root, leaf, hx, verify

REG = r"eip155:[1-9][0-9]*:0x[0-9a-f]{40}"
HASH = r"0x[0-9a-f]{64}"
TOKEN = r"[a-z0-9-]{1,64}"
def match(pattern, s):
    return isinstance(s,str) and re.fullmatch(pattern,s) is not None
def identity(reg, n):
    return match(REG,reg) and match(r"0|[1-9][0-9]*",n) and int(n)<2**256
def stamp(s):
    if not match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",s): return False
    try: datetime.fromisoformat(s.replace("Z","+00:00")); return True
    except ValueError: return False
def b64(s):
    return base64.b64decode(s,validate=True)
def valid_sig(key, message, sig):
    return len(sig)==3309 and verify(b64(key),message.encode("ascii"),sig)
def commitment(msg,sig):
    return hx(keccak(b"\x04"+keccak(msg.encode("ascii"))+keccak(sig)))
def log_message(log):
    return ('{"v":1,"standard":"pq-agent-log","agentRegistry":'+json.dumps(log["agentRegistry"])+
            ',"agentId":'+log["agentId"]+',"day":'+json.dumps(log["day"])+
            ',"entries":'+str(len(log["entries"]))+',"root":'+json.dumps(hx(root([leaf(e.encode()) for e in log["entries"]])))+'}')
def entry_fields(e,day):
    f=e.split("|")
    if len(f)!=8 or f[1]!="a2a-execution-v1" or f[-1]!="" or not stamp(f[0]) or f[0][:10]!=day:
        return None
    if not match(TOKEN,f[2]) or not match(TOKEN,f[3]) or not all(match(HASH,x) for x in f[4:7]): return None
    return f
def receipt_fields(msg):
    f=msg.split("|")
    if len(f)!=9 or f[0]!="agentic-trust-lab/receipt/v1" or not identity(f[1],f[2]): return None
    if not all(match(TOKEN,x) for x in f[3:6]) or not all(match(HASH,x) for x in f[6:8]) or not stamp(f[8]): return None
    return f

def assess(c,log,f,case,receipts):
    if f is None: return ["unknown","malformed_entry"]
    candidates=[r for r in receipts if commitment(r["message"],b64(r["signature"]))==f[6]]
    if not candidates: return ["unknown","commitment_mismatch" if receipts else "missing"]
    r=candidates[0]; msg=r["message"]; sig=b64(r["signature"]); fields=receipt_fields(msg)
    if fields is None: return ["unknown","malformed_receipt"]
    issuer,keyid=fields[3:5]
    key=c["receiptKeys"].get(issuer,{}).get(keyid)
    if key is None: return ["unknown","key_unknown"]
    if not valid_sig(c["publicKeys"][key["publicKey"]],msg,sig): return ["unknown","signature_invalid"]
    # A configured checkpoint must bind the exact signed envelope, not merely its execution ID.
    observed=case["checkpoints"].get(f[6])
    if not observed or not stamp(observed): return ["unknown","authority_unknown"]
    if not key["from"]<=observed<key["until"]: return ["unknown","key_inactive_at_observation"]
    # Only the intended issuer may contradict the entry.
    if issuer!=f[3]: return ["unknown","issuer_not_expected"]
    consistent=[log["agentRegistry"],log["agentId"],f[2],f[4],f[5],f[0]]==[fields[1],fields[2],fields[5],fields[6],fields[7],fields[8]]
    return ["true" if consistent else "false","authenticated"]

def evaluate(c,case):
    log=c["logs"][case["log"]]
    ident=log["agentRegistry"]+"|"+log["agentId"]
    key=c["logKeys"].get(ident)
    if not identity(log["agentRegistry"],log["agentId"]) or key is None or log_message(log)!=log["message"] or not valid_sig(c["publicKeys"][key],log["message"],b64(log["signature"])):
        return {"log":"invalid","entries":[],"duplicateExecutionIds":[],"uncitedEntries":None,"actualExecution":"unknown"}
    parsed=[entry_fields(e,log["day"]) for e in log["entries"]]
    counts=Counter(f[2] for f in parsed if f is not None)
    receipts=[c["receipts"][name] for name in case["receipts"]]
    return {"log":"verified","entries":[assess(c,log,f,case,receipts) for f in parsed],
            "duplicateExecutionIds":sorted(k for k,n in counts.items() if n>1),
            "uncitedEntries":sum(e.endswith("|") for e in log["entries"]),"actualExecution":"unknown"}

if __name__=="__main__":
    c=json.loads(Path(sys.argv[1]).read_text())
    assert hx(keccak(b""))=="0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    for case in c["cases"]:
        actual=evaluate(c,case)
        if actual!=case["expected"]: raise SystemExit(f'{case["name"]}: {actual} != {case["expected"]}')
        print(case["name"]+": "+json.dumps(actual,separators=(",",":")))
    print(f'{len(c["cases"])}/{len(c["cases"])} passed')
