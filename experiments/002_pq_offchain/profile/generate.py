"""Generate NEW synthetic vectors; published vectors.json must not be regenerated for verification.
Only public keys and signatures leave the temporary directory."""
import json, tempfile, base64, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from check import generate_key, sign, hx, keccak, root, leaf
# Use the fixed byte grammar only; expected outcomes below are authored independently.
def b64(b): return base64.b64encode(b).decode()
def H(b): return hx(keccak(b))
def commit(r): return H(b"\x04"+keccak(r["message"].encode())+keccak(base64.b64decode(r["signature"])))
reg="eip155:84532:0x"+"12"*20
reg2="eip155:1:0x"+"34"*20
agent=str(2**80+1); agent2=str(2**80+2)
day="2027-01-01"; t=day+"T10:00:00Z"; obs=day+"T10:05:00Z"; later="2027-01-02T10:00:00Z"
auth=H(b"synthetic authorization"); outcome=H(b"synthetic outcome"); other=H(b"other outcome")
c={"profile":"agentic-trust-lab/receipt/v1","publicKeys":{},"logKeys":{},"receiptKeys":{},"receipts":{},"logs":{},"cases":[]}
with tempfile.TemporaryDirectory() as tmp:
    priv={}
    for name in ("agent-a","agent-b","provider-old","provider-new","other"):
        priv[name]=Path(tmp)/(name+".pem")
        c["publicKeys"][name]=b64(generate_key(priv[name]))
    c["logKeys"]={reg+"|"+agent:"agent-a",reg+"|"+agent2:"agent-b",reg2+"|"+agent:"agent-b"}
    c["receiptKeys"]={"provider":{
      "old":{"publicKey":"provider-old","from":"2026-12-01T00:00:00Z","until":"2027-01-02T00:00:00Z"},
      "new":{"publicKey":"provider-new","from":"2027-01-02T00:00:00Z","until":"2028-01-01T00:00:00Z"}},
      "other":{"old":{"publicKey":"other","from":"2026-12-01T00:00:00Z","until":"2028-01-01T00:00:00Z"}}}
    def receipt(name,key,issuer="provider",epoch="old",r=reg,a=agent,execution="exec-1",when=t):
        m="|".join(["agentic-trust-lab/receipt/v1",r,a,issuer,epoch,execution,auth,outcome,when])
        c["receipts"][name]={"message":m,"signature":b64(sign(priv[key],m.encode()))}
    receipt("valid","provider-old")
    receipt("wrong-signature","other",a=agent2) # forged AND contradictory, but must be unknown
    receipt("unknown-key","other",epoch="unregistered")
    receipt("unexpected-issuer","other",issuer="other")
    receipt("rotated","provider-new",epoch="new",when=later)
    c["receipts"]["tampered"]={**c["receipts"]["valid"],"message":c["receipts"]["valid"]["message"].replace(outcome,other)}
    refs={n:commit(r) for n,r in c["receipts"].items()}
    def entry(r="valid", execution="exec-1",o=outcome,authorization=auth,when=t,issuer="provider"):
        return "|".join([when,"a2a-execution-v1",execution,issuer,authorization,o,refs[r],""])
    def log(name,entries,registry=reg,aid=agent,key="agent-a",d=day):
        m=json.dumps({"v":1,"standard":"pq-agent-log","agentRegistry":registry,"agentId":int(aid),"day":d,
            "entries":len(entries),"root":hx(root([leaf(e.encode()) for e in entries]))},separators=(",",":"))
        c["logs"][name]={"agentRegistry":registry,"agentId":aid,"day":d,"entries":entries,"message":m,"signature":b64(sign(priv[key],m.encode()))}
    log("valid",[entry()])
    log("wrong-signature",[entry("wrong-signature")])
    log("unknown-key",[entry("unknown-key")])
    log("unexpected-issuer",[entry("unexpected-issuer")])
    log("contradict-outcome",[entry(o=other)])
    log("contradict-auth",[entry(authorization=other)])
    log("cross-execution",[entry(execution="exec-2")])
    log("cross-agent",[entry()],aid=agent2,key="agent-b")
    log("cross-registry",[entry()],registry=reg2,key="agent-b")
    log("duplicate",[entry(),entry(),entry(execution="exec-2")])
    log("rotated",[entry("rotated",when=later)],d="2027-01-02")
    log("malformed",[entry().replace("a2a-execution-v1","unknown-kind")])
    c["logs"]["tampered-root"]={**c["logs"]["valid"],"entries":[entry(o=other)]}
    s=bytearray(base64.b64decode(c["logs"]["valid"]["signature"])); s[0]^=1
    c["logs"]["invalid-signature"]={**c["logs"]["valid"],"signature":b64(s)}
    def case(name,logname,receipts,results,checkpoints=None,duplicates=None):
        log_=c["logs"][logname]; ok=results is not None
        c["cases"].append({"name":name,"log":logname,"receipts":receipts,
            "checkpoints":{refs[n]:v for n,v in (checkpoints or {}).items()},
            "expected":{"log":"verified" if ok else "invalid","entries":results or [],
              "duplicateExecutionIds":duplicates or [],"uncitedEntries":len(log_["entries"]) if ok else None,"actualExecution":"unknown"}})
    T=["true","authenticated"]; F=["false","authenticated"]
    case("matching-receipt","valid",["valid"],[T],{"valid":obs})
    case("missing-receipt","valid",[],[["unknown","missing"]])
    case("substituted-envelope","valid",["tampered"],[["unknown","commitment_mismatch"]])
    case("committed-forged-contradiction","wrong-signature",["wrong-signature"],[["unknown","signature_invalid"]],{"wrong-signature":obs})
    case("unregistered-key","unknown-key",["unknown-key"],[["unknown","key_unknown"]],{"unknown-key":obs})
    case("wrong-issuer","unexpected-issuer",["unexpected-issuer"],[["unknown","issuer_not_expected"]],{"unexpected-issuer":obs})
    for n in ("contradict-outcome","contradict-auth","cross-execution","cross-agent","cross-registry"):
        case(n,n,["valid"],[F],{"valid":obs})
    case("duplicate-within-log","duplicate",["valid"],[T,T,F],{"valid":obs},["exec-1"])
    case("repeat-observation","valid",["valid","valid"],[T],{"valid":obs})
    case("historical-receipt-with-checkpoint","valid",["valid"],[T],{"valid":obs})
    case("historical-receipt-without-checkpoint","valid",["valid"],[["unknown","authority_unknown"]])
    case("old-key-observed-after-rotation","valid",["valid"],[["unknown","key_inactive_at_observation"]],{"valid":later})
    case("old-key-at-exclusive-boundary","valid",["valid"],[["unknown","key_inactive_at_observation"]],{"valid":"2027-01-02T00:00:00Z"})
    case("new-key-after-rotation","rotated",["rotated"],[T],{"rotated":"2027-01-02T10:05:00Z"})
    case("new-key-before-activation","rotated",["rotated"],[["unknown","key_inactive_at_observation"]],{"rotated":obs})
    case("malformed-profile-entry","malformed",["valid"],[["unknown","malformed_entry"]],{"valid":obs})
    case("tampered-log-root","tampered-root",["valid"],None)
    case("invalid-log-signature","invalid-signature",["valid"],None)
Path(sys.argv[1]).write_text(json.dumps(c,indent=2)+"\n")
