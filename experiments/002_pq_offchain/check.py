"""Independent, offline ERC-8547 primitive checks and experimental task-receipt vectors.
Not an ERC-8547 validator or an A2A/x402 implementation. Uses OpenSSL 3.5+.
"""
import argparse
import copy
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

VECTOR_BLOB = "cd6b042815f481293d8351a51866d60eb969fd1e"
SPEC_BLOB = "0ba104932ac9c0229cd6213dcf87da62730dad20"
FIXTURE = None
def run(args, data=None, check=True):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=check)

def keccak(data):
    return run(["dgst", "-KECCAK-256", "-binary"], data).stdout

def unhex(value):
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("expected 0x hex")
    return bytes.fromhex(value[2:])

def hx(value):
    return "0x" + value.hex()

def leaf(data):
    return keccak(b"\x00" + data)

def node(left, right):
    return keccak(b"\x01" + left + right)

def root(leaves):
    if not leaves:
        return keccak(b"\x02")
    while len(leaves) > 1:
        leaves = [node(leaves[i], leaves[i+1]) if i+1 < len(leaves) else leaves[i]
                  for i in range(0, len(leaves), 2)]
    return leaves[0]

def leaf_v2(message, sig):
    return keccak(b"\x03" + keccak(message) + keccak(sig))

def der(tag, data):
    n = len(data)
    size = bytes([n]) if n < 128 else bytes([128 + (n.bit_length()+7)//8]) + n.to_bytes((n.bit_length()+7)//8, "big")
    return bytes([tag]) + size + data

def raw_ml_dsa65_to_spki(key):
    # ML-DSA-65 public key is 1952 bytes; SPKI algorithm OID 2.16.840.1.101.3.4.3.18.
    if len(key) != 1952:
        raise ValueError("incorrect ML-DSA-65 public key size")
    return der(0x30, der(0x30, bytes.fromhex("0609608648016503040312")) + der(0x03, b"\x00"+key))

def verify(public_key_der, message, signature):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        (p/"key").write_bytes(public_key_der)
        (p/"message").write_bytes(message)
        (p/"signature").write_bytes(signature)
        result = run(["pkeyutl","-verify","-pubin","-keyform","DER","-inkey",str(p/"key"),
                      "-rawin","-in",str(p/"message"),"-sigfile",str(p/"signature")],check=False)
        return result.returncode == 0

def generate_key(path):
    run(["genpkey","-algorithm","ML-DSA-65","-out",str(path)])
    return run(["pkey","-in",str(path),"-pubout","-outform","DER"]).stdout

def sign(path, message):
    with tempfile.TemporaryDirectory() as d:
        msg=Path(d)/"message"
        msg.write_bytes(message)
        return run(["pkeyutl","-sign","-inkey",str(path),"-rawin","-in",str(msg)]).stdout

def json_bytes(obj):
    # Closed fixture JSON, ASCII fields only. Not a general JCS implementation.
    return json.dumps(obj,separators=(",",":"),ensure_ascii=True,sort_keys=True).encode()

def hash_obj(obj):
    return hx(keccak(json_bytes(obj)))

def fixture_blob(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\x00"+data).hexdigest()

def assess_receipt(expected, evidence, trusted_key):
    """Separate optional-profile result: authentic claim, not proof of actual execution."""
    if evidence is None or trusted_key is None:
        return "unknown"
    if not verify(trusted_key, json_bytes(evidence["record"]), evidence["sig"]):
        return "unknown"
    return "true" if evidence["record"] == expected else "false"

def profile_result(expected, evidence, trusted_key):
    return {"receiptBinding": assess_receipt(expected,evidence,trusted_key),
            "actualExecution": "unknown", "completeness": "unknown",
            "actionTimeAuthority": "unknown", "anchorTimeAuthority": "unknown"}

class OfficialVectors(unittest.TestCase):
    def test_upstream_blob(self):
        self.assertEqual(fixture_blob(FIXTURE),VECTOR_BLOB)
    def test_keccak_domain(self):
        self.assertEqual(hx(keccak(b"")), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    def test_entries_root_and_empty(self):
        v=json.loads(FIXTURE)
        self.assertEqual(hx(root([leaf(e.encode()) for e in v["entries"]])),v["entriesRoot"])
        self.assertEqual(hx(root([])),v["emptyRoot"])
    def test_all_three_official_signatures(self):
        v=json.loads(FIXTURE)
        key=raw_ml_dsa65_to_spki(unhex(v["publicKey"]))
        for ver in (v,v["v2"],v["v3"]):
            with self.subTest(message=ver["message"]):
                msg=ver["message"].encode()
                sig=unhex(ver["signature"])
                self.assertTrue(verify(key,msg,sig))
                self.assertFalse(verify(key,msg+b" ",sig))
                self.assertFalse(verify(key,msg,bytes([sig[0]^1])+sig[1:]))
    def test_day_tree_and_proof(self):
        v=json.loads(FIXTURE)
        msg=v["message"].encode()
        self.assertEqual(hx(leaf(msg)),v["messageLeaf"])
        self.assertEqual(hx(leaf_v2(msg,unhex(v["signature"]))),v["attestationLeafV2"])
        tree=v["dayTree"]
        self.assertEqual(hx(root([unhex(x) for x in tree["leaves"]])),tree["root"])
        current=leaf(msg)
        for step in tree["proofForIndex1"]:
            other=unhex(step["hash"])
            current=node(other,current) if step["left"] else node(current,other)
        self.assertEqual(hx(current),tree["root"])

class SyntheticTask(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        path=Path(cls.tmp.name)
        cls.signer=path/"provider.pem"
        cls.other_signer=path/"untrusted.pem"
        cls.agent=path/"agent.pem"
        cls.rotated=path/"rotated.pem"
        cls.key=generate_key(cls.signer)
        cls.other=generate_key(cls.other_signer)
        cls.agent_key=generate_key(cls.agent)
        cls.rotated_key=generate_key(cls.rotated)
        cls.record={"profile":"research-task-receipt/v0","task":"task-1","execution":"exec-1",
                    "issuer":"synthetic-provider","requester":"synthetic-agent",
                    "authorizationDigest":hash_obj({"action":"generate report","limit":10}),
                    "outcomeDigest":hash_obj({"report":"example"})}
        cls.evidence={"record":cls.record,"sig":sign(cls.signer,json_bytes(cls.record))}
        # A core-shaped ERC-8547 entry, with no trailing transaction hash.
        cls.entry="2027-01-01T10:00:00Z|research-task-receipt|"+hash_obj(cls.record)+"|"
        entry_root=hx(root([leaf(cls.entry.encode())]))
        cls.message=json.dumps({"v":1,"standard":"pq-agent-log","agentRegistry":"eip155:84532:0x"+"12"*20,
                                "agentId":2**80+1,"day":"2027-01-01","entries":1,"root":entry_root},
                               separators=(",",":")).encode()
        cls.log_signature=sign(cls.agent,cls.message)
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def test_valid_receipt_does_not_prove_execution(self):
        r=profile_result(self.record,self.evidence,self.key)
        self.assertEqual(r["receiptBinding"],"true")
        for field in ("actualExecution","completeness","actionTimeAuthority","anchorTimeAuthority"):
            self.assertEqual(r[field],"unknown")
    def test_substituted_outcome(self):
        altered=copy.deepcopy(self.record); altered["outcomeDigest"]=hash_obj({"report":"substitute"})
        self.assertEqual(assess_receipt(altered,self.evidence,self.key),"false")
    def test_changed_authorization(self):
        altered=copy.deepcopy(self.record); altered["authorizationDigest"]=hash_obj({"limit":1000})
        self.assertEqual(assess_receipt(altered,self.evidence,self.key),"false")
    def test_cross_execution_replay_and_repeat_observation(self):
        changed=copy.deepcopy(self.record); changed["execution"]="exec-2"
        self.assertEqual(assess_receipt(changed,self.evidence,self.key),"false")
        # A second observation of one authentic receipt is not a second payment/execution.
        self.assertEqual(assess_receipt(self.record,self.evidence,self.key),"true")
    def test_missing_evidence_and_untrusted_identity_are_unknown(self):
        self.assertEqual(assess_receipt(self.record,None,self.key),"unknown")
        self.assertEqual(assess_receipt(self.record,self.evidence,None),"unknown")
    def test_wrong_signer(self):
        self.assertEqual(assess_receipt(self.record,self.evidence,self.other),"unknown")
    def test_forged_contradiction_is_unknown(self):
        altered=copy.deepcopy(self.record); altered["requester"]="another-agent"
        forged={"record":altered,"sig":sign(self.other_signer,json_bytes(altered))}
        self.assertEqual(assess_receipt(self.record,forged,self.key),"unknown")
    def test_signed_uncited_entry_and_rotated_key(self):
        self.assertTrue(self.entry.endswith("|"))
        self.assertEqual(json.loads(self.message)["agentId"],2**80+1)
        self.assertTrue(verify(self.agent_key,self.message,self.log_signature))
        self.assertFalse(verify(self.rotated_key,self.message,self.log_signature))
        self.assertFalse(verify(self.agent_key,self.message+b" ",self.log_signature))
        self.assertEqual(profile_result(self.record,self.evidence,self.key)["actionTimeAuthority"],"unknown")
        # A locally computed leaf is not an on-chain anchor or timestamp.
        self.assertEqual(len(leaf_v2(self.message,self.log_signature)),32)

if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--vectors",required=True,type=Path)
    opt=parser.parse_args()
    FIXTURE=opt.vectors.read_bytes()
    if fixture_blob(FIXTURE)!=VECTOR_BLOB:
        raise SystemExit("Incorrect pinned vector blob")
    print(run(["version"]).stdout.decode().strip(),flush=True)
    unittest.main(argv=["check.py","-v"])
