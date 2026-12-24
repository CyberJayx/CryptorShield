import sys, pathlib, os, secrets
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import cryptor_shield as cs

def test_deploy_and_clean_check(tmp_path):
    cs.deploy(tmp_path); r=cs.check(tmp_path)
    assert not r["alert"] and all(x["status"]=="OK" for x in r["results"])
    assert len(r["results"])==len(cs.CANARY_NAMES)
def test_modified_detected(tmp_path):
    cs.deploy(tmp_path); (tmp_path/cs.CANARY_NAMES[0]).write_bytes(secrets.token_bytes(512))
    r=cs.check(tmp_path); assert r["alert"]
    assert [x for x in r["results"] if x["status"]=="MODIFIED"]
def test_deleted_detected(tmp_path):
    cs.deploy(tmp_path); (tmp_path/cs.CANARY_NAMES[1]).unlink()
    r=cs.check(tmp_path); assert any(x["status"]=="MISSING" for x in r["results"])
def test_canary_content_randomised(tmp_path):
    a=cs.deploy(tmp_path/"a"); b=cs.deploy(tmp_path/"b")
    assert a["canaries"][cs.CANARY_NAMES[0]]["sha256"]!=b["canaries"][cs.CANARY_NAMES[0]]["sha256"]
def test_entropy_bounds():
    assert cs.shannon_entropy(b"")==0.0
    assert cs.shannon_entropy(b"aaaa")<1.0
    assert cs.shannon_entropy(secrets.token_bytes(4096))>7.5
def test_signed_manifest_verifies(tmp_path, monkeypatch):
    monkeypatch.setenv("CRYPTOR_PASSPHRASE","correct horse battery staple")
    m=cs.deploy(tmp_path, sign=True)
    assert cs.verify_signature(m,"correct horse battery staple")
    assert not cs.verify_signature(m,"wrong passphrase")
def test_sign_without_passphrase_fails(tmp_path, monkeypatch):
    monkeypatch.delenv("CRYPTOR_PASSPHRASE", raising=False)
    try:
        cs.deploy(tmp_path, sign=True); assert False
    except ValueError: pass
def test_check_without_manifest_fails(tmp_path):
    try:
        cs.check(tmp_path); assert False
    except FileNotFoundError: pass
def test_tampered_manifest_fails_signature(tmp_path, monkeypatch):
    monkeypatch.setenv("CRYPTOR_PASSPHRASE","pw-test-123")
    m=cs.deploy(tmp_path, sign=True)
    m["canaries"][cs.CANARY_NAMES[0]]["sha256"]="0"*64
    assert not cs.verify_signature(m,"pw-test-123")
def test_demo_runs():
    out=cs.demo(); assert "ALERT" in out and "intact" in out

def test_ransom_note_name_flagged(tmp_path):
    cs.deploy(tmp_path); (tmp_path/"HOW_TO_RECOVER_FILES.txt").write_text("sample")
    r=cs.check(tmp_path); assert r["alert"]
    assert any(i["kind"]=="ransom-note-name" for i in r["indicators"])
def test_canary_renamed_extension_flagged(tmp_path):
    cs.deploy(tmp_path); (tmp_path/cs.CANARY_NAMES[0]).rename(tmp_path/"000_critical_ledger.txt.locked")
    r=cs.check(tmp_path); assert r["alert"]
    assert any(i["kind"]=="canary-renamed" for i in r["indicators"])
def test_ordinary_files_not_flagged(tmp_path):
    cs.deploy(tmp_path); (tmp_path/"quarterly-report.pdf").write_bytes(b"%PDF sample")
    (tmp_path/"notes.txt").write_text("meeting notes")
    r=cs.check(tmp_path); assert not r["alert"] and r["indicators"]==[]
