import sys, yaml

def fail(msg):
    print("preserve session_secret: " + msg, file=sys.stderr)
    raise SystemExit(1)

def load_doc(path, label):
    try:
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f)
    except Exception as e:
        fail("invalid YAML " + label + " (" + type(e).__name__ + ")")

def require_server_secret(doc, label):
    if not isinstance(doc, dict) or not isinstance(doc.get("server"), dict):
        fail(label + " config missing server mapping")
    secret = doc["server"].get("session_secret")
    if not isinstance(secret, str) or secret == "":
        fail(label + " config missing non-empty string session_secret")
    return secret

mode = sys.argv[1]
orig_path = sys.argv[2]
staged_path = sys.argv[3]
if mode == "extract":
    orig = load_doc(orig_path, "input")
    staged = load_doc(staged_path, "input")
    secret = require_server_secret(orig, "existing")
    if not isinstance(staged, dict) or not isinstance(staged.get("server"), dict):
        fail("staged config missing server mapping")
    staged["server"]["session_secret"] = secret
    try:
        out = yaml.safe_dump(staged, sort_keys=False, default_flow_style=False)
        reloaded = yaml.safe_load(out)
    except Exception as e:
        fail("failed to serialize staged config (" + type(e).__name__ + ")")
    if not isinstance(reloaded, dict) or not isinstance(reloaded.get("server"), dict) or reloaded["server"].get("session_secret") != secret:
        fail("rewritten staged config failed session_secret round-trip")
    sys.stdout.write(out)
else:
    orig = load_doc(orig_path, "output")
    updated = load_doc(staged_path, "output")
    secret = require_server_secret(orig, "existing")
    if not isinstance(updated, dict) or not isinstance(updated.get("server"), dict) or updated["server"].get("session_secret") != secret:
        fail("rewritten session_secret does not match existing secret")
