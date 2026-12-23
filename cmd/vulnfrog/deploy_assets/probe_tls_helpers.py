import sys, yaml
label = sys.argv[1] if len(sys.argv) > 1 else "config"
try:
    doc = yaml.safe_load(sys.stdin.read())
except Exception as e:
    print("probe remote " + label + ": invalid YAML (" + type(e).__name__ + ")", file=sys.stderr)
    raise SystemExit(1)
def normalize(raw):
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        raw = str(raw)
    elif isinstance(raw, str):
        raw = raw.strip()
    else:
        return None
    return raw if raw in ("1.2", "1.3") else None
def emit(key, value):
    if value is not None:
        print(key + "=" + value)
