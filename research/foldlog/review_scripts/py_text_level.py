"""Review F: spellings of one accepted proof at the level of the JSON TEXT that the strict parsing of verify_lookup.py cannot see,
because they disappear in json.loads: a duplicated key (the last one wins), -0 for 0, an escaped character inside a hash.
usage: python3 py_text_level.py results/l.json     (file written by `foldlog export FILE`)"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import verify_lookup as V
data = json.load(open(sys.argv[1])); K = V.Ext(data["deg"])
run0 = data["runs"][0]; case = next(c for c in run0["cases"] if c["rust_hits"]); label = case["label"].encode()
base = V.verify(data, K, run0["digest"], label, case["proof"]); assert base is not None
canon = json.dumps(case["proof"], separators=(",", ":"))
def show(name, text):
    try: pf = json.loads(text)
    except ValueError as e: print("  %-66s -> not JSON (%s)" % (name, e)); return
    r = V.verify(data, K, run0["digest"], label, pf)
    print("  %-66s -> %s" % (name, "rejected" if r is None else "ACCEPTED, same answer" if r == base else "ACCEPTED, OTHER ANSWER"))
print("verify_lookup.py, label %r; canonical proof text: %d bytes" % (case["label"], len(canon)))
show("canonical text", canon)
show("a duplicated key: {\"ops\":\"garbage\",\"ops\":[...],...}", canon.replace('{"ops":', '{"ops":"garbage","ops":', 1))
i = canon.index('"row":['); j = canon.index(",0,", i)
show("one field element 0 written as -0", canon[:j] + ",-0," + canon[j + 3:])
k = canon.index('"path":["') + len('"path":["'); ch = canon[k]
show("first digit of a hash written as a \\u00XX escape", canon[:k] + "\\u00%02x" % ord(ch) + canon[k + 1:])
show("white space and another key order (plain JSON freedom)", json.dumps({"rows": case["proof"]["rows"], "ops": case["proof"]["ops"]}, indent=1))
show("control: one field element 0 written as 0.0", canon[:j] + ",0.0," + canon[j + 3:])
