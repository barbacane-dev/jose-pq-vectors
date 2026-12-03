"""Extract the JOSE examples of RFC 9964 Appendix A.1 into JSON files.

Usage: extract_rfc.py rfc9964.txt OUTPUT_DIR
(rfc9964.txt from https://www.rfc-editor.org/rfc/rfc9964.txt)
"""
import json, re, sys
text = open(sys.argv[1], encoding="utf-8").read()
start = text.rindex("A.1.  JOSE")
end = text.rindex("A.2.  COSE")
section = text[start:end]
lines = []
for line in section.splitlines():
    if line.startswith("\f") or re.match(r"^Prorock, et al\.", line) or re.match(r"^RFC 9964 ", line):
        continue
    lines.append(line)
blob = "\n".join(lines)
out = []
for fig in re.finditer(r"(\{.*?\n\})\s*\n\s*Figure \d+: (ML_DSA_\d+)", blob, re.S):
    raw = fig.group(1).replace("\n", "")
    out.append((fig.group(2), json.loads(raw)))
for name, obj in out:
    path = f"{sys.argv[2]}/{name.lower().replace('_','-')}.json"
    json.dump(obj, open(path, "w"), indent=2)
    print(name, obj["jwk"]["alg"], obj["jwk"]["kid"], len(obj["jws"]))
