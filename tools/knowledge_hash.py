import sys, json, hashlib, dataclasses
root = sys.argv[1]; sys.path.insert(0, root); sys.path.insert(0, root + "/rag_engine/src")
import os; os.environ["SENTINELMESH_ROOT"] = root; os.chdir(root)
from sentinelmesh_x.knowledge_gen import generate_all, to_kb_signature
from pathlib import Path
dks = generate_all(Path(root))
def clean(o):
    if dataclasses.is_dataclass(o): return {k: clean(v) for k, v in dataclasses.asdict(o).items()}
    if isinstance(o, dict): return {str(k): clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)): return [clean(v) for v in o]
    if isinstance(o, (str, int, float, bool)) or o is None: return o
    return repr(o)
techs = sorted({d.technique for d in dks})
out = {"detectors": [clean(d) for d in dks], "kb_signatures": {t: clean(to_kb_signature(dks, t)) for t in techs},
       "kb_signatures_lex": {t: clean(to_kb_signature(dks, t, lexicon=True)) for t in techs}}
s = json.dumps(out, sort_keys=True, default=repr)
print(len(dks), "detectors", techs, hashlib.sha256(s.encode()).hexdigest())
