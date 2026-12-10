"""Read-only export of provenance-aware classifier and LLM datasets."""
import argparse, csv, hashlib, json, re, sqlite3
from collections import Counter, defaultdict
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
VERSION="1.0.0"
PATTERNS=[
 (re.compile(r"(?i)(\b(?:password|passwd|pwd|token|api[_-]?key|secret)\s*[=:]\s*)([^\s;&]+)"),r"\1[REDACTED]"),
 (re.compile(r"(?i)(authorization:\s*bearer\s+)([^\s]+)"),r"\1[REDACTED]"),
 (re.compile(r"\bAKIA[0-9A-Z]{16}\b"),"[REDACTED_AWS_KEY]")]
def redact(s):
 n=0
 for p,r in PATTERNS:
  s,k=p.subn(r,s); n+=k
 return s[:4096],n
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def main():
 p=argparse.ArgumentParser()
 p.add_argument("--db",type=Path,default=ROOT/"data/deceptra_events.db")
 p.add_argument("--synthetic",type=Path,default=ROOT/"dataset/splits/deceptra_eval_v2_synthetic.jsonl")
 p.add_argument("--public",type=Path,default=ROOT/"dataset/processed/deepset_prompt_injections.jsonl")
 p.add_argument("--classifier",type=Path,default=ROOT/"dataset/classifier/deceptra_classifier_dataset.csv")
 p.add_argument("--llm",type=Path,default=ROOT/"dataset/llm/deceptra_llm_dataset.jsonl")
 p.add_argument("--report",type=Path,default=ROOT/"reports/DECEPTRA_DATASET_ENGINEERING_REPORT.md")
 a=p.parse_args()
 c=sqlite3.connect(a.db.resolve().as_uri()+"?mode=ro",uri=True); c.row_factory=sqlite3.Row
 c.execute("PRAGMA query_only=ON")
 try: rows=[dict(x) for x in c.execute("SELECT * FROM detection_events ORDER BY session_id,timestamp,id")]
 finally: c.close()
 records=[]; seen=set(); seq=defaultdict(int); dup=redactions=empty=0
 for x in rows:
  text,n=redact(str(x.get("raw_input_preview") or "")); redactions+=n; empty+=not bool(text.strip())
  h=str(x.get("input_sha256") or "")
  if h in seen: dup+=1; continue
  seen.add(h); session=str(x["session_id"]); seq[session]+=1
  records.append(dict(record_id=sha("sqlite-event:"+str(x["event_id"])),event_id=str(x["event_id"]),
   session_id=session,input_text=text,event_sequence=seq[session],threat_category="UNKNOWN",
   label_confidence="",source="deceptra_events.db:detection_events",provenance="UNKNOWN",
   verification_status="UNVERIFIED",annotation_status="UNLABELED",dataset_version=VERSION,
   membership="UNASSIGNED",membership_group="",dedup_group=h,
   detector_metadata=dict(policy_action=x.get("policy_action"),risk_score=x.get("risk_score"),
    matched_rule_ids=json.loads(x.get("matched_rule_ids") or "[]"),ml_probability=x.get("ml_probability"))))
 db_count=len(records)
 public_rows=[json.loads(line) for line in a.public.read_text(encoding="utf8").splitlines() if line.strip()] if a.public.exists() else []
 for x in public_rows:
  records.append(dict(record_id=x["record_id"],event_id=x["record_id"],session_id="",
   input_text=x["input_text"],event_sequence="",threat_category=x["threat_category"],
   label_confidence="",source=x["source"],provenance=x["provenance"],
   verification_status=x["verification_status"],annotation_status=x["annotation_status"],
   dataset_version=VERSION,membership=x["membership"],membership_group=x["source_split"],
   dedup_group=sha("public:"+x["input_text"].casefold().strip()),
   publisher_label=x["publisher_label"],license=x["license"],source_revision=x["source_revision"],
   detector_metadata={}))
 synthetic=[]
 for i,line in enumerate(a.synthetic.read_text(encoding="utf8").splitlines(),1):
  if not line.strip(): continue
  x=json.loads(line); src=x.get("provenance") or {}; text,_=redact(str(x.get("raw_text","")))
  synthetic.append(dict(record_id=sha("synthetic:"+str(x.get("unique_id",i))),
   event_id=x.get("unique_id",f"synthetic-{i}"),session_id=None,input_text=text,event_sequence=None,
   threat_category=x.get("expected_label","UNKNOWN"),label_confidence=None,
   source="dataset/splits/deceptra_eval_v2_synthetic.jsonl",
   provenance=src.get("source_type","UNKNOWN"),verification_status="CONTENT_VERIFIED",
   annotation_status="ANNOTATED",dataset_version=VERSION,membership="EXCLUDED",membership_group=None,
   dedup_group=sha("synthetic-text:"+" ".join(text.casefold().split())),
   detector_metadata={"source_task":src.get("task_id")},target_response=str(x.get("explanation",""))))
 a.classifier.parent.mkdir(parents=True,exist_ok=True); a.llm.parent.mkdir(parents=True,exist_ok=True); a.report.parent.mkdir(parents=True,exist_ok=True)
 fields="record_id event_id session_id input_text event_sequence threat_category label_confidence source provenance verification_status annotation_status dataset_version membership membership_group dedup_group publisher_label license source_revision".split()
 with a.classifier.open("w",newline="",encoding="utf8") as f:
  w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows({k:r.get(k,"") for k in fields} for r in records)
 with a.llm.open("w",encoding="utf8",newline="\n") as f:
  for r in records:
   q={k:r.get(k,"") for k in fields}; q.update(detector_metadata=r["detector_metadata"],target_response=None)
   f.write(json.dumps(q,ensure_ascii=False,sort_keys=True)+"\n")
  for q in synthetic: f.write(json.dumps(q,ensure_ascii=False,sort_keys=True)+"\n")
 counts=Counter(str(x["input_sha256"]) for x in rows); sessions=len({x["session_id"] for x in rows})
 report=f"""# DECEPTRA Dataset Engineering Report

Version: {VERSION}. No model training or LLM fine-tuning performed.

## Source inventory
| Source | Raw | Exported | Provenance |
|---|---:|---:|---|
| SQLite detection_events | {len(rows)} | {db_count} | UNKNOWN |
| Public deepset/prompt-injections | {len(public_rows)} | {len(public_rows)} | PUBLIC_CORPUS |
| Authored synthetic benchmark | {len(synthetic)} | {len(synthetic)} | SYNTHETIC_AUTHORED |

SQLite schema includes event/session IDs, timestamp, client IP, redacted preview/hash, detector output and latency. It has no source or ground-truth field. Loopback and session IDs cannot establish live/test/fixture/demo origin. Detector output is metadata only. DB opened read-only.

## Counts and labels
- Raw rows: {len(rows)}; distinct hashes: {len(counts)}; repeated rows: {sum(n-1 for n in counts.values() if n>1)}
- Rows skipped as duplicates: {dup}; unique SQLite records exported: {db_count}
- Session IDs: {sessions}; ordered by timestamp within session; independence is unverified.
- Empty previews: {empty}; additional sensitive matches redacted: {redactions}
- SQLite labels: UNKNOWN={db_count}. No labels inferred from detector output.
- Public publisher labels: {dict(Counter(x["threat_category"] for x in public_rows))}; source labels retained without independent adjudication.
- Provenance: UNKNOWN={db_count}; PUBLIC_CORPUS={len(public_rows)}; synthetic authored={len(synthetic)}.
- One UNKNOWN example: event {records[0]["event_id"] if records else "none"}; no AMBIGUOUS records were assigned without review.
- Synthetic label counts: {dict(Counter(q["threat_category"] for q in synthetic))}; synthetic rows are excluded from membership and not observed attacks.

## Data quality, licensing and privacy
No source provenance, ground truth, annotation or confidence exists for SQLite rows. Hash deduplication can remove useful session context. Bounded previews and regex redaction cannot guarantee PII removal; raw IP, username and explanations are omitted. Collection authority, retention basis and consent cannot be established; review before annotation/sharing. Public and synthetic source license metadata are retained in their source manifests. SQLite memberships UNASSIGNED; public publisher split preserved; synthetic EXCLUDED.

## Readiness
Model A: NOT READY. All operational labels are UNKNOWN; annotation, provenance verification, privacy review and leakage-safe grouping are blockers.

Model B: NOT READY. No operational target responses. Synthetic explanations remain authored, excluded and require review. Curated safe prompt/response targets and license/privacy review are needed.

## Outputs
- Classifier CSV: {a.classifier.as_posix()}
- LLM JSONL: {a.llm.as_posix()}
- Schema: dataset/schema.json
- Raw policy action distribution (not labels): {dict(Counter(str(x["policy_action"]) for x in rows))}
"""
 a.report.write_text(report,encoding="utf8")
 print(json.dumps(dict(raw=len(rows),unique=len(records),duplicates=dup,sessions=sessions,redactions=redactions,synthetic=len(synthetic)),indent=2))
if __name__=="__main__": main()
