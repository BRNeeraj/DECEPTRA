# DECEPTRA Model A Split Analysis

**Dataset:** Cowrie command export, dataset version 1.0.0  
**Analysis version:** 1.0.0  
**Training:** None.

## Existing split overlap

The current command export contains 199,673 valid command records. Existing session split counts are preserved on input. Casefolding and collapsing whitespace yields 399 distinct command strings present in more than one existing split, covering 147,528 records. These are repeated command inputs across sessions, not duplicate event records; the earlier processing audit found 0 byte-identical command event records and removed none.

| Shared-string bucket | Distinct normalized strings |
|---|---:|
| chained_or_payload_literal | 295 |
| common_or_simple | 19 |
| other_complex_literal | 45 |
| redacted_ip_template | 38 |
| transfer_or_download_template | 2 |

The buckets are descriptive heuristics, not behavior or threat labels. Simple/common means short invocations of common shell/mode commands; it does not mean benign. Chained/payload-literal groups contain long, repeated command strings; they are exact normalized repetitions, not evidence of different parameters. The source-line audit of redacted-IP groups found 38 shared strings containing the redaction marker: 12 groups had multiple original command strings that collapse to the same IP-parameterized template; 21 groups had one recovered raw form; 5 groups had no recoverable string input in the targeted rows. These IP-only collisions are template overlap, while other identical long command strings are repeated literals. No raw command content is reproduced in this report.

This targeted analysis does not establish that all non-identical command variants or near-duplicates have been found. More general parameter normalization (paths, numeric arguments, encoded payloads and URLs) can over-collapse unrelated commands and needs reviewed template rules. The other complex-literal bucket is not evidence of parameterized variants unless raw source review confirms variable fields.

## Protocol 1: session-held-out

The new file dataset/splits/cowrie_model_a_prep_v1/session_heldout.csv uses a new deterministic salt and hashes the session ID into 80/10/10 TRAIN/VALIDATION/TEST buckets. All rows from one session remain in a single partition. The existing membership is retained in its own column and is not overwritten.

- Sessions: {'TRAIN': 19206, 'TEST': 2359, 'VALIDATION': 2418}
- Command rows: {'TRAIN': 159630, 'TEST': 19906, 'VALIDATION': 20137}
- Session crossing violations: 0
- Eligible exact templates shared across partitions: 288 (50,112 command rows in those templates)

This protocol estimates generalization to unseen sessions. It does not prevent identical command strings or templates from occurring in multiple partitions; the measured overlaps above must be disclosed and template-held-out results reported separately.

## Protocol 2: template-held-out

The new file dataset/splits/cowrie_model_a_prep_v1/template_heldout.csv groups records by the exact casefolded, whitespace-collapsed, redacted command string. It links each eligible template to every session containing it, then assigns the entire connected component to one split. Short common shell/mode commands remain in the file but have template_eval_eligible=false and must not enter template-held-out scoring. The largest connected component is the TEST stress holdout; the remaining components are greedily split near 90/10 TRAIN/VALIDATION by session count.

- Connected components: 560
- Largest linked component: 12,528 sessions, 38,306 eligible exact templates, 126,392 command rows; assigned to TEST as the principal template stress holdout.
- Sessions by split: {'TEST': 12528, 'TRAIN': 10309, 'VALIDATION': 1146}
- Command rows by split: {'TEST': 126392, 'TRAIN': 65955, 'VALIDATION': 7326}
- Eligible template cross-split violations: 0

This creates a deliberately large, linked test component and can produce a non-representative test distribution. Evaluate metrics per component/template as well as overall. The exact-string template definition is conservative and does not cover all near-duplicate or obfuscated parameterized variants; do not claim full template independence until a human-reviewed skeleton analysis is complete.

## Annotation queue sample

The queue contains 209 records, with a target of 40 per deterministic heuristic stratum and at most one selected record per session:

- common_shell_or_mode_command: 40
- credential_access_signal: 9
- discovery_signal: 40
- execution_or_chained_signal: 40
- transfer_or_staging_signal: 40
- uncertain_or_other: 40

The sampling strata are selection aids only. Every sampled current threat verdict is UNKNOWN, annotation status is PENDING, and annotator label/confidence/rationale fields are blank. Session context is included as adjacent redacted commands; null-input events remain explicitly marked. Cowrie rows remain separate from synthetic and public prompt-injection datasets.

## Limitations

- UNKNOWN is not a supervised class; the queue is for human review, not training.
- No category prevalence or class-stratified evaluation can be inferred before annotation.
- Session grouping is valid for the generated experimental splits; the existing split has 399 normalized strings crossing partitions.
- Template grouping excludes generic commands from scoring and currently groups exact normalized text only. Near-duplicate template analysis remains necessary.
- The split CSVs contain the 199,673 non-empty command rows from 23,983 sessions. 46 additional command-bearing sessions have only missing/empty inputs; they remain as null placeholders in the unchanged Cowrie session export and are not annotation candidates. Repeated command records are not deduplicated. Queue sampling selects a subset, but the full split CSVs retain every valid command record.
- Source provenance remains PUBLIC_DATASET. Label provenance is NOT_ANNOTATED until reviewers complete the queue.
