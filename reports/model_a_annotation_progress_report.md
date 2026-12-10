# DECEPTRA – Model A Annotation Progress Report

**Report date:** 9 December 2026  
**Taxonomy version:** 1.0.0  
**Dataset:** Cowrie SSH Honeypot Dataset

## 1. Annotation Summary

A total of 60 records have been consolidated.

| Batch | Records |
|---|---:|
| Batch 02 | 20 |
| Batch 03 | 20 |
| Batch 04 | 20 |
| **Total** | **60** |

All record IDs are unique.

## 2. Threat Verdict Distribution

| Verdict | Records |
|---|---:|
| UNKNOWN | 59 |
| MALICIOUS | 1 |
| BENIGN | 0 |
| AMBIGUOUS | 0 |

## 3. Annotation Metadata

- Provenance: NOT_ANNOTATED for all 60 records.
- Adjudication status: PENDING for all 60 records.
- Taxonomy version: 1.0.0.

NOT_ANNOTATED describes the absence of original publisher-provided ground-truth labels. It does not mean the new annotation fields are empty.

## 4. Validation

- 60 unique records verified.
- No missing required annotation values.
- Batch 04 matched the master across seven annotation fields.
- Corrected provenance metadata validated.
- Original files retained unchanged.

## 5. Limitations

The annotations are provisional and pending adjudication. The dataset is not currently suitable for supervised multiclass Model A training. No independent inter-annotator agreement has been established.

## 6. Remaining Work

1. Continue annotation using the frozen taxonomy.
2. Conduct independent review and adjudication.
3. Validate annotation quality.
4. Reassess training readiness.
5. Update the IEEE paper with verified results.

## 7. Conclusion

The current master contains 60 unique Cowrie records across three annotation batches. Structural and metadata validation passed. Further annotation and adjudication are required before supervised Model A training.
