# DECEPTRA Model A Pilot Preparation Status

## Outcome

Prepared two separate reviewer workbooks for the 20-record Model A pilot. Each workbook preserves the original pilot CSV records and source fields, provides a separate `AI_ASSISTANCE` sheet, and leaves every human review and adjudication field blank. AI suggestions are guidance only and are not ground truth.

## Files created

- `dataset/classifier/annotation_pilot_reviewer1_FINAL.xlsx`
- `dataset/classifier/annotation_pilot_reviewer2_FINAL.xlsx`

Each workbook contains `Review`, `AI_ASSISTANCE`, and `Instructions` sheets. The existing record-by-record guidance remains in `reports/DECEPTRA_MODEL_A_PILOT_20_REVIEW_ASSISTANCE.md`.

## Validation results

- Source: `dataset/classifier/annotation_pilot_v1.csv` (20 records; SHA-256 `2d2caf68eb783da4795477d9d2abb6dcacec9d6b9d426ac31a8f3873a7589d05`).
- Reviewer 1 workbook: 20 records, 20 unique pilot IDs; all 18 source columns match the CSV row-for-row and in original order.
- Reviewer 2 workbook: 20 records, 20 unique pilot IDs; all 18 source columns match the CSV row-for-row and in original order.
- Each workbook has 120/120 reviewer entry cells blank (six fields across 20 records) and 40/40 adjudication cells blank.
- Each AI assistance sheet has 20 records in source order. Suggested verdicts, categories, and behavior tags match values in `dataset/classifier/label_schema.json`.
- No TEST-partition records were introduced.
- Workbook files pass ZIP integrity checks. All three sheets are protected; only the assigned review fields are unlocked on each `Review` sheet.
- Reviewer instructions state that reviewers must work independently, treat AI content as suggestions, use evidence-based rationales, and not assume command success or execute commands.

## Existing-file handling and unresolved issue

The original pilot CSV, annotation queue, label schema, record-by-record AI guidance, and both existing `*_EDITABLE_v2.xlsx` files were left unchanged. The new FINAL workbooks were created from the CSV so no previous reviewer entries were copied into either reviewer’s file.

The existing Reviewer 1 v2 workbook has pre-existing nonblank values in its reviewer label, rationale, and confidence columns (one cell in each column); the existing Reviewer 2 v2 workbook has those reviewer fields blank. These prior values were not propagated or treated as verified annotations. The project owner should resolve the status of those entries with Reviewer 1 before combining them with new independent reviews.

## Pending human work

Human annotation for all 20 records by two independent reviewers is still pending. Reviewers must enter their own verdict, threat category, behavior tags, rationale, confidence (0–1), and notes. AI-assisted suggestions must not be used as training labels. No model was trained.
