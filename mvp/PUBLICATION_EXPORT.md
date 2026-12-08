# Immutable Gold publication export

`knowledge_pipeline.publication` exports an already successful Gold publication as a manifest and four immutable gzip-NDJSON feeds. It reads the Gold tables directly; it does not run the Airflow DAG, ingestion, Silver loading, or dbt. If Gold is already successful, no pipeline rerun is needed.

NB: P33 refers to [entreprise-knowledge-intel-pipeline](https://github.com/creativityquarks/entreprise-knowledge-intel-pipeline), while P36 refers to the agentic interface (repo to be created soon).

## Setup

From the repository root, enter `mvp/` and reuse its `.venv`, or create one with Python 3.12 if it does not exist:

```bash
cd mvp
[ -x .venv/bin/python ] || python3.12 -m venv .venv
```

Run the commands below from `mvp/`. `PYTHONPATH=src` adds `mvp/src/` to Python's module search path, so `-m knowledge_pipeline.publication` runs `src/knowledge_pipeline/publication.py`, not the Airflow DAG.

## Live BigQuery Gold

Install the BigQuery client in the same environment that runs the exporter. If you already installed the project requirements in `.venv`, the client is included.

```bash
.venv/bin/python -m pip install 'google-cloud-bigquery>=3.25,<4'
```

Use Google Application Default Credentials with permission to query the Gold tables. If running locally with `gcloud` and no ADC is configured, run `gcloud auth application-default login` with an authorized account.

In BigQuery Explorer, open the live Gold dataset → `gold_publication` → **Preview**. Copy `run_id` from the single row with `status = SUCCESS`. Use the dataset's **Details** tab to confirm its location.

```bash
export GCP_PROJECT='your-project-id'
export BQ_GOLD_DATASET='your-live-gold-dataset'
export BQ_LOCATION='EU'  # Replace if your dataset uses another location.
export GOLD_RUN_ID='paste-the-successful-run-id'

PYTHONPATH=src .venv/bin/python -m knowledge_pipeline.publication \
  --bigquery-project "$GCP_PROJECT" \
  --gold-dataset "$BQ_GOLD_DATASET" \
  --location "$BQ_LOCATION" \
  --expected-gold-run "$GOLD_RUN_ID" \
  --max-bytes-billed 100000000 \
  --output ./publications
```

The exporter reads the publication marker and Gold tables in one query. It refuses to export if the marker is not a single `SUCCESS` row matching the requested run ID. The byte cap limits BigQuery billing, not output size. The manifest records the query job ID.

The exporter prints a new directory under `mvp/publications/` containing:

- `manifest.json`
- `nodes.ndjson.gz`
- `edges.ndjson.gz`
- `documents.ndjson.gz`
- `chunks.ndjson.gz` — one application overview chunk per release inventory, plus one chunk per finding. Overview chunks link to the release node so semantic search can find it even when the question does not name a finding.

Existing publication directories cannot be overwritten.

## Demo or fixture SQLite

Use this only if you already have a compatible local Gold SQLite file. `/path/to/gold.sqlite` is a placeholder, not a file shipped with the repo; the tests create their own temporary fixture. This path does not need the BigQuery client.

```bash
PYTHONPATH=src .venv/bin/python -m knowledge_pipeline.publication \
  --sqlite /path/to/gold.sqlite \
  --output ./publications \
  --publication-id p33-demo-001
```
