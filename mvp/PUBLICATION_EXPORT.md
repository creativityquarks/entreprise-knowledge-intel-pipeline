# Immutable Gold publication export

`knowledge_pipeline.publication` is the producer-side component for P36. It reads an already successful Gold publication and writes four immutable gzip-NDJSON streams plus a manifest. It does **not** invoke Airflow, ingestion, Silver loading, or dbt.

## Demo or fixture SQLite

```bash
PYTHONPATH=src python -m knowledge_pipeline.publication \
  --sqlite /path/to/gold.sqlite \
  --output ./publications \
  --publication-id p33-demo-001
```

## Live BigQuery Gold

```bash
PYTHONPATH=src python -m knowledge_pipeline.publication \
  --bigquery-project "$GCP_PROJECT" \
  --gold-dataset "$BQ_GOLD_DATASET" \
  --location "$BQ_LOCATION" \
  --expected-gold-run "$GOLD_RUN_ID" \
  --max-bytes-billed 100000000 \
  --output ./publications
```

The BigQuery path reads all feeds and the marker in one query and refuses export unless `gold_publication` contains exactly one `SUCCESS` record matching the expected run ID. It applies a query byte cap and records the job ID in the manifest. Existing publication directories cannot be overwritten.
