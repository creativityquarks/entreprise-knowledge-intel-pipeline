"""CLI entry point for the modular Bronze ingestion pipeline."""
from knowledge_pipeline.ingestion.ingest import main, demo, live
from knowledge_pipeline.ingestion.osv_query import capture_queries, result_ids

if __name__ == '__main__':
    raise SystemExit(main())
