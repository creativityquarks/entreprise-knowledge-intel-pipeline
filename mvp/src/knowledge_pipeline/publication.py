"""Export immutable P33 Gold publications for governed downstream consumers.

This component reads already-published Gold tables. It never invokes ingestion,
Silver loading, dbt, or Airflow.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

SCHEMA_VERSION = "0.1.0"
STREAMS = ("nodes", "edges", "documents", "chunks")
REQUIRED_FIELDS = {
    "nodes": {"node_id", "node_type", "label"},
    "edges": {"source_id", "relation", "target_id"},
    "documents": {"document_id", "title", "text", "locator"},
    "chunks": {"chunk_id", "document_id", "text", "locator", "entity_ids"},
}


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _canonical(record: Mapping[str, Any]) -> bytes:
    return (json.dumps(_jsonable(dict(record)), sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _require(stream: str, record: Mapping[str, Any]) -> None:
    missing = REQUIRED_FIELDS[stream] - set(record)
    if missing:
        raise ValueError(f"{stream} record missing fields: {sorted(missing)}")
    for key in REQUIRED_FIELDS[stream]:
        if record[key] is None or record[key] == "":
            raise ValueError(f"{stream}.{key} must not be empty")
    if stream == "chunks" and not isinstance(record["entity_ids"], list):
        raise ValueError("chunks.entity_ids must be a list")


def _write_stream(path: Path, stream: str, rows: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    semantic = hashlib.sha256()
    count = 0
    with path.open("wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=6, mtime=0) as handle:
            for row in sorted(rows, key=_canonical):
                _require(stream, row)
                line = _canonical(row)
                semantic.update(line)
                handle.write(line)
                count += 1
    if count == 0:
        raise ValueError(f"{stream} feed must not be empty")
    return {
        "path": path.name,
        "records": count,
        "bytes": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "semantic_sha256": semantic.hexdigest(),
        "content_type": "application/x-ndjson",
        "content_encoding": "gzip",
    }


def export_publication(
    output_root: Path,
    namespace: str,
    publication_id: str,
    streams: Mapping[str, Iterable[Mapping[str, Any]]],
    producer_run_id: str,
    source: Mapping[str, Any],
) -> Path:
    """Atomically materialize one immutable publication directory."""
    if not namespace or not publication_id or "/" in publication_id:
        raise ValueError("namespace and filesystem-safe publication_id are required")
    if set(streams) != set(STREAMS):
        raise ValueError(f"exactly these streams are required: {STREAMS}")

    output_root = output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    destination = output_root / publication_id
    if destination.exists():
        raise FileExistsError(f"immutable publication already exists: {destination}")

    temp = Path(tempfile.mkdtemp(prefix=f".{publication_id}-", dir=output_root))
    try:
        files = {}
        for stream in STREAMS:
            files[stream] = _write_stream(temp / f"{stream}.ndjson.gz", stream, streams[stream])
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "publication_id": publication_id,
            "namespace": namespace,
            "producer": "p33-knowledge-intelligence-pipeline",
            "producer_run_id": producer_run_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "PUBLISHED",
            "source": _jsonable(dict(source)),
            "streams": files,
        }
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n"
        (temp / "manifest.json").write_bytes(manifest_bytes)
        os.replace(temp, destination)
    except Exception:
        shutil.rmtree(temp, ignore_errors=True)
        raise
    return destination


def _document_text(row: Mapping[str, Any]) -> str:
    return (
        f"Application {row.get('application_name')} release {row.get('release_tag')} has risk status "
        f"{row.get('risk_flag')} with {row.get('finding_count', 0)} known findings across "
        f"{row.get('affected_components', 0)} affected components. "
        f"OSV query coverage is {row.get('components_queried', 0)} of {row.get('components_to_query', 0)} components."
    )


def streams_from_gold(
    nodes: Sequence[Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
    overviews: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
    namespace: str,
    publication_id: str,
    locator_prefix: str,
) -> dict[str, list[dict[str, Any]]]:
    """Map P33 Gold rows to the stable four-feed consumer contract."""
    node_rows = [{**_jsonable(dict(row)), "namespace": namespace, "publication_id": publication_id} for row in nodes]
    edge_rows = [{**_jsonable(dict(row)), "namespace": namespace, "publication_id": publication_id} for row in edges]
    documents: list[dict[str, Any]] = []
    chunks: list[dict[str, Any]] = []
    findings_by_inventory: dict[str, list[Mapping[str, Any]]] = {}
    for finding in findings:
        findings_by_inventory.setdefault(str(finding["sbom_sha256"]), []).append(finding)

    for overview in overviews:
        inventory = str(overview["inventory_snapshot_sha256"])
        document_id = f"p33:application:{inventory}"
        locator = f"{locator_prefix}/mart_application_overview/{inventory}"
        documents.append({
            "document_id": document_id,
            "title": f"{overview.get('application_name')} {overview.get('release_tag')}",
            "text": _document_text(overview),
            "locator": locator,
            "source_type": "p33_gold_application_overview",
            "metadata": _jsonable(dict(overview)),
            "namespace": namespace,
            "publication_id": publication_id,
        })
        inventory_findings = findings_by_inventory.get(inventory, [])
        if not inventory_findings:
            chunks.append({
                "chunk_id": f"p33:overview:{inventory}",
                "document_id": document_id,
                "text": _document_text(overview),
                "locator": locator,
                "entity_ids": [f"app:{inventory}"],
                "namespace": namespace,
                "publication_id": publication_id,
            })
        for finding in inventory_findings:
            vuln = str(finding["vulnerability_id"])
            bom_ref = str(finding["bom_ref"])
            summary = finding.get("v2_vulnerability_summary") or "No advisory summary was published."
            path = finding.get("v2_dependency_path") or "Dependency path unavailable."
            text = (
                f"{finding.get('application_name')} {finding.get('release_tag')} component "
                f"{finding.get('component_name')}@{finding.get('component_version')} is associated with "
                f"{vuln}. Advisory summary: {summary} Dependency path: {path}"
            )
            chunks.append({
                "chunk_id": f"p33:finding:{inventory}:{bom_ref}:{vuln}",
                "document_id": document_id,
                "text": text,
                "locator": str(finding.get("advisory_url") or f"{locator_prefix}/mart_application_findings/{inventory}/{vuln}"),
                "entity_ids": [f"app:{inventory}", f"component:{inventory}:{bom_ref}", f"vuln:{vuln}"],
                "namespace": namespace,
                "publication_id": publication_id,
            })
    return {"nodes": node_rows, "edges": edge_rows, "documents": documents, "chunks": chunks}


def _sqlite_rows(connection: sqlite3.Connection, table: str) -> list[dict[str, Any]]:
    connection.row_factory = sqlite3.Row
    return [dict(row) for row in connection.execute(f"SELECT * FROM {table}")]


def read_sqlite(path: Path) -> tuple[dict[str, list[dict[str, Any]]], str, dict[str, Any]]:
    with sqlite3.connect(path) as connection:
        rows = {
            "nodes": _sqlite_rows(connection, "graph_nodes"),
            "edges": _sqlite_rows(connection, "graph_edges"),
            "overviews": _sqlite_rows(connection, "mart_application_overview"),
            "findings": _sqlite_rows(connection, "mart_application_findings"),
        }
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return rows, f"sqlite-{digest[:16]}", {"kind": "sqlite", "sha256": digest}


def read_bigquery(project: str, gold_dataset: str, location: str, expected_run_id: str, max_bytes: int) -> tuple[dict[str, list[dict[str, Any]]], str, dict[str, Any]]:
    from google.cloud import bigquery  # type: ignore[attr-defined]

    if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project) or not re.fullmatch(r"[A-Za-z0-9_]+", gold_dataset):
        raise ValueError("Invalid BigQuery project or dataset identifier")
    if not expected_run_id or max_bytes <= 0:
        raise ValueError("BigQuery export requires a pinned run ID and positive byte cap")
    client = bigquery.Client(project=project)
    prefix = f"{project}.{gold_dataset}"
    tables = {"nodes": "graph_nodes", "edges": "graph_edges", "overviews": "mart_application_overview", "findings": "mart_application_findings"}
    # One BigQuery statement reads the marker and all feeds from the same statement snapshot.
    sources = [f"SELECT 'publication' AS feed, TO_JSON_STRING(t) AS payload FROM `{prefix}.gold_publication` AS t"]
    sources.extend(
        f"SELECT '{feed}' AS feed, TO_JSON_STRING(t) AS payload FROM `{prefix}.{table}` AS t"
        for feed, table in tables.items()
    )
    config = bigquery.QueryJobConfig(maximum_bytes_billed=max_bytes, use_query_cache=False)
    job = client.query(" UNION ALL ".join(sources), location=location, job_config=config)
    publication = []
    rows: dict[str, list[dict[str, Any]]] = {name: [] for name in tables}
    for row in job.result():
        value = json.loads(row.payload)
        (publication if row.feed == "publication" else rows[row.feed]).append(value)
    if len(publication) != 1 or publication[0].get("status") != "SUCCESS" or publication[0].get("run_id") != expected_run_id:
        raise ValueError("P33 Gold is not the pinned successful publication")
    return rows, expected_run_id, {"kind": "bigquery", "project": project, "dataset": gold_dataset, "location": location, "query_job_id": job.job_id}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--sqlite", type=Path)
    source.add_argument("--bigquery-project")
    parser.add_argument("--gold-dataset", default="knowledge_gold")
    parser.add_argument("--location", default="EU")
    parser.add_argument("--expected-gold-run")
    parser.add_argument("--max-bytes-billed", type=int, default=100_000_000)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--namespace", default="p33_vulnerability_intelligence")
    parser.add_argument("--publication-id")
    args = parser.parse_args()

    if args.sqlite:
        rows, run_id, source_meta = read_sqlite(args.sqlite)
        locator = f"sqlite://{args.sqlite.resolve()}"
    else:
        if not args.expected_gold_run:
            parser.error("--bigquery-project requires --expected-gold-run")
        rows, run_id, source_meta = read_bigquery(args.bigquery_project, args.gold_dataset, args.location, args.expected_gold_run, args.max_bytes_billed)
        locator = f"bigquery://{args.bigquery_project}.{args.gold_dataset}"
    publication_id = args.publication_id or f"p33-{run_id}-{uuid.uuid4().hex[:8]}"
    streams = streams_from_gold(rows["nodes"], rows["edges"], rows["overviews"], rows["findings"], args.namespace, publication_id, locator)
    destination = export_publication(args.output, args.namespace, publication_id, streams, run_id, source_meta)
    print(destination)


if __name__ == "__main__":
    main()
