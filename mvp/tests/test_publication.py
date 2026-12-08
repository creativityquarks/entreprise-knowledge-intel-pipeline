import gzip
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from knowledge_pipeline.publication import export_publication, read_bigquery, read_sqlite, streams_from_gold


class PublicationExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "gold.sqlite"
        with sqlite3.connect(self.database) as connection:
            connection.execute("CREATE TABLE graph_nodes(node_id TEXT,node_type TEXT,label TEXT,source_sha256 TEXT)")
            connection.execute("CREATE TABLE graph_edges(source_id TEXT,relation TEXT,target_id TEXT,sbom_sha256 TEXT,osv_query_sha256 TEXT)")
            connection.execute("CREATE TABLE mart_application_overview(application_name TEXT,release_tag TEXT,risk_flag TEXT,finding_count INTEGER,affected_components INTEGER,components_queried INTEGER,components_to_query INTEGER,inventory_snapshot_sha256 TEXT)")
            connection.execute("CREATE TABLE mart_application_findings(application_name TEXT,release_tag TEXT,bom_ref TEXT,component_name TEXT,component_version TEXT,vulnerability_id TEXT,v2_vulnerability_summary TEXT,v2_dependency_path TEXT,advisory_url TEXT,sbom_sha256 TEXT)")
            connection.executemany("INSERT INTO graph_nodes VALUES(?,?,?,?)", [
                ("app:abc", "Application", "Demo [v1]", "abc"),
                ("component:abc:c1", "ComponentVersion", "demo-lib@1", "abc"),
                ("vuln:OSV-1", "Vulnerability", "OSV-1", None),
            ])
            connection.executemany("INSERT INTO graph_edges VALUES(?,?,?,?,?)", [
                ("app:abc", "HAS_INVENTORY", "component:abc:c1", "abc", None),
                ("component:abc:c1", "AFFECTED_BY", "vuln:OSV-1", "abc", "query1"),
            ])
            connection.execute("INSERT INTO mart_application_overview VALUES(?,?,?,?,?,?,?,?)", ("Demo", "v1", "KNOWN_VULNERABILITY", 1, 1, 1, 1, "abc"))
            connection.execute("INSERT INTO mart_application_findings VALUES(?,?,?,?,?,?,?,?,?,?)", ("Demo", "v1", "c1", "demo-lib", "1", "OSV-1", "Known issue", "Demo > demo-lib", "https://osv.dev/vulnerability/OSV-1", "abc"))

    def test_four_feed_export_is_immutable_and_self_verifying(self):
        rows, run_id, source = read_sqlite(self.database)
        publication_id = "p33-test-001"
        streams = streams_from_gold(rows["nodes"], rows["edges"], rows["overviews"], rows["findings"], "test", publication_id, "sqlite://fixture")
        destination = export_publication(self.root / "publications", "test", publication_id, streams, run_id, source)
        manifest = json.loads((destination / "manifest.json").read_text())
        self.assertEqual(set(manifest["streams"]), {"nodes", "edges", "documents", "chunks"})
        self.assertEqual(manifest["streams"]["nodes"]["records"], 3)
        self.assertEqual(manifest["streams"]["edges"]["records"], 2)
        self.assertEqual(manifest["streams"]["documents"]["records"], 1)
        self.assertEqual(manifest["streams"]["chunks"]["records"], 2)
        with gzip.open(destination / "chunks.ndjson.gz", "rt", encoding="utf-8") as handle:
            chunks = {row["chunk_id"]: row for row in map(json.loads, handle)}
        overview = chunks["p33:overview:abc"]
        self.assertEqual(overview["entity_ids"], ["app:abc"])
        self.assertEqual(overview["document_id"], "p33:application:abc")
        self.assertEqual(overview["locator"], "sqlite://fixture/mart_application_overview/abc")
        self.assertIn("Application Demo release v1", overview["text"])
        chunk = chunks["p33:finding:abc:c1:OSV-1"]
        self.assertEqual(chunk["entity_ids"], ["app:abc", "component:abc:c1", "vuln:OSV-1"])
        self.assertEqual(chunk["locator"], "https://osv.dev/vulnerability/OSV-1")
        with self.assertRaises(FileExistsError):
            export_publication(self.root / "publications", "test", publication_id, streams, run_id, source)

        reversed_streams = {name: list(reversed(records)) for name, records in streams.items()}
        second = export_publication(self.root / "second", "test", publication_id, reversed_streams, run_id, source)
        second_manifest = json.loads((second / "manifest.json").read_text())
        self.assertEqual(
            {name: details["semantic_sha256"] for name, details in manifest["streams"].items()},
            {name: details["semantic_sha256"] for name, details in second_manifest["streams"].items()},
        )

    def test_release_without_findings_still_has_one_overview_chunk(self):
        rows, _, _ = read_sqlite(self.database)
        streams = streams_from_gold(rows["nodes"], rows["edges"], rows["overviews"], [], "test", "demo", "sqlite://fixture")
        self.assertEqual([row["chunk_id"] for row in streams["chunks"]], ["p33:overview:abc"])

    def test_empty_required_feed_fails_closed(self):
        rows, run_id, source = read_sqlite(self.database)
        streams = streams_from_gold(rows["nodes"], rows["edges"], rows["overviews"], rows["findings"], "test", "bad", "sqlite://fixture")
        streams["edges"] = []
        with self.assertRaisesRegex(ValueError, "edges feed must not be empty"):
            export_publication(self.root / "publications", "test", "bad", streams, run_id, source)


class BigQueryExportTests(unittest.TestCase):
    def test_reads_one_snapshot_and_checks_run_and_budget(self):
        client = Mock()
        job = client.query.return_value
        job.job_id = "test-job"
        job.result.return_value = [
            SimpleNamespace(feed="publication", payload='{"run_id":"run-1","status":"SUCCESS"}'),
            SimpleNamespace(feed="nodes", payload='{"node_id":"fixture"}'),
        ]
        config = Mock()
        bigquery = SimpleNamespace(Client=Mock(return_value=client), QueryJobConfig=config)
        with patch.dict("sys.modules", {"google": SimpleNamespace(cloud=SimpleNamespace(bigquery=bigquery)), "google.cloud": SimpleNamespace(bigquery=bigquery)}):
            rows, run, metadata = read_bigquery("test-project", "gold", "EU", "run-1", 100_000_000)
            self.assertEqual((rows["nodes"], run, metadata["query_job_id"]), ([{"node_id": "fixture"}], "run-1", "test-job"))
            client.query.assert_called_once()
            self.assertEqual(client.query.call_args.args[0].count("UNION ALL"), 4)
            config.assert_called_once_with(maximum_bytes_billed=100_000_000, use_query_cache=False)
            with self.assertRaisesRegex(ValueError, "pinned successful publication"):
                read_bigquery("test-project", "gold", "EU", "other-run", 100_000_000)


if __name__ == "__main__":
    unittest.main()
