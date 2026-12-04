# Vulnerability Intelligence MVP

**Enterprise Knowledge Intelligence Pipeline**

## 1. Scope and architecture

The pipeline generates CycloneDX SBOMs for selected applications, retrieves vulnerability data from OSV, stores raw evidence in Bronze, transforms it into Silver tables in BigQuery, and builds Gold models for the Streamlit dashboard.

```mermaid
flowchart LR
    A[5 applications × 3 releases] --> B[Generate CycloneDX SBOMs]
    B --> C[Query OSV]
    C --> D[Bronze snapshots]
    D --> E[Silver validation]
    E --> F[BigQuery MERGE]
    F --> G[dbt Gold models]
    G --> H[Streamlit dashboard]
```

### Project structure

```text
mvp/
├── Makefile
├── pyproject.toml
├── requirements.txt
├── applications.json
├── apps/dashboard/
├── src/knowledge_pipeline/
│   ├── config.py
│   ├── component_identity.py
│   ├── schema_validation.py
│   ├── ingestion/
│   ├── silver/
│   └── gold/
├── scripts/
│   ├── generate_sboms.py
│   ├── fetch_live.py
│   └── migrate_schema.py
├── dbt/
├── sql/
│   ├── silver/
│   └── migrations/
├── infrastructure/
├── fixtures/snapshots/
├── tests/
└── data/
```

## 2. Application sample and SBOM generation

The sample contains five Maven applications with three selected releases each.

| Application | Release versions | Role |
|---|---|---|
| OWASP WebGoat | 2023.3 · 2023.4 · 2023.8 | Security-training web application |
| Checkstyle | 10.12.0 · 10.15.0 · 10.21.0 | Java source-code analysis CLI |
| Apache Maven | 3.8.8 · 3.9.6 · 3.9.9 | Build and dependency management CLI |
| Apache Tika | 2.9.0 · 2.9.1 · 2.9.2 | Document extraction toolkit |
| Apache PDFBox | 2.0.29 · 2.0.30 · 2.0.31 | PDF processing toolkit |

`generate_sboms.py` reads `applications.json`, checks out each selected Git tag and runs the CycloneDX Maven plugin to generate an SBOM. It records the source commit, tool versions and generation details alongside each SBOM.

Generated inventories are stored under:

```text
data/inventories/<application>/<release>/
├── revision.json
├── bom.json
├── bom.provenance.json
└── maven.log
```

Generate SBOMs on an isolated, non-privileged machine without cloud credentials. Maven builds can execute project plugins and extensions. Do not launch the applications as part of this process.

## 3. Ingestion and Bronze

`fetch_live.py` reads the generated inventories, validates their provenance, extracts package coordinates and queries OSV.

- Package/version queries are deduplicated.
- Batch requests contain at most 100 queries.
- Pagination and HTTP retries are bounded.
- Original SBOMs, OSV requests and responses are stored as content-addressed JSON snapshots.
- Run manifests record the inputs, requests, responses and errors.

Bronze data is organised as follows:

```text
data/
├── inventories/
├── raw/
│   ├── sbom_<application>/
│   ├── osv_batch_requests/
│   ├── osv_batch/
│   ├── osv_queries/
│   └── osv_advisory/
└── metadata/
    ├── generation/
    ├── runs/
    └── loads/
```

Files are identified by the SHA-256 hash of their original bytes. Incomplete requests remain recorded as incomplete evidence; they are not treated as successful queries with zero matches.

## 4. Silver: validation and loading

The pipeline builds eight Silver tables:

| Table | Purpose |
|---|---|
| `sboms` | SBOM and release metadata |
| `sbom_components` | Components contained in each SBOM |
| `sbom_dependencies` | Dependency relationships |
| `vulnerabilities` | OSV advisory records |
| `affected_packages` | Packages affected by each advisory |
| `affected_version_events` | Structured affected-version ranges |
| `component_queries` | OSV query status for each component |
| `component_findings` | Vulnerability matches for each component |

`build_silver.py` processes the Bronze manifests offline and validates file hashes, schemas, component identities and dependency references. Invalid or ambiguous package identities are skipped or rejected rather than guessed.

`load_silver_to_bigquery.py` validates the BigQuery schema, stages the data and commits the load in a transaction. It uses `MERGE` to avoid duplicate fact records and updates the latest component-query status and findings together.

Run one writer per dataset. Review failed or incomplete runs before treating the results as complete.

### Coverage interpretation

| Query status | Meaning |
|---|---|
| `SUCCESS` with matches | Known package/version matches were found |
| `SUCCESS` with no matches | No known matches in the completed OSV query |
| `FAILED` or incomplete | Coverage is unknown |
| `SKIPPED` or missing query | Component was not assessed |

An OSV match is not, by itself, proof that an application is exploitable. The pipeline does not invent severity scores or treat missing results as a security clearance.

## 5. Gold and dashboard

The dbt project builds six models:

- `int_current_sboms`
- `int_component_paths`
- `mart_application_overview`
- `mart_application_findings`
- `graph_nodes`
- `graph_edges`

The models provide application-level summaries, vulnerability findings, dependency paths and graph data. dbt tests check coverage, finding relationships and graph integrity.

The Streamlit dashboard displays:
- Application and release summaries.
- Vulnerability findings and advisory details.
- Dependency paths.
- Graph data for the selected release.
- Warnings when assessment coverage is incomplete.

## 6. Run the pipeline

### Set up the environment

```bash
cd mvp
make install
cp .env.example .env
```

Configure the four datasets in `.env`. Use authorized Google Application Default Credentials (ADC):

```bash
gcloud auth application-default login
```

Run the tests:

```bash
make test
```

`make install` creates `.venv`, installs the requirements and installs `knowledge_pipeline` in editable mode.

### Run the demo

```bash
make fetch-demo
make build-silver-demo
.venv/bin/python -m knowledge_pipeline.silver.load --demo
make build-gold-demo
make dashboard
```

The demo uses isolated fixtures. Commands that write to BigQuery require ADC and a network connection.

### Generate SBOMs and run a live assessment

On the isolated build machine, install Python, Git, Java and Maven. Start with one release and inspect the output:

```bash
.venv/bin/python scripts/generate_sboms.py --application webgoat --release v2023.8
```

Generate the remaining inventories:

```bash
.venv/bin/python scripts/generate_sboms.py
```

Transfer `data/inventories/` to the pipeline machine if generation and ingestion run on separate machines.

On the pipeline machine:

```bash
.venv/bin/python scripts/fetch_live.py --generated
.venv/bin/python -m knowledge_pipeline.silver.load
.venv/bin/python -m knowledge_pipeline.gold.build
MVP_DEMO=0 make dashboard
```

Review `data/metadata/generation/` and `data/metadata/runs/` after execution. A partial run must not be reported as a complete assessment. Do not delete BigQuery tables or reset checkpoints just to rerun the pipeline.

## 7. Verification and limitations

Local checks cover Python compilation, regression tests, Silver normalization, Gold logic, retries, incomplete pagination, coverage handling, multiple releases and dependency traversal.

Live SBOM generation, OSV requests, BigQuery loading, migrations, dbt and Streamlit must be verified in the configured environment.

Current limitations:
- The sample focuses on Maven projects.
- Package matching depends on reliable package coordinates and version information.
- The pipeline does not assess runtime reachability or prove exploitability.
- Incomplete query coverage must remain visible in reports.

## References

- [WebGoat releases](https://github.com/WebGoat/WebGoat/releases)
- [Checkstyle release notes](https://checkstyle.org/release-notes-old-8-35-10-26.html)
- [Apache Maven release history](https://maven.apache.org/docs/history.html)
- [Apache Tika archive](https://release-catalog.apache.org/tika/archive.html)
- [Apache PDFBox archive](https://release-catalog.apache.org/pdfbox/archive.html)
- [CycloneDX Maven plugin](https://cyclonedx.github.io/cyclonedx-maven-plugin/)
- [OSV batch query API](https://google.github.io/osv.dev/post-v1-querybatch/)
- [OSV advisory API](https://google.github.io/osv.dev/get-v1-vulns/)
