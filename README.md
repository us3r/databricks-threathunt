# ThreatHunt - Databricks Apps

Threat hunting PoC built natively on Databricks Apps. Hypothesis-driven investigation with Foundation Models, event timelines across all security sources, and hunt tracking backed by Delta Lake.

![Hunt Workspace](docs/workspace.png)

## What it does

**Hunt Workspace** - type what you're looking for in plain English, the app generates SQL using a Foundation Model grounded with your actual table schema via `DESCRIBE TABLE`. Review the query, edit if needed, run it.

![Entity Timeline](docs/timeline.png)

**Entity Timeline** - click any entity (host, user, IP) to see its complete event history across all security sources in one view. Events grouped by day, filterable by source type.

![Hunt Board](docs/board.png)

**Hunt Board** - kanban tracking (Hypothesis > In Progress > Confirmed > Dismissed), persisted in Delta via `MERGE INTO`, with time travel for audit history.

## Architecture

```
Analyst > Streamlit UI > Foundation Model (hypothesis > SQL)
                       > Serverless SQL Warehouse > Delta Tables (security telemetry)
                       > Delta Table (hunt board state)
```

- **Auth**: `Config()` handles everything through Databricks Apps OAuth. Zero credentials in code. Every query runs as the app's service principal, so all users see what that service principal sees. Per-user access needs [Databricks Apps user authorization](https://docs.databricks.com/aws/en/dev-tools/databricks-apps/auth) (next step).
- **Compute**: Serverless SQL Warehouse. Scales to zero, no cluster management.
- **AI**: Foundation Model endpoint (`databricks-meta-llama-3-3-70b-instruct`). Pay-per-token, no deployment needed.
- **Governance**: Unity Catalog grants and row/column filters decide what the service principal can read. The app doesn't manage permissions.

## Guardrails

- The generated SQL is never run automatically: the analyst reviews and runs it.
- Before a query from the workspace reaches the warehouse, the app rejects anything that is not a single `SELECT` / `WITH ... SELECT` with no write or session keywords. This is a cheap pre-check, not the security boundary: the boundary is the service principal having only `SELECT` on telemetry.
- User input (entity, dates, hunt titles and notes) is sent as native named parameters, never formatted into SQL. The only formatted values are table names from app config, plus the workspace table name, which must be a plain `catalog.schema.table` identifier.
- The analyst on a hunt comes from the `X-Forwarded-Email` header that Databricks Apps sets, not from a form field.
- SQL errors are shown as errors. Demo data appears only in demo mode, never as a fallback for a failed or empty query.

## Deploy

1. Upload `app.py`, `app.yaml`, `requirements.txt` to your Databricks workspace
2. Create a Databricks App pointing to the folder
3. Set `WAREHOUSE_ID` in `app.yaml` to your SQL Warehouse ID
4. Set `EVENTS_TABLE` to your security telemetry table
5. Start the app

The app runs in **demo mode** with synthetic data when `WAREHOUSE_ID` is not set (or no Databricks credentials are available). Useful for showing the concept without a live environment. In demo mode hunts are not persisted.

Run locally in demo mode:

```bash
pip install -r requirements.txt
streamlit run app.py
```

## Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `WAREHOUSE_ID` | SQL Warehouse ID | `""` (demo mode) |
| `LLM_ENDPOINT` | Foundation Model endpoint | `databricks-meta-llama-3-3-70b-instruct` |
| `EVENTS_TABLE` | Security events table | `security.events.network_connections` |
| `HUNTS_TABLE` | Hunt board Delta table | `security.hunts.board` |

## Requirements

- Databricks workspace with Unity Catalog
- Serverless SQL Warehouse
- Foundation Model endpoint access
- Grants for the app's service principal:

```sql
GRANT USE CATALOG ON CATALOG security TO `<app-sp-application-id>`;
GRANT USE SCHEMA, SELECT ON SCHEMA security.events TO `<app-sp-application-id>`;
-- hunts table: create once, then read/write only
GRANT USE SCHEMA, CREATE TABLE ON SCHEMA security.hunts TO `<app-sp-application-id>`;
GRANT SELECT, MODIFY ON TABLE security.hunts.board TO `<app-sp-application-id>`;
```

  plus `CAN USE` on the SQL warehouse and `CAN QUERY` on the LLM endpoint (add both as app resources). If you create the hunts table yourself, drop `CREATE TABLE`.

## Blog post

Full architecture walkthrough and code: [SIEM is legacy - building a threat hunting app on a Security Data Lake](https://dere.la/posts/siem-legacy-threathunt/)

## License

Apache 2.0
