# ThreatHunt — Databricks Apps

Threat hunting PoC built natively on Databricks Apps. Hypothesis-driven investigation powered by Foundation Models, with full event timelines and hunt tracking backed by Delta Lake.

![Hunt Workspace](docs/workspace.png)

## What it does

- **Hunt Workspace** — describe what you're looking for in plain English, the app generates SQL using a Foundation Model grounded with your actual table schema via `DESCRIBE TABLE`, review and run
- **Entity Timeline** — click any entity (host, user, IP) to see its complete event history across all security sources in one view, grouped by day, filterable by source type
- **Hunt Board** — kanban-style tracking (Hypothesis → In Progress → Confirmed → Dismissed), persisted in Delta via `MERGE INTO`, with full time travel audit history

## Architecture

```
Analyst → Streamlit UI → Foundation Model (hypothesis → SQL)
                       → Serverless SQL Warehouse → Delta Tables (security telemetry)
                       → Delta Table (hunt board state)
```

- **Auth**: `Config()` — zero credentials in code, Databricks Apps OAuth handles everything
- **Compute**: Serverless SQL Warehouse — scales to zero, no cluster management
- **AI**: Foundation Model endpoint (`databricks-meta-llama-3-3-70b-instruct`) — pay-per-token, no deployment needed
- **Governance**: Unity Catalog row/column filters — the app doesn't manage permissions, Delta does

## Deploy

1. Upload `app.py`, `app.yaml`, `requirements.txt` to your Databricks workspace
2. Create a Databricks App pointing to the folder
3. Set `WAREHOUSE_ID` in `app.yaml` to your SQL Warehouse ID
4. Set `EVENTS_TABLE` to your security telemetry table
5. Start the app

The app runs in **demo mode** with synthetic data when `WAREHOUSE_ID` is not set — useful for showing the concept without a live environment.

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
- `MODIFY` + `SELECT` grants on the hunts table

## Blog post

Full architecture walkthrough and code explanation: [SIEM is legacy — building a threat hunting app on a Security Data Lake](https://dere.la/posts/siem-legacy-threathunt/)

## License

Apache 2.0
