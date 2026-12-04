# LogTriage

LogTriage is a Python CLI for investigating service failures in exported Linux, Windows Server, and Docker logs. It pulls out likely failures and nearby events, previews redacted evidence, and can ask Gemini for an incident report with evidence-linked hypotheses and troubleshooting checks. PostgreSQL stores reports for later investigation.

The homelab deployment runs on an Ubuntu Server VM in Proxmox VE. Docker Compose starts PostgreSQL and runs the CLI on demand.

## Try the demo

Run the examples from the checkout root, the directory containing `compose.yaml`. With Python 3.11 or later, you can parse and preview the synthetic logs without Docker, PostgreSQL, or an API key.

```bash
python3 -m src.main parse --source linux --file sample_logs/linux/system.jsonl
python3 -m src.main analyze --source linux --file sample_logs/linux/system.jsonl --json
```

The Linux sample prints `Parsed 12 entries. Selected 11 for triage.` An Nginx permissions error is followed by a service startup failure. The preview replaces hostnames and account names with aliases and numbers each evidence record.

```bash
python3 -m src.main parse --source windows --file sample_logs/windows/events.json --json
python3 -m src.main parse --source docker --file sample_logs/docker/container.log --container demo-api
```

For the other export formats, see [sample logs](sample_logs/README.md). Run `python3 -m src.main --help` for command groups and `python3 -m src.main incidents list --help` for the history filters.

## Architecture

```mermaid
flowchart TD
    exports["Linux, Windows Server, and Docker exports"] --> parse["Parse and normalize to UTC"]
    parse --> filter["Select failures and nearby events"]
    filter --> local["Local parse output"]
    filter --> redact["Local redacted preview"]
    redact -->|"--send"| gemini["Gemini API"]
    gemini --> validate["Validate the report and evidence IDs"]
    validate --> report["CLI report"]
    validate -->|"--save"| postgres[("PostgreSQL")]
    postgres --> history["CLI history and SQL queries"]
```

- Filtering uses native severity, provider-specific Windows event IDs, and targeted message patterns when severity is unknown. A Windows failed logon can be selected by event ID even when its exported severity is unknown.
- Gemini estimates incident impact and cites evidence for likely causes. The CLI validates the response before displaying it and leaves diagnostic checks to the operator.
- PostgreSQL stores incidents, redacted evidence, findings, and the references between them in one transaction. A failed insert rolls back the report, and replaying the same report returns the original incident ID. [Database schema](sql/schema.sql)

## Run with Docker Compose

On a fresh checkout, use Docker Engine and Docker Compose to prepare the local settings and named data volume.

```bash
(umask 077; test -e .env || cp .env.example .env)
mkdir -p -m 700 private_logs
docker volume create logtriage-postgres-data
```

Set `POSTGRES_PASSWORD` in the Git-ignored `.env` file. When mounting private exports, set `LOGTRIAGE_UID` and `LOGTRIAGE_GID` to the values from `id -u` and `id -g`.

```bash
docker compose up -d --wait db
docker compose build app
docker compose run --rm --no-deps app parse --source linux --file sample_logs/linux/system.jsonl
docker compose run --rm app incidents save --file sample_logs/windows/analysis.json
docker compose run --rm app incidents list --source windows --event-id 4625
```

The history demo imports a hand-written synthetic Windows report and needs no Gemini key. On a fresh database it prints `Saved as incident 1.` Use `docker compose run --rm app incidents show 1` to see the report and its cited evidence. In a database with existing history, use the ID printed by the save command.

PostgreSQL initializes the schema on a new volume. Use `docker compose run --rm app incidents init` to apply the schema to an existing database. The database binds to the VM's loopback port `5433` and keeps incidents in the external named volume. The app runs as a regular user and reads the `private_logs/` mount in read-only mode. Use `--no-deps` for parsing and previews without starting PostgreSQL. [Docker Compose startup order](https://docs.docker.com/compose/how-tos/startup-order/), [Docker volume configuration](https://docs.docker.com/reference/compose-file/volumes/)

## Analyze with Gemini

Review the local preview before submitting evidence from real exports. Redaction handles common credential fields in structured logs, environment assignments, command flags, authentication headers, connection strings, and recognizable provider tokens. Pattern matching can miss organization-specific names and unusual formats. Keep the original logs and previews private, and remove any remaining sensitive information before submitting. [Gemini API key documentation](https://aistudio.google.com/docs/api-key)

```bash
docker compose run --rm --no-deps app analyze --source linux --file sample_logs/linux/system.jsonl --json
```

For a live synthetic check, enter your key at the hidden Bash prompt, then run the second block. `--send` submits the redacted synthetic evidence to Gemini and `--save` stores the validated report.

```bash
read -rsp 'Gemini API key: ' GEMINI_API_KEY && export GEMINI_API_KEY && printf '\n'
```

```bash
docker compose run --rm -T app analyze --source linux --file sample_logs/linux/system.jsonl --send --save --json
```

The default model is `gemini-3.5-flash-lite`. Set `GEMINI_MODEL` in the shell to use another Gemini model that supports structured output. [Gemini model documentation](https://aistudio.google.com/docs/models/gemini-3.5-flash-lite)

A successful JSON response includes `"status": "analyzed"`, the redacted evidence, and a report with a summary, incident severity, likely causes, uncertainties, and recommended checks. With `--save`, use the returned `incident_id` to retrieve it with `docker compose run --rm app incidents show` followed by that ID. If a database save fails, keep the JSON analysis and retry storage later with `incidents save --file`.

## Query incident history

```bash
docker compose run --rm app incidents list --source windows --event-id 4625 \
  --service Microsoft-Windows-Security-Auditing --search logon
docker compose run --rm app incidents show 1
docker compose exec -T db psql -U logtriage -d logtriage -v ON_ERROR_STOP=1 < sql/queries.sql
```

The SQL examples count recurring failure signals across incidents and join findings to their cited evidence. [Example queries](sql/queries.sql)

Combining `--service` and `--event-id` requires the same evidence record to satisfy both. Service matching uses the full name. `--search` finds a literal substring in summaries, findings, or evidence messages. Both comparisons ignore case.

Use `--since` and `--until` to filter by when LogTriage saved the report. The start is inclusive and the end is exclusive. Dates start at midnight UTC, and specific times require a timezone. Results are newest first. Use `--limit 20 --offset 20` for the next page after the first 20 results.

## Verification

| Check | Result |
| --- | --- |
| Ubuntu journal | Parsed 500 real entries each in JSON Lines and ISO text with zero malformed records. A separate mixed-priority window kept one warning and two neighboring entries. |
| Windows Server System log | Parsed all 150 real events with zero malformed records. The preview kept three warnings and 12 context entries, with hostnames masked. |
| Docker and PostgreSQL | Parsed routine logs from the running database. An isolated missing-database connection exposed a severity parsing gap, which the updated parser flags as a critical `FATAL` entry. |
| Gemini | Verified live requests from the host CLI and the Compose app using the redacted synthetic Linux sample. The Compose run saved its report and 11 evidence records to PostgreSQL. Retrieving the incident returned matching report and evidence. |
| PostgreSQL storage | Verified Compose restart persistence, concurrent duplicate saves, and rollback on a failed evidence reference. |

All **59 tests** passed with a disposable PostgreSQL 16 database. The automated Gemini tests use mocked HTTPS and require no API key.

```bash
python3 -m unittest discover -s tests -v
```

To include database integration tests, install [requirements.txt](requirements.txt), set `LOGTRIAGE_TEST_DATABASE_URL` to a separate disposable database, and run the same suite with that Python environment. These tests create tables and write synthetic test records.

## Run directly on the host

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Set the connection URL and use the hidden password prompt for the database password you set in `.env`.

```bash
export DATABASE_URL=postgresql://logtriage@127.0.0.1:5433/logtriage
read -rsp 'PostgreSQL password: ' PGPASSWORD && export PGPASSWORD && printf '\n'
```

Run `.venv/bin/python -m src.main incidents list` to query the database. For a direct Gemini test, set `GEMINI_API_KEY` and run `python3 -m src.main analyze --source linux --file sample_logs/linux/system.jsonl --send --json`.

## Collect your own exports

Save real exports under `private_logs/`, which Git ignores. Log contents and previews may contain credentials, usernames, hostnames, or addresses. Treat both as private.

### Linux

Export a small journal window with enough routine entries to show what happened around the failures. Run this under an account with read access to the relevant journal.

```bash
umask 077
mkdir -p private_logs
journalctl --since "1 hour ago" -n 2000 --no-pager --quiet -o json > private_logs/system.jsonl
python3 -m src.main parse --source linux --file private_logs/system.jsonl
```

For text output, use `-o short-iso-precise` and save the export as a separate file. This form carries timestamps and process labels. Use JSON Lines to retain journal priorities and unit metadata. [journalctl format documentation](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)

### Windows Server

Run this PowerShell example on the Windows Server with an account that can read the chosen channels. Add `'Directory Service'` or `'DNS Server'` to the array if the corresponding role is installed. Add `'Security'` for audit events such as failed logons if you have access. The example collects multiple levels so routine entries remain available as context. [Microsoft Get-WinEvent documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.6)

```powershell
$logNames = @('System', 'Application')
$startTime = (Get-Date).AddHours(-2)
$events = @(
    foreach ($logName in $logNames) {
        $filter = @{
            LogName = $logName
            StartTime = $startTime
        }
        Get-WinEvent -FilterHashtable $filter -MaxEvents 500
    }
)
$records = @(
    $events | Sort-Object TimeCreated | ForEach-Object {
        [pscustomobject]@{
            TimeCreated = if ($null -ne $_.TimeCreated) {
                $_.TimeCreated.ToUniversalTime().ToString('o')
            }
            MachineName = $_.MachineName
            ProviderName = $_.ProviderName
            Id = $_.Id
            Level = $_.Level
            LevelDisplayName = $_.LevelDisplayName
            LogName = $_.LogName
            Message = $_.Message
        }
    }
)
New-Item -ItemType Directory -Path .\private_logs -Force | Out-Null
ConvertTo-Json -InputObject $records -Depth 3 |
    Set-Content -LiteralPath .\private_logs\events.json -Encoding UTF8
```

Transfer the export to the Ubuntu VM's `private_logs/` directory and run the parser.

```bash
python3 -m src.main parse --source windows --file private_logs/events.json
```

The parser accepts a JSON array or a single event object, UTF-8 with or without a byte order mark, and legacy PowerShell date strings. For archived EVTX files, export JSON with PowerShell before using LogTriage.

### Docker

Run the export on the Docker host. Replace `my-container` with the actual container name. Combine stdout and stderr so both streams are captured. [Docker logs documentation](https://docs.docker.com/reference/cli/docker/container/logs/)

```bash
umask 077
mkdir -p private_logs
docker logs --timestamps --since 1h --tail 2000 my-container > private_logs/container.log 2>&1
python3 -m src.main parse --source docker --file private_logs/container.log --container my-container
```

The parser also accepts detached exports with one Docker `json-file` record per line. Use the CLI export for a running container. Docker reserves its active log files for the daemon. [Docker JSON File logging driver documentation](https://docs.docker.com/engine/logging/drivers/json-file/)

### Validate a real Windows Server export

Use the PowerShell example above on the Windows Server, then transfer the JSON to `private_logs/windows-homelab.json` on the Ubuntu VM. From the repository root, run both commands to check parsing and local redaction.

```bash
docker compose run --rm --no-deps app parse --source windows --file private_logs/windows-homelab.json --json
docker compose run --rm --no-deps app analyze --source windows --file private_logs/windows-homelab.json --json
```

Check `parsed_count` and `malformed_count`, then verify a known event using its provider, event ID, and UTC timestamp. A healthy export can produce `no_evidence` in analysis mode. Review any redacted preview locally before sharing it.

## Supported formats and limits

| Source | Export format | Source-specific metadata |
| --- | --- | --- |
| Linux | Journal JSON Lines or `short-iso-precise` text | Host, affected systemd unit or process, native priority |
| Windows | PowerShell `Get-WinEvent` JSON | Machine, provider, event ID, numeric and display levels, channel |
| Docker | `docker logs --timestamps` or detached `json-file` records | Container name when supplied, stream when available, recognized application level |

Docker logs from the PostgreSQL image can contain a second timestamp and a process ID before the PostgreSQL severity. The parser recognizes that prefix and keeps the original level. [PostgreSQL error reporting and logging](https://www.postgresql.org/docs/16/runtime-config-logging.html)

Timestamps are converted to UTC at microsecond precision. Missing metadata is `null` and unavailable severity is `unknown`. Each direct match retains up to two valid records before and after it in export order. Overlapping context is merged, and a JSON `match_reason` of `null` identifies context.

The input limit is 10 MiB and 20,000 records per run. The parser prioritizes up to 100 direct matches and fills remaining slots with nearby context. The analysis preview uses up to 30 selected records and 600 characters per message after redaction. Aliases identify hosts and containers within a single report. Malformed records are counted and skipped where record boundaries can be recovered. Invalid Windows JSON, unreadable files, and exports containing only malformed records return exit status 2.

The message rules are English-language heuristics. A failure can be missed when a producer assigns it a low severity, omits it from the export, or uses unfamiliar phrasing. Docker OOM detection depends on the supplied evidence. The local `parse` command shows original log data. Pattern-based redaction and model hypotheses both require operator review.

## Repository map

- Python CLI, parsers, analysis, and storage. [src/](src/)
- PostgreSQL schema and investigation queries. [sql/](sql/)
- Synthetic exports and a saved-report fixture. [sample_logs/](sample_logs/)
- Parser, redaction, CLI, and PostgreSQL tests. [tests/](tests/)
- Container build and deployment. [Dockerfile](Dockerfile), [compose.yaml](compose.yaml)
