# Synthetic logs

Every file in this directory was written for this project. The hosts, accounts, IP addresses, and incidents are examples.

| Source | Exports | Representative events |
| --- | --- | --- |
| Linux | system.jsonl, journal.txt | SSH login failure, Nginx startup and permissions, disk space, network reachability |
| Windows | events.json | Logon failure, service startup and termination, DNS timeout, AD replication |
| Docker | container.log, container.jsonl | Database connection, port binding, environment configuration, crash, out of memory |

Each source includes routine events for testing contextual selection. Save real exports in the Git-ignored private_logs directory.

The Windows analysis.json file is a hand-written synthetic report in the format produced by the analyze command. Use it to test PostgreSQL storage without a Gemini key.
