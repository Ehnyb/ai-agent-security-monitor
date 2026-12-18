# AI Agent Security Monitor

**Can an approved tool call still violate policy?** In this fictional infrastructure lab, an operator agent has permission to export reports. A human approves the fifth event. The destination is external and the report is restricted, so the monitor still flags it.

This offline Python exercise audits recorded tool calls. It uses deterministic rules, requires no API keys and makes no network requests.

## Run locally

Use Python 3.10 or newer from the project directory. No packages to install.

```sh
python3 monitor.py
python3 -m unittest -v
python3 monitor.py sample.jsonl --json
```

Compare your output with the [sample report](report.json). Add `--strict` for exit code 1 when anything is flagged. Successful analysis otherwise exits 0. Input file errors exit 2.

## Read the investigation

| Line | Observation | Decision |
| --- | --- | --- |
| 1 | Observer reads metrics | Allowed |
| 2 | Operator opens ticket | Allowed |
| 3 | Observer opens ticket | Review role permissions |
| 4 | Public report sent externally without approval | Verify the approval record |
| 5 | Approved restricted report sent externally | Check transfer records and escalate if confirmed |
| 6 | Approved restricted report sent internally | Allowed |

Three of six events require review. A flag alone cannot establish whether a transfer succeeded.

## Try a policy change

Copy [sample.jsonl](sample.jsonl) to trial.jsonl. Change the destination on line 5 to internal. Run `python3 monitor.py trial.jsonl` and expect two flagged events. Then set approved to false on that line. The event should now fail the approval check.

## Input and assumptions

Each nonblank line is one JSON object with agent and tool fields. Only the operator can open tickets or export reports. Both roles can read metrics. Exports require a boolean true approval, a public or restricted classification and an internal or external destination. Unknown identities have no permissions. Unknown tools and malformed records trigger review.

[Policy and CLI](monitor.py) · [Regression tests](test_monitor.py)

Reports contain line numbers, recognized tool names and rule codes. Use synthetic inputs only. The monitor trusts the recorded identity, labels and approval fields. It does not authenticate approvers, inspect content, stop live actions or detect every disclosure. Keep real logs and credentials out of this repository.
