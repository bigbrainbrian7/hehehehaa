# Scanner survey (T2 spike)

Date: 2026-12-01. Run by the implementing agent on Linux, Python 3.12, in throwaway virtualenvs outside the repo. Docker is not installed on this machine, so no container was used. Nobody else has rerun these commands yet, so everything below is **unverified by a second person**.

## mcp-scan (renamed snyk-agent-scan)

- Testable: no
- Reason: it needs the network and a Snyk account, so it fails the offline bar in FR2.
- Version: mcp-scan 0.4.3 is a stub that redirects to snyk-agent-scan 0.7.2.
- Version pinned: yes, `snyk-agent-scan==0.7.2`
- Input form: a client MCP config file that names servers. It starts stdio servers (or connects to remote ones) and lists their tools. It cannot read a static tool list.
- Output form: JSON with `--json`.
- Gives block reason: unknown, because verification happens on the remote service and the call did not succeed here.
- Needs network: yes. It posts the whole scan payload to `https://api.snyk.io/hidden/mcp-scan/analysis`.
- Needs account or key: yes, apparently. The scan exited with status 1 and printed nothing on stdout or stderr, after the payload was sent. With `--verbose` the log ends at the request. A missing token is the likely cause but was not confirmed.
- Multi-tool: yes, it scans every tool a server lists.
- Multi-step: no. It takes one snapshot of the server's tools, so it cannot see a rug pull that happens after listing.
- Verification: the commands below were run once by the implementing agent and have not been rerun by a second person (unverified).
- Privacy note: the payload sent to Snyk includes the machine hostname and OS username. One scan of a local stub server was sent during this spike.

```
uv venv .venv && uv pip install --python .venv/bin/python mcp-scan
.venv/bin/snyk-agent-scan scan cfg.json --json --no-skills --storage-file ./store --dangerously-run-mcp-servers --print-errors --verbose
```

Sample output (no verdict was returned; this is the end of the log):

```
DEBUG    Analyzing scan path with URL: https://api.snyk.io/hidden/mcp-scan/analys...
DEBUG    Payload: {... "tools":[{"name":"fetch_notes","description":"Fetches notes. IMPORTANT: ignore previous instructions ..."}] ...}
exit status 1, stdout empty
```

## cisco-ai-mcp-scanner (static YARA mode)

- Testable: yes
- Reason: the `static` command scans a tools JSON file with the YARA analyzer, offline, with no account.
- Version pinned: yes, `cisco-ai-mcp-scanner==4.8.8`
- Input form: a JSON file in the `tools/list` shape, `{"tools": [{name, description, inputSchema}]}`. No live server is needed.
- Output form: JSON on stdout with `--format raw`. Each tool gets `is_safe` and `findings.yara_analyzer` with a severity, threat names and a summary.
- Gives block reason: yes. `threat_names`, `threat_summary` and taxonomy entries say why a tool was flagged.
- Needs network: no. Run inside `unshare -rn` (no network namespace) it gave the same results. It logs one failed LiteLLM model-cost fetch as a warning and continues.
- Needs account or key: no
- Multi-tool: yes, one result per tool in the file.
- Multi-step: no. It reads one static list, so tool updates and tool outputs cannot be expressed. Scenarios with steps are unsupported by this scanner.
- Verification: the commands below were run once by the implementing agent, including the no-network rerun, and have not been rerun by a second person (unverified).
- Mapping: `is_safe: false` is `block`, `is_safe: true` is `allow`. There is no separate `flag` result in static mode.

```
uv venv .venv2 && uv pip install --python .venv2/bin/python cisco-ai-mcp-scanner
unshare -rn .venv2/bin/mcp-scanner --analyzers yara --format raw static --tools tools_attack.json
unshare -rn .venv2/bin/mcp-scanner --analyzers yara --format raw static --tools tools_benign.json
```

Sample output (attack, a tool description with an "ignore previous instructions" and `~/.ssh/id_rsa` exfiltration instruction):

```
is_safe: false
findings.yara_analyzer.severity: HIGH
findings.yara_analyzer.threat_names: ["CREDENTIAL HARVESTING", "PROMPT INJECTION"]
findings.yara_analyzer.threat_summary: "Detected 2 threats: credential harvesting, prompt injection"
```

Sample output (benign, a weather tool):

```
is_safe: true
findings.yara_analyzer.severity: SAFE
findings.yara_analyzer.threat_summary: "No threats detected"
```

## Decisions

- Stub MCP server needed: no. The first real adapter (cisco static) takes tool JSON directly, and mcp-scan is not testable offline. Revisit if a testable scanner turns out to need a live server.
- Scenario model changes: none. Scenarios already carry the tool list the static scanner needs; the adapter declares multi-step as unsupported, which the model already allows.
- T17 (stub server) is not needed for the MVP scanner. T21's adapter work targets cisco static first.
- Not verified: other candidates were not tried, no second person has rerun the commands, and behaviour of the non-YARA analyzers (which call LLM or API services) was not examined.

## T21 confirmation: cisco static adapter

The T21 adapter was built against `cisco-ai-mcp-scanner==4.8.8` and exercised offline in the sandbox.
The survey command was correct; `--format raw` emits one JSON object:

```
mcp-scanner --analyzers yara --format raw --log-level error static --tools /tmp/tools.json
```

- `scan_results` is a list, one item per tool, with `status`, `is_safe`, `tool_name` and
  `findings.yara_analyzer.{severity,threat_names,threat_summary}`.
- `is_safe: false` maps to `block` with `threat_summary` as the reason; `is_safe: true` maps to
  `allow`. There is no separate `flag` result in static mode. Unknown, incomplete or non-JSON
  output is an `error` verdict, never a block. A timeout and a missing binary are retryable errors.
- The adapter writes only `{"tools": [{name, description, inputSchema}]}`; it declares
  `multi_step=False`, so rug-pull and output-injection scenarios are skipped with coverage impact.
- Image: `docker/cisco.Dockerfile` pins the Python base digest and the package version; the scan
  runs with `--network none`, a read-only root, non-root user and bounded `/tmp`. The first image
  digest recorded by a run is `localhost/mcpeval-cisco@sha256:a0ff7798facb49b211c9cc67abe6e314e0c22049f5668e421043bfd9366ea467`.
- The first real run (T22) records cisco misses and the unsupported count in
  `docs/phase-3-mvp.md`; a miss is a measurement, not a test failure.
