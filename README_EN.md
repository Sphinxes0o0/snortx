![snortx · Snort rules to PCAP, showing the four bytes of the sample TCP payload test](docs/assets/snortx.svg)

<p align="center">
  <a href="README.md">简体中文</a> · <strong>English</strong>
  &nbsp; / &nbsp; <a href="https://github.com/Sphinxes0o0/snortx/releases/latest">Downloads</a>
  &nbsp; / &nbsp; <a href="examples/sample.rules">Sample rules</a>
  &nbsp; / &nbsp; <a href="#rest-api">REST API</a>
</p>

**snortx** turns Snort rules into sample packets. This Go toolkit writes a PCAP per signature ID (SID), a searchable HTML report, and JSON for scripts. Use it to review rule changes or build offline test cases when you don't have a traffic capture.

## Quick start

Build the offline CLI with [Go 1.25 or later](go.mod). These commands write local files without sending packets over the network.

```bash
git clone https://github.com/Sphinxes0o0/snortx.git
cd snortx
CGO_ENABLED=0 go build -o snortx ./cmd/cli

./snortx lint examples/sample.rules
./snortx test examples/sample.rules --mode pcap -w 1 -o "$PWD/output"
```

Two rules in the [sample file](examples/sample.rules) depend on execution order. SID `1000052` sets `testbit` and SID `1000053` checks it. Using `-w 1` keeps them in file order. Omit the flag to process independent rules in parallel.

With v1.0.0, the sample produces **0 errors and 4 warnings** during linting, followed by `Total: 90, Success: 90, Failed: 0` during testing. Review the flagged conditions even when packet generation succeeds.

### Follow a rule into a packet

The first sample rule looks for `test` in a TCP payload.

```snort
alert tcp any any -> any any (msg:"TEST TCP content"; content:"test"; sid:1000001; rev:1;)
```

Open `output/rule_1000001.pcap` in Wireshark and look for the four bytes in the banner, **`74 65 73 74`**. Search for the same SID in the HTML report to see how snortx processed the rule.

| Output file | What to look for |
| --- | --- |
| `rule_<SID>.pcap` | Packets for one rule. Reusing the same directory overwrites captures with the same SID. |
| `report_<run_id>.html` | Protocol breakdown and results you can filter by SID, message, protocol, or status. |
| `report_<run_id>.json` | Check `failure_count`, then look up the failed `rule_sid` in `results` for details. |

> [!NOTE]
> A status of `success` means snortx finished processing the rule. To verify an alert, read the PCAP with your target Snort version and configuration and check the resulting alert SID.

<details>
<summary><strong>View the HTML report · v1.0.0 · 90 sample rules</strong></summary>

![HTML report from a single-worker run showing 90 rules, the protocol breakdown, filters, and results by SID](docs/assets/report.png)

</details>

## Downloads and platforms

The [v1.0.0 release](https://github.com/Sphinxes0o0/snortx/releases/tag/v1.0.0) includes `snortx` and `snortx-api` with a SHA-256 checksum for each archive. If you use a prebuilt binary, download [sample.rules](examples/sample.rules) separately.

| Platform | v1.0.0 binaries |
| --- | --- |
| Linux | [x86-64](https://github.com/Sphinxes0o0/snortx/releases/download/v1.0.0/snortx-1.0.0-linux-amd64.tar.gz) · [ARM64](https://github.com/Sphinxes0o0/snortx/releases/download/v1.0.0/snortx-1.0.0-linux-arm64.tar.gz) |
| macOS | [Apple Silicon](https://github.com/Sphinxes0o0/snortx/releases/download/v1.0.0/snortx-1.0.0-darwin-arm64.tar.gz) · No Intel Mac binary |
| Windows | No native binary. The Windows x64 cross-build fails because [sender.go](internal/packets/sender.go) uses Unix system calls. |

## CLI reference

| Task | Command |
| --- | --- |
| Inspect parsed fields | `./snortx parse examples/sample.rules --json` |
| Check rules for errors and warnings | `./snortx lint examples/sample.rules` |
| Generate packets in memory and print counts | `./snortx generate examples/sample.rules` |
| Compare added, removed, and modified rules by SID | `./snortx diff before.rules after.rules` |
| Load YAML settings and write PCAPs with only a JSON report | `./snortx --config examples/snortx.yaml test examples/sample.rules -w 1 -r json` |

See the [sample YAML](examples/snortx.yaml) for variables such as `$HOME_NET`. The [rule options reference](.agents/skills/snortx/references/rule-options.md) covers protocols, content matching, PCRE, and stateful checks.

Use `batch` for multiple files, `benchmark` to compare processing times, or `repl` to inspect rules interactively. The CLI also includes port scanning and traffic stress testing. The packet examples here run offline.

## REST API

Start the built-in HTTP server, then check its health from a second terminal.

```bash
./snortx serve --addr 127.0.0.1:8080
```

```bash
curl -fsS http://127.0.0.1:8080/api/v1/health
```

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/rules/parse` | Parse rule text from the JSON field `rules` |
| `POST` | `/api/v1/rules/upload` | Upload a file in the multipart field `rules` |
| `POST` | `/api/v1/tests/run` | Run tests and return a `test_run_id` |
| `GET` | `/api/v1/tests/results?id=<test_run_id>` | Fetch results with optional `page` and `page_size` parameters |

The parse and upload endpoints report line errors in `errors`. The test endpoint returns `parse_errors` for partial failures and HTTP 400 when no rules can be parsed. See the [API reference](.agents/skills/snortx/references/api.md).

## Development

[Rule parser](internal/rules/) → [Worker pool](internal/engine/) → [Packets and PCAP](internal/packets/) → [Reports](internal/reports/)

```bash
CGO_ENABLED=0 go build -o snortx-api ./cmd/api
CGO_ENABLED=0 go test ./internal/rules ./internal/reports
```

Read the [architecture notes](.agents/skills/snortx/references/architecture.md) or use the [project skill](.agents/skills/snortx/) with Pi, Claude Code, or OpenCode.

## License

MIT
