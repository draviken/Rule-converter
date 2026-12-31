# Rule-converter

**English** | [简体中文](README.zh-CN.md)

Compiler for Surge `.list` rule-sets, targeting sing-box, Surge and Shadowrocket.

## Support

Input rule types:

- `DOMAIN`
- `DOMAIN-SUFFIX`
- `DOMAIN-KEYWORD`
- `DOMAIN-WILDCARD`
- `IP-CIDR`
- `IP-CIDR6`

Output clients:

- sing-box: `.json`, `.srs`
- Surge: `.list`, `.resolve.list`, `.domainset`
- Shadowrocket: `.list`, `.resolve.list`, `.domainset`

## Processing

- Domains: lowercase, IDN to Punycode, deduplicate
- Redundant domains: a `DOMAIN` or `DOMAIN-SUFFIX` covered by a shorter `DOMAIN-SUFFIX` is removed
- IPs: bare addresses get `/32` or `/128`; IPv4 and IPv6 are deduplicated separately, and adjacent or nested prefixes are merged

## Install

```bash
go install github.com/draviken/Rule-converter/cmd/rulec@latest
```

Prebuilt binaries: [Releases](https://github.com/draviken/Rule-converter/releases).

## Usage

```bash
rulec lint  -in ./rules
rulec build -in ./rules -out ./dist
rulec build -in ./rules -out ./dist -compile-srs   # requires sing-box
```

| Flag | Description |
| :--- | :--- |
| `-targets` | Target clients, comma-separated |
| `-strict` | Treat warnings as failures |
| `-lang` | Report language: `zh`, `en`, `bilingual` |
| `-summary-md` | Append the report to a file, e.g. `$GITHUB_STEP_SUMMARY` |

The output directory also contains `report.json` and `SUMMARY.md`. All flags: `rulec build -h`.

## Source layout

The output path follows the source's relative path; a directory with the same name as its file is collapsed:

```text
OpenAI.list          ->  dist/<client>/OpenAI/
Google/Google.list   ->  dist/<client>/Google/
Custom/LAN.list      ->  dist/<client>/Custom/LAN/
```

See [examples](examples).

## Development

```bash
go vet ./...
go test -race ./...
```

## License

[MIT](LICENSE)
