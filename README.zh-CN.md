# Rule-converter

[English](README.md) | **简体中文**

Surge `.list` 规则集编译器，输出 sing-box、Surge、Shadowrocket 格式。

## 支持

输入规则类型：

- `DOMAIN`
- `DOMAIN-SUFFIX`
- `DOMAIN-KEYWORD`
- `DOMAIN-WILDCARD`
- `IP-CIDR`
- `IP-CIDR6`

输出客户端：

- sing-box：`.json`、`.srs`
- Surge：`.list`、`.resolve.list`、`.domainset`
- Shadowrocket：`.list`、`.resolve.list`、`.domainset`

## 处理

- 域名：转小写，IDN 转 Punycode，去重
- 冗余域名：被更短的 `DOMAIN-SUFFIX` 覆盖的 `DOMAIN`、`DOMAIN-SUFFIX` 会被移除
- IP：缺省掩码补为 `/32`、`/128`；IPv4、IPv6 分别去重，并合并相邻与被包含的网段

## 安装

```bash
go install github.com/draviken/Rule-converter/cmd/rulec@latest
```

预编译二进制见 [Releases](https://github.com/draviken/Rule-converter/releases)。

## 用法

```bash
rulec lint  -in ./rules
rulec build -in ./rules -out ./dist
rulec build -in ./rules -out ./dist -compile-srs   # 依赖 sing-box
```

| 参数 | 说明 |
| :--- | :--- |
| `-targets` | 目标客户端，逗号分隔 |
| `-strict` | 警告视为失败 |
| `-lang` | 报告语言：`zh`、`en`、`bilingual` |
| `-summary-md` | 追加报告到指定文件，如 `$GITHUB_STEP_SUMMARY` |

构建产物目录下附带 `report.json` 与 `SUMMARY.md`。完整参数：`rulec build -h`。

## 源文件

输出路径由源文件相对路径决定，父目录与文件同名时折叠：

```text
OpenAI.list          ->  dist/<client>/OpenAI/
Google/Google.list   ->  dist/<client>/Google/
Custom/LAN.list      ->  dist/<client>/Custom/LAN/
```

示例见 [examples](examples)。

## 开发

```bash
go vet ./...
go test -race ./...
```

## License

[MIT](LICENSE)
