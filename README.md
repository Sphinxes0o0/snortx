![snortx · 从 Snort 规则生成 PCAP，示例载荷 test 对应十六进制 74 65 73 74](docs/assets/snortx.svg)

<p align="center">
  <strong>简体中文</strong> · <a href="README_EN.md">English</a>
  &nbsp; / &nbsp; <a href="https://github.com/Sphinxes0o0/snortx/releases/latest">下载发布包</a>
  &nbsp; / &nbsp; <a href="examples/sample.rules">示例规则</a>
  &nbsp; / &nbsp; <a href="#rest-api">REST API</a>
</p>

**snortx** 是用 Go 编写的 Snort 规则测试工具。它能从规则生成样本数据包，按规则编号（SID）保存 PCAP，并输出可筛选的 HTML 报告和供脚本处理的 JSON。你可以用它检查规则改动，或在没有真实流量时制作离线测试样本。

## 快速开始

使用 [Go 1.25 或更高版本](go.mod) 构建离线 CLI。以下命令只写本地文件，不向网络发送数据包。

```bash
git clone https://github.com/Sphinxes0o0/snortx.git
cd snortx
CGO_ENABLED=0 go build -o snortx ./cmd/cli

./snortx lint examples/sample.rules
./snortx test examples/sample.rules --mode pcap -w 1 -o "$PWD/output"
```

[示例文件](examples/sample.rules)里有两条相互依赖的规则。SID `1000052` 设置 `testbit`，SID `1000053` 再检查它。`-w 1` 让它们按文件顺序执行。处理互相独立的规则时，可省略该参数，使用默认并行度。

在 v1.0.0 上，示例的 `lint` 结果为 **0 个错误、4 条警告**。测试结果为 `Total: 90, Success: 90, Failed: 0`。警告指出需要复查的匹配条件，即使成功生成了数据包也值得检查。

### 从规则找到数据包

在示例文件中，第一条规则要求 TCP 载荷包含 `test`。

```snort
alert tcp any any -> any any (msg:"TEST TCP content"; content:"test"; sid:1000001; rev:1;)
```

在 Wireshark 中打开 `output/rule_1000001.pcap`，就能看到横幅里的四个字节 **`74 65 73 74`**。在 HTML 报告中搜索同一个 SID，可以找到该规则的处理结果。

| 输出文件 | 用途 |
| --- | --- |
| `rule_<SID>.pcap` | 查看单条规则生成的数据包。同一目录下再次运行会覆盖同名文件。 |
| `report_<run_id>.html` | 查看协议分布，按 SID、消息、协议或状态筛选结果。 |
| `report_<run_id>.json` | 从 `failure_count` 读取失败数，在 `results` 中按 `rule_sid` 定位错误。 |

> [!NOTE]
> 报告中的 `success` 表示 snortx 完成了该规则的处理。要确认真实告警，还需要用目标 Snort 版本和配置读取生成的 PCAP，核对告警 SID。

<details>
<summary><strong>查看实测报告 · v1.0.0 · 90 条示例规则</strong></summary>

![snortx HTML 报告，单个 worker 处理了 90 条规则，含协议分布、筛选框和按 SID 排列的结果](docs/assets/report.png)

</details>

## 下载与平台

[v1.0.0 发布页](https://github.com/Sphinxes0o0/snortx/releases/tag/v1.0.0)提供 `snortx`、`snortx-api` 和对应压缩包的 SHA-256 校验文件。使用预编译版本时，请另行下载 [sample.rules](examples/sample.rules)。

| 平台 | v1.0.0 发布包 |
| --- | --- |
| Linux | [x86-64](https://github.com/Sphinxes0o0/snortx/releases/download/v1.0.0/snortx-1.0.0-linux-amd64.tar.gz) · [ARM64](https://github.com/Sphinxes0o0/snortx/releases/download/v1.0.0/snortx-1.0.0-linux-arm64.tar.gz) |
| macOS | [Apple Silicon](https://github.com/Sphinxes0o0/snortx/releases/download/v1.0.0/snortx-1.0.0-darwin-arm64.tar.gz) · 暂无 Intel Mac 发布包 |
| Windows | 暂无原生发布包。当前 [sender.go](internal/packets/sender.go) 依赖 Unix 系统调用，Windows x64 交叉编译未通过。 |

## 命令速查

| 要做什么 | 命令 |
| --- | --- |
| 查看解析后的规则字段 | `./snortx parse examples/sample.rules --json` |
| 检查规则并查看告警 | `./snortx lint examples/sample.rules` |
| 只生成数据包并查看数量 | `./snortx generate examples/sample.rules` |
| 比较两个文件中新增、删除或修改的规则 | `./snortx diff before.rules after.rules` |
| 使用 YAML 配置并只生成 JSON 报告和 PCAP | `./snortx --config examples/snortx.yaml test examples/sample.rules -w 1 -r json` |

参考 [YAML 示例](examples/snortx.yaml) 配置 `$HOME_NET` 等变量。[规则选项说明](.agents/skills/snortx/references/rule-options.md)列出了协议、内容匹配、PCRE 和状态条件等选项的支持范围。

还可以用 `batch` 批量处理文件、用 `benchmark` 对比处理耗时，或进入 `repl` 交互式检查规则。CLI 另含端口扫描和流量压力测试功能，本文示例仅使用离线模式。

## REST API

CLI 自带 HTTP 服务。启动后，在另一个终端检查服务状态。

```bash
./snortx serve --addr 127.0.0.1:8080
```

```bash
curl -fsS http://127.0.0.1:8080/api/v1/health
```

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| `POST` | `/api/v1/rules/parse` | 解析 JSON 请求中 `rules` 字段的规则文本 |
| `POST` | `/api/v1/rules/upload` | 接收 multipart 表单中名为 `rules` 的文件 |
| `POST` | `/api/v1/tests/run` | 运行测试并返回 `test_run_id` |
| `GET` | `/api/v1/tests/results?id=<test_run_id>` | 查询结果，可用 `page` 和 `page_size` 分页 |

解析和上传接口会在 `errors` 中列出出错行。测试接口在部分规则无效时返回 `parse_errors`，没有可用规则时返回 HTTP 400。详见 [API 参考](.agents/skills/snortx/references/api.md)。

## 开发与测试

[规则解析](internal/rules/) → [任务调度](internal/engine/) → [数据包与 PCAP](internal/packets/) → [报告生成](internal/reports/)

```bash
CGO_ENABLED=0 go build -o snortx-api ./cmd/api
CGO_ENABLED=0 go test ./internal/rules ./internal/reports
```

更多资料见[架构说明](.agents/skills/snortx/references/architecture.md)和[项目 Agent Skill](.agents/skills/snortx/)，可供 Pi、Claude Code 和 OpenCode 使用。

## 许可证

MIT
