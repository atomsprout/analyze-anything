# 使用说明

[English](USAGE.md)

第一次读报告时，先看开头的问题：身份、内容、能力和完整性。沿发现 ID 查看证据和置信度，
再读“覆盖范围与局限”。安装动作声明、导入 API 和字节中的 URL，不表示动作已经执行、
API 实际被调用或发生过网络连接。清单列出捕获的可执行文件和组件，不替应用选择实际运行入口。

一个问题没有发现，表示尚未回答。全部字节读完不代表所有结构和行为都已读懂。
原始输入移除后，`report.json` 中的文字证据仍可查询；桌面的原始字节视图仍需要原文件。
可用 `explain` 或离线 `query` 查看发现，无需 AI。

含受支持 `AppxBlockMap.xml` 的 MSIX/APPX 输入也会进行文件大小和分块/整文件摘要对照。
检查使用同一容器或已解包目录中提供的未压缩文件。如果提供了原始归档字节，独立且有资源上限的
ZIP32/ZIP64 层会核对记录对应关系及声明的本地头长度。受支持的未压缩块及可独立解码的 DEFLATE
块还会绑定到捕获的文件内容，核对物理范围、摘要及 CRC。不支持的压缩形式会明确报告为限制。
受支持的 P7X 签名会单独进行 CMS 数学检查及 SHA-256 包区域/足迹文件摘要对照。
对唯一且已验证的嵌入式签名者，还可按限定 Windows 主题拼写格式与唯一清单 Publisher 逐字比较。
清单内容的签名覆盖另行记录。证书策略及 Windows 信任仍未检查；
摘要一致不等于软件包已认证。不支持或有歧义的名称、缺失文件及资源上限均以限制说明。
详见 [MSIX 检查范围](spikes/windows-msix-integrity.md)（英文）。

清单声明按已知命名空间和层级读取。重复身份不会选择第一项；依赖和目标设备族保留为字面约束。
未知扩展和受限字段会明确记录。这不等于完整 XML Schema 验证，也不会查询已安装包或判断本机兼容性；
详见 [清单读取范围](spikes/windows-msix-manifest.md)（英文）。
支持的证书主题编码、别名及原生对照见 [发布者对应关系](spikes/windows-msix-publisher.md)（英文）。

MSIX/APPX bundle 还会进行有资源上限的清单读取，核对未压缩内部包的原始数据偏移、大小、标识、架构及
应用/资源包类型。UTF-8 OPC 文件名转义仅作为归档内的逻辑标识处理。外层 bundle 的 CMS/摘要字节覆盖与
内部包对应关系分别记录，不推断内部包必须另有签名，也不为本机选择安装包。资源限定符、可选/扁平 bundle
及信任策略等尚未支持的语义见 [bundle 检查范围](spikes/windows-msix-bundles.md)（英文）。

报告还会对照 bundle 与内部清单声明的语言、缩放比例、DirectX 级别和目标设备族版本，并分别记录最低版本
与最高已测试版本。外层未声明目标设备族、声明有差异、声明无法完整读取，分别有对应的结果。

`analyze-anything` 对文件或文件夹做纯静态分析，写出一份带证据的报告。输入只会被读取，不会被执行、安装或加载。

Homebrew 安装时还提供一个短名字 `aaaa`。

## 分析

```
analyze-anything <文件或文件夹> [-o 文件夹] [--format json,html,pdf,md,txt] [--lang en|zh]
```

不写 `-o` 时，报告写到当前目录下的 `<输入的名字>.report`，里面有 `report.json`、`report.html`、`report.pdf`、`report.md`、`report.txt` 和 `manifest.json`。

`analyze-anything analyze <文件或文件夹>` 是同一件事的完整写法。要分析的东西恰好与某个命令同名时（比如一个叫 `diff` 的文件），写出它的路径：`analyze-anything ./diff`。

报告默认是英文，加 `--lang zh` 写中文。`report.html` 里两种语言都有，打开后可以切换；JSON、SARIF、CycloneDX 是数据，不分语言。桌面版同样默认英文，在 View 菜单里切换，选择会记住。

对于 Windows 脚本输入，报告会列出可读取的 PowerShell 命令和批处理命令段，并附上源位置。
报告还会记录支持的字面路径、地址和 PowerShell 管理员声明。动态语法和暂未支持的命令形式会列在限制中。

| 格式 | 文件 | 用途 |
|---|---|---|
| `json` | `report.json` | 唯一事实来源：完整的文件树、全部结论和证据、局限、规则文案。其他格式都由它渲染 |
| `html` | `report.html` | 单个自包含文件，可离线打开；可筛选、搜索、浏览文件树、切换语言 |
| `pdf` | `report.pdf` | 用于阅读和存档；内容过多时会截断并在截断处说明 |
| `md` / `txt` | `report.md` / `report.txt` | 纯文本阅读 |
| `sarif` | `report.sarif` | SARIF 2.1.0，供 CI 和代码扫描平台读取 |
| `sbom` | `sbom.cdx.json` | CycloneDX 1.5 组件清单 |

限额用来防止恶意或超大的输入耗尽机器。超出时报告会记下一条局限：

```
--max-files <N>            树中最多的文件数（含解包得到的），默认 200000
--max-depth <N>            最多解包几层嵌套，默认 6
--max-unpacked-bytes <N>   解包总字节上限，默认 8 GiB
--max-entry-bytes <N>      单个被解包文件的上限，默认 2 GiB
--analyzer-timeout <秒>    单个分析器处理单个文件的时间上限，默认 300
--unpack-timeout <秒>      解开单个容器的时间上限，默认 900
--run-timeout <秒>         可选的整次分析期限；到期后最多再等 5 秒接收部分报告
```

`analyze` 在受监督的子进程中执行静态分析。Ctrl+C 或 `--run-timeout` 会请求取消，
子进程最多再用五秒返回有效的部分报告。如果无法返回，就终止子进程并报错，不写入新报告。
报告导出和可选的 AI 解读在分析完成后执行，不受这个期限限制。单个分析器超时仍会放弃
子进程内的线程，并不会立即终止某一个解析器。

`--fail-on low|medium|high`：存在达到该严重度的结论时以退出码 3 结束，供 CI 使用。

`--rules <文件>`：追加你自己的 YARA 规则（可重复）。规则里的 `meta: severity = "high"`（或 `medium`、`low`、`info`）决定结论的严重度，不写则为低。

`--windows-source-root <INF> <ROOT>`：将 INF 显式关联到输入树中的分发根目录（可重复）。
使用逻辑路径，不使用主机路径；`.` 表示外层输入根。例如：

```
analyze-anything ./driver-package -o out --windows-source-root driver.inf .
analyze-anything ./bundle.zip -o out --windows-source-root bundle.zip/pkg/driver.inf bundle.zip/pkg
```

未设置时，源介质根目录保持未解析。支持的松散文件介质路径可关联输入文件及已记录的摘要，
但不会选择 Windows 体系结构、验证目录成员关系或判断安装资格。CAB、标记文件、不支持的别名
和不完整枚举仍以限制说明。初始规则支持 ASCII 逻辑路径、最多 32 条关联，每条路径最多 8 KiB。
引擎和 worker 执行相同校验。在桌面主页展开“驱动源文件映射（可选）”，
在选择或拖入输入前添加 INF/根目录逻辑路径。设置仅用于该输入，返回主页后清空；
重新分析历史报告时保留其经过校验的映射。
详见[源文件映射范围](spikes/windows-inf-source-mapping.md)（英文）。

`--font <字体文件>`：给 PDF 追加后备字体（可重复），用于内置字体显示不了的文字，例如韩文、阿拉伯文、表情符号。使用后 PDF 的内容也取决于这些字体文件。

`--deep`：再让你电脑上的 Ghidra 或 Hopper 指出是哪些函数在用找到的接口和地址，见 [DEEP.md](DEEP.md)（英文）。默认不启用，而且慢得多。

`--ai`：分析完后让你设置好的 AI 解读报告，见 [AI.md](AI.md)（英文）。默认不启用。

## 未知格式探索

```sh
analyze-anything setup
analyze-anything catalog.mo
analyze-anything catalog.mo --offline
analyze-anything other-catalog.mo --format-profile catalog.mo.report/format-profiles.json --offline
```

无需配置即可打开文件并离线分析。`setup` 会提示输入 DeepSeek API Key，输入时不回显。保存后，后续分析会自动查询未知格式。按回车可跳过配置。
桌面应用首页有 **AI 设置（可选）**，可选择 DeepSeek 或 Anthropic。关闭自动查询后，可在报告里点 **探索未知格式** 手动查询。
在命令行中，已配置服务商时也可加 `--discover-format` 主动查询。`--offline` 跳过本次查询和 AI 解读，原有 `--no-ai` 参数仍可使用。

查询会搜索未被内置识别器认出的非空二进制文件的公开规范，只发送已完成报告中的规范化扩展名。扩展名可能透露私有格式名称，文件名、路径、内容和摘要都留在本机。
Anthropic 需要账户已启用网页搜索。格式查询设置独立于 `--ai` 解读。

- `format-research.json` 记录搜索状态、候选规则和引用的来源网址。
- `format-check.json` 记录本地字节检查。候选匹配属于启发式结果，具体值、位置和文件摘要可供复核。
  未匹配、文件头不完整和多个候选同时匹配都有独立状态。
- `format-profiles.json` 保存无歧义地匹配过文件的规则。离线复用也可以检查没有可用扩展名的文件。
  无 AI 构建同样支持 `--format-profile`。

基础报告及其退出状态来自离线分析。每次最多处理 8 种扩展名，总时限 45 秒。DeepSeek 每种后缀发出一次搜索请求和一次模型请求，Anthropic 发出一次模型请求，最多两次搜索工具调用。
本地最多保存 256 份 8 KiB 的文件头，包括解包出来的文件。见[局限与验证](LIMITATIONS.md#unknown-format-discovery)（英文）。

## 其他命令

```
analyze-anything render out/report.json -o out2 --format pdf --lang zh   # 由已有报告写出其他格式，不重新分析
analyze-anything explain out/report.json <结论 ID 的前几位>               # 一条结论和它的全部证据
analyze-anything query out/report.json evidence --args '{"under":"app"}' # 离线 JSON 查询，无需 AI
analyze-anything verify out/                                             # 输出文件是否与 manifest.json 一致
analyze-anything inspect <文件或文件夹>                                    # 只解包并列出文件树（JSON，写到标准输出）
analyze-anything selftest                                                # 用内置样本检查这个构建
analyze-anything diff 旧/report.json 新/report.json                       # 对比两份报告
analyze-anything interpret out/                                          # 可选：让 AI 解读一份报告，见 AI.md
analyze-anything ai                                                      # 查看或选择由谁来做 AI 解读
analyze-anything mcp out/report.json                                     # 把报告的只读工具提供给 AI agent
analyze-anything agent --root ./supplied                                  # 显式允许 MCP 请求分析指定根目录内的输入
```

`diff` 的典型用途是同一个应用的两个版本。结论按“同一条规则、输入内同一位置的文件”配对：说法相同算相同，说法不同算变化，只在一边出现算新增或消失。文件按输入内的路径和 SHA-256 比较。`--json` 输出完整结果，`--lang zh` 写中文，`--fail-on-difference` 在有差别时以退出码 3 结束。

`manifest.json` 记录每个输出文件的大小和 SHA-256。`verify` 会指出被改动、丢失或多出来的文件。清单本身没有签名：它能发现无意的改动；如果另外保存了清单自己的 SHA-256，也能发现有意的改动。

## 退出码

| 码 | 含义 |
|---|---|
| 0 | 完成 |
| 1 | 无法运行（比如输入读不了），或 `verify` 发现不一致 |
| 2 | 已运行，但分析不完整；原因在报告的“覆盖度与局限”里 |
| 3 | 有结论达到了 `--fail-on` 指定的严重度，或 `diff --fail-on-difference` 发现了差别 |

## 如何读报告

离线 `query` 和只读 `mcp` 无需 AI 功能。查询筛选与分页见 [QUERY.md](QUERY.md)，
报告兼容性见 [JSON.md](JSON.md)。

- **置信度。**“已验证”是直接从格式定义的结构里读出，或经密码学校验的；“推导”是由已验证的事实按固定规则算出的；“启发式”是模式匹配，可能误报。
- **严重度。**“提示”是中性事实，不是问题。低、中、高是每条规则固定的设定，用来排列阅读顺序，不是对输入是否安全的判定。
- **覆盖度与局限**列出没能分析的部分和原因：读不了、被加密、超出限额、解包失败。“没有发现”和“没有检查”是两回事，后者一定会出现在这一章。
- **签名。**报告会写明校验了哪些项。根证书是否受信任、证书是否被吊销、Apple 的公证状态都需要联网或系统信任库，本工具不检查，报告里会注明。

## 支持的输入

| | 格式 |
|---|---|
| 通用 | 任意文件、文件夹；zip、tar、7z、gzip、bzip2、xz、zstd（可嵌套） |
| 原生二进制 | PE（exe / dll / sys）、ELF、Mach-O（含通用二进制） |
| Apple | `.app` 等 bundle、IPA、DMG（HFS+ / APFS）、pkg；代码签名、权利、描述文件、隐私清单 |
| Windows | Authenticode、版本信息与清单、.NET 程序集、NSIS / Inno Setup / MSI / CAB 安装包、自解压程序、Electron（asar）、MSIX、已安装程序目录 |
| Android | APK、AAB、XAPK / APKS / APKM；清单、资源、签名 v1–v3.1、DEX、SDK 与加固壳识别 |

不支持或只能识别的情况见 [LIMITATIONS.md](LIMITATIONS.md)（英文）。

## 构建

```
cargo build --release                                   # 带 PDF 和可选的 AI 命令
cargo build --release --no-default-features             # 两者都不带：小得多，而且完全没有联网的代码
cargo build --release --no-default-features --features pdf   # 带 PDF，没有联网的代码
```

需要 Rust 1.90 或更新版本。程序是 `target/release/analyze-anything`。

## 模糊测试

需要 nightly 工具链和 `cargo-fuzz`：

```
cargo +nightly fuzz run analyze fuzz/corpus/analyze crates/*/tests/data
```
