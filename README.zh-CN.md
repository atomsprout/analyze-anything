# Analyze Anything

[English](README.md) · **简体中文** · [繁體中文](docs/readme/README_zh-TW.md) · [日本語](docs/readme/README_ja.md) · [한국어](docs/readme/README_ko.md) · [Türkçe](docs/readme/README_tr.md) · [Русский](docs/readme/README_ru.md) · [Tiếng Việt](docs/readme/README_vi.md) · [ไทย](docs/readme/README_th.md) · [Deutsch](docs/readme/README_de.md) · [Español](docs/readme/README_es.md) · [Français](docs/readme/README_fr.md) · [Українська](docs/readme/README_uk.md) · [Polski](docs/readme/README_pl.md) · [Português (Brasil)](docs/readme/README_pt-BR.md) · [العربية](docs/readme/README_ar.md) · [فارسی](docs/readme/README_fa.md) · [Bahasa Indonesia](docs/readme/README_id.md) · [Italiano](docs/readme/README_it.md) · [Ελληνικά](docs/readme/README_el.md) · [മലയാളം](docs/readme/README_ml.md) · [Roman Urdu](docs/readme/README_ur-Latn.md) · [Română](docs/readme/README_ro.md) · [Български](docs/readme/README_bg.md)

[网站](https://atomsprout.com/analyze-anything/) · [例子](https://atomsprout.com/analyze-anything/#examples) · [路线图](docs/ROADMAP.md)

把电脑上的任意产物交给它——IPA、APK、macOS 应用、DMG 或 pkg、Windows 安装包或程序目录、压缩包、文件夹、任意文件——得到一份可靠、可溯源的报告：每条结论都带证据（来自哪个文件、哪个位置、读到了什么）和置信度，没能分析的部分如实列在“覆盖度与局限”里。

```
analyze-anything App.ipa
```

这会写出 `App.ipa.report/`，里面是 HTML、PDF、Markdown、纯文本和 JSON 格式的报告。另外还支持 SARIF 和 CycloneDX。

- **纯静态。** 输入只会被读取，不会被执行、安装或加载。
- **离线。** 分析过程不连接任何地方，也不使用语言模型。
- **确定。** 同一个输入得到字节相同的报告。
- **用 Rust 写成**，运行时不依赖外部工具。

有两种用法，共用同一套引擎，同一个输入得到相同的报告：

- **命令行** `analyze-anything`（短名字 `aaaa`）；
- macOS 的**桌面版**，另有 Windows x64 未签名安装包：拖入文件，看进度，读报告，点开证据看字节，导出，保留历史；设置好之后，还可以让模型在报告旁边解读它。

报告默认是英文，加 `--lang zh` 写中文。

## 长什么样

<table>
  <tr>
    <td width="50%"><img src="docs/images/desktop-report.png" alt="桌面版：报告的概要"><br><sub>桌面版：报告的概要</sub></td>
    <td width="50%"><img src="docs/images/desktop-findings.png" alt="结论，每条都带证据"><br><sub>结论，每条都带证据</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/desktop-ai.png" alt="报告旁边可选的 AI 解读，每句话都引用结论"><br><sub>报告旁边可选的 AI 解读，每句话都引用结论</sub></td>
    <td><img src="docs/images/desktop-home.png" alt="拖入文件或文件夹即可开始"><br><sub>拖入文件或文件夹即可开始</sub></td>
  </tr>
</table>

<p align="center"><img src="docs/images/report-pdf.png" alt="同一份报告的 PDF" width="520"><br><sub>同一份报告的 PDF</sub></p>

截图里是对 F-Droid 2.0.3 的分析报告，它是[例子](https://atomsprout.com/analyze-anything/#examples)之一。

## 安装

Apple 芯片的 Mac，用 Homebrew：

```
brew install atomsprout/tap/analyze-anything                  # 命令行
brew install --cask atomsprout/tap/analyze-anything-desktop   # 桌面版
```

两者互不依赖。都用 Developer ID 证书签名并经过 Apple 公证。

从源码构建命令行（需要 Rust 1.90 或更新版本）：

```
cargo build --release
target/release/analyze-anything <文件或文件夹>
```

[最新发行版](https://github.com/atomsprout/analyze-anything/releases/latest)列出了可用的 CLI 和桌面安装包。Apple 芯片 Mac 可通过 Homebrew 或签名下载安装。Windows x64 提供静态链接的 CLI、桌面便携 ZIP 和离线 NSIS 安装包。Linux 提供 x64 和 ARM64 CLI 归档。先前的安装包与运行环境检查范围见[平台验收记录](docs/LIMITATIONS.md#published-format-breadth-releases)。

## 使用

0.2.6 版本包含 Arch/ar、Linux 声明、SquashFS/AppImage/snap、wheel/npm/JAR 以及
Alpine/Flatpak/OCI/Docker/LZ4 范围。四次正式发布已按顺序完成 30 → 33 → 36 → 40 类的扩展。
发布流程会检查解压后的 CLI 分析、离线查询、agent 取消和 EOF 清理。
详见[发行验收记录](docs/spikes/delivery-qualification.md#format-breadth-releases)及
[真实报告验收记录](docs/spikes/report-workflow.md)。

```
analyze-anything <文件或文件夹>                    # 分析；报告写到 <名字>.report/
analyze-anything App.ipa -o out --lang zh         # 指定文件夹；用中文写报告
analyze-anything query out/report.json evidence --args '{}' # 离线查询证据，无需 AI
analyze-anything explain out/report.json <结论 ID>      # 一条结论和它的全部证据
analyze-anything verify out/                      # 输出文件有没有被改动
```

完整说明见 [docs/USAGE.zh-CN.md](docs/USAGE.zh-CN.md)。

## 例子

[官网](https://atomsprout.com/analyze-anything/#examples)上有对开源软件公开发布版本的分析报告（PDF）：IPA、APK、DMG、macOS pkg、NSIS 和 MSI 安装程序，以及一个 Linux 程序。`tools/site/examples.py` 可以用同样的文件重新生成它们。

## 能读什么

下面的目录描述 0.2.6 已交付的有界支持范围。各个样本、源码修订及运行环境仍以记录的验收范围为准；详见[发行记录](docs/spikes/delivery-qualification.md#format-breadth-releases)。

<!-- formats:begin -->
**35 类主要格式＋5 种压缩格式（共 40 类）**，另列 11 类声明格式。详见[支持范围与限制](docs/FORMATS.md)，或运行 `analyze-anything formats --json`。
<!-- formats:end -->

| | |
|---|---|
| Apple | `.app` 等 bundle、IPA、DMG（HFS+ 和 APFS）、pkg；Info.plist、代码签名与证书链、封存资源、权利、描述文件、隐私清单、FairPlay 加密 |
| Android | APK、AAB、XAPK / APKS / APKM；清单、资源、签名方案 v1–v3.1、DEX、SDK 与加固壳 |
| Windows | PE、Authenticode、.NET 程序集与有边界的单文件包、PyInstaller CArchive 内容、MSI（含它自身的签名）、NSIS、Inno Setup、CAB、自解压程序、Electron（asar）、MSIX、已安装程序目录 |
| Linux 软件包 | 有边界的 deb、RPM v4 与 Arch 支持：包元数据、依赖与安装脚本的字面声明、TAR/CPIO 载荷及链接声明；ar 静态库、systemd/Desktop Entry/AppStream 声明；不安装或认证软件包 |
| Linux 应用 | SquashFS v4 gzip/XZ 文件内容与元数据；AppImage Type 2 映像边界、身份和 AppRun 证据；snap 身份、应用／接口／钩子声明与随附文件关联；不挂载或调用运行时 |
| 通用 | Mach-O、ELF、PE 的结构与加固选项；zip、tar、7z、gzip、bzip2、xz、zstd，在配置限制内嵌套；URL、疑似凭据、熵、相同文件 |

## 工作原理

只读地走一遍：输入被一层层打开，每个文件交给认识它的分析器去读，最后一步把文件之间的关系对起来，所有结论连同证据一起写下来。各种输出格式都出自同一份报告。

```mermaid
flowchart LR
  input["任意文件或文件夹<br/>IPA · APK · DMG · pkg<br/>MSI · exe · 压缩包"]:::sun --> unpack["解包<br/>逐层打开<br/>只读，从不运行"]:::coral
  unpack --> analyze["分析器<br/>内容 · 二进制<br/>Apple · Android · Windows"]:::sky
  analyze --> relate["关联<br/>跨文件"]:::lime
  relate --> report[("报告<br/>结论 + 证据 + 置信度<br/>覆盖度与局限")]:::pink
  report --> formats["HTML · PDF · Markdown · 纯文本<br/>JSON · SARIF · CycloneDX"]:::orange
  report -. "可选，默认关闭" .-> ai["AI 解读<br/>只能引用已有结论"]:::sun
  classDef sun fill:#ffc93c,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  classDef coral fill:#ff6b5e,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  classDef sky fill:#5ccbf2,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  classDef lime fill:#a6e05a,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  classDef pink fill:#ff8fb1,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  classDef orange fill:#ff9f1c,stroke:#2b2118,stroke-width:2px,color:#2b2118;
```

命令行和桌面版是同一套引擎的两个入口，所以同一个输入在两边得到相同的报告。桌面版从不在自己的进程里分析：由工作进程来做，并且一定停得下来。

```mermaid
flowchart LR
  cli["命令行<br/>analyze-anything"]:::sun
  app["桌面版<br/>窗口 ⇄ 外壳 ⇄ 工作进程"]:::coral
  subgraph engine["引擎（Rust crate）"]
    direction LR
    unpack["aa-unpack"]:::sky --> analyzers["aa-content · aa-binary<br/>aa-apple · aa-android · aa-windows"]:::sky --> correlate["aa-correlate"]:::sky
  end
  report[("报告<br/>aa-core")]:::lime
  exports["aa-report · aa-export<br/>HTML · PDF · Markdown · 纯文本<br/>JSON · SARIF · CycloneDX"]:::orange
  ai["aa-interpret<br/>可选的 AI 解读"]:::pink
  mcp["mcp<br/>只读工具服务<br/>给 AI agent"]:::pink
  cli --> unpack
  app --> unpack
  correlate --> report
  report --> exports
  report -.-> ai
  report -.-> mcp
  classDef sun fill:#ffc93c,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  classDef coral fill:#ff6b5e,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  classDef sky fill:#5ccbf2,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  classDef lime fill:#a6e05a,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  classDef pink fill:#ff8fb1,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  classDef orange fill:#ff9f1c,stroke:#2b2118,stroke-width:2px,color:#2b2118;
  style engine fill:#5ccbf222,stroke:#5ccbf2,stroke-width:2px;
```

## 可选：用 Ghidra 或 Hopper 看得更深

默认关闭。常规分析能说出一个程序导入了 `dlopen`、或者里面写着某个地址；加上 `--deep`，它还会去问你电脑上装的反汇编器：**是哪些函数**在用它们。

```
analyze-anything deep ghidra --path <Ghidra 所在文件夹>   # 设置一次；或者：analyze-anything deep hopper
analyze-anything App.ipa --deep
```

报告里会多出这样的结论：“地址 `https://…` 被 `-[AboutViewController tableView:didSelectRowAtIndexPath:]` 引用”，并给出它在文件里的位置。这些结论都注明出自哪个工具、哪个版本，和其余结论分开。输入不会被运行。详见 [docs/DEEP.md](docs/DEEP.md)（英文）。

## 可选：让 AI 解读报告

默认关闭，开启才有。报告写好之后，可以让语言模型用通俗的话解释它：

```
analyze-anything ai claude          # 设置一次：选择由谁来做（这里是 Claude Code，不需要 API key）
analyze-anything App.ipa --ai       # 分析，然后在报告旁边写出 ai.md
```

由谁来做由你选：你有 API key 的模型服务（Claude，或任何使用 OpenAI 协议的服务）、Claude Code、Codex，或者 Ollama 在你本机运行的模型。也可以是你自己的程序。模型看到的是报告，不是被分析的文件；它通过只读工具在报告里查东西。它说的每句话都必须引用报告里的结论，引用不成立的整句丢掉。见 [docs/AI.md](docs/AI.md)（英文）。

## 可选的未知格式探索

```sh
analyze-anything ai api --provider openai-compatible --base-url https://api.deepseek.com/v1 --model deepseek-flash --api-key-stdin
analyze-anything sample.mo --discover-format
```

命令行先写出离线报告，再只发送符合条件的文件扩展名进行网页搜索。带来源的候选格式会与本地保存的文件头做比对。`format-check.json` 记录候选匹配、字节偏移和读出的值。保存后的格式规则可以离线复用。[格式探索与离线复用](docs/USAGE.md#unknown-format-discovery)

## 现状与规划

[最新发行版](https://github.com/atomsprout/analyze-anything/releases/latest)列出了支持平台和下载文件。四次格式扩展已通过各自的源码、原生工具及发布包检查。[验收记录](docs/spikes/delivery-qualification.md#format-breadth-releases)列明固定源码与交付边界。

已完成的 0.2.3 至 0.2.6 正式发布将目录从 30 类依次扩展到 33、36 和 40 类：35 类主要格式加 5 种压缩格式，另列 11 类声明格式。别名与压缩组合不重复计数。下一步深入已有读取能力：

1. **有界 .NET IL 引用**：把支持的方法体调用、字符串及令牌引用关联到已证明的字节位置与小范围证据组合。不加载程序集；静态引用不代表执行或完整可达性。这是深入已有家族，不增加格式数量。
2. **组件关系**：区分声明的依赖范围、已捕获版本与实际存在的组件，复用来源清单、组件 ID、离线查询和 CycloneDX。
3. **扩大验收范围与可选证据保留**：扩展具体样本和运行环境范围，单独定义用户选择的原始证据保留限制。继续明确[格式边界](docs/LIMITATIONS.md)与[下一步验收工作](docs/ROADMAP.md)。

不会变的：纯静态、分析过程离线、同样的输入得到同样的报告、每条结论都有证据、不下判决。完整内容见 [docs/ROADMAP.md](docs/ROADMAP.md)（英文），逐条的待办见 [docs/TODO.md](docs/TODO.md)。

## 请知悉

- 严重度是每条规则固定的设定，用来排列阅读顺序。报告不对“输入是否安全”下结论。
- 标为“启发式”的结论（疑似凭据、加壳、SDK 识别）可能误报。
- 签名校验的是文件自身：摘要、签名值、证书链。不检查吊销状态、系统信任设置和 Apple 的公证状态，那需要联网。
- App Store 下载的 IPA 是加密的：能识别出来，元数据、签名、资源照常分析，但加密的代码读不了。
- 仅用于分析你有权分析的对象。

更多见 [docs/LIMITATIONS.md](docs/LIMITATIONS.md)（英文）。

## 文档

除本文件和使用说明外，文档都是英文。

- [docs/USAGE.zh-CN.md](docs/USAGE.zh-CN.md) — 命令行的完整说明
- [docs/QUERY.md](docs/QUERY.md)、[docs/JSON.md](docs/JSON.md) — 离线查询、分页与报告兼容性
- [docs/AGENT-SERVER.md](docs/AGENT-SERVER.md) — 通过 MCP 显式请求分析指定根目录内的输入
- [docs/DEEP.md](docs/DEEP.md) — 可选的深入分析：让 Ghidra 或 Hopper 指出哪段代码做了什么
- [docs/AI.md](docs/AI.md) — 可选的 AI 解读
- [docs/DESKTOP.md](docs/DESKTOP.md) — 桌面版：结构、开发、测试、发布
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md) — 已知局限
- [docs/ANALYZERS.md](docs/ANALYZERS.md) — 如何添加一种格式
- [docs/ROADMAP.md](docs/ROADMAP.md) — 现状与规划
- [docs/TODO.md](docs/TODO.md) — 逐条的剩余待办
- [AGENTS.md](AGENTS.md) — 如何在这个仓库里工作，写给贡献者和编码 agent

## 开发

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

[AGENTS.md](AGENTS.md) 说明了仓库的结构，以及任何改动都必须保持的东西。桌面版在 `apps/desktop`，见 [docs/DESKTOP.md](docs/DESKTOP.md)。欢迎提 issue 和 pull request。请不要附上你无权公开的文件：通常 `report.json` 里相关的那一条结论就足以说明问题。

## 许可证

Apache-2.0，见 [LICENSE](LICENSE)。随程序分发的第三方内容（包括报告里用的字体）列在 [NOTICE](NOTICE) 里。
