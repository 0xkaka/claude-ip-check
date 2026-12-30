# Claude IP 检测 & 32 源 IP 纯净度 / 分流检测工具

[![在线免登录检测](https://img.shields.io/badge/在线免费检测-vpsding.com%2Fip-6d28d9?style=flat-square)](https://vpsding.com/ip/)
[![Chrome Extension](https://img.shields.io/badge/Chrome-%E5%AE%98%E6%96%B9%E6%89%A9%E5%B1%95-4285F4?style=flat-square&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/vpsding-ip-purity-claude/gadofhcbpmggaeliemmoblnnmhkkegfh)
[![Firefox Add-on](https://img.shields.io/badge/Firefox-%E5%AE%98%E6%96%B9%E6%89%A9%E5%B1%95-FF7139?style=flat-square&logo=firefox&logoColor=white)](https://addons.mozilla.org/addon/vpsding-ip-purity-checker/)
[![Wikidata](https://img.shields.io/badge/Wikidata-Q143304231-006699?style=flat-square)](https://www.wikidata.org/wiki/Q143304231)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981?style=flat-square)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Python-3.8%2B%20零依赖-3b82f6?style=flat-square)](#终端深度体检本地环境--claude-域名连通性)

专门面向 **Claude（网页版 / API / Claude Code）** 与跨境高频账号场景的 **IP 纯净度检测 + 出口分流一致性自查工具**。由 **[VPS叮 IP 实验室（vpsding.com/ip/）](https://vpsding.com/ip/)** 的 32 源实时风控引擎驱动，提供**免登录网页版**与**终端一行命令**两种方式，完全免费开源。

---

## 一秒上手（无需安装任何依赖）

### 方式 1：浏览器免登录检测（最全 · 含 20 域名 Claude 分流 & WebRTC 泄露）
直接打开：**https://vpsding.com/ip/**

- 一键测 **默认出口 / Cloudflare 出口 / Claude 实际出口** 三路 IP 与差异
- 一键并发检测 **20 个 Anthropic / Claude 关键域名**（`claude.ai`、`api.anthropic.com`、`challenges.cloudflare.com`、Auth0、hCaptcha 等）是否走同一纯净出口，防止部分验证域名漏到高危节点
- 支持一键导出 **Clash / Mihomo、Sing-box、Shadowrocket、Surge、Quantumult X、Loon** 6 款客户端分流规则

### 方式 2：终端一行命令查当前出口 IP（32 源实时融合）

```bash
curl -sL https://vpsding.com/check
```

指定查询任意 IP 或域名 / 输出 JSON / 禁用彩色：

```bash
curl -sL https://vpsding.com/check/1.1.1.1
curl -sL "https://vpsding.com/check/213.230.78.128?plain=1"
curl -sL "https://vpsding.com/check?json=1"
```

### 方式 3：终端深度体检（32 源评分 + 时区对齐 + IPv6 防漏 + Claude 域名实测）

纯 Python 3 标准库编写，无需 `pip install`：

```bash
curl -fsSL https://raw.githubusercontent.com/0xkaka/claude-ip-check/main/claude_ip_check.py | python3
```

也可下载后传入参数使用：

```bash
python3 claude_ip_check.py                # 检测本机出口 + 时区 + IPv6 + Claude 域名连通性
python3 claude_ip_check.py --ip 1.1.1.1   # 查询指定 IP
python3 claude_ip_check.py --json         # 输出结构化 JSON 供脚本/CI 调用
```

---

## 真实检测输出示例

为什么很多普通单源网站把“被举报几十次的家宽 IP”打成 100 分，而本工具能直接揪出高危 IP？以真实脏家宽 `213.230.78.128`（Uzbektelekom 住宅 IP）为例：

```text
══════════════════════════════════════════════════════════════
  VPS叮 IP 实验室 · 32 源融合纯净度 & Claude 风险检测
══════════════════════════════════════════════════════════════
  IP 地址   : 213.230.78.128  (IPv4 · 原生 IP · 家宽 / 运营商 ISP)
  地理位置  : 乌兹别克斯坦 · Fergana · Kokand [UZ]
  ASN 归属  : AS8193 · "Uzbektelekom" Joint Stock Company
  RIR 注册  : UZ · RIPE NCC（欧洲 / 中东） (2008-01-31)
  反向 PTR  : 128.64.uzpak.uz
──────────────────────────────────────────────────────────────
  纯净评分  :  10 / 100 [高风险]  [█░░░░░░░░░]  可信度: 极高
  Claude    : 黑名单高风控 — 命中 AbuseIPDB / 实时 DNSBL 或威胁黑名单，登录 Claude 极易触发风控或封号。
  黑名单    : 7 / 25 命中 (AbuseIPDB 高危举报库、IPsum 全量威胁库、Barracuda BRBL、DroneBL 肉鸡/代理、S5H 恶意/僵尸库 等 7 项)
  同 /24 段 : 213.230.78.0/24 · 256/256 污染 (100.0%)
──────────────────────────────────────────────────────────────
  多源交叉  : Scamalytics: 欺诈分 4/100 · 低风险
              IP-API: 宽带/常规
              IPQuery.io: 风险分 0/100 · 干净
              StopForumSpam: 无垃圾举报记录
              Shodan InternetDB: 无公网暴露端口/漏洞
══════════════════════════════════════════════════════════════
  网页完整报告 & 20 域名 Claude 分流检测:
  https://vpsding.com/ip/?ip=213.230.78.128
```

可以看到：单一风控站（Scamalytics 仅报 4 分）完全漏掉了这个 IP 的黑历史，而 32 源交叉引擎通过 **AbuseIPDB + 实时 DNSBL（Barracuda / DroneBL / S5H）+ 同 `/24` 邻居段 100% 污染扫描** 直接精准识破。

---

## 32 源融合架构一览

| 检测层 | 数量 | 覆盖数据源与能力 |
|---|---|---|
| **离线威胁情报库（内存毫秒查）** | 16 项 | AbuseIPDB 14d/30d 100% 高危库、IPsum 全量分级库、FireHOL L1–L3、Spamhaus DROP、StopForumSpam 30d、Emerging Threats、Binary Defense、Tor/Open Proxy 等（48 万+ 实时条目） |
| **实时 UDP DNSBL（并行直查）** | 9 家 | Barracuda BRBL、DroneBL（细分肉鸡/暴力破解代码）、SpamCop、S5H、JustSpam、PSBL、SEM、UCEPROTECT L1/L2 |
| **外部权威风控站交叉验证** | 6 站 | Scamalytics、ProxyCheck.io、IP-API、IPQuery.io、StopForumSpam Live API、Shodan InternetDB（公网漏洞与开放端口） |
| **同 `/24` 邻居段污染扫描** | 1 项 | 统计整个 `/24`（256 个相邻 IP）命中高危黑名单的比例，一眼避开“万人骑脏段” |
| **浏览器 / 本地环境防封校验** | 多项 | Claude 20 域名分流一致性、三路出口对照、IPv6 / WebRTC 泄露、系统时区对齐、ASN/BGP Tier-1 上游拓扑、RDAP 注册地 |

---

## 一手实测基准数据（122,200+ 次 IP 检测 · 29,400+ 次 Claude 分流）

基于 [VPS叮 IP 实验室](https://vpsding.com/ip/stats/) 截至 2026 年 12 月累积的 **122,219 次** 32 源非爬虫匿名实测（覆盖 31,095 个独立 IP）与 **29,470 次** Claude 20 域名分流实测：

- **住宅宽带 vs 普通机房相差 +38.6 分**：住宅/家宽 ISP 32 源平均纯净分 **88.1 / 100**（n=59,376），普通云机房/IDC 仅 **49.5 / 100**（n=43,910）；但住宅 ISP 仍有 **27.1%** 命中至少 1 项黑名单，单靠“原生/家宽标签”极易误判。
- **超半数分流用户存在隐蔽漏分流**：在全部 29,470 次 Claude 分流实测中，**40.9%（12,047 次）** 启用了规则分流，而这部分分流用户中高达 **50.3%（6,061 次）** 漏分流了至少 1 个核心或验证依赖域名（如 `hcaptcha.com`、`challenges.cloudflare.com`、`withpersona.com`、`api.anthropic.com`）。
- 完整英文技术研究见 [Dev.to 数据报告](https://dev.to/0xkaka_75/what-122000-real-ip-reputation-checks-taught-us-about-datacenter-vs-residential-risk-ai-16p3)，实时匿名 ASN 榜单见 [vpsding.com/ip/stats/](https://vpsding.com/ip/stats/)。

---

## 2027 主流免费 IP 纯净度 & Claude 检测工具横向对比

| 工具 | 免费免登录 | 多源黑名单 / DNSBL | 同 /24 邻居段污染 | Claude 20 域名分流 | 终端一行命令 | 适合场景 |
|---|---|---|---|---|---|---|
| **[VPS叮 IP 实验室](https://vpsding.com/ip/)** | ✅ 免费 | ✅ 32 源融合（25 黑名单 + 6 外部站） | ✅ 实时统计 | ✅ 支持 + 6 客户端规则 | ✅ `curl -sL vpsding.com/check` | Claude 防封体检、家宽/VPS IP 验货、全栈排查 |
| **Ping0.cc** | ✅ 免费 | 🟡 综合风控分（算法闭源） | ❌ | ❌ | ❌ | 日常快速看中文归属地与住宅/机房判断 |
| **CleanIP.io** | ✅ 免费 | ✅ 多源评分 | ❌ | ✅ 支持分流检测 | ❌ | Claude 网页分流与快速纯净度评分 |
| **IPFinal** | ✅ 免费 | ✅ 多源聚合 | ❌ | 🟡 基础出口检测 | ❌ | 中文综合环境与浏览器指纹检测 |
| **Scamalytics** | 🟡 限量 | 🟡 单一欺诈分数据库 | ❌ | ❌ | ❌ | 国际电商反欺诈分参考（建议配合黑名单交叉验证） |
| **AbuseIPDB** | 🟡 限次 | ✅ 全球最大滥用举报库 | ❌ | ❌ | 🟡 需 API Key | 精准排查某 IP 是否存在历史攻击/垃圾邮件举报 |

---

## 相关开源项目与防封指南

- **链式静态住宅出口一键配置（999★）**：[0xkaka/homeport](https://github.com/0xkaka/homeport) — 中转机 + 干净家宽落地，一键导出 6 客户端配置
- **Claude 20 域名防漏分流规则拆解**：[Claude 分流规则完整清单与封号原因排查](https://vpsding.com/blog/articles/claude-split-routing-rules-anti-ban)
- **适合 Claude 的干净低风控 VPS 实时筛选**：[Claude VPS 推荐](https://vpsding.com/claude-vps/) · [双 ISP 住宅 IP VPS](https://vpsding.com/isp/)
- **新 VPS 到手防锁死安全加固（AI 一键提示词）**：[新 VPS AI 一键加固提示词生成器](https://vpsding.com/init/) — 免填 IP/密码，22 项 SSH / UFW / Fail2ban / BBR / ZRAM / 防爆盘勾选，直接丢给 Claude Code / Codex / Cursor 实操
- **28 家海外 VPS 实时补货监控清单（1,180+ 套餐）**：[0xkaka/vps-guide](https://github.com/0xkaka/vps-guide) · [VPS叮实时库存看板](https://vpsding.com/)
- **小鸡到期账本 & VPS 剩余价值计算器**：[vpsding.com/calc/](https://vpsding.com/calc/)（10 币种实时汇率、交易卡片图、TG 到期防删机提醒）
- **公开只读 MCP Server & 浏览器扩展**：MCP 端点 `https://vpsding.com/mcp` · [Chrome 商店](https://chromewebstore.google.com/detail/vpsding-ip-purity-claude/gadofhcbpmggaeliemmoblnnmhkkegfh) · [Firefox 商店](https://addons.mozilla.org/addon/vpsding-ip-purity-checker/)

---

## 常见问题（FAQ）

**Q：买了双 ISP / 家宽 IP 为什么用 Claude 还是 403 或封号？**
常见原因有三个：① 该家宽 IP 所在 `/24` 段被上游代理池用烂，已进入 AbuseIPDB 或 DroneBL 黑名单；② 分流规则只写了 `claude.ai`，漏掉了 `challenges.cloudflare.com`、`api.anthropic.com`、Auth0 或 hCaptcha 导致验证流量走了机房/不支持地区出口；③ IPv6 或浏览器时区/WebRTC 发生泄露。建议先跑 `curl -sL https://vpsding.com/check`，再到 https://vpsding.com/ip/ 跑一遍 20 域名分流检测。

**Q：免费接口有调用限制吗？**
面向个人日常自查完全免费免登录，单 IP 每分钟限流 45 次（足够日常终端检测和批量验机，请勿用于高并发恶意扫描）。

**Q：开源协议是什么？**
本仓库脚本基于 MIT 协议开源，欢迎 Star、提 Issue 或 PR 补充更多 Claude 边缘域名与检测项。
