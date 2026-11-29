# NAS IPv6 IP Pool Manager

NAS 端 IPv6 地址池管理服务。维护两个完全隔离的池：

- `ipv60`：CF1/CF2 节点使用
- `ipv6`：G 系列及其他节点使用

IPv4 不参与扫描和池管理。所有新测试目标均从用户配置的自有 IPv6 CIDR 中随机抽样；不会从 Cloudflare 官方网段生成地址，也不会把历史优质 IP 按比例混入扫描目标。当前池、永久库和 burn 地址会从当轮随机抽样中排除。

## 原生 IPv6 HTTPS 扫描

扫描不再依赖 CloudflareST。Python 原生测试流程：

1. 直接连接待测 IPv6 地址的 TCP/443，不对待测地址做 DNS 解析。
2. TLS 握手时使用配置的域名作为 SNI，并启用系统 CA 证书验证。
3. HTTPS 请求头使用相同域名作为 HTTP Host。
4. 读取 HTTP 状态行，要求状态码为 200。
5. 分别记录 TCP 建连、TLS 握手、HTTP 首字节和完整 HTTPS 耗时。延迟门槛仍使用平均 TCP 建连时间，以保持与旧 CFST 延迟阈值可比；TLS/HTTP 计时单独记录。

每个地址默认连续测试 4 次；必须 4 次均完成 TLS 验证并收到 HTTP 200，任何一次失败都视为有丢包，不进入合格候选。扫描不执行下载测速。HTTPS 测试域名必须是相应节点实际可用的域名，且其证书与 SNI 匹配；两个池可以配置不同的域名列表和 URL 路径。

## 扫描调度

- 每轮最多测试 3000 个地址，两个池各最多 1500 个；一个池来源不足时，另一个池可补足总量。
- 每批最多 300 个地址，两个池交替执行。
- 并发数 20，每个 IP 测试 4 次，Compose 默认超时 3 秒（可配置）。
- 延迟门槛：`ipv60` 平均 TCP 建连时间不高于 185ms；`ipv6` 不高于 120ms。每次仍必须完整通过 TLS 和 HTTP 验证。
- 丢包要求为 0%，HTTP 状态码要求为 200。
- 批次间隔 60 秒。
- 每批开始前检查三个外网 IPv6 TCP/443 目标，至少两个可达才继续；最多检查三轮。
- 每日自动执行 07:30、13:30、19:30（Asia/Taipei）。

## 永久库

两个池分别使用独立 SQLite 数据库：

- `/data/quality/ipv60.sqlite3`
- `/data/quality/ipv6.sqlite3`

永久库按连续 7 个自然日考核，每日都必须有测试记录、零丢包且达到对应延迟门槛：

- `ipv60`：每日平均 TCP 建连时间严格低于 165ms
- `ipv6`：每日平均 TCP 建连时间严格低于 80ms

只有完整通过 4 次 HTTPS 测试的地址才会写入当轮候选 CSV；所有测试地址（包括失败地址）都会写入每日质量记录，失败或丢包会使当日不合格。手动扫描只生成候选结果，不累计七天永久库质量记录；自动扫描周期负责质量记录、永久库考核和刷新当前池。

## 数据目录

```text
/data/
  ipv60/
    ipv60.txt
    result_ipv60.csv
    pool_state_ipv60.json
  ipv6/
    ipv6.txt
    result_ipv6.csv
    pool_state_ipv6.json
  quality/
    ipv60.sqlite3
    ipv6.sqlite3
    domain_faults.sqlite3
```

首次启动会创建空 CIDR 来源文件。请分别把适用于两个池的 IPv6 CIDR 写入 `/data/ipv60/ipv60.txt` 和 `/data/ipv6/ipv6.txt`。

## HTTPS 域名配置

CF 域名直接读取共享挂载的 XMan `config/settings.yaml`，不再要求在 `.env` 重复维护：

- `ipv60`：读取 `cf1.domains` 与 `cf2.domains`，合并去重。
- `ipv6`：使用固定 G 系列域名：`ix.ausie.de5.net`、`idy.tasentry.de5.net`、`dx.fruyo.dpdns.org`。
- 每个 IP 首先按 IPv6 数值稳定选择一个主域名；主域名一轮（默认 4 次）HTTPS 测试失败后，再随机尝试另外两个不同域名。
- 任一域名完成整轮 HTTP 200 测试，即以该域名结果判定 IP；若三域名全部失败，写入待二次验证队列，不立即惩罚 IP。
- 后续手动扫描和定时扫描优先抽取最多 300 个待复核地址，再补充随机 CIDR 地址；复核成功记录恢复，复核仍失败则更新原事件。
- Compose 将 `./config/settings.yaml` 只读挂载到容器 `/config/settings.yaml`。

CF 池必须至少配置 3 个有效域名。测试域名必须与实际服务证书及 HTTP Host 配置匹配，并在相应测试路径返回 HTTP 200。三域名全部失败的候选会进入独立复核表；域名侧失败不计入 IP 的七日质量考核，TCP 连接故障则按 IP 样本记录。相同故障会聚合，复核恢复后生成恢复事件。故障记录保存在 `/data/quality/domain_faults.sqlite3`，XMan 管理页面的「近期运行故障」会读取并显示。

## API

所有 `/api/v1/` 接口需要 `Authorization: Bearer <IP_POOL_API_TOKEN>`。

- `GET /api/v1/status`
- `GET /api/v1/ipv60/pool`、`GET /api/v1/ipv6/pool`
- `POST /api/v1/scan-cycle`
- 两个池均支持 `/{family}/scan`、`refresh`、`scan-refresh`、`result`。

## 升级提示

升级前备份 NAS 上现有 `data/`。新版本不再需要 CloudflareST 二进制文件和 `./bin:/opt/ip-pool/bin` 挂载；不要删除或覆盖数据目录。旧的 `/data/quality/ip_quality.sqlite3` 会保留，但不会自动拆分迁移到两个新数据库。
