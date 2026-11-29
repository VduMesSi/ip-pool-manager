# NAS IPv6 IP Pool Manager

NAS 端 IPv6 地址池管理服务。维护两个完全隔离的池：

- `ipv60`：CF1/CF2 节点使用
- `ipv6`：G 系列及其他节点使用

IPv4 不参与扫描和池管理。所有新测试目标均从用户配置的自有 IPv6 CIDR 中随机抽样；不会从 Cloudflare 官方网段生成地址，也不会把历史优质 IP 按比例混入扫描目标。当前池、永久库和 burn 地址会从当轮随机抽样中排除。

## 原生 IPv6 HTTPS 扫描

扫描不再依赖 CloudflareST。Python 原生测试流程：

1. 两个池都直接连接待测 IPv6 地址的 TCP/443，不对待测地址做 DNS 解析。
2. `ipv60` 使用 CF 域名进行完整 HTTPS 验证：TLS SNI、证书校验、HTTP Host 和 HTTP 200 均须通过。
3. `ipv6`（G1）先做 3 次带 SNI 的 HTTPS 测试；未全部通过，再做 3 次不带 SNI 的 HTTPS 测试。无 SNI 模式仍校验证书与 G1 域名匹配，但 HTTP 使用 HTTP/1.0 且不发送 Host 头。
4. G1 两种 HTTPS 模式均失败后，只测 TCP/443 延时 3 次；该结果可计入 `ipv6` 每日质量样本，但不算 HTTPS 通过，也不进入当轮 HTTPS 候选 CSV。
5. 分别记录 TCP 建连、TLS 握手、HTTP 首字节和完整 HTTPS 耗时。

每个地址默认连续测试 4 次；必须 4 次均完成 TLS 验证并收到 HTTP 200，任何一次失败都视为有丢包，不进入合格候选。扫描不执行下载测速。HTTPS 测试域名必须是相应节点实际可用的域名，且其证书与 SNI 匹配；两个池可以配置不同的域名列表和 URL 路径。

## 扫描调度

- 每轮最多测试 3000 个地址，两个池各最多 1500 个；一个池来源不足时，另一个池可补足总量。
- 每批最多 300 个地址，两个池交替执行。
- 并发数 20，每个 IP 测试 4 次，Compose 默认超时 3 秒（可配置）。
- HTTPS 候选延迟门槛：`ipv60` 平均 TCP 建连时间不高于 185ms；`ipv6` 不高于 120ms。只有完整 HTTPS 通过才进入当轮候选 CSV。
- G1 两种 HTTPS 模式均失败时，3 次 TCP/443 结果仍作为 `ipv6` 日质量样本；3 次连接均成功且无丢包才可能通过永久库考核。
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

只有完整通过 HTTPS 的地址才会写入当轮候选 CSV。自动扫描时，`ipv60` 的质量样本必须来自完整 HTTPS 成功；`ipv6` 除完整 HTTPS 成功外，也允许在 SNI 与无 SNI 两种 HTTPS 均失败后，以 3 次 TCP/443 测试作为每日质量样本。TCP-only 不进入当轮 HTTPS 候选 CSV，但满足每日零丢包及永久库延迟门槛时，可以累计七天并进入永久库。任一失败或丢包会使当日不合格。手动扫描只生成候选结果，不累计七天永久库质量记录；自动扫描周期负责质量记录、永久库考核和刷新当前池。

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

CF 和 G 系域名均直接读取共享挂载的 XMan `config/settings.yaml`，不在 `.env` 重复维护：

- `ipv60`：读取 `cf1.domains` 与 `cf2.domains`，合并去重。
- `ipv6`：只读取 `g1.domains`，且必须恰好配置一个有效域名；G2/G3 不参与此扫描策略。
- `ipv60` 每个 IP 首先按 IPv6 数值稳定选择主域名；主域名失败后再尝试另外两个 CF 域名。
- `ipv6` 每个 IP 只测试 G1：先 3 次带 SNI，再 3 次无 SNI、无 HTTP Host；两者都失败才进入 TCP-only 延时测试。
- Compose 将 `./config/settings.yaml` 只读挂载到容器 `/config/settings.yaml`。

CF 池至少配置 3 个有效域名；G 池的 `g1.domains` 必须恰好 1 个有效域名。G1 无 SNI 模式仍校验服务器证书是否匹配 G1，但不发送 HTTP Host。G1 两种 HTTPS 模式均失败后，TCP-only 结果只影响 `ipv6` 的日质量/七日永久库考核，不冒充 HTTPS 候选。

## API

所有 `/api/v1/` 接口需要 `Authorization: Bearer <IP_POOL_API_TOKEN>`。

- `GET /api/v1/status`
- `GET /api/v1/ipv60/pool`、`GET /api/v1/ipv6/pool`
- `POST /api/v1/scan-cycle`
- 两个池均支持 `/{family}/scan`、`refresh`、`scan-refresh`、`result`。

## 升级提示

升级前备份 NAS 上现有 `data/`。新版本不再需要 CloudflareST 二进制文件和 `./bin:/opt/ip-pool/bin` 挂载；不要删除或覆盖数据目录。旧的 `/data/quality/ip_quality.sqlite3` 会保留，但不会自动拆分迁移到两个新数据库。
