# NAS IPv6 IP Pool Manager

NAS 端 IPv6 地址池管理服务，维护两个生产池和一个独立备用池：

- `lax`：CF1/CF2 节点使用。
- `jpn`：G 系列及其他节点使用。
- `fra`：独立备用池，不参与 XMan 生产 IP 轮换。

IPv4 不参与扫描和池管理。所有新测试目标均从用户配置的自有 IPv6 CIDR 中随机抽样；不会从 Cloudflare 官方网段生成地址，也不会把历史优质 IP 按比例混入扫描目标。当前池、永久库和 burn 地址会从当轮随机抽样中排除。

## IPv6 TCP/443 探测

两个池统一使用同一种简单探测方式：直接对待测 IPv6 地址建立 TCP/443 连接，不需要域名、DNS、SNI、TLS、证书校验、HTTP Host 或 HTTP 状态码。

- 每个 IP 默认连续进行 4 次 TCP/443 连接尝试。
- 记录发送次数、成功次数、丢包率和成功连接的平均 TCP 建连时间。
- 只有 4 次全部成功（丢包率 0%）且平均 TCP 延迟达到对应候选门槛，才写入本轮合格候选。
- 不执行 TLS 握手、HTTP 请求或下载测速。
- `lax` 与 `jpn` 使用完全相同的探测流程，不读取 XMan `config/settings.yaml`，也不依赖 CF/G 域名配置。

## 扫描调度与当前池

- 每轮最多测试 3000 个地址，两个池各最多 1500 个；一个池来源不足时，另一个池可补足总量。
- 每批最多 300 个地址，两个池交替执行。
- 并发数 20，每个 IP 测试 4 次，Compose 默认超时 3 秒（可配置）。
- 候选平均 TCP 延迟门槛：`lax` 不高于 185ms；`jpn` 不高于 120ms；`fra` 不高于 200ms。
- 自动周期按每一轮 `lax → jpn → fra` 的顺序交错执行；FRA 每轮抽样配额与单个生产池相同（默认 1500），但不计入生产池 3000 个目标的总配额。
- 每批仍为 300 个目标，三个池共用相同并发、测试次数、超时和 60 秒批次间隔。
- FRA 的 CIDR、扫描 CSV、池状态和质量数据库独立；FRA 来源、扫描或刷新异常会被单独记录，不应中断 LAX/JPN 生产池。
- 丢包率必须为 0%，才可进入当轮候选 CSV。
- 批次间隔 60 秒。
- 每批开始前检查三个外网 IPv6 TCP/443 目标，至少两个可达才继续；最多检查三轮。
- 每日自动执行 07:30、13:30、19:30（Asia/Taipei）。

## 永久库

两个池分别使用独立 SQLite 数据库：

- `/data/quality/lax.sqlite3`
- `/data/quality/jpn.sqlite3`

永久库按连续 7 个自然日考核，每日都必须有测试记录、零丢包且达到对应延迟门槛：

- `lax`：每日平均 TCP 建连时间严格低于 165ms。
- `jpn`：每日平均 TCP 建连时间严格低于 80ms。
- `fra`：每日平均 TCP 建连时间严格低于 185ms。

自动扫描时，每个目标 IP 的 TCP 成功次数、丢包率和平均 TCP 延迟都会写入每日质量记录；任一次失败都会使当日零丢包条件不成立。未通过考核的永久库记录保留为历史记录，不会直接删除。手动扫描只生成候选结果，不累计七天永久库质量记录；自动扫描周期负责质量记录、永久库考核和刷新当前池。

## 数据目录

```text
/data/
  fra/
    fra.txt
    result_fra.csv
    pool_state_fra.json
  lax/
    lax.txt
    result_lax.csv
    pool_state_lax.json
  jpn/
    jpn.txt
    result_jpn.csv
    pool_state_jpn.json
  quality/
    fra.sqlite3
    lax.sqlite3
    jpn.sqlite3
    domain_faults.sqlite3  # 旧版故障记录；不参与 TCP 扫描
```

首次启动会创建空 CIDR 来源文件。请分别把适用于三个池的 IPv6 CIDR 写入 `/data/lax/lax.txt`、`/data/jpn/jpn.txt` 和 `/data/fra/fra.txt`。FRA 池沿用当前池容量规则：最多 30 个、最低保有 12 个、每次补充 5 个。

## 配置与挂载

IP Pool Manager 不再读取或挂载 XMan 的 `config/settings.yaml`。Compose 保留数据目录 `./data:/data`。首次启动时会自动将旧目录、池文件和质量数据库重命名为 `lax` / `jpn`，并把 SQLite 中的 family 标记同步改名；迁移不会覆盖已存在的新文件，遇到同名冲突会保留旧数据并记录警告。升级前请先备份整个 `data/` 目录。

## API

所有 `/api/v1/` 接口需要 `Authorization: Bearer <IP_POOL_API_TOKEN>`。

- `GET /api/v1/status`
- `GET /api/v1/lax/pool`、`GET /api/v1/jpn/pool`、`GET /api/v1/fra/pool`（FRA 为独立备用池）
- `POST /api/v1/scan-cycle`
- 三个池均支持 `/{family}/scan`、`refresh`、`scan-refresh`、`result`。FRA 仅作为备用池接口，不加入生产轮换；旧 API family 名称仍有兼容映射。

## 升级提示

升级前备份 NAS 上现有 `data/`。本次升级仅取消 IP Pool Manager 对 XMan `settings.yaml` 的挂载和依赖；`/data` 数据卷保持不变。旧版 `domain_faults.sqlite3` 保留，可通过历史故障接口读取，但不会影响 TCP 扫描。
