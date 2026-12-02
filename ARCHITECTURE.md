# Lanmesh 架构与 SRP 开发规范

本文是项目级强制约束。新功能先确定所属职责和接口，再写实现；不要把多个领域或运行时职责堆进 API handler、`store.go`、客户端页面或单个“manager”。

## 1. 产品边界

Lanmesh 是玩家虚拟组网产品，分为两个独立平面：

- **控制面**：身份、房间、游戏兼容配置、线路目录、设备登记、策略和调度元数据。
- **数据面**：玩家虚拟网卡、虚拟 IP 包路由、点对点链路、加密中继以及游戏发现报文。

控制面创建的虚拟地址只是分配记录。只有虚拟接口、路由和数据面链路端到端工作后，才可以向客户端报告“已组网”。API、日志和 UI 必须区分 `allocated`、`connecting`、`direct`、`relay`、`disconnected`；禁止用房间已加入代替网络已连通。

## 2. SRP 原则

一个模块/类型/函数应只有一个主要变化原因。判断方法：当一条规则变化时，应该只需要修改一个有明确名字的责任模块。

- 玩家身份/账号状态变化：identity/auth 域。
- 房间成员、容量、密码、虚拟网段变化：room 域。
- 游戏端口和发现协议变化：catalog/game-profile 域。
- NAT、握手、peer 路径选择变化：connectivity/peer 域。
- UDP 中继帧格式/转发策略变化：relay 数据面。
- 数据库表变化：对应 store adapter 与 migration。
- UI 布局变化：frontend presentation；表单/API 变化应调用 API client，不承担调度或数据库逻辑。

不要在一个改动中同时实现账号、房间、relay 协议和网卡适配。每个 PR/工作切片需要有一个可描述的验收目标。

## 3. 目标 Go 包边界

```text
cmd/lanmeshd              进程装配、配置、生命周期；不放业务规则
cmd/lanmesh-relay         独立 UDP relay agent 入口
cmd/lanmesh-client        未来桌面客户端入口
internal/domain/identity  User、Device、Role 与身份规则；不依赖 HTTP/SQL/Redis
internal/domain/room      Room、Membership、虚拟网段与分配规则；纯 Go
internal/domain/catalog  GameProfile、发现方式、协议/端口约束
internal/domain/relay    RelayLine、健康/容量与可选策略
internal/usecase          跨 domain 编排；依赖窄接口，不依赖具体数据库
internal/control/httpapi  HTTP 路由、DTO、认证 middleware、状态码；只做输入/输出转换
internal/store/memory     测试/开发 Repository adapter
internal/store/postgres   SQL、事务、数据库映射与迁移
internal/presence/redis   在线租约；只负责 Redis presence
internal/protocol         control/datagram wire DTO、版本、编码、校验
internal/relay            relay UDP 会话和 datagram 转发，不处理网页/SQL/JWT 用户登录
internal/overlay           虚拟网段、peer 路径抽象；平台接口与系统调用分离
internal/virtualif         Windows Wintun/Linux TUN 适配器与 raw-IP bridge；不实现 NAT 协调或房间策略
web                       展示、表单和 API client；管理员权限由服务端最终判定
```

依赖方向单向：`cmd -> httpapi/usecase/adapters`；`httpapi -> usecase -> domain + consumer-owned interfaces`；`store/*` 实现 usecase 所需接口；`relay/protocol` 不依赖 HTTP handler；`virtualif` 只依赖包/路由接口。Domain 不导入 pgx、Redis、JWT、net/http、Wintun。

当前 `internal/app/api.go` 与 `internal/store/store.go` 是 MVP 过渡文件。房间 IPv4 `/24` 分配规则已抽到纯 Go `internal/domain/room`。设备身份规则、device use case、HTTP adapter、ticket signer、device store adapter 已分别拆分；旧 app/store 只保留暂时未迁移的兼容功能和进程装配。不得向这两个过渡文件累计 relay wire 或 TUN 逻辑。

## 4. 文件与对象的单一职责

- HTTP handler：解析 DTO、调用一个 use case、映射结果/错误。不得直接拼 SQL、分配 IP、建立 UDP socket 或转发数据包。
- Use case：一个用户动作/业务流程，例如 `CreateRoom`、`JoinRoom`、`IssueRoomTicket`。跨 repository 的事务边界要显式定义。
- Repository interface：由 use case 消费方定义、方法窄；不得用一个万能 Store 覆盖所有实体。
- PostgreSQL adapter：负责事务一致性、约束错误映射；不生成 JWT、不实施 UI 选择策略。
- Redis presence adapter：只实现带 TTL 的租约和在线查询，不作为用户/房间的持久事实来源。
- Protocol codec：只负责带版本的帧编码、大小限制和认证；转发策略另设 relay service。
- Relay agent：只验证 agent ticket/会话密钥并在许可房间内搬运不透明的加密 datagram；不得接受用户密码或自行授权房间。
- Virtual interface adapter：读写 IP packet、接口生命周期和已授权 peer 的窄路由；不得直接操作房间数据库或自行宣布连接成功。Windows Wintun 仅绑定 `/32`；peer `/32` routes 必须由已建立端到端加密 transport 的客户端显式激活。
- React 组件：一个页面/对话框/视觉组件；网络请求集中在 `web/src/api.ts`，不把管理员权限当成仅前端条件。

## 5. 身份、权限与信任边界

- Player API 必须从服务端认证主体取得 user ID，不信任 body 中的 user/device/role。
- Admin API 必须在服务端校验 admin role；前端隐藏按钮不是授权。
- Device ID 绑定用户；短期 room ticket 绑定 `user_id + device_id + room_id + expiry + nonce`，不可作为长期登录 token。
- Device Ed25519 identity public key 通过登录态 `PUT /api/v1/devices/{deviceID}/identity-key` 以 proof-of-possession 注册，注册后不可直接替换。
- Relay ticket 使用独立 audience/issuer/secret（或公钥签名），不能把普通登录 JWT 当 relay 凭证。
- 当前 room ticket TTL 为 2 分钟。HTTPS relay enrollment consumer 原子消费 nonce/JTI（单次兑换），在事务中重验用户/设备/成员，并对每个 user-room 限制一个活动 session，session 最长 15 分钟；relay 每 10 秒刷新 session 并移除失效内存 key。该 session 不表示 TUN 已启动。
- 数据面 UDP frame 必须认证 session、origin-session、递增序号和 IPv4 虚拟源/目标地址；peer packet 在 relay 外层内再次端到端 AEAD 加密。Relay 只在同 room 成员地址之间重签外层并转发不透明 payload，禁止任意目的地址、广播泛洪及越 room 路由。路径 MTU 不超过 1500，帧 payload 上限 1360 bytes，包含反重放、会话数、包速率与字节速率限制。
- `RELAY_PACKET_KEY_SECRET` 仅用于数据库中 per-session relay frame key 的 AEAD 静态保护，必须与 JWT/ticket secret 区分；Enrollment 在 TLS 响应中只交付该 device session 的随机 key。relay frame HMAC key 只认证外层；relay 不负责 peer identity。设备身份公钥通过玩家认证的 control-plane API 固定，peer payload 用签名 X25519 handshake 派生 directional AEAD keys。
- relay 只接收允许的 room/session，不接受任意目标地址，避免变成开放 UDP proxy/SSRF；房间之间强制隔离。
- 设备撤销/账号封禁必须能使新票据失效，并限制既有 relay 会话存活时间。
- Peer roster 只能由控制面基于认证主体、设备归属、房间成员关系和活动 session 返回；session close 也必须走相同授权数据库事务。Relay 不提供 roster 或身份 key。
- 日志不得记录密码、JWT、完整 room ticket、密钥或明文游戏负载。

## 6. 存储规则

- PostgreSQL 是用户、设备、房间、成员、游戏目录、线路目录的持久事实来源。
- Redis 仅放有 TTL 的 presence/短期调度租约/可重建缓存，不依赖 Redis 单独确定房间成员授权。
- 每个领域 migration 放在对应 store 迁移目录，必须幂等；禁止启动时散落临时 DDL。
- 房间创建需在单一事务中完成网段分配、房间和 host membership 插入；唯一约束负责防止竞争重复分配。
- IP allocator 有明确地址池、保留地址、容量耗尽错误和碰撞测试，不允许地址池回绕覆盖活跃房间。
- Repository 错误映射为领域错误（not found/conflict/full/forbidden）；HTTP 层再映射状态码。
- 设备表由独立幂等 migration 管理，活跃设备数在用户行锁定的事务中限制；设备 repository 是 identity use case 消费的窄接口，不扩入 catch-all `store.Repository`。

## 7. 网络与数据面规则

- 第一版数据面定义以 **IP 层 TUN** 为目标，不承诺完整以太网二层桥接。LAN 广播/组播按 game profile 做受限代理/复制；只有具备明确需求和隔离策略时才设计 L2 bridge。
- 初期房间采用 hub-and-spoke 可控拓扑；后续 peer pair 可直连，失败走已授权 relay。控制面负责 rendezvous，不搬运持续流量。
- `PacketConn`/`VirtualInterface`/`PeerTransport`/`RelayTransport` 是窄接口；每个实现可独立测试和替换。当前 standalone client 已提供 Windows Wintun `/32`、control-plane enrollment/peer roster、X25519/AES-GCM peer transport 和 live-peer-only route activation。不要将 relay roster 当身份凭据。
- 包转发必须有房间 ACL、MTU 上限、速率/字节配额、反重放/认证和队列上限；不接受未经认证的任意 UDP 地址注册。
- NAT traversal 的状态机和 relay fallback 是两个责任模块；连接状态必须可观测（direct/relay/failure reason）。
- 每种 game profile 只描述协议、默认端口、发现方式、发现端口/组播组、最大成员和是否支持代理；未知协议不得默认泛洪广播。
- 无真实虚拟接口或数据包路径的环境，只能用 UDP socket/内存 adapter 做 simulation test，并在 UI/API 标记 simulation/control-only。

## 8. API 与 Web 规范

- API 路由按版本 `/api/v1`；DTO 与 domain model 分离，不直接 JSON marshal 数据库 entity。
- JSON body 大小有硬上限，拒绝未知字段，输出错误使用稳定 machine code；不把数据库错误原文返回客户端。
- 任何资源变更都应调用真实 API，UI 不能只改本地数组后显示“已保存”。离线 mock 必须显式启用并显示演示状态。
- 新增管理操作必须有服务端 role check、验证、审计事件（审计模块实现后）和失败提示。
- `web/src/components/ui` 是无业务逻辑的 shadcn 风格 primitives；业务页面调用 API client。
- 可访问性：表单 label、键盘焦点、loading/error/empty 状态、按钮 disabled 状态齐全。

## 9. 必须的测试层次

每个 feature 至少包括：

1. Domain 单元测试：容量、授权、IP 分配边界、状态转换。
2. Adapter 测试：SQL 错误映射/Redis TTL/协议编码与恶意包上限。
3. API 测试：正常/未登录/角色越权/无效输入/重复请求。
4. 同机集成：两 client + relay harness，验证设备认证、同房隔离、包双向转发和撤销。
5. 当前 localhost relay harness 只验证 relay-only datagram；真正的 Wintun packet path、跨 NAT 与 LAN 发现测试需在相应数据面切片实现后运行，不能以 localhost socket test 冒充。

所有测试不得依赖真实游戏；模拟协议应单独命名 `sim` 并与生产状态明显区分。

## 10. 变更检查表

每次开发开始前/完成前回答：

- 这个改动的单一变化原因是什么？涉及哪些责任包？
- API handler/Store/React 页面是否吸收了别的层职责？如果是，先拆分。
- 授权由服务端执行了吗？ticket 是否短期、绑定设备与房间？
- 是否有界限（body/frame、room size、MTU、队列、速率、TTL）？
- 正常、拒绝、过期、撤销、资源耗尽是否分别有测试？
- UI 显示的是已配置、已分配、已连接还是 simulation？术语准确吗？
- `go test ./... -count=1`、`go vet ./...`、`go build ./cmd/lanmeshd`、`cd web && npm run build` 是否通过？

未满足上述项时，该切片不算完成；发现跨职责设计时先更新本规范/ADR，再写实现。
