# r2-webdav 加固说明（prescot-hardened 分支）

基于上游 `abersheeran/r2-webdav` 提交 `5214e036` 的 fork 加固版。用途：
密码管理软件（Enpass 加密保险库）、agent2api 配置、浏览器插件配置的
多设备小文件 WebDAV 同步。**一个应用一个 Worker + 一个 R2 桶 + 一套
独立密码**，任一应用/设备泄露不波及其他。

## 威胁模型

- 攻击者：公网扫描与凭据爆破、恶意网站借浏览器缓存的 Basic 凭据
  跨站调用、被攻陷的同步设备/插件配置、同步客户端 bug 导致的误删/
  覆盖、费用型 DoS（存储填充、海量小请求、递归操作放大）。
- 信任边界：Cloudflare 在边缘终止 TLS，Worker 与 R2 中是明文（仅平台
  静态加密）。Enpass 保险库是客户端密文，可直接同步；含明文 token 的
  配置放上去即明文托管，应先加密再同步，或至少分实例分密码。
- 不防：Cloudflare 平台本身、拿到正确密码的攻击者（Basic Auth 无
  MFA、无设备级吊销，靠分实例 + 长随机密码 + 限流兜底）。

## 已修复（相对上游）

### 认证
- **fail-closed**：未设 USERNAME/PASSWORD 或密码 < 16 位时拒绝服务
  （上游未设 secret 时 `undefined:undefined` 是有效凭据）。
- Basic 凭据按 UTF-8 解析（RFC 7617），用户名/密码分别做 SHA-256 后
  常量时间比较，消除长度与内容时序泄露（上游 `btoa` 遇非 Latin1
  密码直接 500）。
- 所有方法（含 OPTIONS）都要鉴权，取消未授权指纹面。
- 可选 Workers Rate Limiting binding：失败鉴权按 IP 限流（只计失败，
  正确密码不被锁死）；WAF 规则仍是主要防线（见部署清单）。

### 浏览器面
- **去掉 CORS**：不再反射 Origin（同步客户端不是浏览器）。
- 全响应安全头：`nosniff`、`Referrer-Policy: no-referrer`、
  `X-Frame-Options: DENY`、`Cross-Origin-Resource-Policy: same-origin`、
  `Cache-Control: private, no-store`（覆盖客户端存入的 Cache-Control）。
- 文件 GET 加 `Content-Security-Policy: sandbox`；html/xhtml/svg
  强制 `Content-Disposition: attachment`，防存储型 XSS 借缓存凭据调用。
- PUT 只存客户端的 Content-Type（经校验），不存 Cache-Control/
  Content-Disposition/Content-Encoding 等可投毒的元数据。

### 同步正确性
- 条件 PUT 冲突回 **412**（上游静默回成功、云端仍是旧版）；
  PUT/GET/HEAD/304 回 ETag 与 Last-Modified；PROPFIND `getetag` 加引号。
- PROPFIND/列表分页完整拉取，含**隐式目录**（上游丢弃 R2 的
  delimitedPrefixes，隐式子目录在 Depth:1 中消失）；条目超上限时
  显式 507，**绝不静默截断**（截断会被同步客户端读成批量删除）。
- COPY/MOVE 覆盖时先删目标树（上游 COPY 残留旧文件）；递归操作
  条目上限 + 并发上限（上游无界 `Promise.all`）。
- PROPPATCH/LOCK/UNLOCK 的元数据重写带 etag 条件，防并发 PUT 被
  旧数据覆盖；LOCK 创建用 `etagDoesNotMatch: *` 防竞态。
- 集合无尾斜杠 GET 改 301 到斜杠形式（上游把空标记对象当文件返回）；
  PUT 覆盖集合标记被拒绝（防子文件变孤儿）；隐式目录可
  PROPFIND/GET/DELETE/COPY/MOVE。

### 资源与费用上限
- 上传大小上限（`MAX_UPLOAD_BYTES`，模板默认 32 MB，硬顶 ~100 MB），
  流式计数读取、超限即断，不整文件无界入内存。
- 可选总存储配额 `MAX_STORAGE_BYTES`（超限 507；代价是每次 PUT
  全桶列表计费）。
- XML 请求体（PROPFIND/PROPPATCH/LOCK）上限 64 KB；拒绝 DOCTYPE/
  ENTITY；死属性数量/单值/元数据总量上限；LOCK 时长上限 24 小时
  （上游 365 天）、每资源锁数量与 owner 长度上限。
- DELETE 根路径被拒绝（上游清空全桶）；递归删除条目上限。

### 路径与解析
- 路径段校验：拒绝 `..`/`.`/空段、控制字符、反斜杠、超 1024 字节
  key；Destination 同源 + 同样校验（含编码斜杠遍历）。
- 死属性 JSON 解析容错（上游畸形元数据直接 500）；DAV 活属性不可
  被死属性影子覆盖；死属性值拒绝注释/处理指令注入。
- Depth 头规范化；异常统一 500 通用响应，不泄露内部细节。

### 供应链与配置
- `@xmldom/xmldom` 0.8.11 → **0.8.15**（0.8.11 有多个已公开 CVE，
  含二次时间属性去重 DoS、ReDoS、序列化注入类问题，0.8.15 修复）。
- 去掉 `nodejs_compat`（只用 Web API），compatibility_date 更新；
  observability 日志默认关（日志含文件路径）；`workers_dev = false`，
  只绑自定义域名；wrangler.toml 提供 enpass/agent2api/plugins
  多实例模板。
- CI：actions 钉 commit SHA、`npm ci --ignore-scripts`、新增
  typecheck + 单元测试步骤。

## 残余风险（分级）

- **高**：Basic Auth 本质——单密码全设备共用、无 MFA、每请求发送；
  明文 token 配置在 R2 是明文；DELETE 硬删除无版本/回收站，
  同步误删与勒索加密不可回滚，必须另设备份。
- **中**：LOCK 读-改-写非原子（并发加锁竞态，同步软件基本不依赖
  LOCK）；元数据更新需整对象重写（大文件 PROPPATCH/LOCK 成本高、
  etag 变化可能触发客户端重同步）；限流 binding 是单数据中心、
  最终一致的近似计数，分布式爆破仍需 WAF；无总请求数上限，
  已鉴权客户端可制造 Class A 操作费用。
- **低**：目录列表页仍存在（已鉴权 + CSP）；PROPFIND infinity 对
  大桶仍是整串拼 XML（有条目上限兜底）；Enpass/插件真实兼容性
  未实测，上线前须用假保险库验证首次同步与冲突行为。

## 部署清单

1. Cloudflare 控制台启用 R2（绑支付方式），设用量告警/预算。
2. 每应用建独立 R2 桶，按 wrangler.toml 注释启用对应 env
   （独立域名、独立 rate-limit namespace）。
3. **先设 secret 再暴露**：`wrangler secret put USERNAME/PASSWORD
   --env <env>`，密码用密码管理器生成 ≥20 位 ASCII 随机串，
   每实例不同；部署后验证未授权 401、错误密码 401。
4. 域名侧：Always Use HTTPS；WAF 限流规则（如单 IP 对该域名
   1 分钟 >30 次 401 封禁 10 分钟）；确认 workers.dev 路由关闭。
5. 含明文 token 的配置先加密再同步；本地定期拉一份离线备份
   （同步 ≠ 备份）。
6. 用假保险库/假配置实测每个客户端的首次同步、冲突、删除行为
   后再切真实数据；密码轮换 = 改 secret 后逐设备更新。
