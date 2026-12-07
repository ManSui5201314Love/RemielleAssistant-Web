# 本地后台与部署

本项目已增加真实 Node 后端、SQLite 持久化与深蓝运维后台。官网访客无需登录，软件下载仍直达 GitHub。后台使用独立管理账户；没有默认账户、密码或演示统计。

## 本机启动

要求 Node 26.13 或更高版本。工程根目录运行：

```powershell
npm ci
npm run build
npm run ops:start
```

官网 `http://127.0.0.1:8080/`，后台 `http://127.0.0.1:8080/ops/login`。首次直连本机时创建所有者，使用独立的 14 字符以上长密码，再绑定支持 TOTP 的验证器。恢复码仅显示一次，单独保管。图片验证码由本机生成，不使用云验证码。

`npm run dev` 的 4321 端口仅是官网设计预览；验证完整前后端请使用 8080。管理 HTML 与管理脚本由服务端保护，直接双击 `ops/web/index.html` 不能使用。

默认私有运行数据位于工程外的 `../../work/runtime/ops`，包含数据库、密钥、审计锚点与加密备份。它不是发布产物。主密钥丢失后不能解密日志、MFA 和备份；请把主密钥保存在独立安全位置，勿与公开网站一起分发。

## 已实现功能

- 真实流量、下载点击、匿名访客、CPU/内存/磁盘与运行时间；下载点击不代表下载完成。
- 访问日志分页、时间/状态/地区/范围/账户/访客筛选、详情与脱敏导出。异常状态下另存隔离日志，可选择 quarantine 范围查看。
- P0 审计完整性异常；P1 攻击探测、连续登录失败、权限滥用、数据源故障等；P2 普通失败、CSRF、封禁拦截。告警支持确认、备注与解决；相同规则来源去重计数。
- IPv4/IPv6、CIDR、临时/永久封禁与自动封禁。原始 IP/封禁范围需填写原因并二次认证，审计员仅可查看脱敏值。
- owner、admin、auditor 权限，账户停用、会话撤销、改密、强制 MFA、恢复码防重用。官网不提供普通用户注册或登录入口。
- 服务密钥独立 scope、有效期与 IP 白名单；不能代替后台会话，降权/停用时撤销旧密钥。
- 参数化 SQL、同源校验、CSRF、防点击劫持、严格管理 CSP、请求体与速率限制、扫描探测。密码 scrypt；秘密不进入请求日志。
- 敏感日志 AES-256-GCM；审计 HMAC 链与外置锚点、双向日志证明；流式加密备份、本机恢复。主机管理员掌握程序和密钥，不能把这些机制当作抵御主机完全失陷的保证。

日志只记录本站请求和管理操作，不采集客户端游戏数据、私人聊天或请求体。匿名访客 Cookie 用于本站访问计数，不做设备指纹。相同 IP 的极端洪泛请求会合并/限写，避免日志写满磁盘。访问/审计记录默认保留 180 天，备份保留 30 天；备份需另行离线保存。

## IP 归属与网络类型

仅允许 CN、TW、HK、MO、SG，未知或查询失败默认拒绝。local 模式只豁免本机直接回环连接，不允许作为公网反代模式。用户尚未提供数据源，所以实际工程默认未配置地理库。

将 `.env.example` 中的配置填写到私有目录的环境文件。支持：

1. IPinfo：`OPS_GEO_PROVIDER=ipinfo`，配置 `IPINFO_TOKEN`。需要有省市及网络标志权限的接口套餐；ASN 的 ISP 仅显示运营商接入，不当作确定的家庭宽带。[官方接口](https://ipinfo.io/developers/core-api)
2. MaxMind：`OPS_GEO_PROVIDER=maxmind`，配置授权的 City、ASN 文件。可另配 Connection-Type 与 Anonymous 库区分 Cable/DSL、移动、托管/代理。免费 City/ASN 不能保证识别家宽与机房。[GeoLite 官方说明](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/)

IP 定位是近似的网络归属信息。缺失省市/网络类型时显示未知，不填充假值。在线查询只向配置的供应商发送待查询 IP；如希望 IP 不出站，使用本地数据库。未提供相应特征时，代理/机房策略无法对“未知类型”作准确分类。

## Windows Server 2025 / IIS

以下是待在目标服务器执行的部署配置，本机尚未替服务器应用它们。

1. 使用 Node 26，安装生产依赖并构建。代码可放 `D:\RemielleWeb`；私有数据放 `D:\RemiellePrivate\ops`。创建专用低权限服务账号；程序目录给予读取/执行，私有数据仅该账号、SYSTEM 与管理员可访问。
2. 将示例配置保存为 `D:\RemiellePrivate\ops\production.env`，设置 production、正式 HTTPS 域名、独立数据目录与密钥路径。实际密钥不得写入 Git 或聊天。配置地区数据源；缺失时公网会拒绝访问。
3. 在同样环境下先执行 `init-key` 与 `create-owner`。CLI 密码以隐藏输入读取，不接受命令行明文密码。

```powershell
node --env-file=D:/RemiellePrivate/ops/production.env ops/server/manage.mjs init-key
node --env-file=D:/RemiellePrivate/ops/production.env ops/server/manage.mjs create-owner administrator
node --env-file=D:/RemiellePrivate/ops/production.env ops/server/main.mjs
```

4. 将最后一条启动命令由现有 Windows 服务托管工具以专用账号运行，工作目录设置为工程根目录，配置开机启动及异常退出重启。不要用管理员权限运行 Node。`deploy/Set-DataDirectoryAcl.ps1` 可在确认目录和服务账号后应用数据权限；它不会被项目自动执行。
5. IIS 安装 URL Rewrite 与 ARR，启用代理，并在服务器级开启 `preserveHostHeader=true`。允许规则设置 `HTTP_X_FORWARDED_FOR`、`HTTP_X_FORWARDED_PROTO` 两个服务器变量；网关规则会覆盖客户端传入值。将 `deploy/iis/web.config` 放在独立的 IIS 网关空目录，绑定域名与有效 HTTPS 证书。**不要让 IIS 直接公开 dist**，否则会绕过后端地区控制与日志。不要把工程或数据目录作为网关根目录。[微软反代说明](https://learn.microsoft.com/en-us/iis/extensions/url-rewrite-module/reverse-proxy-with-url-rewrite-v2-and-application-request-routing)、[请求筛选](https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/)
6. Node 只监听 127.0.0.1:8080。云安全组和主机防火墙仅开放实际需要的公网服务；RDP 限定到管理地址。应用里的地区限制只保护 HTTP，不等于 TCP、RDP 或大流量 DDoS 防护；边缘地区策略/WAF 需要另外在云端配置，后台显示其未托管状态。
7. 首次正式登录绑定验证器。检查安全页数据源与地区限制；以允许/禁止地区出口、伪造 XFF、未登录后台、停用账户、过期密钥逐项验证。备案、DNS、证书、IIS 与云防火墙仍需在目标服务器完成，不在本地测试结论之内。

若还有 CDN/边缘代理，不能直接把更多公网 IP 当成可信代理。须按真实链路验证来源并覆盖/规范化 XFF；当前模板针对客户端直接访问 IIS 的单级反代。

## 维护、恢复与验证

服务与 CLI 共用排他锁。先停服务再运行管理命令；异常结束后确认进程已退出，可运行 `npm run ops:manage -- unlock` 清理失效锁。CLI 与服务必须使用同一环境文件。不要删除运行中服务的锁。

若清理旧锁的命令自身异常退出，可能保留 `writer-recovery.lock`。此时先核对文件内 PID 确认该进程已退出，再由主机管理员手动清理此恢复标记；程序不会自动移除一个归属不明的恢复标记。

```powershell
npm run ops:manage -- status
npm run ops:manage -- verify-audit
npm run ops:manage -- backup
npm run ops:manage -- reset-password <用户名>
npm run ops:manage -- reset-mfa <用户名>
```

`restore <绝对备份路径>` 必须指向新的空数据目录，并配置原主密钥。恢复先在私有临时目录完成解密、数据库及审计校验，撤销所有会话/密钥并清理旧备份目录索引，最后才发布结果；不会覆盖现有数据库。中断标记会阻止服务启动，不要绕过标记，改用新的空目录重新恢复。不同备份的密钥要单独保管。

```powershell
npm test
npm run check
npm run build
npm run verify:site
```

接口定义与数据结构见 `docs/api-contract.md`。本地验证码、应用 WAF、限流与 MFA 都有实际实现；云验证码按用户要求移除。数据库、密钥、数据源及 IIS 外部配置不会由前端页面伪造为已就绪。
