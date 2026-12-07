# Ops API 契约 v1

同源 `/api/ops`。成功 `{ok:true,data:…}`；错误 `{ok:false,error:{code,message,requestId}}`。分页 `{items,total,page,limit}`。时间 ISO UTC，数值字节/毫秒。空值显示未知，禁止模拟数据。

所有 POST/PATCH/DELETE 使用 JSON，`X-Requested-With: RemielleOps`，有会话时额外 `X-CSRF-Token`。响应 `Cache-Control: no-store`。浏览器使用 `credentials: same-origin`。401 转登录；403 提示权限不足；428 `STEP_UP_REQUIRED` 用密码+OTP 弹窗完成二次认证后重试一次；428 `MFA_REQUIRED` 显示 MFA 设置页。

## 认证（auth.css/auth.mjs 属公开登录资源；其余管理资源受保护）

- GET `/auth/status`: `{setupRequired,environment,captcha:{provider:'local'},mfaRequired,geoConfigured,allowedRegions:['CN','TW','HK','MO','SG']}`
- GET `/auth/challenge`: `{id,image}`；image 为 SVG data URI，答案不返回。设置绑定 Cookie，每次提交后需重新获取。
- POST `/auth/setup`: `{username,password,captcha:{id,answer}}`；只允许 local 直接回环、尚无账号。成功返回 Session。
- POST `/auth/login`: `{username,password,otp?,captcha:{id,answer}}`，Session。
- GET `/session`: Session `{user:{id,username,role,mfaEnabled},csrfToken,mfaEnrollmentRequired,stepUpUntil,environment}`。
- POST `/auth/logout`: `{}`。
- POST `/step-up`: `{password,otp?}` → `{stepUpUntil}`，有效 5 分钟。
- POST `/password`: `{currentPassword,newPassword,otp?}` → `{reauthenticate:true}`，撤销全部会话。
- POST `/mfa/enroll`: `{}` → `{secret,otpauthUri,qrImage}`。
- POST `/mfa/confirm`: `{code}` → `{recoveryCodes:string[]}`。刷新 Session 后进入后台。

## 数据模型

Log `{id,at,requestId,actorId,actorLabel,visitorId,method,path,status,durationMs,bytesIn,bytesOut,ip,countryCode,region,city,networkType,asn,networkName,action,scope,rule,severity}`。id 通常是整数；`scope=quarantine` 返回 `q-数字` 格式的隔离记录。ip 是脱敏地址。networkType 为 residential/isp/mobile/hosting/business/unknown。

Alert `{id,severity:'P0'|'P1'|'P2',title,rule,at,lastAt,occurrences,status:'open'|'acknowledged'|'resolved',sourceIpMasked,logId,note}`。

System `{hostname,platform,cpus,totalMemoryBytes,freeMemoryBytes,cpuPercent,processMemoryBytes,processUptimeSeconds,nodeVersion,storage:{total,free}|null,dbBytes}`，尚未采样的 CPU 是 null。

Check `{id,label,status:'ok'|'warning'|'blocked',detail}`。

## 业务接口

- GET `/overview`: `{windowHours:24,site:{requests,blockedRequests,uniqueVisitors,downloadClicks,errorRate,averageLatencyMs},alerts:{P0,P1,P2},traffic:[{hour,requests,blocked,errors}],recentAlerts:Alert[],recentEvents:Log[],system:System,integrity:{ok,lastCheckedAt,verifiedRecords},readiness:Check[]}`。
- GET `/logs?page=1&limit=20&search=&status=&country=&scope=&from=&to=`: 分页 Log。
- GET `/logs/:id`: Log + `detail`。
- POST `/logs/:id/reveal`: `{reason}` → `{ip}`；owner/admin，二次认证。
- GET `/logs/export`: JSONL 文件；owner，二次认证，最多 10000 条，不包含原始 IP。
- GET `/visitors`: 分页 `{id,firstSeen,lastSeen,requests,blocked,ip,countryCode,region,city,networkType}`。
- GET `/alerts?severity=&status=`: 分页 Alert。
- POST `/alerts/:id/ack`: `{note?}`；owner/admin。
- POST `/alerts/:id/resolve`: `{note}`，至少 3 字符；owner/admin。
- GET `/ip-bans`: 分页 `{id,cidr,masked:true,reason,createdAt,expiresAt,source,createdBy}`；cidr 默认脱敏，支持 page/limit。
- POST `/ip-bans/:id/reveal`: `{reason}` → `{cidr}`；owner/admin，二次认证并审计。
- POST `/ip-bans`: `{cidr?,sourceLogId?,durationMinutes,reason}`，二选一指定源；owner/admin，二次认证；0 表示永久，仅 owner。
- DELETE `/ip-bans/:id`: `{reason}`；owner/admin，二次认证。
- GET `/sessions`: `{items:[{id,userId,username,ip,createdAt,lastSeen,expiresAt,userAgent,isCurrent}]}`；owner 看全部，其余看本人。
- DELETE `/sessions/:id`: `{}`，撤销；owner 或本人。
- POST `/sessions/revoke-others`: `{}`。
- GET `/accounts`: `{items:[{id,username,role,enabled,mfaEnabled,createdAt,lastLoginAt}]}`；owner。
- POST `/accounts`: `{username,password,role}`；owner，二次认证。
- PATCH `/accounts/:id`: `{role?,enabled?}`；owner，二次认证，禁止取消最后一个 owner 或停用本人。
- GET `/keys`: `{items:[{id,name,prefix,scopes,createdAt,expiresAt,lastUsedAt,cidrs}]}`；owner。
- POST `/keys`: `{name,scopes:['metrics:read'|'alerts:read'|'events:write'],expiresDays,cidrs:[]}` → `{key:metadata,token}`；owner，二次认证。token 仅显示一次。
- DELETE `/keys/:id`: `{}`；owner，二次认证。
- GET `/security`: `{mode,allowedRegions,geo:{provider,configured,networkClassification,cacheEntries,lastSuccessAt,lastErrorAt},captcha:{provider:'local',configured:true},policy:{requestLimitPerMinute,loginFailureLimit,banMinutes,retentionDays,blockHosting,blockProxy},checks:Check[],mfaRequired,httpsRequired,trustedProxyCount,firewall:{application:true,edge:'external-not-managed'}}`。
- PATCH `/security`: policy 子集；owner，二次认证。
- POST `/integrity/check`: `{}` → `{ok,lastCheckedAt,verifiedRecords}`；owner，二次认证。
- GET `/backups`: `{items:[{id,createdAt,bytes,sha256,status}]}`；owner。
- POST `/backups`: `{}` → 备份元数据；owner，二次认证。
- GET `/backups/:id/download`: 加密文件；owner，二次认证。

## 集成端点（只接受 Bearer 服务密钥，不接受管理会话）

GET `/integrations/metrics` (metrics:read)，GET `/integrations/alerts` (alerts:read)，POST `/integrations/events` (events:write，`{type:'client.error'|'client.warning'|'client.heartbeat',message}`)。服务密钥不能访问其他管理接口。
