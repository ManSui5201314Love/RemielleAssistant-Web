# RemielleAssistant-Web

蕾米埃尔小助手官网。正式采用产品门户，其他设计已归档。

## 开发与预览

```powershell
npm ci
npm run dev
```

开发服务绑定 127.0.0.1:4321。首页集中展示产品功能、真实界面、AI 伙伴、桌面陪伴、快速上手、下载和常见问题。软件包直接从 GitHub Releases 下载。

```powershell
npm run check
npm test
npm run build
npm run verify:site
npm run export:previews
```

独立首页 HTML 写入相邻 HTML-Preview/index.html，样式、图片与交互脚本已嵌入；旧的 01-portal.html 和 01-light.html 同步更新。其他文档与功能页面通过本地开发服务访问。构建产物位于 dist，适用于静态服务。

## 维护位置

- src/components/home/PortalHome.astro：首页及三张真实界面预览。
- src/components/home/HomeEssentials.astro：安装、下载、FAQ 与社区。
- src/scripts/portal.ts：截图切换、动效、页内导航和大图预览。
- src/styles/portal.css、portal-polish.css：门户布局与响应式样式。
- src/content/docs/docs/：中文帮助文档。
- src/data/site.ts：域名与已获批备案信息；空值不显示。
- src/data/release.json：经校验的 GitHub Release 快照。
- design-archive/：未采用方案的源文件快照，不参与构建。

旧版完整 HTML 另存于输出目录 Design-Archive/2026-12-07-three-designs。正式站点不包含比较入口或另外两版路由。

运行 npm run sync:release 可更新版本快照。产品能力的交付状态仍需根据真实发布情况维护。

## 运维后台

运行 `npm run ops:start` 后访问 `http://127.0.0.1:8080/ops/login`，本机首次初始化所有者并绑定验证器。官网 `http://127.0.0.1:8080/` 免登录；完整服务统一提供官网、鉴权 API 与后台。没有默认密码或演示数据。

后端与管理页面位于 ops/，启动、地区数据源、加密备份、权限及 IIS 配置详见 [ops/README.md](ops/README.md)。私有运行数据放在工程之外。尚未配置的 IP 数据源会在安全页显示，生产模式拒绝未知地区。

当前完成的是本地工程。腾讯云、IIS、域名解析、HTTPS 和备案尚未在目标服务器配置或验证。

