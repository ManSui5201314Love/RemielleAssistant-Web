# RemielleAssistant-Web

蕾米埃尔小助手本地官网，Astro 静态生成。

## 开发与构建
```powershell
npm ci
npm run dev
npm run check
npm test
npm run build
npm run verify:site
npm run export:previews
```

开发服务默认绑定 127.0.0.1:4321。主页、/v2/、/v3/ 分别为产品门户、发布会叙事、应用工作台；/designs/ 是比较入口。导出的独立 HTML 位于相邻 HTML-Preview 文件夹，图片、样式和主页交互已嵌入。其他站内文档链接使用正在运行的本地开发服务。

所有软件包下载直接链接 GitHub Releases；官网不托管或代理安装包。运行 npm run sync:release 更新构建用版本快照；失败时保留已有有效快照。

## 内容与维护
- src/components/home/：三种首页结构、已核实功能与共用信息。
- src/scripts/home-motion.ts：滚动联动、入场、工作台切换与大图交互。
- src/styles/home-designs.css：三版布局、响应式与减少动态效果适配。
- src/content/docs/docs/：中文帮助文档。
- src/data/site.ts：域名及真实备案号配置，未提供时不显示。
- docs/UPSTREAM-ASSETS.md：原素材来源和版权说明。

当前为本地官网及设计预览。腾讯云、IIS、DNS、HTTPS 和备案状态未在该电脑上配置或验证。

