# 蕾米埃尔人物素材

`official/` 下是绝区零官方公开的活动 Q 版表情包，作为看板娘的形象来源。原生 360×360、
调色板 GIF、透明索引 0，17 到 61 帧不等，逐帧 70 毫秒，四角全透明，可以直接叠在深浅主题上。

- 发布方：**绝区零**（米哈游）
- 发布页：https://www.taptap.cn/moment/829776654774569802?group_id=330333
- 官方说明：活动表情包和壁纸已公开，欢迎下载使用
- 下载与核对日期：2026-12-01

| 文件 | 帧数 | 对应官方 CDN |
| --- | --- | --- |
| `official/01.gif` | 17 | https://img2-tc.tapimg.com/moment/etag/FsxLKrLlfJ7giflKKl0HCyfAgV6U_20260724180427.gif/_tap_ugc.gif |
| `official/02.gif` | 17 | https://img2-tc.tapimg.com/moment/etag/FuYF2hg14yEbe0BPNnH-pXB3ZTKf_20260724180430.gif/_tap_ugc.gif |
| `official/03.gif` | 31 | https://img2-tc.tapimg.com/moment/etag/FjgF1LesDSdA9ROrYQtYuMMgMPtb_20260724180433.gif/_tap_ugc.gif |
| `official/04.gif` | 41 | https://img2-tc.tapimg.com/moment/etag/Fry8o_0_Y59SNWYXrc45ZV-4yFch_20260724180436.gif/_tap_ugc.gif |
| `official/05.gif` | 41 | https://img2-tc.tapimg.com/moment/etag/Friz6F86M2cdw-mJ6roa9_083MLS_20260724180439.gif/_tap_ugc.gif |
| `official/06.gif` | 61 | https://img2-tc.tapimg.com/moment/etag/FvzyrlRqj1Yb1PxWh6ic6_zTLy6j_20260724180442.gif/_tap_ugc.gif |

## CG 与应用图标

- `hero-light.jpg`、`hero-dark.jpg` 来自同一官方发布页的彩色与灰白壁纸，原文件保持不变。
  浅色使用彩色、深色使用灰白；窗口绘制时统一裁取画面、放到右侧，并叠加主题渐变。
  每个窗口只绘制一张连续 CG，欢迎卡不再重复铺图。
- `app-icon.png` 是参考官方 Q 版与彩色壁纸，通过内置图像生成工具制作的独立应用图标，
  保留粉色短发、白色羽饰、紫色缎带等蕾米埃尔特征；不用于替换看板娘。
- `../logo.ico` 从该 PNG 转换为 16、24、32、48、64、128、256 像素的 Windows 图标，
  主窗口、安装器和启动器共用。原始 PNG 保留透明通道。
- 最终提示词、参考角色与生成方式记录在 [app-icon-prompt.md](app-icon-prompt.md)。
- `mark.svg` 保留为旧版资源；当前应用品牌图标使用上述新图标。

## 使用约定

- 形象与角色名称的权利归米哈游所有。六套官方 GIF 保持原文件，不改绘、不生成替代 GIF；
  新应用图标是单独的生成素材，不属于官方原图。
- 官方正文只说"公开、欢迎下载使用"，不等于 MIT/CC0 这类完整开源许可，
  商业分发或再发布前仍需按官方条款自行确认。
- 界面保留可点击的官方发布页署名。

## 替换形象

控件按目录下的 `*.gif` 字典序轮换，丢新的 GIF 进 `official/` 即可参与循环，
不需要改代码；连点三次换下一张，六张轮完回到第一张。


## Website snapshot
Source repository: https://github.com/ManSui5201314Love/RemielleAssistant
Source commit: c8f7738cae70182d9e37d65159ffb5180ad25e71
Screenshots: .github/image/remielle-*.png. The screenshots use upstream isolated demonstration data.

