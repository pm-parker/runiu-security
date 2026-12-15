# 品牌图标源文件

来源：儒牛安全 · 银雾版交接包（runiu-engineering-handoff），2026-12-15。

| 文件 | 用途 |
|---|---|
| `runiu-desktop-orange.svg` | **应用图标（生产在用）**——橙色 `#FFB45C` 圆角底 + 深紫 `#402542` 双角 R，viewBox 0 0 64 64，rx=13 |
| `runiu-desktop-blue.svg` | 备选配色，同构型 |
| `runiu-white.svg` | 单色版（白），用于深色背景/关于页水印 |

## 打包链路

- `fpk/ICON.PNG`（64×64）与 `fpk/ICON_256.PNG`（256×256）由 orange 版光栅化而来（playwright chromium 渲染，4x 超采样后 LANCZOS 缩图，透明角保留）
- 重新生成方法见仓库 README「图标」小节；飞牛桌面在安装/升级时从 fpk 内提取这两个 PNG 到 `app-center-static/icon/<app>/`
- 桌面图标显示旧图 = 飞牛桌面本地缓存（base64 内联），Ctrl+Shift+R 强刷即可

## 改配色时

SVG 只有两个颜色：`<rect fill="底色">` + `<path fill="图形色">`，直接改这两个十六进制值即可。
