---
name: debug-window
description: 调试 Hufu 的 Windows 桌面窗口（WebView2 控制台）时使用：需要看到界面真实样子、需要按脚本点击/填入/断言界面状态、或截图工具在这台机器上超时/挂住时。包含项目自研的画面流（screencast 推帧）与控制流（JSON 步骤脚本）两件工具及其踩坑点。
version: v1.0.0
---

# 调试桌面窗口

> 本技能是**内部调试**用的，随项目放在 `.agents/skills/` 由工具自动加载，不随发行包分发。发给外部使用者的客户端契约在 `agent-skill/`，两者用途不同，不要混。

Hufu 的桌面版是 Wails + WebView2 原生窗口，界面在窗口内跑（不是外部浏览器）。调试它有两件事：**看见**和**动手**。本项目自己实现了这两件工具，因为它们比现成手段更可靠。

## 什么时候用这个技能

- 要看某个页面现在到底长什么样（尤其是「我觉得不像」这类主观判断）
- 要复现一个界面问题，并让它可重复、可对比
- Playwright `page.screenshot` 超时、或 CDP `Page.captureScreenshot` 挂住
- 要断言「点了之后界面确实变成了那样」，而不是只看 HTTP 状态码

## 隐身调试：窗口不出现在前台，也不进任务栏

调试时默认走后台模式，工具会自动设置 `HUFU_DESKTOP_BACKGROUND=1`。要看到真实窗口时加 `--visible`。

**为什么是"挪到屏幕外"而不是"隐藏"**：Wails 的 `Hidden` 选项会让 WebView2 不产生合成帧，`screencast` 就一帧都拿不到——调试工具会直接瞎掉（我第一次就这么踩了，截图报 `no frame arrived`）。所以后台模式实际做的是：

- `HiddenOnTaskbar: true` — 任务栏与 Alt+Tab 切换器里都没有它
- `WindowXY` + `X/Y = -32000` — 窗口创建在屏幕外，操作者看不到窗口出现
- 窗口仍然正常渲染，所以推帧与截图照常工作

可以用 `tasklist /v /fi "imagename eq hufud-desktop.exe"` 复核：后台模式下 **Window Title 列为空**，前台模式会显示「Hufu 管理控制台」。空标题就是"没有可枚举的主窗口"，也就没有任务栏条目。

> 注意：这些截图工具的"后台"只影响窗口的可见性，不影响它连接的服务端口或数据目录。私有实例仍然写在指定的 `--out` 目录里。

## 第一原则：不要用 page.screenshot

在这台 WebView2 环境里，`page.screenshot` 会等待字体加载到超时，一次性 `Page.captureScreenshot` 也可能无限挂住。**两者都不可靠**。曾经有两次截图被 `.catch(() => {})` 静默吞掉，看起来像"页面坏了"，实际是截图失败。

永远优先用本技能的两件工具；它们都不会挂住超过明确的上限。

## 画面流：`scripts/dev/stream-console.mjs`

把窗口画面**连续推帧**写盘。

```sh
# 自己起一个私有实例（不碰真实部署），在五个页面间切换
node scripts/dev/stream-console.mjs --spawn --seconds 14 \
  --plan "overview,devices,providers,audit,settings" --out .tmp/frames

# 附着到已开调试端口的窗口
node scripts/dev/stream-console.mjs --cdp 19290 --view audit --seconds 8 --out .tmp/frames
```

**必须理解的约束**：Chromium 的 `Page.startScreencast` 只在**合成器产生新帧时**才推帧。页面空闲时就只有一帧然后静默——第一次跑会得到 `frames=1`，这不是工具坏了。

所以工具必须制造"损伤"：`--plan` 切视图/滚动，步骤之间用**指针扫掠**触发重绘（`--no-cursor` 可关）。这就是它和"截一张图"的根本区别。

输出：`<out>/*.jpg`（序号+时间戳），`manifest.json` 记录每帧时间戳/尺寸/字节数、`cdp_port`、ack 数与去重丢弃数。每一轮 ack 在写盘**之前**——浏览器不收到 ack 就不发下一帧，写盘慢会把流卡死。

## 控制流：`scripts/dev/drive-console.mjs`

按 JSON 步骤脚本驱动窗口，逐步计时，失败即停。

```sh
node scripts/dev/drive-console.mjs --spawn --steps .tmp/steps.json --out .tmp/run
```

步骤类型（每个对象只有一个键）：

| 步骤 | 作用 |
| --- | --- |
| `{"click": "#sel"}` / `dblclick` / `hover` | 真实鼠标事件 |
| `{"fill": {"selector","text"}}` | 替换字段值 |
| `{"select": {...},"check": {...}}` | 下拉/勾选 |
| `{"waitFor": {"selector","visible":true,"timeout":8000}}` | 等界面到达某状态 |
| `{"assert": {"selector","visible":true}}` | 断言可见性 |
| `{"assertText": {"selector","contains":"..."}}` | 断言文案 |
| `{"assertCount": {"selector":".row","atLeast":1}}` | 断言元素数量 |
| `{"eval": "表达式"}` | 取值进回执（测量宽高、读状态） |
| `{"shot": "名字"}` | 用推帧机制截图，不用 page.screenshot |

`drive.json` 记录每步耗时、观测值、失败原因。

## 两个必须避开的坑

**一、不要用"登录表单是否可见"判断入口路径。** 登录层初始是 `hidden`，页面 bootstrap 完成前它同样"不可见"，据此判断会读到未签发的 401。正确做法：等 `#apiStatus` 显示「已连接」**或**登录层确实出现。

**二、等页面骨架存在后再断言。** 早期版本的等待条件是 `!loginScreen.hidden`，但元素不存在时表达式返回 `undefined` 被当成"未隐藏"，脚本立刻开跑并对着空文档断言，`duration_ms: 3` 就是这么来的。现在要求 `#apiStatus` 与 `#loginScreen` 都存在。

**三、点击"成功"不等于操作发生了。** 表单里若有 `required` 字段为空（例如管理员密码复核），Chromium 的原生校验会拦下 `submit` 事件，请求根本不发；Playwright 依然报告 click 成功，界面也毫无变化。这种失败会在**后面的断言**上冒出来，报成"列表里没有东西"，把排查引向服务端。现在的 driver 在点 `#modalSubmit` **之前**先查 `form.querySelector(':invalid')`，当场点名是哪个字段挡住的。

判定是否属于这一类，看 toast：原生校验被拦时 toast **保留上一条文案**（既不成功也不报错）。文案没更新就是"什么都没发生"。

## 断言要用稳定的选择器

`#view-devices .row-head .label` 会取到该视图第一个 `.row-head`（"待审批绑定"），而不是设备列表头。用 DOM 顺序做选择器会在你改布局时悄悄失效。**给被断言的关键节点加 id**（例如 `#deviceHead`），或直接用 `eval` 读计算值。

同理：判断"文字被截断"不要只看截图里的省略号。`datetime-local` 未聚焦时的 `yyyy/mm/…` 是 Chromium 原生占位，并非裁剪；要读 `getBoundingClientRect().width` 才能区分。

## 配合使用

```sh
# 1. 动手：按脚本点到目标页面，顺手留下关键证据
node scripts/dev/drive-console.mjs --spawn --steps .tmp/steps.json --out .tmp/run

# 2. 看：在同一实例上连续观察动画/过渡
node scripts/dev/stream-console.mjs --cdp <drive.json 里的 cdp_port> --seconds 8 --out .tmp/frames
```

## 现成的全页面扫掠

五个页面的所有可操作功能已有一份 175 步的脚本，改界面后先跑它自查：

```sh
node scripts/dev/drive-console.mjs --spawn \
  --steps scripts/e2e/steps/console-full-sweep.json --out .tmp/sweep
```

它自己会先读回管理员密码、先接入并审批一台设备，否则测不到需要复核或需要设备的表单。详见 `scripts/e2e/steps/README.md`。

## 边界

这两个工具只观察和驱动，**不替代**验收套件。真正的验收口径在 `scripts/e2e/`：`node scripts/e2e/run-all.mjs`（web / desktop / windows / cli 四套件）。工具用来定位问题，套件用来判定通过。

工具在非 Windows 平台会因为没有桌面壳而无法工作（`--spawn` 找不到构建产物直接退出 3）。
