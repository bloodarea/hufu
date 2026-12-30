"""Render M4-02 evidence into a Markdown report and numeric CSV curves."""
import csv, datetime, json, pathlib, statistics
ROOT=pathlib.Path(__file__).resolve().parents[3]
D=ROOT/'docs/internal/m4-02-evidence'
def read(name): return json.loads((D/name).read_text(encoding='utf-8'))
def mib(n): return f'{n/1048576:.3f}'
def link(label,name): return f'[{label}](<m4-02-evidence/{name}>)'
s=read('component-summary.json');snap=read('component-memstats.json')
rows=[json.loads(line) for line in (D/'component-samples.jsonl').read_text(encoding='utf-8').splitlines()]
with (D/'component-curve.csv').open('w',encoding='utf-8',newline='') as f:
    w=csv.writer(f);w.writerow(['seconds','phase','rss_bytes','private_bytes','heap_alloc_bytes','heap_inuse_bytes','heap_sys_bytes','total_alloc_bytes','num_gc','active','completed','bytes_written'])
    for r in rows:
        g=r['go'];o=r['os'];w.writerow([r['seconds'],r['phase'],o['rss'],o['private_bytes'],g['heap_alloc'],g['heap_inuse'],g['heap_sys'],g['total_alloc'],g['num_gc'],g['active'],g['completed'],g['bytes_written']])
intervals=[b['seconds']-a['seconds'] for a,b in zip(rows,rows[1:])]
ospeak=max(r['os']['peak_working_set'] for r in rows)
checks=dict(rounds=len(s['rounds']),all_four_concurrent=all(r['max_active']>=4 for r in s['rounds']),all_transfer_verified=all(len(r['clients'])==4 and all(c['bytes']==r['payload_mib_per_stream']*1048576+1536 and c['status']==200 for c in r['clients']) for r in s['rounds']),sampled_rss_delta_under_32MB=s['rss_delta_under_32MB'],lifetime_peak_rss_bytes=ospeak,lifetime_peak_delta_bytes=ospeak-s['baseline_rss'],os_lifetime_peak_delta_under_32MB=ospeak-s['baseline_rss']<32000000,samples=len(rows),sample_interval_seconds=dict(min=min(intervals),median=statistics.median(intervals),max=max(intervals)),authorized=s['fixture_authorized'],auth_failures=s['fixture_auth_failures'])
(D/'checks.json').write_text(json.dumps(checks,indent=2),encoding='utf-8')
assert checks['rounds']==4 and checks['all_four_concurrent'] and checks['all_transfer_verified']
assert checks['sampled_rss_delta_under_32MB'] and checks['os_lifetime_peak_delta_under_32MB']
assert checks['authorized']==16 and checks['auth_failures']==0
text=['# M4-02 流式内存压测与常驻内存测绘','',
'状态：**PARTIAL（部分完成）**。组件级真实流式代理负载已执行；生产 runtime 端到端因 dispatch 尚未接线而 NOT RUN。常驻内存独立测量真实可执行文件，不把组件 harness 的内存当作 hufud 常驻内存。',
'',f'生成时间：{datetime.datetime.now().astimezone().isoformat()}。执行者 executor-22，任务 M4-02 / task-27。仅新增 scripts/bench/memory 与 docs/internal 证据，未修改 internal、cmd、web 源码。','',
'## A. 组件级压测（已完成）','',
'直接驱动生产 `internal/proxy` 真实 handler；独立 Go 服务进程执行转发。上游 USTAR fixture 与四个客户端位于外部 Python 进程，生成、读取与 SHA-256 的内存不混入服务端测量。服务端持有随机 synthetic PAT，适配器只在转发时注入，上游校验；客户端没有 PAT。这是明确的 benchmark 适配器，不代表生产 ACL、注册、隧道或凭据装配已集成。','',
'四轮每流文件内容分别为 32、200、400、200 MiB，每轮四流同步起跑。载荷为有效未压缩 USTAR 归档：512 字节头 + N 字节文件内容 + 1024 字节结束块。每流逐块产生 / 读取，不创建大文件，不一次性装入内存。每个客户端核对 HTTP 200、实际字节数和完整 SHA-256；重复相同零填充是为了测转发的字节规模，不测 Git 解包 / npm 解压或带宽压缩。','',
'### RSS 与 HeapAlloc 曲线摘要','',
f'基线取第 3–8 秒采样中位数：RSS **{mib(s["baseline_rss"])} MiB**，HeapAlloc **{mib(s["baseline_heap_alloc"])} MiB**。','',
'| 每流载荷 × 并发 | 总内容量 | 耗时 s | RSS 峰值 MiB | RSS 增量 MiB | HeapAlloc 峰值 MiB | Heap 增量 MiB | 实测最大并发 |',
'| --- | --- | --- | --- | --- | --- | --- | --- |']
for r in s['rounds']:
    text.append(f'| {r["payload_mib_per_stream"]} MiB × 4 | {r["payload_mib_per_stream"]*4} MiB | {r["duration_seconds"]:.3f} | {mib(r["rss"]["max"])} | {mib(r["rss_peak_delta"])} | {mib(r["heap_alloc"]["max"])} | {mib(r["heap_peak_delta"])} | {r["max_active"]} |')
text+=['',f'所有负载采样的 RSS 增量均小于 **32,000,000 bytes（30.518 MiB）**。Windows 内核自进程启动累计的 PeakWorkingSetSize 为 **{mib(ospeak)} MiB**，比基线增加 **{mib(ospeak-s["baseline_rss"])} MiB**，也低于同一界值；该指标补充了定时采样可能漏掉瞬时峰值的限制。','',
f'本次共 {len(rows)} 个样本。请求采样间隔 250 ms，实测间隔 min/median/max 为 {min(intervals):.3f}/{statistics.median(intervals):.3f}/{max(intervals):.3f} s。上游有效 PAT 校验请求 {s["fixture_authorized"]} 次，失败 {s["fixture_auth_failures"]} 次；四轮均观测到四并发。','',
'### 回落与 MemStats 前后快照','',
'每轮完成后先观察 5 秒自然回落，再显式触发一次 runtime.GC 并观察 3 秒。负载期间不强制 GC，也没有调用 debug.FreeOSMemory 或 TrimWorkingSet。TotalAlloc 是累计分配，增长不等于活跃堆滞留；主要比较 HeapAlloc、HeapObjects 和 RSS。','',
'| 快照 | HeapAlloc MiB | HeapInuse MiB | HeapSys MiB | HeapObjects | NumGC | TotalAlloc MiB |',
'| --- | --- | --- | --- | --- | --- | --- |']
for key,v in snap.items():
    text.append(f'| {key} | {mib(v["heap_alloc"])} | {mib(v["heap_inuse"])} | {mib(v["heap_sys"])} | {v["heap_objects"]} | {v["num_gc"]} | {mib(v["total_alloc"])} |')
text+=['','有限次运行只能支持「未观察到滞留」，不能作为「无泄漏」的普适证明。此次 32→200→400 MiB 的载荷变化与重复 200 MiB 回访用于观察是否出现载荷线性放大及跨轮累积；结论限于本次回执与时长。','',f'200→400 MiB 每流载荷翻倍时，HeapAlloc 峰值从 {mib(s["rounds"][1]["heap_alloc"]["max"])} 增至 {mib(s["rounds"][2]["heap_alloc"]["max"])} MiB，仅增加 {mib(s["rounds"][2]["heap_alloc"]["max"]-s["rounds"][1]["heap_alloc"]["max"])} MiB；没有观测到与新增 800 MiB 总载荷同量级的堆增长。两次 200 MiB 轮次的 post-GC HeapAlloc 分别为 {mib(snap["load-1-200MiB-post-gc"]["heap_alloc"])} / {mib(snap["load-3-200MiB-post-gc"]["heap_alloc"])} MiB。','',
'### 时间曲线采样摘录','',
'| 秒 | 阶段 | RSS MiB | HeapAlloc MiB | 活跃流 | 已转发 MiB |','| --- | --- | --- | --- | --- | --- |']
next_t=0
for r in rows:
    if r['seconds']>=next_t:
        text.append(f'| {r["seconds"]:.3f} | {r["phase"]} | {mib(r["os"]["rss"])} | {mib(r["go"]["heap_alloc"])} | {r["go"]["active"]} | {mib(r["go"]["bytes_written"])} |');next_t+=10
text+=['',link('完整 250 ms 曲线 CSV','component-curve.csv')+'；'+link('原始 JSONL','component-samples.jsonl')+'；'+link('完整 MemStats 前后快照','component-memstats.json')+'；'+link('逐流校验回执','component-rounds.json')+'；'+link('汇总数据','component-summary.json')+'；'+link('自动断言结果','checks.json')+'。','',
'## B. 生产运行时端到端（NOT RUN）','',
'检查时 internal/runtime/runtime.go 的 serveTunnelConnection 明确写明未注册 resource dispatch adapter，并立即关闭收到的 control/proxy stream。该路径目前不能承载 PAT 业务压测。队长已确认由 S-CTLDISP / task-26 接线；本任务不得修改源码，因此没有绕过生产安全门制造端到端通过。','',
'解锁条件：task-26 完成并通过集成验收，之后以真实设备、显式 ACL 和 PAT provider 配置通过正式隧道重复 ≥4 × ≥200 MiB，并重新采集生产进程指标。当前组件数据不能替代该结果。','',
'## C. 常驻内存测绘','']
idlefile=D/'idle-summary.json'
if idlefile.exists():
    idle=json.loads(idlefile.read_text(encoding='utf-8'))
    text+=['实际构建并启动 cmd/hufud。采样策略为每 500 ms 观察、45–60 秒取稳态；实际持续时间以各模式下表为准，提前退出不计作稳态完成。首次运行使用随机 KEK 与随机口令的显式加密身份文件，临时配置与 WebView2 profile 均隔离。~25 MB 是待测优化目标，不是 SLA。','',
'| 模式 / 层 | 稳态 RSS min MiB | median MiB | p95 MiB | max MiB |','| --- | --- | --- | --- | --- |']
    for mode,v in idle.items():
        if not v['steady_main_rss']: continue
        for label,key in [('主进程','steady_main_rss'),('WebView2 子进程汇总','steady_webview_rss'),('完整进程树汇总','steady_tree_rss')]:
            x=v[key]
            if x: text.append(f'| {mode} {label} | {mib(x["min"])} | {mib(x["median"])} | {mib(x["p95"])} | {mib(x["max"])} |')
        text+=[]
    if 'nogui' in idle and idle['nogui']['steady_main_rss']:
        x=idle['nogui']['steady_main_rss']['median'];text+=['',f'无头主进程稳态中位数为 {x:,} bytes（{mib(x)} MiB / {x/1000000:.3f} MB），相对约 25 MB 目标为 {x/25000000:.2f} 倍。目标只是优化参考，不能据此宣称满足或违反 SLA。']
    text+=['','| 模式 | 观测秒数 | 样本数 | 采样期主进程峰值 MiB | WebView2 最大进程数 | 稳态主进程 PrivateUsage median MiB |','| --- | --- | --- | --- | --- | --- |']
    for mode,v in idle.items():
        if not v['steady_main_rss']: continue
        p=v['steady_main_private_bytes'];text.append(f'| {mode} | {v["observed_seconds"]:.3f} | {v["samples"]} | {mib(v["startup_peak_main_rss"])} | {v["max_webview_count"]} | {mib(p["median"]) if p else "无稳态样本"} |')
    for mode,v in idle.items():
        if not v['steady_main_rss']:
            text+=['','**桌面版 BLOCKED：无法进入稳态，因此无法报告桌面主进程及 WebView2 子进程的常驻内存，不给出任何桌面内存数字。** 实际 desktop binary 构建 exit 0，但运行 exit 1；未形成有效 WebView2 进程树。原日志：','', '```text','[WebView2 Error] failed to create WebView2 environment: HRESULT 0xffffffff800401f0','CO_E_NOTINITIALIZED','stack: cmd/hufud/desktop_windows.go:17 goroutine → gui.RunDesktop → Wails','```','',link('桌面启动失败原始日志','desktop-stdout.log')+'。由队长另派修复，完成后重测桌面主进程与 WebView2 分层 RSS。本任务不修改源码。']
            continue
        raw=[json.loads(line) for line in (D/(mode+'-samples.jsonl')).read_text(encoding='utf-8').splitlines()]
        with (D/(mode+'-curve.csv')).open('w',encoding='utf-8',newline='') as f:
            writer=csv.writer(f);writer.writerow(['seconds','main_rss_bytes','webview_rss_bytes','tree_rss_bytes','main_private_bytes','webview_count'])
            for row in raw: writer.writerow([row['seconds'],row['main_rss'],row['webview_rss'],row['tree_rss'],row['main_private_bytes'],sum(p['name'].lower()=='msedgewebview2.exe' for p in row['processes'])])
        if not v['steady_main_rss'] or v['steady_main_rss']['median']<=0:
            text+=['',mode+' 未取得有效主进程稳态样本，不作稳态完成结论。']
        if mode=='desktop' and not v['max_webview_count']:
            text+=['','桌面版没有观测到 WebView2 子进程，初始化未完成；不能把该情况下的 0 当作桌面内存需求。']
    text+=['','RSS 使用 Windows WorkingSetSize；包括 resident shared pages。PrivateUsage 是私有提交量，单独记录，不能混称 RSS。WebView2 依据 Toolhelp 的父子 PID 关系统计，本任务不读取进程命令行。多个 Working Set 相加可能重复计算共享页，进程树汇总不等于唯一物理 RAM。无头未开外部浏览器。桌面采样不做管理员登录或业务交互，也不据进程存在断言管理页面已正确渲染。','',link('常驻测量汇总','idle-summary.json')+'；'+link('nogui 原始曲线','nogui-samples.jsonl')+'；'+link('桌面原始曲线','desktop-samples.jsonl')+'；'+link('nogui CSV','nogui-curve.csv')+'。']
else:
    text+=['**BLOCKED**：首次构建遇到共享工作区 task-23 在途编辑，runtime.go undefined bus / kill_switch.go 未使用 credentials 导入。未启动服务，不提供虚构常驻数值。等待源码负责人确认后再测。']
text+=['','## 复跑、清理与限制','',
'运行 `python scripts/bench/memory/run.py load` 和 `python scripts/bench/memory/run.py idle`；完成后用 `python scripts/bench/memory/report.py` 生成本文与 CSV。要求 Windows、Go、Python，工具不安装依赖。脚本位于 [压测目录](<../../scripts/bench/memory/README.md>)。','',
'服务只监听随机 loopback 端口，临时测试凭据不记录到证据。服务用 CTRL_BREAK_EVENT 经 Go os.Interrupt 关闭；具体退出码、存活子进程与必要的强制清理见 '+link('组件清理','component-cleanup.json')+' 与 '+link('空载清理','idle-cleanup.json')+'。首次并发编译失败回执保留在 '+link('首次构建失败','initial-build-nogui-failure.json')+'；后续成功构建不能抹掉该事实。','',
'本任务仅对 Windows 宿主采样，不声称 Linux/macOS 内存通过。HeapAlloc/MemStats 是组件服务器的 Go 堆观测；真实 hufud binary 无受支持的 MemStats 端点，其常驻测绘仅采用独立 OS 指标，未把组件堆曲线伪装为 binary 内存。']
(ROOT/'docs/internal/m4-02-memory.md').write_text('\n'.join(text)+'\n',encoding='utf-8')
print(json.dumps(dict(component_checks=checks,idle_status='nogui measured; desktop BLOCKED at WebView2 initialization' if idlefile.exists() else 'BLOCKED'),ensure_ascii=True,indent=2))
