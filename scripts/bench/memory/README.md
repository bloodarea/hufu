# Memory benchmark

This harness measures the existing `internal/proxy` streaming handler in a separate Go server process. It does not use the production hufud resource/tunnel dispatcher. The Python process owns the upstream HTTP fixture, streamed tar generation, four downstream clients, SHA-256 checks, and OS sampling; those allocations are excluded from the measured server PID.

Run from the repository root on Windows with Go and Python 3 on PATH:

```bash
python scripts/bench/memory/run.py load
python scripts/bench/memory/run.py idle
```

The commands write raw JSON/JSONL under `docs/internal/m4-02-evidence/` and remove their isolated temporary binaries, databases, identities and WebView2 profiles. Existing evidence files for the selected mode are overwritten when rerun; archive evidence first if comparing runs. The desktop measurement launches a real visible Hufu window. No production data or user profile is used; child `LOCALAPPDATA` and service data paths point into the temporary directory.

`load` transfers four simultaneous valid, uncompressed USTAR archives for each of 32, 200, 400 and 200 MiB of file content per stream. Every stream adds a 512-byte tar header and 1024-byte trailer. Each client checks the exact byte count and SHA-256. A fixture barrier synchronizes each group of four; the proxy also measures maximum active requests. This is a transport tarball workload, not npm extraction or Git pack decoding. A freshly generated synthetic PAT is injected only by the server adapter and validated by the external fixture. This adapter does not simulate an ACL or device enrollment success.

Go HeapAlloc and relevant MemStats fields are sampled through benchmark-only loopback HTTP endpoints every 250 ms. Full before/end/natural-recovery/post-GC MemStats snapshots are saved separately. The load phase never forces GC. Each round is followed by five seconds of natural recovery and an explicitly labeled forced-GC observation lasting three seconds. No forced OS working-set trim or `debug.FreeOSMemory` is used. A finite set of rounds can show observed retention behavior, not universally prove absence of memory leaks.

Windows RSS is `GetProcessMemoryInfo.WorkingSetSize`, including resident shared pages. PrivateUsage is separately recorded as private committed bytes; it is not RSS. Component baseline is the median of samples between seconds 3 and 8. The strict workload comparison is peak RSS minus this baseline, with a 32,000,000-byte threshold. Raw values remain bytes; reports may convert to MiB (2^20 bytes).

`idle` builds and launches the actual `cmd/hufud` executable twice: with `-tags nogui --web`, and without `nogui` for the Windows desktop. Each is observed for 60 seconds at approximately 500 ms intervals; the last 15 seconds form the reported steady window. Windows Toolhelp snapshots associate descendants by the measured parent's PID. Main process, WebView2 descendants and the full descendant tree are recorded separately. Summing Working Sets can double-count shared pages and is reported as an aggregate, not unique physical RAM. Child command lines are never collected. No external browser is started for the headless run.

The ordinary shutdown path is a console `CTRL_BREAK_EVENT` to a new process group, delivered to Go as `os.Interrupt`. A failure triggers explicit cleanup and is recorded; any surviving owned child PIDs are terminated and listed in cleanup evidence. Startup peaks are separate from the steady window. The approximate 25 MB target is an optimization goal, not an SLA.
