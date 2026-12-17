# xctrace Symbolization for Mac.apk arm64 Guest Libraries

Mac.apk's `arm64-native` path executes Android arm64 ELF libraries directly:
the `.so` files are loaded by the runtime with `mmap()` rather than by macOS
dyld. The generated `lib*.dylib` files are thin Mach-O wrappers; the guest code
is the original Android ELF.

This has two consequences for `xctrace` / Instruments:

- sampled PCs are real runtime host virtual addresses (ASLR-biased), but
  `xctrace` does not know which guest ELF owns them;
- guest libraries have no Mach-O UUID / dSYM in the trace, and the APK
  libraries ship without `.symtab` or DWARF (only `.dynsym` and `.eh_frame`).

There are two supported ways to get symbol names:

| | Offline map (default) | Shadow wrapper (opt-in) |
|---|---|---|
| Extra runtime env | `MACAPK_SYMBOL_MAP=/path/map.tsv` | `MACAPK_ARM64_XCTRACE_MAP=1` |
| Wrapper size | unchanged, compact | larger (reserves guest `__TEXT` span) |
| xctrace UI | raw guest addresses | natively shows wrapper binary + symbols |
| Symbolication | `runtime/scripts/symbolicate_xctrace.py` | built into xctrace/Instruments |
| Recommended for | normal runs, batch/baseline profiling | interactive Instruments exploration |

Both modes use the same symbol source: the guest ELF dynamic symbol table
(`.dynsym` / `.dynstr`, function symbols only). Neither mode has source line
numbers or non-exported local-function names.

---

## Prerequisites

1. Build the runtime:

   ```bash
   bash runtime/scripts/build.sh
   ```

2. Keep the host display awake (and unlocked while recording). A locked macOS
   screen suppresses the MTKView display link, so the game may stop before
   rendering:

   ```bash
   caffeinate -u -t 120 &
   ```

3. For this game/APK, host mouse input works in touch mode:

   ```bash
   export MACAPK_MOUSE_POINTER=0
   export MACAPK_PAUSE_WHEN_HIDDEN=0
   ```

   `MACAPK_PAUSE_WHEN_HIDDEN=0` lets a background/occluded game window keep
   rendering while `xctrace` is attached.

Start the app with the normal launch command, for example:

```bash
runtime/build/bin/macapk-runtime \
  --apk "$HOME/Downloads/dont-starve-together-mod_2.3.1-an1.com.apk" \
  --android-root /tmp/dst231_root
```

Wait until the game reaches the point you want to profile (for example the
main menu, `[MOTD] Done Loading` in the log), then note its PID.

---

## Offline map (default)

This mode keeps the normal compact wrappers and produces a report after
recording. It does not modify the `.trace`.

### 1. Launch with map export enabled

```bash
caffeinate -u -t 120 &

MACAPK_SYMBOL_MAP=/tmp/dst231.symmap \
MACAPK_MOUSE_POINTER=0 \
MACAPK_PAUSE_WHEN_HIDDEN=0 \
runtime/build/bin/macapk-runtime \
  --apk "$HOME/Downloads/dont-starve-together-mod_2.3.1-an1.com.apk" \
  --android-root /tmp/dst231_root \
  > /tmp/dst231.log 2>&1 &
PID=$!
```

`MACAPK_SYMBOL_MAP` appends one section header per loaded guest ELF to the
given TSV file:

```text
# macapk-symbol-map v1 pid=4920 module=libDontStarve.so base=0xa8a70c000 span=17612800
0xa8ad6310c	2112	0x65710c	2	_ZN5cGame6UpdateEf
```

Columns:

```text
start_host_va    size    elf_offset    elf_type    name
```

- `start_host_va = runtime_base + elf_offset` (absolute runtime address);
- `elf_offset` is the ELF `.dynsym` `st_value`;
- `elf_type` is `2` (`STT_FUNC`) or `10` (`STT_GNU_IFUNC`);
- `name` is the original mangled `.dynstr` name.

The table only contains defined, named function symbols from `.dynsym`.
Rows are sorted by address within each module. Duplicate start addresses are
normal C++ aliases (for example `C1`/`C2` constructors or `D1`/`D2` destructors).

Keep `/tmp/dst231.log` as well if you may need the fallback resolver; the
runtime prints the same per-library `mapped, base=... span=...` lines there.

### 2. Record with xctrace

```bash
xcrun xctrace record --template 'Time Profiler' \
  --attach "$PID" --time-limit 5s \
  --output /tmp/dst231.trace
```

You can also profile a longer run with `--time-limit`, or attach manually to
the PID already running. The trace does not need to be symbolicated online.

### 3. Symbolicate the trace offline

Using the map from the same run:

```bash
python3 runtime/scripts/symbolicate_xctrace.py \
  --trace /tmp/dst231.trace \
  --map /tmp/dst231.symmap \
  --format top
```

Output formats:

```bash
# top functions by inclusive/self time
python3 runtime/scripts/symbolicate_xctrace.py \
  --trace /tmp/dst231.trace --map /tmp/dst231.symmap --format top

# indented call tree
python3 runtime/scripts/symbolicate_xctrace.py \
  --trace /tmp/dst231.trace --map /tmp/dst231.symmap --format tree --max-depth 20

# folded stacks for FlameGraph / Speedscope
python3 runtime/scripts/symbolicate_xctrace.py \
  --trace /tmp/dst231.trace --map /tmp/dst231.symmap --format folded \
  > /tmp/dst231.folded

# structured JSON
python3 runtime/scripts/symbolicate_xctrace.py \
  --trace /tmp/dst231.trace --map /tmp/dst231.symmap --format json \
  -o /tmp/dst231.json
```

Useful options:

- `--output /path` writes the report instead of stdout;
- `--top N` controls top-table row count;
- `--max-depth N` controls tree depth;
- `--no-demangle` keeps raw mangled names.

The script accepts either a `.trace` bundle (it calls `xcrun xctrace export`
itself) or an already-exported `time-profile` XML file.

### Fallback: no map file saved

If a trace was recorded without `MACAPK_SYMBOL_MAP`, reconstruct the address
table from the runtime log and the original extracted ELF files:

```bash
python3 runtime/scripts/symbolicate_xctrace.py \
  --trace /tmp/dst231.trace \
  --log /tmp/dst231.log \
  --lib-dir /tmp/dst231/lib/arm64-v8a \
  --format top
```

This reads lines such as:

```text
[arm64-native] libDontStarve.so: mapped, base=0xa8a70c000 span=17612800
```

and looks up `base + st_value` in each `.so` from `--lib-dir`.

### How offline matching works

`xcrun xctrace export` of the `time-profile` table contains raw guest frames
like:

```xml
<frame id="15" name="0x44caff1b7" addr="0x44caff1b7"/>
```

The script computes the guest ELF address:

```text
guest_offset = xctrace_addr - runtime_base
```

and finds the matching `[start, start + size)` row in the map. It then
demangles the `.dynsym` name (using `xcrun llvm-cxxfilt` unless
`--no-demangle` is given). Frames outside any exported symbol remain as
`module+0x...` or unresolved guest addresses.

The trace file itself is never modified; the output is a separate top/tree/
folded/JSON report.

### Offline map limitations

- The map is tied to the process ASLR layout. Regenerate it for every new run
  (or use `--log` with the new run's log and the same ELF files).
- Only `.dynsym` exported functions are named. Local/static functions and
  stripped internal code are not present.
- No source file names or line numbers: the Android ELF has no `.symtab` and
  no DWARF `.debug_info` / `.debug_line`. `.eh_frame` is used for unwinding
  only.
- `xctrace` does not accept a custom perf map / CSV / symbol map to
  re-symbolicate a trace in the Instruments UI. `xctrace symbolicate --dsym`
  only matches Mach-O UUIDs whose symbols lie inside the loaded Mach-O image
  address ranges.

---

## Online shadow wrapper (opt-in, native xctrace UI)

This mode makes guest code appear inside the wrapper Mach-O itself so that
`xctrace` / Instruments recognizes the binary, load address, and function
symbols natively. It is intentionally opt-in because the wrapper's `__TEXT`
reserves the guest mapping span and becomes much larger.

### 1. Launch with shadow wrappers

```bash
caffeinate -u -t 120 &

MACAPK_ARM64_XCTRACE_MAP=1 \
MACAPK_MOUSE_POINTER=0 \
MACAPK_PAUSE_WHEN_HIDDEN=0 \
runtime/build/bin/macapk-runtime \
  --apk "$HOME/Downloads/dont-starve-together-mod_2.3.1-an1.com.apk" \
  --android-root /tmp/dst231_root \
  > /tmp/dst231-shadow.log 2>&1 &
PID=$!
```

On first use, the runtime re-translates the guest libraries (the wrapper cache
identity gets `+xmap=1`, so the cache automatically rebuilds). The log should
show mappings such as:

```text
[arm64-native] libDontStarve.so: mapped at xctrace shadow base=... span=...
```

The wrapper's local symbol table contains guest `.dynsym` exports at
`shadow_base + st_value`; guest ELF bytes are mapped into the wrapper's
reserved `__TEXT,__text` region at load time.

### 2. Record and export

```bash
xcrun xctrace record --template 'Time Profiler' \
  --attach "$PID" --time-limit 5s \
  --output /tmp/dst231-shadow.trace

xcrun xctrace export --input /tmp/dst231-shadow.trace \
  --xpath '/trace-toc/run[@number="1"]/data/table[@schema="time-profile"]' \
  > /tmp/dst231-shadow-profile.xml
```

In the trace / Instruments UI, guest frames now appear under binaries such as
`libDontStarve.dylib` with demangled names like:

```text
cSimulation::Update
cGame::Update
AnimationFile::LoadFile(...)
SDL_main
Java_org_libsdl_app_SDLActivity_nativeRunMain
```

The binary image (wrapper name, load address, UUID) and local symbols are
visible to `xctrace`; no offline post-processing is needed to view names in
the UI.

### 3. Toggle back to default compact wrappers

Unset `MACAPK_ARM64_XCTRACE_MAP` (or set it to `0`) and launch normally. The
cache identity no longer has `+xmap=1`, so the runtime detects the change,
logs `re-translating`, and rebuilds the compact wrappers.

```bash
unset MACAPK_ARM64_XCTRACE_MAP
runtime/build/bin/macapk-runtime --apk ... --android-root ...
```

### Online mode caveats

- Do not leave shadow mode enabled for normal daily launches unless you need
  the larger wrappers; use the offline map for routine profiling.
- The wrapper is still a Mach-O image loaded by dyld, while guest code executes
  from its reserved executable region. Because guest PCs now resolve through
  `dladdr()` to the wrapper, the Bionic JNI shim must classify guest PCs via
  `__macapk_arm64_guest_image_for_pc()` before checking host `dladdr()`;
  otherwise variadic JNI calls mix Bionic and Apple `va_list` ABIs and can
  crash the JVM. This fix is already implemented and automatic.
- Only exported `.dynsym` functions are present as symbols; internal/local
  functions still show as raw addresses or wrapper offsets.
- No DWARF/source-line info, same as offline mode.

---

## Quick comparison and rules of thumb

### Use offline map when

- profiling normal launches without changing wrapper size;
- collecting reproducible benchmark/regression traces;
- running in CI or batch jobs;
- you want top/tree/folded/JSON reports or want to post-process the trace
  yourself.

### Use shadow mode when

- you want to browse the call tree interactively in Instruments/xctrace UI
  with guest function names directly;
- you are doing one-off deep performance exploration;
- the wrapper size increase is acceptable.

### Never expect

- `xctrace symbolicate --dsym` to resolve ordinary `arm64_native` guest
  addresses (they are outside any loaded Mach-O image range);
- `/tmp/perf-<pid>.map` to be consumed by xctrace;
- source line numbers or local static function names from these APK ELFs.

For a full list of runtime switches used above:

```text
MACAPK_SYMBOL_MAP=/path/map.tsv      export absolute guest function map (offline)
MACAPK_ARM64_XCTRACE_MAP=1           enable shadow wrappers (online/native)
MACAPK_MOUSE_POINTER=0               host mouse as touch events for this game
MACAPK_PAUSE_WHEN_HIDDEN=0           keep rendering when window is occluded
```
