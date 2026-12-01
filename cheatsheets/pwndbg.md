# pwndbg for Linux x86-64 CTF pwn

**Scope:** authorized local CTF binaries. Examples use Intel syntax, an executable named `chall`, and a local `libc.so.6` when supplied.

- **GDB** = stock GDB command.
- **pwndbg** = command added or enhanced by pwndbg.
- **shell** = run outside GDB.

Pwndbg evolves quickly. Discover the interface of the installed build instead of trusting an old blog post:

```gdb
version                    # pwndbg: pwndbg/dependency versions
show version               # GDB
help breakrva
help vis_heap_chunks
help search
help tcache
apropos heap               # GDB: discover commands matching a word
apropos context
config                     # pwndbg: inspect configurable settings
```

`help COMMAND` works for both stock and pwndbg commands. Options, aliases, heap heuristics, and heap-command availability can differ by pwndbg release and target glibc.

## 1. Start, stop, and resume

```bash
# shell
gdb -q ./chall
gdb -q ./chall core        # post-mortem; executable must match the core
```

```gdb
set disassembly-flavor intel       # GDB
set pagination off                 # GDB
file ./chall                       # GDB: load executable and symbols
set args alpha beta                # GDB
show args                          # GDB
run                                # GDB; alias: r
run < pattern.bin                  # GDB: stdin from a file
start                              # GDB: temporary breakpoint at main, if known
starti                             # GDB: stop at the first executed instruction
attach 1234                        # GDB: permissions/scope may prevent this
detach                             # GDB
kill                               # GDB: kill the inferior
```

For a stripped PIE, `starti` plus `breakrva` is usually more useful than `start`. `starti` may initially stop in the dynamic loader, not at the executable's entry point.

### Breakpoints and watchpoints

```gdb
break main                         # GDB; alias: b
break vulnerable                   # GDB: requires a usable symbol
break *0x401136                    # GDB: absolute address (non-PIE example)
break *vulnerable+42               # GDB
tbreak *0x401136                   # GDB: delete after first hit
hbreak *0x401136                   # GDB: hardware breakpoint, if supported
info breakpoints                   # GDB; alias: i b
disable 1                          # GDB
enable 1                           # GDB
delete 1                           # GDB
condition 1 $rdi == 0              # GDB: conditional breakpoint
ignore 1 10                        # GDB: ignore the next 10 hits
watch *(unsigned long long *)0x404060   # GDB: write watchpoint
rwatch *(unsigned long long *)0x404060  # GDB: read watchpoint
awatch *(unsigned long long *)0x404060  # GDB: read or write
info watchpoints                   # GDB
```

Watchpoint expressions name storage to watch; replace the example address with a writable address in the target. Hardware watchpoint counts and remote support are target-dependent.

### Execution

```gdb
continue                           # GDB; alias: c
stepi                              # GDB: one instruction, enters calls; alias: si
nexti                              # GDB: one instruction, steps over calls; alias: ni
step                               # GDB: one source line
next                               # GDB: source line, over calls
finish                             # GDB: run until current function returns
until                              # GDB: useful for leaving loops
info program                       # GDB: why/where the inferior stopped
backtrace                          # GDB; alias: bt
```

`si` at `call` follows it; `ni` executes it and stops afterward. A fault at `ret` can mean the saved return address is invalid even though `$rip` still points at `ret`.

### ASLR and PIE are different

```gdb
set disable-randomization on       # GDB: request stable addresses for GDB-run inferiors
show disable-randomization         # GDB
```

- This request can fail because of permissions or container restrictions; GDB may print a warning.
- It does not turn a PIE into a non-PIE, patch a binary, or control a separately launched remote service/core file.
- Non-PIE normally gives fixed executable text addresses, but ASLR can still randomize libc, stack, heap, and loader addresses.
- For reproducible exploitation, use runtime leaks and bases; do not copy a libc/heap/stack address from one run into another.

## 2. Context, registers, disassembly, and memory

### Automatic and manual context

```gdb
context                            # pwndbg: refresh context; alias: ctx
context regs                       # pwndbg: selected context section
context disasm
context code
context stack
context backtrace
regs                               # pwndbg: register view
```

Use `config` and `help set context-sections` for layout options in the installed release. A second terminal can be selected with pwndbg's `context-output` setting, for example `set context-output /dev/pts/2`; discover the setting with `config` first.

### Registers and instructions

```gdb
info registers                     # GDB
info registers rax rbx rsp rip eflags  # GDB
p/x $rax                           # GDB
p/x $rsp                           # GDB
set $rax = 0                       # GDB: changes inferior state
x/10i $rip                         # GDB: raw instruction examine
x/i $rip                           # GDB
disassemble main                   # GDB
disassemble /r main                # GDB: include instruction bytes
nearpc                             # pwndbg: annotated disassembly around $rip
nearpc 20                          # pwndbg: more instructions; see help nearpc
```

Common calling-convention registers on Linux x86-64 SysV: integer/pointer arguments are `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`; the usual integer/pointer return register is `rax`. The stack supplies later arguments. Variadic calls also use `al` for the vector-register argument count.

### Examine memory: stock GDB

```gdb
x/16gx $rsp                        # 16 eight-byte words
x/32bx $rsp                        # 32 bytes in hex
x/4wx $rsp                         # 4 four-byte words
x/s $rdi                           # NUL-terminated string
x/2gx 0x404000
x/8i $rip-16
p/x *(unsigned long long *)$rsp    # GDB expression instead of x/gx
```

`x` format is `x/COUNT FORMAT SIZE ADDRESS`: useful sizes are `b` (1), `h` (2), `w` (4), and `g` (8); useful formats include `x`, `i`, and `s`.

### Annotated memory: pwndbg

```gdb
telescope $rsp 32                  # recursively annotate pointer-like values
telescope $rsp-0x40 24
telescope $rax 8
hexdump $rsp 128                   # bytes plus ASCII
xinfo $rsp                         # mapping/address information
xinfo 0x404000
retaddr                            # pwndbg: candidate return addresses on stack
```

`telescope` is an annotation of memory contents, not proof that every displayed value is a valid live pointer. Verify candidates with `xinfo`, `vmmap`, and `x/`.

### Mappings, sections, and search

```gdb
vmmap                              # pwndbg: process mappings and permissions
vmmap libc                         # pwndbg: filter syntax can vary; help vmmap
info proc mappings                 # GDB: live-process mappings
info files                         # GDB: loaded file/section information
info sharedlibrary                 # GDB: shared objects and symbol status
elfsections                        # pwndbg: ELF section information
xinfo $rip
search 0xdeadbeef                  # pwndbg: search process memory
search -t qword 0xdeadbeef
search -t string "/bin/sh"
```

Search types, mapping filters, limits, endianness, and executable/writable filters are release-dependent; run `help search`. Always confirm a hit's mapping with `xinfo` or `vmmap`. Searching a live target and searching a core are read-only, but the available mappings can differ.

## 3. PIE: runtime bases and offsets

For PIE, an RVA/offset is relative to the main executable's load base:

$$\text{runtime address}=\text{PIE base}+\text{RVA}.$$

Find the RVA offline with disassembly/symbol tools, then use the live base:

```gdb
starti
piebase                            # pwndbg: main executable PIE base
breakrva 0x13a9                    # pwndbg: breakpoint at base + 0x13a9
info breakpoints
continue
```

Replace `0x13a9` with the target's actual RVA. `breakrva` is the important command for stripped PIE binaries; do not add the base a second time. For non-PIE, use the absolute address directly, such as `break *0x401136`.

```gdb
piebase
vmmap
info files
info address main                  # GDB, if main has a symbol
break main                         # GDB relocates symbolic PIE breakpoints
```

`piebase` and `breakrva` need enough runtime state to determine the mapping. Module-selection arguments vary by release; use `help piebase` and `help breakrva` when debugging a library rather than the main executable. `vmmap` is also the sanity check that a computed address lies in the intended mapping.

## 4. De Bruijn patterns, crashes, and cores

The shell `cyclic` executable comes from pwntools; pwndbg also exposes a `cyclic` GDB command. Use a unique pattern to locate overwritten data:

```bash
# shell: pwntools
cyclic 200 > pattern.bin
```

```gdb
run < pattern.bin
info registers
x/i $rip
x/4gx $rsp
telescope $rsp 24
cyclic -l 0x6261616861616761   # pwndbg: replace with the observed value
```

On x86-64, an overwritten noncanonical return address often faults on `ret` before `$rip` becomes the pattern value. In that case, examine the qword at `$rsp` and pass that qword to `cyclic -l`. If a register contains ASCII pattern bytes, `cyclic -l REGISTER_VALUE` can locate it; use `help cyclic` for supported forms.

### Core files

```gdb
gcore chall.core                   # GDB: snapshot a stopped live inferior
```

Or enable OS-generated cores in the launching shell (storage policy is system-specific):

```bash
ulimit -c unlimited
./chall < pattern.bin
# Inspect the resulting core path, or on systemd systems: coredumpctl gdb ./chall
```

```bash
gdb -q ./chall core
```

```gdb
info registers
bt
x/i $rip
x/8gx $rsp
telescope $rsp 32
vmmap
info proc mappings
cyclic -l 0x6261616861616761
```

A core is a snapshot: `run`, `continue`, watchpoint-driven execution, and further allocation tracing are unavailable. Use the matching executable and libraries when possible; build IDs and paths matter more than a library merely being named `libc.so.6`.

## 5. Mitigations, canaries, PLT/GOT, and libc

```gdb
checksec                           # pwndbg: current ELF's mitigations
canary                             # pwndbg: runtime canary discovery via auxv
got                                # pwndbg: GOT view
plt                                # pwndbg: PLT view, when supported for target
info functions                     # GDB
info address puts                  # GDB
p/x &puts                          # GDB: runtime address after libc is loaded
p/x &system
```

```bash
# shell: pwntools equivalent for a file
pwn checksec ./chall
```

- `checksec` inspects ELF properties; it does not prove an exploit is impossible.
- Run `canary` after the process exists. With the usual x86-64 glibc TLS layout, the stack guard can also be examined as `x/gx $fs_base+0x28`; confirm against disassembly rather than assuming every function stores it at `$rbp-8`.
- Under lazy binding, an unresolved GOT slot need not contain the final libc address until its function is called. Full RELRO/BIND_NOW normally resolves eagerly and makes the GOT read-only after relocation.
- A GOT leak is useful only when its corresponding function and libc build are known.

To inspect the supplied libc offline:

```bash
file ./libc.so.6
readelf -Ws ./libc.so.6 | grep -E ' (puts|system)@@'
strings -a -t x ./libc.so.6 | grep '/bin/sh'
```

In GDB, confirm runtime mappings and symbol sources:

At any breakpoint after the dynamic loader has run (for example, use `start` when `main` is known):

```gdb
start
info sharedlibrary
vmmap
p/x &puts
p/x &system
search -t string "/bin/sh"
```

For a matching libc, `libc_base = runtime_puts - puts_symbol_value`; a string/gadget address is `libc_base + file_offset/RVA`, as appropriate. Symbol values and string file offsets are not universally interchangeable with virtual addresses: use ELF section/segment information or pwndbg/pwntools resolution for the supplied build. Never reuse offsets from a different libc.

## 6. Heap, bins, and chunk inspection

Heap commands operate on live process state and are most reliable with matching glibc symbols/debug information. Corrupt metadata can make any visualizer misleading. If a command cannot resolve an arena or heap, check the loaded libc, `help COMMAND`, and the release's heap-configuration options rather than guessing addresses.

```gdb
heap                               # pwndbg: heap/chunk overview
arenas                             # pwndbg: list arenas
arena                              # pwndbg: current/main arena view; see help arena
bins                               # pwndbg: standard bins overview
tcache                             # pwndbg: per-thread tcache view
fastbins                           # pwndbg: fastbins
unsortedbin                        # pwndbg: unsorted bin
smallbins                          # pwndbg
largebins                          # pwndbg
top_chunk                          # pwndbg
vis_heap_chunks                    # pwndbg: visual heap chunk layout
```

Optional arena/address/count arguments have changed between releases; use `help heap`, `help bins`, and the specific command help.

### Inspect one chunk

Immediately after a `malloc` returns, `$rax` is normally the user pointer. For a normal x86-64 glibc chunk, its chunk header begins at `user_pointer - 0x10`:

```gdb
set $p = $rax
x/4gx $p-0x10
malloc_chunk $p-0x10               # pwndbg: expects a chunk address
vis_heap_chunks
telescope $p-0x10 8
```

`malloc_chunk` expects a chunk-header address; it does not automatically subtract the header from an arbitrary user pointer.

A useful breakpoint workflow is: break just after allocation/free, record `$rax` or the argument pointer, then compare `x/`, `malloc_chunk`, `tcache`, and `vis_heap_chunks` before and after the operation.

### glibc-version facts that change what you see

- **Tcache appeared in glibc 2.26.** It is per-thread, and eligible frees normally go there before fastbins/unsorted processing. The common default capacity is seven entries per size class, but build/tunable/version details matter.
- **The tcache key-based double-free check dates from glibc 2.29.** Its representation has changed; do not hardcode a particular key value as a universal detector.
- **Safe-Linking appeared in glibc 2.32.** Tcache and fastbin forward pointers are normally stored as `(field_address >> 12) ^ next`. A raw `x/gx` shows the encoded value; pwndbg bin views commonly decode it.
- An unsorted-bin `fd`/`bk` can disclose an arena-related libc address only when a chunk actually resides there. Not every `free` creates an unsorted chunk: size, tcache state, fastbin eligibility, consolidation, and boundary conditions matter.

For safe-linked tcache/fastbin decoding on applicable glibc versions, if `$p` is the freed user pointer and its first qword is the protected `next`:

```gdb
x/2gx $p
p/x ((unsigned long long)$p >> 12) ^ *(unsigned long long *)$p
tcache
fastbins
```

Validate the decoded pointer with `xinfo` and the bin view. Do not apply this formula to unsorted/small/large-bin links, which use different metadata.

For multithreaded targets:

```gdb
info threads                       # GDB
thread 2                           # GDB: select a thread
bt
tcache                             # inspect the selected thread's tcache
thread apply all bt                # GDB
```

Arenas and tcaches are not interchangeable: selecting the right thread matters for tcache inspection.

## 7. Practical debugging recipes

### ret2win: find the overwrite and validate control

1. Inspect mitigations and locate the target:

   ```gdb
   checksec
   info functions win
   disassemble win                 # if a symbol exists
   disassemble vulnerable
   ```

2. Generate a pattern, crash under GDB, and identify the saved return slot:

   ```gdb
   run < pattern.bin
   x/i $rip
   x/4gx $rsp
   telescope $rsp 24
   cyclic -l 0x6261616861616761   # use the actual observed qword
   ```

3. Break immediately before the vulnerable function's `ret`. Use its absolute address for non-PIE, or for PIE:

   ```gdb
   starti
   piebase
   breakrva 0x14c0                 # example RVA of the ret; replace it
   continue
   x/i $rip
   x/4gx $rsp
   telescope $rsp 12
   si
   x/i $rip
   regs
   ```

4. Set a breakpoint on `win` (symbolic breakpoints handle PIE automatically):

   ```gdb
   break win
   continue
   info registers rdi rsi rdx rsp rbp rip
   x/4i $rip
   bt
   ```

At a normal SysV function entry reached by `call`, `$rsp % 16 == 8`. A ROP chain enters functions via `ret`, and an extra plain `ret` gadget changes alignment by eight bytes; this can fix or cause a later `movaps` crash. Check `p/x $rsp & 0xf` and the actual fault instead of inserting alignment gadgets blindly.

### ret2libc: verify bases, leaks, gadgets, and arguments

1. Break after the program's leak output and identify the leaked pointer:

   ```gdb
   got
   vmmap
   telescope $rsp 32
   info sharedlibrary
   p/x &puts
   p/x &system
   xinfo 0x7ffff7e475a0            # example only; use the leaked address
   ```

2. Derive the base using the **matching** libc:

   ```text
   libc_base = leaked_puts_runtime - puts_symbol_value_in_that_libc
   system     = libc_base + system_symbol_value
   bin_sh     = libc_base + validated_bin_sh_virtual_address_offset
   ```

   Check each result with `vmmap`, `xinfo`, `x/i` for code, and `x/s` for `/bin/sh`. A page-aligned result is a sanity check, not proof of the correct libc.

3. Break on the first gadget and single-step through the chain:

   ```gdb
   x/8gx $rsp
   telescope $rsp 16
   si
   info registers rip rsp rdi
   x/i $rip
   ```

   For a `pop rdi ; ret` gadget, stop on the gadget, inspect the next stack qword (the future `rdi`), then `si` twice and verify `rdi` and the next destination. At `system`, inspect `x/s $rdi`, `$rsp` alignment, and `bt`. A local success does not validate a remote chain unless libc, loader behavior, stack alignment path, and input delivery are equivalent.

4. If the GOT entry is initially unresolved, continue until after the legitimate call, then inspect `got` and the entry again. Do not mistake a PLT resolver address for a libc leak.

### tcache poisoning: observe metadata without trusting raw pointers

1. Break after allocations and save user pointers in convenience variables:

   ```gdb
   set $a = $rax                   # immediately after first malloc returns
   x/4gx $a-0x10
   malloc_chunk $a-0x10
   vis_heap_chunks
   ```

2. Break after the free and inspect the bin plus raw user-area metadata:

   ```gdb
   tcache
   x/4gx $a-0x10
   malloc_chunk $a-0x10
   telescope $a-0x10 8
   vis_heap_chunks
   ```

3. On glibc 2.32 or later, decode the protected `next` and compare it with pwndbg's view:

   ```gdb
   p/x *(unsigned long long *)$a
   p/x ((unsigned long long)$a >> 12) ^ *(unsigned long long *)$a
   tcache
   ```

4. Step over subsequent allocations one at a time. After each return, inspect `$rax`, the tcache head/count, and the chunk header:

   ```gdb
   ni
   p/x $rax
   tcache
   malloc_chunk $rax-0x10
   xinfo $rax
   ```

5. For a claimed fastbin or unsorted-bin transition, explicitly compare `tcache`, `fastbins`, `unsortedbin`, and `vis_heap_chunks` before and after the free. Do not infer the destination from requested size alone.

## 8. Remote debugging

Run gdbserver only on the authorized target. Keep a local copy of the exact executable and, for ret2libc, the exact remote libc/loader.

```bash
# remote shell: launch a new process
gdbserver --once 0.0.0.0:31337 ./chall

# or attach to an existing authorized process
gdbserver --once --attach 0.0.0.0:31337 1234
```

Binding to `0.0.0.0` exposes the debugger to reachable networks; prefer `127.0.0.1` with an authorized tunnel when possible. gdbserver is not a security boundary.

```gdb
# local GDB with pwndbg
set disassembly-flavor intel
file ./chall
set sysroot target:/               # fetch target libraries when supported
target remote 127.0.0.1:31337
info files
info sharedlibrary
vmmap
piebase
break main                         # or use starti/breakrva for a launch setup
continue
```

`target remote` normally attaches to an already started/stopped remote inferior; use `continue`, not `run`. For launching/relaunching through gdbserver, use `target extended-remote` and the installed GDB's `help target extended-remote`, `help set remote exec-file`, and `help run`.

If libraries do not resolve, use a local target rootfs and `set sysroot /path/to/rootfs`; `set solib-search-path /path/to/libs` can supplement symbol discovery. `set disable-randomization` in the local client does not retroactively stabilize an already running service. Check actual mappings every run.

Pwndbg context, `vmmap`, `telescope`, and heap commands are client-side analyses of the remote target. Their availability depends on remote memory/map support and matching libc information.

## 9. Scripted breakpoints and repeatable sessions

### Breakpoint command lists: stock GDB + pwndbg inspection

```gdb
set $hits = 0
break vulnerable
commands
  silent
  set $hits = $hits + 1
  printf "hit=%d rdi=%p rsp=%p\n", $hits, $rdi, $rsp
  regs
  telescope $rsp 12
  continue
end
run
```

Remove `continue` when the script should stop interactively. Commands after `continue` in that list do not run at the same stop.

For a stripped PIE, establish the base first and use `breakrva`; `commands` applies to the most recently created breakpoint when no number is given:

```gdb
starti
breakrva 0x14c0                    # replace with the real RVA
commands
  silent
  printf "at ret, rsp=%p\n", $rsp
  x/6gx $rsp
  telescope $rsp 12
  continue
end
continue
```

### Python breakpoint: conditional side effects, auto-continue

This uses stock GDB's Python API and calls pwndbg only for display:

```gdb
python
class TraceBreakpoint(gdb.Breakpoint):
    def stop(self):
        gdb.execute('printf "rdi=%p rsp=%p\\n", $rdi, $rsp')
        gdb.execute('telescope $rsp 8')
        return False               # False = resume; True = stop

TraceBreakpoint('*0x401136')       # non-PIE example address
end
continue
```

For PIE, prefer `breakrva` plus `commands` unless the script explicitly resolves the runtime base; a hardcoded `0x401136` is not PIE-aware.

### Reusable command files

```gdb
# trace.gdb
set pagination off
set disassembly-flavor intel
file ./chall
break main
run
vmmap
telescope $rsp 24
```

```bash
gdb -q -x ./trace.gdb ./chall
```

Keep exploit-address generation in the exploit script and use GDB scripts for observation/controlled mutation. Re-check runtime bases after every restart; convenience variables containing old runtime addresses do not track ASLR automatically.
