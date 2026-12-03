# 1. Binary and exploitation foundations

Every exploit in this repo comes down to one question: which bytes does the program trust, and what does it do with them? This chapter covers what you need to answer that: registers, the calling convention, stack frames, and the mitigations that get in your way.

> **Prefer to learn by breaking things?** Run `python3 tutorial.py guide ret2win` after setup and get your first `RET2WIN_OK` now. Come back here when the guide mentions something you don't recognise.

## 1.1 The machine model that matters

A native program executes bytes as instructions. The instruction pointer (`RIP`) selects the next instruction; the stack pointer (`RSP`) tracks call frames and return addresses; general registers carry arguments and temporary values. Corrupting data becomes exploitation when that data later controls a pointer, size, lifetime decision, format directive, or return address.

This tutorial targets **little-endian x86-64 SysV on Linux**. Other architectures use the same ideas but different registers, gadgets, frame layouts, and alignment.

### SysV function-call ABI

| Item | Location/rule |
|---|---|
| Integer/pointer arguments 1–6 | `RDI`, `RSI`, `RDX`, `RCX`, `R8`, `R9` |
| Return value | `RAX` (`RDX:RAX` for some wide values) |
| Instruction pointer | `RIP`; cannot be loaded directly with `mov` |
| Stack pointer/base pointer | `RSP` / `RBP` (frame pointers are optional in optimized code) |
| Callee-saved registers | `RBX`, `RBP`, `R12`–`R15` |
| Caller-saved registers | `RAX`, `RCX`, `RDX`, `RSI`, `RDI`, `R8`–`R11` |
| Stack alignment | Immediately before `call`, `RSP` is 16-byte aligned; at function entry, `RSP % 16 == 8` because `call` pushed 8 bytes |
| Syscall arguments | `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9`; syscall number in `RAX` |

A normal `call f` pushes the following instruction's address. `f` eventually executes `ret`, which pops that address into `RIP`. A stack overflow replaces the saved return address with a chosen code address; a ROP chain replaces the following stack words with more gadget addresses and arguments.

## 1.2 Stack-frame layout

Compile the labs with frame pointers and no optimization so the layouts are stable. For this function:

```c
void vuln(void) {
    char buf[32];
    read(0, buf, 0x100);  /* 256 bytes into 32 bytes */
}
```

GCC commonly reserves `0x20` bytes for `buf`, then saves `RBP` and `RIP` as follows:

| Offset from `buf` | Size | Value |
|---:|---:|---|
| 0 | 32 | Buffer |
| 32 | 8 | Saved `RBP` |
| 40 | 8 | Saved `RIP` |
| 48 onward | variable | Caller's stack data |

The overflow needs **40 padding bytes**, not 32. Do not treat that number as universal: compiler version, optimization, local variables, alignment, stack protector, and architecture all change it. Verify with disassembly, a cyclic pattern, or both.

With a stack canary, a typical frame inserts the canary before saved `RBP`:

| Offset in the `canary` lab | Value |
|---:|---|
| 0 | 32-byte buffer |
| 32 | Padding to the canary slot |
| 40 | 8-byte stack canary |
| 48 | Saved `RBP` |
| 56 | Saved `RIP` |

Overwriting the canary with the exact leaked value preserves the check; corrupting saved `RBP` is usually acceptable when the exploit never returns through the caller normally.

## 1.3 ELF, sections, PLT, and GOT

An ELF contains file headers, program headers used by the loader, and section metadata useful for analysis. Important regions:

| Region | Purpose | Exploitation relevance |
|---|---|---|
| `.text` | Executable code | Gadgets and function offsets |
| `.rodata` | Constants/strings | `/bin/sh`, format strings, constants |
| `.data` | Initialized writable globals | Arbitrary-write targets |
| `.bss` | Zero-initialized writable globals | Fake structures, staging data, writes |
| `.got` / `.got.plt` | Resolved/imported addresses | Libc leaks; overwrite under partial RELRO |
| `.plt` | Linker trampolines | Call an imported function without knowing libc base |

For a dynamically linked call such as `puts("x")`, the binary initially calls `puts@plt`. Lazy binding resolves the symbol and stores its actual libc address in a GOT entry. Later calls use that address directly.

```text
binary code → puts@plt → puts@got → libc puts
```

Two consequences drive ret2libc:

1. `puts(puts@got)` prints the resolved pointer as a string until a NUL byte, leaking several address bytes.
2. Subtracting `puts`'s offset in the **matching libc** yields libc's load base.

Full RELRO resolves relocations eagerly and makes GOT pages read-only. Partial RELRO generally leaves the lazy-binding GOT writable. NX controls instruction execution, not whether data pages can be written.

## 1.4 Mitigations and what they actually stop

| Mitigation | Mechanism | What remains possible |
|---|---|---|
| NX (`GNU_STACK RW`, not `RWE`) | Stack data is not executable | ROP, ret2libc, syscall-oriented programming, ORW |
| Stack canary | Random per-process value checked before return | Leak and preserve it; exploit a different write; sometimes brute-force forked children |
| ASLR | Randomizes stack, heap, shared-library and often executable mappings | Leak addresses; partial overwrite; brute force in favorable services |
| PIE | Main executable has a randomized base | Leak any known code/data pointer and use relative offsets |
| Partial RELRO | Some relocation data protected; lazy GOT usually writable | GOT overwrite |
| Full RELRO + BIND_NOW | GOT relocated early and made read-only | Non-GOT control targets |
| FORTIFY_SOURCE | Checked libc wrappers for known object sizes | Other bugs and unchecked paths remain |
| CET/IBT/shadow stack | Constrains indirect branches or returns where hardware/runtime enforce them | Data-only attacks and valid-target strategies; verify actual enforcement |
| seccomp | Filters syscalls | Allowed-syscall ROP, commonly ORW |

`pwn checksec` reports ELF declarations. It does not prove kernel/hardware enforcement of every feature. A static binary has no external libc GOT to leak; look for embedded syscall gadgets and known code instead.

## 1.5 Reconnaissance workflow

```mermaid
flowchart TD
    A[Identify binary and runtime] --> B[Record mitigations]
    B --> C[Map inputs and object lifetimes]
    C --> D[Find a memory-safety bug]
    D --> E[Measure the primitive in pwndbg]
    E --> F{Enough address knowledge?}
    F -- No --> G[Build a leak]
    G --> E
    F -- Yes --> H[Build write or control-flow primitive]
    H --> I[Reach win, shell, or ORW]
    I --> J[Test locally and against matching remote runtime]
```

Start with exact commands:

```bash
file challenge
pwn checksec challenge
ldd challenge
readelf -hW challenge
readelf -lW challenge
readelf -sW challenge | less
readelf -rW challenge
objdump -d -M intel challenge > /tmp/challenge.asm
strings -a -t x challenge | less
```

Useful GDB startup:

```bash
gdb -q ./challenge
```

```gdb
set disassembly-flavor intel
set pagination off
start
checksec
vmmap
context
```

`start` is a GDB command that runs to a temporary breakpoint at `main`; a stripped or unusual binary may need `starti` instead. Pwndbg displays registers, disassembly, and stack automatically after stops.

## 1.6 Find overflow offsets with cyclic patterns

A De Bruijn cyclic pattern has nonrepeating fixed-length subsequences. When a crash shows part of the pattern in `RIP` or at `RSP`, pwntools recovers its offset.

Generate and send a pattern:

```bash
python3 - <<'PY'
from pwn import *
context.arch = 'amd64'
open('/tmp/pattern', 'wb').write(cyclic(200))
PY
gdb -q ./challenge
```

```gdb
run < /tmp/pattern
# Inspect RIP and the stack after SIGSEGV.
x/24gx $rsp
cyclic -l 0x<value-at-rsp>
```

On x86-64, a noncanonical overwritten address may fault on `ret` while `RIP` still points at `ret`; the overwritten return address is then at `RSP`, not necessarily in `RIP`. Read the value and look it up instead of assuming the crash register.

Pwntools-only workflow:

```python
from pwn import *
context.binary = elf = ELF('./challenge', checksec=False)
io = process(elf.path)
io.sendline(cyclic(200))
io.wait()
core = Corefile(io.corefile)
print(hex(core.fault_addr))
print(cyclic_find(core.read(core.rsp, 8)))
```

Core generation depends on `ulimit -c`, the system core pattern, permissions, and pwntools support. Use the debugger if no core is available.

## 1.7 Address arithmetic

Define offsets relative to a module base:

```text
absolute address = module base + symbol offset
module base      = leaked absolute address - symbol offset
```

Pwntools applies `ELF.address` to subsequent `sym`, `got`, `plt`, and gadget lookups:

```python
elf.address = leaked_main - elf.sym.main
log.info(f'PIE base = {elf.address:#x}')
```

Save the offset before rebasing when needed:

```python
main_offset = elf.sym.main
elf.address = leak - main_offset
```

Do the same for libc:

```python
libc.address = leaked_puts - libc.sym.puts
system = libc.sym.system
bin_sh = next(libc.search(b'/bin/sh\0'))
```

If `ELF.address` was already set, setting it a second time uses current relocated values. Rebase once per run, or restore the original base before recalculating.

## 1.8 Build primitives deliberately

Classify every vulnerability by what it gives you:

| Bug | Common primitive | Common escalation |
|---|---|---|
| Stack overflow | Saved-RIP control | ROP chain |
| Format string | Positional reads and `%n` writes | PIE/libc leak, GOT/global overwrite |
| Heap overflow | Adjacent chunk metadata/data corruption | Overlap, poisoned bin, forged size |
| UAF | Read/write/reallocate stale object | Leak, vtable/function-pointer hijack, bin poisoning |
| Double free | Same chunk inserted twice | Duplicate allocations or poisoned freelist |
| OOB index | Relative read/write | Leak or corrupt a chosen neighboring object |
| Uninitialized memory | Disclosure or attacker-influenced stale data | Pointer leak/type confusion |
| Integer truncation/sign error | Undersized allocation or excessive copy | Overflow/OOB |

A reliable exploit often combines two bugs: a format-string leak followed by an overflow, or a UAF leak followed by a UAF write. Do not force a shell when printing a lab's success marker proves the same control-flow primitive more clearly.

## 1.9 Local versus remote runtime

Local success with the wrong libc proves only gadget logic. Remote reliability requires matching:

- libc and dynamic loader (`ld-linux-x86-64.so.2`);
- architecture and endianness;
- protocol prompts and buffering;
- allocator version and tunables;
- seccomp policy and available files;
- connection lifecycle (fork, exec, timeout, one process per connection).

Tools such as `pwninit` can patch a challenge to use a supplied loader/libc with `patchelf`. Keep an unmodified copy and record hashes. If no remote libc is supplied, identify it from several leaks using a libc database, then verify a second symbol's offset.

Disable ASLR only inside your debugging session when useful:

```gdb
set disable-randomization on
```

Some containers prohibit GDB from changing randomization. That is an environment limitation, not a reason to hardcode observed addresses into the exploit.

## 1.10 Compact glossary

| Term | Working definition |
|---|---|
| Primitive | A capability derived from a bug, such as reading memory, writing memory, or controlling RIP |
| Gadget | A short existing instruction sequence, usually ending in `ret`, reused as one ROP step |
| ROP | Return-oriented programming: chaining gadgets and function calls through controlled stack words |
| PIE | Position-independent executable; the main binary loads at a randomized base under ASLR |
| ASLR | Address-space layout randomization for mappings such as the stack, heap, libc, and PIE |
| NX | Non-executable data pages; forces reuse of code unless another executable region is available |
| Canary | A per-process value checked before a protected function returns |
| RELRO | Relocation read-only hardening; full RELRO normally prevents later GOT writes |
| PLT / GOT | Dynamic-linking trampolines and their resolved function-pointer slots |
| UAF | Use-after-free: accessing an object through a stale pointer after its lifetime ends |
| tcache | glibc's per-thread cache of small freed chunks |
| Safe-linking | glibc's XOR-based protection for singly linked heap forward pointers |
| ORW | Open/read/write ROP used to disclose a file when a shell is unavailable |
| SROP | Sigreturn-oriented programming: restoring a forged register frame through `rt_sigreturn` |

When a write-up uses an unfamiliar term, translate it into a concrete operation: which memory is accessed, which register changes, and what trusts that value next?
