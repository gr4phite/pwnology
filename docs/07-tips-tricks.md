# 7. Practical tips and tricks

Most broken exploits aren't broken because of the technique. They're broken by a stray newline, a short read, or the wrong libc. This chapter collects those small details. Open it when something should work and doesn't.

## Reduce the problem

- Prove the smallest primitive first. If a ROP chain fails, test whether saved RIP reaches its first gadget before debugging the final syscall.
- Keep a known-good payload. After every change, record whether you changed an offset, address, protocol step, or runtime.
- Prefer a marker such as `echo PWNED` over an interactive shell during development. It gives scripts a deterministic success condition.
- Use the supplied challenge files. A different libc, loader, compiler, or allocator can invalidate otherwise correct offsets.

## Input and output traps

### Newlines are bytes too

`sendline` appends `0x0a`. That is correct for line-based input but may corrupt an exact-length binary write. Use:

```python
io.send(data)                  # Exact bytes
io.sendlineafter(b'name: ', data)  # Line-oriented prompt
io.send(data)                  # Raw fixed-length menu data
```

Conversely, a single `read` may return less than requested. Do not assume one `send` equals one target `read`; synchronize on prompts or introduce an application-level stage marker.

### Binary data is not text

```python
raw = io.recvn(8)
address = u64(raw)

text = io.recvline().strip()
address = int(text, 16)
```

Do not UTF-8-decode pointer bytes. If a C-string leak is short, zero-extend only after understanding why it stopped:

```python
puts = u64(io.recvline().strip().ljust(8, b'\0'))
```

### Bad bytes depend on the input function

A NUL is not universally a bad byte. `read` accepts it; string operations may stop there. A newline matters to `fgets` and line-oriented protocols, not to a fixed-size binary read. Identify the actual parser before building a bad-character list.

## Stack and ROP reliability

- Recalculate offsets after changing compiler flags, source, architecture, or optimization. `-O2` can remove frame pointers and rearrange locals.
- A crash at `ret` with a noncanonical stack value often means saved RIP was overwritten correctly but contains the wrong address. On amd64, `RIP` may still point to `ret`.
- If a valid libc function crashes at `movaps`, inspect `RSP % 16`. One plain `ret` changes alignment by eight bytes.
- Build `ROP(libc)` **after** setting `libc.address`, or gadgets may retain the wrong base.
- Give `system` a continuation. Returning into whatever follows the chain can turn a successful exploit into a misleading segfault.
- Do not assume file descriptor 3 is the flag. Sockets, loaders, and service wrappers can change available descriptors.

Useful register check at a call or syscall:

```gdb
info registers rax rdi rsi rdx rsp rip
x/8gx $rsp
x/i $rip
```

## Leaks and bases

Use identities, not copied addresses:

```text
PIE base  = leaked known code address - its ELF RVA
libc base = leaked known libc address - its symbol offset in that exact libc
```

Sanity-check results:

- Is the base page-aligned?
- Does it fall inside the expected `vmmap` mapping?
- Does a second symbol leak produce the same base?
- Does `x/i` at a computed function address decode sensible instructions?

A page-aligned base is necessary in normal ELF mappings but not proof that the libc is correct.

For a PIE partial overwrite, changing only low bytes preserves randomized high bytes. Whether this works depends on the source/destination distance and which bits are randomized; calculate the reachable range instead of assuming “one byte always works.”

## Heap reliability

- Record `request size`, `chunk size`, `bin`, `bin count`, and `glibc version` separately.
- Draw the heap after every allocation and free. Most heap exploit bugs are stale assumptions about the current list.
- Tcache normally holds seven entries per size class by default, but tunables and versions matter.
- A large allocation may use `mmap` instead of the main heap; it will not produce the expected unsorted-bin state.
- On safe-linking, distinguish the encoded stored pointer, decoded target, and the key derived from the `fd` field's position.
- A poisoned `fd` is not enough if the tcache count is zero or the forged target fails alignment/size checks.

Minimal safe-linking check:

```text
stored = target ^ (fd_field_address >> 12)
decoded = stored ^ (fd_field_address >> 12)
assert decoded == target
```

Use pwndbg's bin view to cross-check the arithmetic, but expect corrupt metadata to confuse visualizers.

## Match a challenge libc locally

When a challenge ships `libc.so.6` and a loader, keep the original binary and work on a copy. `pwninit` can automate common `patchelf` setup. Verify the result with:

```bash
ldd ./challenge_patched
pwn checksec ./challenge_patched
```

Do not use `LD_PRELOAD` blindly across incompatible libc/loader combinations. A supplied loader invoked explicitly is often more faithful:

```bash
/path/to/ld-linux-x86-64.so.2 --library-path /path/to/libs ./challenge
```

Record Build IDs when available. A filename such as `libc-2.31.so` is weaker evidence than the actual ELF build identity.

## Debug crashes efficiently

```gdb
set pagination off
set disassembly-flavor intel
run
bt
info registers
x/i $rip
x/16gx $rsp
vmmap
```

For a repeating service input, put it in a file and use `run < input.bin`. For scripted observation, use breakpoint `commands` to print registers and continue. For a core, use the exact matching executable and libraries.

Use `strace` when the exploit's logic is right but syscall behavior is unclear:

```bash
strace -f -o /tmp/challenge.strace ./challenge < input.bin
```

Check whether `execve` was blocked, `open` returned ENOENT, or the target exited before reading the next stage. Avoid treating syscall traces as a substitute for source-level reasoning.

## Remote differences worth testing

- Prompt bytes, buffering, TLS, and socket half-close behavior
- Exact libc and loader
- Working directory and flag path
- Fork versus exec process model
- Resource limits and connection timeouts
- Seccomp and available file descriptors
- Whether crashes produce output or only EOF

Keep local and remote startup in one `start()` function. The exploit stages should consume a tube and remain identical.

## When stuck

Explain the exploit aloud in one sentence per stage:

```text
The overflow controls RIP.
The first chain leaks puts and returns to vuln.
The leak identifies libc.
The second chain sets RDI to /bin/sh and calls system.
```

The stage you cannot explain is usually the stage to inspect next.
