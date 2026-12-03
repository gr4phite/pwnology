# 8. Pwning x86 binaries on ARM Linux

CTF binaries are almost always x86. If your machine is ARM, it can't run them natively. Everything you know about exploitation still applies; you just need a way to run x86 code and a debugger that understands it.

The two practical options are:

1. **QEMU user mode:** run one x86 or x86-64 binary directly under emulation.
2. **An amd64 container or VM:** create a more complete x86 userspace, usually backed by QEMU/binfmt on an ARM host.

For CTF work, containers are convenient for matching a distro; QEMU user mode is convenient for quick local execution and debugging.

## Identify both architectures

```bash
uname -m                 # Host: commonly aarch64 on 64-bit ARM
file ./challenge         # Target: x86-64 or Intel 80386
pwn checksec ./challenge # Analyze the ELF without executing it
```

Pwntools, `readelf`, `objdump`, `strings`, and most static analysis work on ARM because they read the x86 file as data. The architecture-specific work begins when you run or debug it.

| Target | User-mode emulator | Docker platform |
|---|---|---|
| 64-bit x86 ELF | `qemu-x86_64` | `linux/amd64` |
| 32-bit x86 ELF | `qemu-i386` | `linux/386` |

Do not set pwntools to your ARM host architecture. Set it from the target ELF:

```python
context.binary = elf = ELF('./challenge', checksec=False)
assert elf.arch in ('amd64', 'i386')
```

Gadgets, calling conventions, packing width, and libc offsets all belong to the **target** architecture.

## Option 1: QEMU user mode

Install your distribution's QEMU user packages. On Debian/Ubuntu, the common package split is:

```bash
sudo apt install qemu-user qemu-user-static binfmt-support gdb-multiarch
```

Package names differ on other distributions. You want the `qemu-x86_64` and/or `qemu-i386` executables plus multiarchitecture GDB support.

### Static target

A static x86-64 binary needs no x86 shared-library sysroot:

```bash
qemu-x86_64 ./challenge_static
```

The included `labs/bin/srop` example is static:

```bash
qemu-x86_64 labs/bin/srop < payload.bin
```

### Dynamic target

A dynamic x86 binary needs its x86 loader and libraries. Assuming an extracted x86-64 root filesystem at `/opt/x86_64-rootfs`:

```bash
qemu-x86_64 -L /opt/x86_64-rootfs ./challenge
```

`-L` selects the ELF interpreter prefix. It does not turn ARM libraries into x86 libraries; the sysroot must contain the target's x86 loader and libc.

For a challenge-supplied loader and libc, an explicit loader invocation may avoid a full rootfs:

```bash
qemu-x86_64 /path/to/x86-libs/ld-linux-x86-64.so.2 \
  --library-path /path/to/x86-libs ./challenge
```

Check that paths inside the binary and loader configuration actually resolve. `qemu-x86_64 -strace ...` can reveal failed file opens and syscall behavior.

### Use QEMU from pwntools

Change process startup, not the exploit's architecture or payload:

```python
from pwn import *

context.binary = elf = ELF('./challenge', checksec=False)
io = process([
    'qemu-x86_64',
    '-L', '/opt/x86_64-rootfs',
    elf.path,
])

# The remaining tube, ROP, leak, and packing code is unchanged.
```

For a 32-bit target, use `qemu-i386` and the matching 32-bit sysroot. Keep `process(elf.path)` as a separate local-native branch so the same exploit can run in an x86 container or on the remote service.

## Debug with QEMU and gdb-multiarch

QEMU's `-g PORT` option waits for a GDB remote connection before starting the target:

```bash
qemu-x86_64 -g 1234 -L /opt/x86_64-rootfs ./challenge
```

In another terminal:

```gdb
gdb-multiarch -q ./challenge
```

```gdb
set disassembly-flavor intel
set pagination off
target remote 127.0.0.1:1234
break main
continue
```

`target remote` attaches to an already launched, stopped process. Use `continue`, not `run`. Once connected, normal register, stack, disassembly, and breakpoint workflows apply. Pwndbg loaded into `gdb-multiarch` can provide its context views; architecture-specific or heap features still depend on the target runtime and available symbols.

For the static SROP lab:

```bash
qemu-x86_64 -g 1234 labs/bin/srop
```

Then connect `gdb-multiarch labs/bin/srop` to port 1234 and break on `vuln` or `syscall_ret`.

### Debugging caveats

- QEMU user emulation is not a full x86 kernel. Syscall, seccomp, ptrace, and `/proc` behavior can differ from the remote host.
- GDB disables or stabilizes some mappings differently under QEMU. Continue deriving bases from leaks rather than saving runtime addresses.
- Heap attacks require the exact x86 glibc used under QEMU, not the ARM host's glibc.
- A debugger attached through QEMU sees the emulated target state, not QEMU's own ARM host process.

## Option 2: an amd64 container

With Docker and amd64 binfmt support configured:

```bash
docker run --platform linux/amd64 --rm -it \
  --cap-add=SYS_PTRACE \
  -v "$PWD:/work" -w /work \
  ubuntu:24.04 bash
```

Install GCC, GDB, Python, pwntools, and any required challenge libraries inside that environment. `--cap-add=SYS_PTRACE` permits debugger attachment between processes in the container; omit it when not needed. The bind mount makes edits visible on both ARM host and x86 container.

If Docker reports that it cannot execute the amd64 image, configure your distribution's QEMU/binfmt integration first. Do not run arbitrary privileged binfmt containers without understanding their host-wide changes.

Verify the emulated userspace:

```bash
uname -m
file /bin/bash
ldd --version
```

Inside an amd64 container, `uname -m` commonly reports `x86_64`. Record the container's libc version because allocator behavior belongs to that userspace.

A container is useful when you need:

- A repeatable distro and glibc version
- Native-looking `/proc`, loader, and package layout
- A long-running gdbserver or TCP challenge service
- The same exploit environment across ARM development and x86 deployment

A VM remains the better approximation when the challenge depends on a real kernel, kernel exploitation, hardware features, or exact seccomp/ptrace behavior.

## Apple Silicon Macs

macOS cannot run the labs directly: they are x86-64 Linux ELF binaries. Docker Desktop on an M-series Mac runs `linux/amd64` containers through Rosetta, which is enough for the whole workshop. All eight reference solvers pass in an `ubuntu:24.04` amd64 container on an M1.

Start a container with the repository mounted:

```bash
docker run --platform linux/amd64 --rm -it \
  -v "$PWD:/work" -w /work \
  ubuntu:24.04 bash
```

Inside it, install the build tools and run the bootstrap:

```bash
apt-get update && apt-get install -y python3 python3-venv python3-dev gcc make gdb qemu-user curl
curl -fsSL https://gr4phite.github.io/pwnology/tutorial.sh | bash
```

Without the bind mount the install lives only inside the container. Mount a host directory at `~/.local/share/pwnology` (or set `PWNOLOGY_HOME` to a mounted path) to keep solve scripts and progress between containers.

### Debugging under Rosetta

Rosetta does not implement `ptrace`, so plain `gdb ./target`, `gdb.debug`, and the solvers' `GDB` argument fail with `Couldn't get registers: Input/output error`. Run the target under QEMU's gdbstub inside the same container instead:

```bash
qemu-x86_64 -g 1234 labs/bin/ret2win &
gdb -q labs/bin/ret2win -ex 'target remote :1234' -ex 'break vuln' -ex continue
```

The QEMU caveats above apply. If you need native ptrace behavior, use a full x86-64 VM instead, for example `limactl start --arch=x86_64 template://ubuntu` or UTM in emulation mode. Both are much slower than the container.

## Exploit portability checklist

| Item | Must match the target |
|---|---|
| pwntools `context.arch` | x86-64 `amd64` or 32-bit `i386`, not ARM |
| Gadget bytes and offsets | Target binary and exact target libc |
| Calling convention | Target ABI |
| Loader and shared libraries | x86 versions used by the challenge |
| Heap behavior | Target glibc version and tunables |
| Runtime bases | Leaks from the current emulated/remote process |
| Syscalls/seccomp | Target kernel and policy, with emulator caveats |

A sound workflow is: analyze statically on ARM, run under QEMU or an amd64 container, debug with `gdb-multiarch`, and validate the final exploit against the real challenge environment. Emulation helps with instruction execution; it does not make an unmatched libc or remote protocol equivalent.
