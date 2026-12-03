# Pwnology

## TL;DR

```bash
curl -fsSL https://gr4phite.github.io/pwnology/tutorial.sh | bash
```

x86-64 Linux, Python 3, GCC, Make. No sudo. On an M-series Mac, run it inside an amd64 Docker container ([how](#on-a-mac)). Yes, you're piping curl into bash. [Read it first](tutorial.sh) if that bothers you. It should.

## What is this

Binaries that are broken on purpose, plus the notes you need to break them. You write the pwntools script, the binary either prints its marker or it doesn't, and you find out which.

It starts with smashing a stack buffer and ends with a stripped PIE binary that tells you nothing about itself. In between: ROP, ret2libc, format strings, canaries, tcache poisoning with safe-linking, SROP.

Every lab ships with its source, its exact build flags, and a reference solver. The solvers don't count "didn't segfault" as a win. They wait for the target to print its marker, or they fail.

You should be able to read C, write some Python, and not be scared of a terminal. You don't need to have popped a shell before. That's what this is for.

> Only point this at the included binaries, CTFs, or systems you have written permission to test. Everything else is a crime with extra steps.

## How it goes

Lab one: 32-byte buffer, a `win` function nobody calls, and a `read` that happily takes 0x100 bytes. Overwrite saved RIP, land in `win`, see `RET2WIN_OK`. That's the whole game.

After that the binaries get less cooperative. ASLR shows up, then libc, then allocator metadata, then signal frames, then the symbols disappear.

Each lesson gives you a solve script to fill in. `check` runs it against the real binary. `hint` gives you one hint at a time, so you don't spoil the rest by accident.

Once you're [set up](#setup), start here:

```bash
python3 tutorial.py guide ret2win
```

The order is in the [learning path](#learning-path). It's a suggestion. Skip around if you want.

## You'll need

- x86-64 Linux, whether that's real hardware, a VM, or a container. On ARM, see the [x86-on-ARM guide](docs/08-x86-on-arm.md).
- Python 3, GCC, Make, GDB
- [pwndbg](https://github.com/pwndbg/pwndbg). Raw GDB works too, if you enjoy suffering.
- Everything in `requirements.txt` (pwntools plus the site build tools)

You'll want these later: `patchelf`, `ROPgadget`, `seccomp-tools`, `pwninit`, a libc database.

### On a Mac

The labs are x86-64 Linux binaries, so macOS can't run them directly. On Apple Silicon, Docker Desktop runs an amd64 Linux container through Rosetta, and that's enough. All eight solvers pass in one on an M1.

```bash
docker run --platform linux/amd64 --rm -it -v "$PWD:/work" -w /work ubuntu:24.04 bash
apt-get update && apt-get install -y python3 python3-venv python3-dev gcc make gdb qemu-user curl
curl -fsSL https://gr4phite.github.io/pwnology/tutorial.sh | bash
```

The catch: Rosetta doesn't do `ptrace`, so plain `gdb` can't attach. Run the target under `qemu-x86_64 -g 1234` and connect with `target remote :1234` instead. Details are in the [x86-on-ARM guide](docs/08-x86-on-arm.md#apple-silicon-macs).

## Setup

The curl one-liner does all of this for you. If you'd rather clone:

```bash
git clone https://github.com/gr4phite/pwnology.git
cd pwnology
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
make -C labs -j"$(nproc)"
make -C labs check
```

GCC will complain that the buffers can overflow. It's right. That's the point. Binaries land in `labs/bin/`.

Want to see it work before you try it yourself? Run the reference solvers in order:

```bash
python3 labs/exploits/ret2win.py
python3 labs/exploits/ret2libc.py
python3 labs/exploits/format.py
python3 labs/exploits/canary.py
python3 labs/exploits/tcache.py
python3 labs/exploits/tcache_dup.py
python3 labs/exploits/srop.py
python3 labs/exploits/capstone_exploit.py
```

Each solver checks for its own marker: `RET2WIN_OK`, `RET2LIBC_OK`, `FORMAT_OK`, `CANARY_OK`, `TCACHE_OK`, `DUP_OK`, `SROP_OK`, `CAPSTONE_OK`. No marker, no win.

To run one against a TCP lab service you're authorized to hit, use the usual pwntools args:

```bash
python3 labs/exploits/ret2win.py REMOTE HOST=127.0.0.1 PORT=9000
python3 labs/exploits/ret2libc.py REMOTE HOST=127.0.0.1 PORT=9000 \
  LIBC=/path/to/the/remote/libc.so.6
```

`GDB` launches the target through `gdb.debug`. `LOG_LEVEL=debug` shows every byte going over the wire. If your compiler lays out the stack differently, the format and canary labs take `OFFSET=` and `CANARY_POS=`. `make -C labs clean` wipes the binaries.

## The workshop

The bootstrap installs into `~/.local/share/pwnology` (or `$PWNOLOGY_HOME` if you set it), sets up its own venv, builds the labs, and drops you into `tutorial.py`. Run it again later and your solve scripts and progress are still there.

To just list the lessons without starting anything:

```bash
curl -fsSL https://gr4phite.github.io/pwnology/tutorial.sh | bash -s -- list
```

From a clone, activate `.venv` and run:

```bash
python3 tutorial.py
```

The commands are `guide` (walkthrough), `step` (next step), `hint` (one hint at a time), and `check` (run your script against the binary). There are six lessons, then the stripped-PIE capstone. The course map tracks which primitives you've picked up. When a check fails, it tells you what the target actually did, not just "wrong".

Progress lives in `work/progress.json`: current lesson, step, hints revealed, attempts, completions. Solve scripts stay in their lesson directories. The full loop is in the [workshop guide](docs/06-workshop.md).

## Learning path

| Chapter | What you learn | Labs |
|---|---|---|
| [1. Binary and exploitation foundations](docs/01-foundations.md) | ELF layout, SysV ABI, stack frames, mitigations, recon, finding offsets | All of them, plus checksec and GDB |
| [2. Stack corruption and ROP](docs/02-stack.md) | ret2win, gadgets, ret2libc, PIE, canaries, ret2csu, pivots | `ret2win`, `ret2libc`, `canary` |
| [3. Format-string vulnerabilities](docs/03-format-string.md) | Positional leaks, `%n` writes, arbitrary write, GOT overwrite | `format`, `canary` leak stage |
| [4. Heap exploitation](docs/04-heap.md) | Chunk metadata, UAF, tcache dup and poisoning, safe-linking, spotting legacy fastbins, unsorted-bin leaks | `tcache`, `tcache_dup` |
| [5. Advanced CTF techniques](docs/05-advanced.md) | Runnable SROP and ORW; ret2dlresolve and DynELF at the "know it when you see it" level | `srop` |
| [6. Interactive workshop](docs/06-workshop.md) | Inspect, build, debug, verify | Six guided exercises |
| [Capstone: stripped PIE](docs/09-capstone.md) | Leak PIE and libc bases, then ROP under NX and full RELRO | `capstone` |
| [7. Practical tips and tricks](docs/07-tips-tricks.md) | Protocol traps, flaky ROP, heap arithmetic, remote debugging | All labs |
| [8. x86 pwn on ARM Linux](docs/08-x86-on-arm.md) | QEMU user mode, amd64 containers, gdb-multiarch | Static and dynamic targets |
| [Pwntools cheatsheet](cheatsheets/pwntools.md) | Tubes, ELF, ROP, packing, formats, frames, cores | Copy, paste, adapt |
| [Pwndbg cheatsheet](cheatsheets/pwndbg.md) | Stack, PIE, libc, heap, core files | Copy, paste, adapt |

The capstone doesn't give you the source up front. You start with recon, work out both base addresses yourself, and you're done when the target prints its marker.

## How exploits work

Every exploit is a chain of **primitives**:

1. **Bug:** overflow, UAF, OOB access, format string, integer error, or a lifetime rule someone got wrong.
2. **Primitive:** what the bug actually lets you do: leak memory, write memory, repeat an allocation, redirect control flow.
3. **Addresses:** PIE, heap, stack, and libc bases, worked out from leaks or relative offsets.
4. **Goal:** call `win`, get a shell, ORW the flag, overwrite a hook or GOT entry, forge allocator state.

The mitigations decide which chain you get to build:

| You see | Ask | Usually means |
|---|---|---|
| NX disabled | Can injected bytes execute? | Shellcode, if you can reach somewhere writable and executable |
| No PIE | Are binary gadgets and globals at fixed addresses? | Direct `win`, PLT/GOT, `.bss` addresses |
| PIE enabled | Is there a code-pointer leak? | `pie_base = leak - symbol_offset` |
| No canary | Can saved RIP be overwritten directly? | ret2win / ROP |
| Canary enabled | Can it be leaked or brute-forced? | Keep the canary intact, then ROP |
| ASLR + libc imports | Can a resolved GOT entry be leaked? | ret2libc, with the *exact* remote libc |
| Partial RELRO | Is the GOT writable? | GOT overwrite via format string or arbitrary write |
| Full RELRO | Is the GOT writable after relocation? | No. Pick a different target |
| glibc ≥ 2.32 | Are heap `fd` pointers safe-linked? | Leak `chunk >> 12`, then encode the forged `fd` |
| seccomp | Is `execve` allowed? | If not: open/read/write (ORW) |

## Recon before you write anything

```bash
file challenge
pwn checksec challenge
ldd challenge
readelf -hW challenge
readelf -lW challenge
readelf -rW challenge
objdump -d -M intel challenge
strings -a -t x challenge
```

Then answer these before writing any payload:

- Architecture, bitness, endianness, static or dynamic?
- Which mitigations are actually there? Check with checksec, don't guess from the filename.
- Where does input come in, and what gets printed, edited, or freed, in what order?
- Which useful symbols or imports exist? `win`, `system`, `read`, `puts`, `printf`, `environ`?
- What libc and loader is the remote running? Match both if you can.
- Does it fork per connection? Then the child inherits the parent's canary and ASLR layout, and brute force becomes an option.

## glibc versions matter

Heap techniques depend on the glibc version:

- tcache showed up in 2.26. Safe-linking showed up in 2.32.
- The classic unprotected tcache double-free and fastbin examples assume old glibc. Newer versions add key checks, safe-linking, alignment checks, and more. glibc 2.43 removed fastbins entirely.
- The `tcache` lab does safe-linking-aware poisoning on modern glibc. It leaks the heap key on purpose and uses a fixed two-chunk layout.
- The `tcache_dup` solver clears a real tcache key through the UAF, then builds an `A → B → A` cycle. `DUP_OK` proves duplicate ownership. It does not demonstrate a fastbin attack.
- Never copy a `main_arena`, hook, one-gadget, or unsorted-bin offset from a tutorial (this one included) into a libc you haven't checked. Derive it from the exact file the target uses.

## Repository layout

```text
.
├── docs/                 # Numbered tutorial chapters and platform guides
├── cheatsheets/          # Pwntools and pwndbg quick references
├── labs/
│   ├── Makefile          # Reproducible mitigation/build flags
│   ├── src/              # Intentionally vulnerable C and assembly
│   └── exploits/         # End-to-end solvers with assertions
├── site/                 # Generated static HTML, local assets, and builder
├── tutorial.py           # Interactive solve-script workshop
├── tutorial.sh           # Generated, self-contained curlable bootstrap
├── CONTRIBUTING.md       # Development setup, build, and verification
├── AGENTS.md             # Maintenance guidance for coding agents
└── LICENSE               # MIT license
```

Some labs are non-PIE on purpose, because the fixed address is what the lesson is about. Real challenges usually stack PIE, full RELRO, newer glibc, stripped symbols, and seccomp on top. The chapters cover how each one changes your exploit.

## Extra credit

- Change a stack lab's buffer size, rebuild, and work out the new saved-RIP offset from the disassembly. Don't just bump the number until it works.
- Step through the tcache lab in pwndbg at every free and malloc. Write down the encoded pointer, the position key, and the decoded next chunk.
- Re-run a stack exploit with `LOG_LEVEL=debug`, find every protocol boundary, and make the input staging deterministic.
- On an ARM host, get the static SROP lab running under QEMU and attach `gdb-multiarch` using the platform guide.

## Building the site

With the venv active, regenerate every HTML page and both copies of the bootstrap:

```bash
python3 site/build.py
```

Open `site/index.html` directly, or serve `site/` with any static server. No JS packages, no CDN, no backend. It works over `file://` and doesn't need a network connection.

`.github/workflows/pages.yml` deploys `site/` on every push to `main`. First time only: **Settings → Pages → Source → GitHub Actions**.

- Tutorial: <https://gr4phite.github.io/pwnology/>
- Bootstrap: <https://gr4phite.github.io/pwnology/tutorial.sh>

## Contributing

Found a bad offset, an outdated heap assumption, or a command that stopped working? Send a fix. Small and reproducible beats big and clever. Say which runtime you tested on, and make the solver prove the target actually did the thing. "Worked once on my box" doesn't count.

Setup, build, and verification details are in [CONTRIBUTING.md](CONTRIBUTING.md). The project invariants for coding agents are in [AGENTS.md](AGENTS.md).

## License

[MIT](LICENSE). The vulnerable labs are for learning and CTF practice on systems you're allowed to break. Nothing else.
