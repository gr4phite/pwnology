# Pwnology

**Write the exploit. Then explain every qword.**

The first target overflows a 32-byte stack buffer. Later targets involve forged tcache links and signal frames. Each one includes source, build flags, and a pwntools solver with an assertion at the end.

Copying a payload can get you a shell. It won't explain why `system` crashes until you add one `ret`. Pwnology spends its time on that kind of detail.

## New to pwn?

Start with a guided first win. Basic C, Python, and terminal familiarity are enough; you do not need to read an x86 manual cover to cover. After [Setup](#setup), run:

```bash
python3 tutorial.py guide ret2win
```

The guide begins with target inspection and disassembly, then helps you build, debug, and validate the exploit. Return to the written chapters when you need a deeper explanation. When your solver fails, change one assumption at a time. The reference exploits are there after you have made an attempt.

> **Play nice:** These programs are vulnerable on purpose. Random binaries and other people's machines are not your practice range. Keep your experiments local, in CTFs, or explicitly authorized.

## Requirements

- An x86-64 Linux environment
- Python 3, GCC, Make, and GDB
- [pwndbg](https://github.com/pwndbg/pwndbg), installed separately for your GDB setup
- Python packages from `requirements.txt`, including pwntools and the static-site build tools

Optional but useful later: `patchelf`, `ROPgadget`, `seccomp-tools`, `pwninit`, and a libc database.

## Setup

Clone the repository, create a project-local virtual environment, and build the labs:

```bash
git clone https://github.com/gr4phite/pwnology.git
cd pwnology
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
make -C labs -j"$(nproc)"
make -C labs check
```

The build warnings about overflowing stack buffers are intentional: they describe the vulnerabilities being studied. Compiled binaries are written to `labs/bin/`.

Run the solvers in learning-path order:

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

Each successful exploit asserts a unique result: `RET2WIN_OK`, `RET2LIBC_OK`, `FORMAT_OK`, `CANARY_OK`, `TCACHE_OK`, `DUP_OK`, `SROP_OK`, or `CAPSTONE_OK`.

To try a solver against an authorized TCP lab service, use pwntools-style arguments:

```bash
python3 labs/exploits/ret2win.py REMOTE HOST=127.0.0.1 PORT=9000
python3 labs/exploits/ret2libc.py REMOTE HOST=127.0.0.1 PORT=9000 \
  LIBC=/path/to/the/remote/libc.so.6
```

Use `GDB` to launch through `gdb.debug` and `LOG_LEVEL=debug` to inspect protocol traffic. The format and canary labs provide `OFFSET=` and `CANARY_POS=` overrides for compiler-dependent stack layouts. Run `make -C labs clean` to remove compiled artifacts.

## Try the interactive workshop

On x86-64 Linux with Python 3, GCC, and Make, start the solve-script workshop without cloning the repository:

```bash
curl -fsSL https://gr4phite.github.io/pwnology/tutorial.sh | bash
```

The self-contained bootstrap unpacks the tutorial into `~/.local/share/pwnology`, creates an isolated Python environment, builds the labs, and starts `tutorial.py`. It does not require sudo. Your solve scripts and progress remain in that directory between runs. Set `PWNOLOGY_HOME` to choose another location.

For a noninteractive command such as listing lessons:

```bash
curl -fsSL https://gr4phite.github.io/pwnology/tutorial.sh | bash -s -- list
```

Review [`tutorial.sh`](tutorial.sh) before executing it if you prefer not to pipe remote content directly into Bash. ARM users should follow the [x86-on-ARM guide](docs/08-x86-on-arm.md) instead of running the native bootstrap.

If the repository is already cloned, activate `.venv` and run:

```bash
python3 tutorial.py
```

Use `guide` for step-by-step instruction, `step` to advance, progressive `hint` commands when stuck, and `check` to run your script against the real target. Six lessons culminate in a stripped-PIE capstone. The course map records acquired primitives, while each check explains what the target actually did and the next useful inspection.

The workshop auto-saves your current lesson, step, revealed hints, attempts, and completions in `work/progress.json`. Your editable solve scripts remain in their lesson directories, and restarting resumes the saved course state. See the [interactive workshop guide](docs/06-workshop.md) for the complete command loop.

## Learning path

| Chapter | What you learn | Runnable labs |
|---|---|---|
| [1. Binary and exploitation foundations](docs/01-foundations.md) | ELF layout, SysV ABI, stack frames, mitigations, reconnaissance, offset discovery | All binaries; checksec and GDB |
| [2. Stack corruption and ROP](docs/02-stack.md) | ret2win, gadgets, ret2libc, PIE, canaries, ret2csu, pivots | `ret2win`, `ret2libc`, `canary` |
| [3. Format-string vulnerabilities](docs/03-format-string.md) | Positional leaks, `%n` writes, arbitrary write, GOT overwrite | `format`, `canary` leak stage |
| [4. Heap exploitation](docs/04-heap.md) | Chunk metadata, UAF, tcache dup/poisoning, safe-linking, legacy fastbin recognition, unsorted-bin leaks | `tcache`, `tcache_dup` |
| [5. Advanced CTF techniques](docs/05-advanced.md) | Runnable SROP and ORW models; recognition-level ret2dlresolve and DynELF | `srop` |
| [6. Interactive workshop](docs/06-workshop.md) | Guided inspection, exploit construction, debugging, and validation | Six guided exercises |
| [Capstone: stripped PIE](docs/09-capstone.md) | Derive PIE and libc bases from leaks, then build a ROP chain under NX and full RELRO | `capstone` |
| [7. Practical tips and tricks](docs/07-tips-tricks.md) | Protocol traps, ROP reliability, heap arithmetic, remote debugging | All labs |
| [8. x86 pwn on ARM Linux](docs/08-x86-on-arm.md) | QEMU user mode, amd64 containers, gdb-multiarch | Static and dynamic targets |
| [Pwntools cheatsheet](cheatsheets/pwntools.md) | Tubes, ELF, ROP, packing, formats, frames, cores | Copy-paste reference |
| [Pwndbg cheatsheet](cheatsheets/pwndbg.md) | Stack, PIE, libc, heap, core-file debugging | Copy-paste reference |

The capstone is the transition from guided exercises to unfamiliar targets: begin with reconnaissance rather than the source, derive both module bases, and prove control with the target-visible marker.

## The central idea

An exploit is a chain of **primitives**, not a magic payload:

1. **Bug:** overflow, UAF, OOB access, format string, integer error, or bad lifetime rule.
2. **Primitive:** leak memory, write memory, repeat an allocation, or redirect control flow.
3. **Address knowledge:** derive PIE, heap, stack, and libc bases from leaks or relative offsets.
4. **Goal:** call `win`, spawn a shell, read a flag with ORW, overwrite a hook/GOT entry, or forge allocator state.

The mitigations determine which path is cheapest:

| Observation | First question | Typical direction |
|---|---|---|
| NX disabled | Can injected bytes execute? | Shellcode, if a writable/executable location is reachable |
| No PIE | Are binary gadgets and globals fixed? | Direct `win`, PLT/GOT, `.bss` addresses |
| PIE enabled | Is there a code-pointer leak? | Compute `pie_base = leak - symbol_offset` |
| No canary | Can saved RIP be overwritten directly? | ret2win/ROP |
| Canary enabled | Can it be leaked or brute-forced? | Preserve canary, then ROP |
| ASLR + libc imports | Can a resolved GOT entry be leaked? | ret2libc with the exact remote libc |
| Partial RELRO | Is the GOT writable? | Format/arbitrary-write GOT overwrite |
| Full RELRO | Is GOT still writable after relocation? | No; choose a different target |
| glibc ≥ 2.32 | Are heap forward pointers safe-linked? | Leak `chunk >> 12`, then encode the forged `fd` |
| seccomp | Is `execve` allowed? | If not, use open/read/write (ORW) |

## Reconnaissance checklist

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

Then answer:

- Architecture, bitness, endianness, static/dynamic linking?
- Which mitigations are actually present? Do not infer them from filenames.
- Input lengths and lifetime rules: where can data be read, printed, edited, or freed?
- Which useful symbols/imports exist: `win`, `system`, `read`, `puts`, `printf`, `environ`?
- What is the remote libc and loader? Match both when possible.
- Does the service fork? A fork-per-connection model can make canary/ASLR brute force feasible because the child inherits the parent's values.

## Version policy

Allocator attacks are **allocator-version attacks**, not generic C tricks:

- tcache was introduced in glibc 2.26; safe-linking arrived in 2.32.
- The classic unprotected tcache double-free and fastbin examples describe older glibc. Newer releases add key checks, safe-linking, alignment checks, and other consistency checks. glibc 2.43 removed fastbins entirely.
- The `tcache` lab demonstrates safe-linking-aware poisoning on modern glibc. It deliberately leaks the heap key and uses a fixed two-chunk layout.
- The `tcache_dup` solver clears a genuine tcache key through the UAF before creating an `A → B → A` tcache cycle. It proves duplicate ownership with `DUP_OK`; it does not claim to demonstrate a fastbin.
- Never copy a `main_arena`, hook, one-gadget, or unsorted-bin delta from a tutorial into an unknown libc. Derive it from the target's exact file.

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

The lab binaries are non-PIE where a fixed address is part of the lesson. Real challenges often add PIE, full RELRO, newer glibc, stripped symbols, and seccomp; the chapters explain how those constraints change the exploit.

## Suggested exercises

- Change a stack lab's buffer size, rebuild it, and derive the new saved-RIP offset from disassembly instead of editing the old number blindly.
- Step through the tcache lab at each free and allocation in pwndbg. Record the encoded pointer, position key, and decoded next chunk.
- Re-run a stack exploit with `LOG_LEVEL=debug` and identify every protocol boundary. Then make the input staging more deterministic.
- On an ARM host, reproduce the static SROP lab under QEMU and connect with `gdb-multiarch` using the platform guide.

## Build the static site

With the project virtual environment active, regenerate every HTML page and both copies of the bootstrap:

```bash
python3 site/build.py
```

Open `site/index.html` directly or serve `site/` with any static HTTP server. No JavaScript packages, external assets, application server, or database are required. The generated site works through `file://`, includes a `.nojekyll` marker, and contains `tutorial.sh` for the curlable workshop.

## Publish on GitHub Pages

The included workflow at `.github/workflows/pages.yml` builds and deploys `site/` on pushes to `main`. After pushing to GitHub, select **Settings → Pages → Source → GitHub Actions** if Pages is not already configured.

The expected public URLs are:

- Tutorial: <https://gr4phite.github.io/pwnology/>
- Bootstrap: <https://gr4phite.github.io/pwnology/tutorial.sh>

All internal page and asset URLs are relative, so the site works below a repository subpath. “View Markdown” links point to the corresponding public source files on GitHub.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, build commands, verification, documentation conventions, and lab requirements. [AGENTS.md](AGENTS.md) documents the project invariants for coding agents.

Found a bad offset, a stale heap assumption, or a command that no longer works? Fix it. Small, reproducible improvements are the most useful. Document the runtime, show your work, and make solvers prove the target actually did the thing. “It worked once on my machine” is not a verification strategy.

## License

Pwnology is available under the [MIT License](LICENSE). The intentionally vulnerable labs are for authorized education and CTF practice only.
