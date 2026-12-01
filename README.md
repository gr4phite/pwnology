# Pwnology

**Learn binary exploitation one primitive at a time.**

Pwnology is a hands-on introduction to x86-64 CTF pwn, covering the stack ABI, ret2win, ret2libc, format strings, canaries, tcache, fastbins, safe-linking, and SROP. Every major technique has a vulnerable program and a complete pwntools solver.

The goal is not to memorize payload recipes. It is to understand the machine state behind each exploit: what is corrupted, what the attacker controls, which addresses are known, and why the next instruction or allocator operation does something useful.

## Who this guide is for

No prior exploitation experience is required. Basic C, Python, and command-line familiarity will help. The early chapters explain the required assembly and ELF concepts as they become relevant; later chapters assume you have worked through the earlier labs.

Each section follows the same loop:

1. Understand the vulnerable code and the relevant ABI or allocator rule.
2. Inspect the running program with pwndbg.
3. Build a small exploit primitive, then turn it into a complete exploit.
4. Run the solver and verify a specific success marker.

> **Scope and ethics:** The included programs are intentionally vulnerable and designed for local study. Use these techniques only on systems you own, CTF challenges, or other environments where security testing is explicitly authorized.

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
python3 labs/exploits/fastbin_dup.py
python3 labs/exploits/srop.py
```

Each successful exploit asserts a unique result: `RET2WIN_OK`, `RET2LIBC_OK`, `FORMAT_OK`, `CANARY_OK`, `TCACHE_OK`, `FASTBIN`, or `SROP_OK`.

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

The workshop creates editable starters in `work/`, provides hints, runs your scripts against the real binaries, and tracks completed lessons. See the [interactive workshop guide](docs/06-workshop.md) for command-line usage and the edit–run–inspect loop.

## Learning path

| Chapter | What you learn | Runnable labs |
|---|---|---|
| [1. Binary and exploitation foundations](docs/01-foundations.md) | ELF layout, SysV ABI, stack frames, mitigations, reconnaissance, offset discovery | All binaries; checksec and GDB |
| [2. Stack corruption and ROP](docs/02-stack.md) | ret2win, gadgets, ret2libc, PIE, canaries, ret2csu, pivots | `ret2win`, `ret2libc`, `canary` |
| [3. Format-string vulnerabilities](docs/03-format-string.md) | Positional leaks, `%n` writes, arbitrary write, GOT overwrite | `format`, `canary` leak stage |
| [4. Heap exploitation](docs/04-heap.md) | Chunk metadata, UAF, double free, tcache dup/poisoning, safe-linking, fastbin dup, unsorted-bin leaks | `tcache`, `fastbin_dup` |
| [5. Advanced CTF techniques](docs/05-advanced.md) | SROP, ORW under seccomp, ret2dlresolve, DynELF, reliability | `srop` |
| [6. Interactive workshop](docs/06-workshop.md) | Write, test, and debug your own solve scripts | Five guided exercises |
| [7. Practical tips and tricks](docs/07-tips-tricks.md) | Protocol traps, ROP reliability, heap arithmetic, remote debugging | All labs |
| [8. x86 pwn on ARM Linux](docs/08-x86-on-arm.md) | QEMU user mode, amd64 containers, gdb-multiarch | Static and dynamic targets |
| [Pwntools cheatsheet](cheatsheets/pwntools.md) | Tubes, ELF, ROP, packing, formats, frames, cores | Copy-paste reference |
| [Pwndbg cheatsheet](cheatsheets/pwndbg.md) | Stack, PIE, libc, heap, core-file debugging | Copy-paste reference |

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
- The classic unprotected tcache double-free and fastbin examples describe older glibc. Newer releases add key checks, safe-linking, alignment checks, and other consistency checks.
- The `tcache` lab demonstrates safe-linking-aware poisoning on modern glibc. It deliberately leaks the heap key and uses a fixed two-chunk layout.
- The `fastbin_dup` solver uses an `A → B → A` free pattern. Its default path fills tcache and uses `calloc`; `LEGACY` selects the old no-tcache sequence.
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

Focused corrections and improvements are welcome. Keep examples reproducible: document mitigations and runtime versions, avoid unexplained hardcoded addresses, and make lab solvers assert a target-visible result. For allocator changes, test against the exact glibc being discussed rather than assuming behavior transfers between versions.

## License

Pwnology is available under the [MIT License](LICENSE). The intentionally vulnerable labs are for authorized education and CTF practice only.
