# Contributing and building

Thanks for improving Pwnology. Favor focused corrections, clear mental models, and reproducible examples over adding technique catalogs.

## Development setup

Use an x86-64 Linux machine for native lab execution. ARM users should first read `docs/08-x86-on-arm.md`; static documentation and site builds are architecture-independent.

Required system tools:

- Python 3 with `venv`
- GCC and Make
- GDB and pwndbg for debugger exercises
- Node.js only for the optional `node --check` JavaScript syntax check

Create an isolated environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
```

Do not commit `.venv/`, `work/`, core files, or compiled lab binaries.

## Build

Build every lab and print its mitigation matrix:

```bash
make -C labs clean
make -C labs -j"$(nproc)"
make -C labs check
```

Build the static site, all HTML pages, `.nojekyll`, and the self-contained bootstrap script:

```bash
python3 site/build.py
```

The generated files are intentionally committed so users can open `site/index.html` without installing build dependencies and so GitHub Pages can publish them directly.

## Verify changes

Run the exploit most closely related to a documentation or source change. For lab changes, all solvers take only a few seconds:

```bash
for name in ret2win ret2libc format canary tcache tcache_dup srop capstone_exploit; do
  python3 "labs/exploits/${name}.py" || exit 1
done
```

Check Python and JavaScript syntax:

```bash
python3 -m py_compile tutorial.py site/build.py
node --check site/assets/site.js
```

Smoke-test the workshop without touching a contributor's real workspace:

```bash
PWNOLOGY_WORK="$(mktemp -d)" python3 tutorial.py list
```

After rebuilding the site, check `site/index.html` through both `file://` and an HTTP preview. Test light/dark themes, navigation, source-link behavior, code blocks, and a narrow mobile viewport. Verify internal links and anchors after adding or renaming headings.

## Voice and interface review

Write about the actual target. “The saved return address is 40 bytes from this buffer” is useful; “unlock your exploitation potential” could sell any course and should be deleted. Prefer precise constraints, failure output, and commands over broad claims.

Do not force slogans, rule-of-three lists, negative parallelisms, grand conclusions, or a uniform heading template onto every section. Lists are appropriate for real steps and comparisons, not as a substitute for explanation. Keep technical vocabulary when it is the correct term, then define it with a concrete example.

For the interface, preserve the existing documentation system instead of adding landing-page decoration, gradients, stock art, generic feature cards, or effects without a job. Check a second page as well as the homepage. Review narrow screens, long code blocks, empty navigation states, keyboard controls, and both themes against real content.

## Documentation rules

- Use public, portable examples. Never commit personal home paths, local virtualenv names, hostnames, credentials, or observed ASLR addresses.
- Explain the bug, primitive, relevant layout, exploit stages, and failure modes. Avoid unexplained payload recipes.
- State architecture, mitigations, glibc version, and allocator assumptions where they affect behavior.
- Keep code blocks copyable and commands runnable from the repository root unless another directory is shown.
- Rebuild `site/` after editing Markdown or site assets.
- Preserve the distinction between source Markdown and generated HTML.

## Lab rules

Every lab needs source, deterministic build flags, and an end-to-end solver with a target-visible assertion. Intentional compiler warnings must describe the vulnerability being taught.

Do not hide missing primitives, fake successful output, or weaken checks to make an exploit pass. Heap examples must be tested against the exact glibc version they claim to support. Legacy techniques must be labeled as legacy.

The bootstrap archive includes tutorial and lab sources but never personal `work/` solutions or generated binaries. Update it through `python3 site/build.py`; do not hand-edit `tutorial.sh` or `site/tutorial.sh`.

## Security and scope

Examples must remain intentionally scoped to local/authorized CTF education. Do not add default targets, credential handling, persistence, stealth, or instructions for attacking unrelated systems. The bootstrap should install only into its documented user-data directory and must never require root for normal operation.
