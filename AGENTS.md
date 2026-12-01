# AGENTS.md

Guidance for coding agents working on Pwnology.

## Project map

- `README.md`: public landing page and source for `site/index.html`
- `docs/`: numbered tutorial chapters
- `cheatsheets/`: pwntools and pwndbg references
- `labs/src/`: intentionally vulnerable C and assembly
- `labs/exploits/`: complete, asserted reference exploits
- `labs/Makefile`: deterministic lab build flags
- `tutorial.py`: interactive solve-script workshop; standard library only
- `site/build.py`: Markdown/HTML and bootstrap generator
- `site/assets/`: local CSS and JavaScript
- `site/*.html`, `tutorial.sh`, `site/tutorial.sh`: generated artifacts
- `work/`: users' workshop solutions; ignored and never edited by maintainers

Read `CONTRIBUTING.md` for setup, build, verification, and safety rules.

## Essential commands

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
make -C labs -j"$(nproc)"
python3 site/build.py
```

Run affected solvers after changing lab behavior. Use `python3 tutorial.py list` and an isolated `PWNOLOGY_WORK` for workshop checks. Use `node --check site/assets/site.js` when JavaScript changes.

## Invariants

1. The site must work through `file://` without a server, CDN, or network request.
2. All internal page and asset URLs are relative so GitHub Pages project subpaths work.
3. Dark mode never changes code-block or syntax-token colors.
4. The workshop uses real lab binaries and target-visible success markers.
5. The bootstrap works through `curl ... | bash`, preserves `work/`, and requires no clone.
6. No personal paths, machine-specific environment names, or hardcoded runtime addresses enter public source.
7. Heap documentation names its glibc assumptions; legacy behavior is labeled.
8. Rebuild generated site/bootstrap artifacts after changing their inputs.

## Editing conventions

Keep the project dependency-light. The interactive workshop and bootstrap build logic use the Python standard library; Markdown and Pygments are build dependencies, pwntools is an exploit dependency. Do not add a web framework, JavaScript package tree, or external frontend assets.

Keep generated files reproducible and free of timestamps or local archive metadata. Prefer small, tested changes over broad new technique sections. Delete temporary verification workspaces and never commit compiled binaries, virtualenvs, caches, cores, or personal progress.
