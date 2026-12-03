#!/usr/bin/env python3
"""Build the offline tutorial site. Requires Markdown and Pygments."""

import base64
from dataclasses import dataclass
import gzip
from html import escape, unescape
import io
from pathlib import Path
import re
import tarfile

import markdown

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "site"
REPOSITORY_URL = "https://github.com/gr4phite/pwnology"


@dataclass(frozen=True)
class Page:
    source: str
    slug: str
    title: str
    section: str
    description: str


PAGES = [
    Page("README.md", "index", "Pwnology", "Start here",
         "Start with a guided stack overflow. Finish by exploiting a stripped PIE target."),
    Page("docs/01-foundations.md", "foundations", "Binary foundations", "Chapter 1",
         "The ELF, stack, calling-convention, and mitigation model behind every later exploit."),
    Page("docs/02-stack.md", "stack", "Stack corruption & ROP", "Chapter 2",
         "Turn a saved-RIP overwrite into ret2win, a ROP chain, and a two-stage ret2libc exploit."),
    Page("docs/03-format-string.md", "format-string", "Format strings", "Chapter 3",
         "Use attacker-controlled format directives for positional leaks and targeted memory writes."),
    Page("docs/04-heap.md", "heap", "Heap exploitation", "Chapter 4",
         "Understand chunk metadata, tcache, fastbins, safe-linking, and use-after-free primitives."),
    Page("docs/05-advanced.md", "advanced", "SROP & seccomp", "Chapter 5",
         "Forge signal frames when gadgets are scarce and use ORW when execve is unavailable."),
    Page("docs/06-workshop.md", "workshop", "Interactive workshop", "Practice",
         "Follow guided steps, write your own solvers, and resume auto-saved progress."),
    Page("docs/09-capstone.md", "capstone", "Capstone: stripped PIE", "Capstone",
         "Combine reconnaissance, PIE and libc leaks, and ROP against a less cooperative target."),
    Page("docs/07-tips-tricks.md", "tips-tricks", "Practical tips & tricks", "Field guide",
         "Debug payloads, protocols, addresses, heap state, and remote-runtime mismatches methodically."),
    Page("docs/08-x86-on-arm.md", "x86-on-arm", "x86 pwn on ARM Linux", "Platform guide",
         "Run and debug x86 CTF targets from an ARM host using QEMU, containers, and gdb-multiarch."),
    Page("cheatsheets/pwntools.md", "pwntools", "Pwntools cheatsheet", "Reference",
         "Tubes, packing, ELF rebasing, ROP, format strings, signal frames, cores, and process startup."),
    Page("cheatsheets/pwndbg.md", "pwndbg", "Pwndbg cheatsheet", "Reference",
         "Inspect stack frames, runtime bases, allocator state, crashes, and remote targets."),
]

SOURCE_TO_SLUG = {page.source: page.slug for page in PAGES}
BASENAME_TO_SLUG = {Path(page.source).name: page.slug for page in PAGES}


def rewrite_markdown_links(rendered: str) -> str:
    """Map tutorial links to HTML and repository metadata to public source."""
    for name in ("CONTRIBUTING.md", "AGENTS.md", "LICENSE"):
        rendered = rendered.replace(
            f'href="{name}"', f'href="{REPOSITORY_URL}/blob/main/{name}"'
        )

    def replace(match: re.Match[str]) -> str:
        raw = unescape(match.group(1))
        path, marker, fragment = raw.partition("#")
        slug = SOURCE_TO_SLUG.get(path) or BASENAME_TO_SLUG.get(Path(path).name)
        if not slug:
            return match.group(0)
        suffix = marker + fragment if marker else ""
        return f'href="{slug}.html{suffix}"'

    return re.sub(r'href="([^"]+\.md(?:#[^"]*)?)"', replace, rendered)


def navigation(active: Page) -> str:
    groups = []
    for section in ("Start here", "Chapters", "Practice", "Field guides", "Reference"):
        links = []
        for page in PAGES:
            group = {
                "Start here": "Start here", "Practice": "Practice", "Capstone": "Practice",
                "Field guide": "Field guides", "Platform guide": "Field guides",
                "Reference": "Reference",
            }.get(page.section, "Chapters")
            if group != section:
                continue
            current = ' aria-current="page"' if page == active else ""
            class_name = "nav-link active" if page == active else "nav-link"
            show_detail = page.section.startswith("Chapter ") or page.slug in {"workshop", "capstone"}
            detail = f'<small>{escape(page.section)}</small>' if show_detail else ""
            links.append(
                f'<a class="{class_name}" href="{page.slug}.html"{current}>'
                f'<span>{escape(page.title)}</span>{detail}</a>'
            )
        groups.append(
            f'<section class="nav-group"><h2>{section}</h2>{"".join(links)}</section>'
        )
    return "".join(groups)


def pager(active: Page) -> str:
    index = PAGES.index(active)
    previous = PAGES[index - 1] if index else None
    following = PAGES[index + 1] if index + 1 < len(PAGES) else None
    parts = ['<nav class="pager" aria-label="Adjacent pages">']
    if previous:
        parts.append(
            f'<a class="pager-link previous" href="{previous.slug}.html">'
            f'<span>Previous</span><strong>{escape(previous.title)}</strong></a>'
        )
    else:
        parts.append('<span></span>')
    if following:
        parts.append(
            f'<a class="pager-link next" href="{following.slug}.html">'
            f'<span>Next</span><strong>{escape(following.title)}</strong></a>'
        )
    parts.append("</nav>")
    return "".join(parts)


def render(page: Page) -> str:
    converter = markdown.Markdown(
        extensions=["extra", "toc", "codehilite"],
        extension_configs={
            "toc": {"permalink": True, "toc_depth": "2-3"},
            "codehilite": {"guess_lang": False, "css_class": "highlight"},
        },
        output_format="html",
    )
    article = converter.convert((ROOT / page.source).read_text(encoding="utf-8"))
    article = re.sub(r"<h1[^>]*>.*?</h1>", "", article, count=1, flags=re.S)
    article = rewrite_markdown_links(article)
    toc = converter.toc if page.slug != "index" else ""

    return f'''<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="{escape(page.description, quote=True)}">
  <meta name="generator" content="site/build.py">
  <title>{escape(page.title)} · Pwnology</title>
  <script>
    (() => {{
      try {{
        const saved = localStorage.getItem('pwn-theme');
        const theme = saved || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
        document.documentElement.dataset.theme = theme;
      }} catch {{ document.documentElement.dataset.theme = 'light'; }}
    }})();
  </script>
  <link rel="stylesheet" href="assets/style.css">
  <script defer src="assets/site.js"></script>
</head>
<body>
  <a class="skip-link" href="#content">Skip to content</a>
  <header class="topbar">
    <a class="brand" href="index.html" aria-label="Pwnology home">
      <span class="brand-mark" aria-hidden="true">&lt;*&gt;</span>
      <span>pwn<span class="brand-accent">ology</span></span>
    </a>
    <span class="offline-badge"><span aria-hidden="true"></span> Offline-ready</span>
    <button class="theme-toggle" type="button" aria-label="Switch to dark theme" aria-pressed="false" title="Toggle color theme">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20.2 15.3A8.5 8.5 0 0 1 8.7 3.8 8.5 8.5 0 1 0 20.2 15.3Z"/></svg>
      <span class="theme-label">Dark</span>
    </button>
    <button class="nav-toggle" type="button" aria-controls="sidebar" aria-expanded="false">Browse</button>
  </header>
  <div class="shell">
    <aside class="sidebar" id="sidebar" aria-label="Tutorial navigation">
      <label class="nav-filter-label" for="nav-filter">Find a page</label>
      <input class="nav-filter" id="nav-filter" type="search" placeholder="Filter topics…" autocomplete="off">
      <nav>{navigation(page)}</nav>
      <div class="sidebar-note"><strong>Stuck on a crash?</strong><br>Open the chapter, inspect the target, then ask for a hint.</div>
    </aside>
    <main class="content" id="content">
      <div class="page-meta">
        <span>{escape(page.section)}</span>
        <a class="markdown-source" href="{REPOSITORY_URL}/blob/main/{page.source}">View Markdown <span aria-hidden="true">↗</span></a>
      </div>
      <header class="page-header">
        <h1>{escape(page.title)}</h1>
        <p>{escape(page.description)}</p>
      </header>
      <article class="markdown-body">{article}</article>
      {pager(page)}
      <footer class="page-footer">Authorized labs only · Linux x86-64 · Built as static HTML</footer>
    </main>
    <aside class="page-toc" aria-label="On this page"{"" if toc else " hidden"}>
      <p>On this page</p>
      {toc}
    </aside>
  </div>
</body>
</html>
'''


BOOTSTRAP_TEMPLATE = r'''#!/usr/bin/env bash
# Pwnology bootstrap — MIT licensed; no clone or root access required.
set -euo pipefail

log() { printf '\n[pwnology] ==> %s\n' "$*"; }
die() { printf '\n[pwnology] error: %s\n' "$*" >&2; exit 1; }

printf '[pwnology] Write the exploit. Then explain every qword.\n'
[[ "$(uname -s)" == "Linux" ]] || die "The workshop requires Linux."
case "$(uname -m)" in
  x86_64|amd64) ;;
  *) die "This bootstrap builds native x86-64 labs. On ARM, see https://gr4phite.github.io/pwnology/x86-on-arm.html for QEMU/container setup." ;;
esac

for command in python3 gcc make tar base64 cp mktemp; do
  command -v "$command" >/dev/null 2>&1 || die "Missing required command: $command"
done
python3 -c 'import venv' >/dev/null 2>&1 || die "Python venv support is missing (install your distro's python3-venv package)."

install_root="${PWNOLOGY_HOME:-${XDG_DATA_HOME:-${HOME:?HOME is not set}/.local/share}/pwnology}"
stage="$(mktemp -d "${TMPDIR:-/tmp}/pwnology.XXXXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
mkdir -p -- "$stage" "$install_root"

log "[1/4] Unpacking the self-contained workshop into $install_root"
base64 --decode <<'PWNOLOGY_ARCHIVE' | tar -xz -C "$stage"
__PWN_PAYLOAD__
PWNOLOGY_ARCHIVE
cp -R -- "$stage"/. "$install_root"/

if [[ ! -x "$install_root/.venv/bin/python" ]]; then
  log "[2/4] Creating an isolated Python environment"
  python3 -m venv "$install_root/.venv"
else
  log "[2/4] Using the existing isolated Python environment"
fi

log "[3/4] Installing the declared Python dependencies"
"$install_root/.venv/bin/python" -m pip install --no-input \
  --disable-pip-version-check -r "$install_root/requirements.txt"

jobs=1
if command -v nproc >/dev/null 2>&1; then jobs="$(nproc)"; fi
log "[4/4] Building the intentionally vulnerable labs"
make -C "$install_root/labs" -j"$jobs"

log "Ready. Solve scripts and course progress stay in $install_root/work"
log "Entering the workshop; type 'guide' for your next checkpoint"
cd "$install_root"
if [[ $# -eq 0 && -r /dev/tty ]]; then
  "$install_root/.venv/bin/python" tutorial.py < /dev/tty
else
  "$install_root/.venv/bin/python" tutorial.py "$@"
fi
'''


def bootstrap_sources() -> list[Path]:
    """List public workshop inputs; never include binaries or personal work."""
    sources = [
        ROOT / "tutorial.py", ROOT / "requirements.txt", ROOT / "README.md",
        ROOT / "LICENSE", ROOT / "site/requirements.txt", ROOT / "labs/Makefile",
    ]
    for pattern in ("labs/src/*", "labs/exploits/*.py", "docs/*.md", "cheatsheets/*.md"):
        sources.extend(path for path in ROOT.glob(pattern) if path.is_file())
    return sorted(sources)


def bootstrap_payload() -> str:
    """Create a deterministic tar.gz payload with no host paths or metadata."""
    unpacked = io.BytesIO()
    with tarfile.open(fileobj=unpacked, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for path in bootstrap_sources():
            relative = path.relative_to(ROOT).as_posix()
            data = path.read_bytes()
            info = tarfile.TarInfo(relative)
            info.size = len(data)
            info.mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(data))

    compressed = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=compressed, mtime=0) as output:
        output.write(unpacked.getvalue())
    encoded = base64.b64encode(compressed.getvalue()).decode("ascii")
    return "\n".join(encoded[index:index + 76] for index in range(0, len(encoded), 76))


def build_bootstrap() -> None:
    script = BOOTSTRAP_TEMPLATE.replace("__PWN_PAYLOAD__", bootstrap_payload())
    for destination in (ROOT / "tutorial.sh", OUT / "tutorial.sh"):
        destination.write_text(script, encoding="utf-8")
        destination.chmod(0o755)
        print(f"built {destination.relative_to(ROOT)}")


def main() -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / ".nojekyll").touch()
    for page in PAGES:
        destination = OUT / f"{page.slug}.html"
        destination.write_text(render(page), encoding="utf-8")
        print(f"built {destination.relative_to(ROOT)}")
    build_bootstrap()


if __name__ == "__main__":
    main()
