#!/usr/bin/env python3
"""Interactive, local solve-script workshop for Pwnology."""

import argparse
import cmd
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from textwrap import dedent

ROOT = Path(__file__).resolve().parent
_work_setting = Path(os.environ.get("PWNOLOGY_WORK", "work")).expanduser()
WORK = _work_setting if _work_setting.is_absolute() else ROOT / _work_setting
PROGRESS = WORK / "progress.json"


@dataclass(frozen=True)
class Lesson:
    name: str
    title: str
    binary: str
    marker: str
    document: str
    task: str
    hints: tuple[str, ...]
    starter: str


def starter(body: str) -> str:
    return dedent(body).lstrip()


LESSONS = [
    Lesson(
        "ret2win", "Control saved RIP", "ret2win", "RET2WIN_OK",
        "docs/02-stack.md#21-ret2win-control-saved-rip",
        "Redirect vuln's saved return address to win. Keep SysV stack alignment in mind.",
        ("Disassemble vuln and count bytes from buf to saved RIP.",
         "ROP(elf).find_gadget(['ret']) gives an alignment gadget; elf.sym.win is the destination."),
        starter('''
            import os
            from pwn import *

            context.binary = elf = ELF(os.environ["PWN_LAB_BINARY"], checksec=False)
            io = process(elf.path)

            offset = 0  # Replace this with the measured saved-RIP offset.
            ret = ROP(elf).find_gadget(["ret"]).address
            payload = flat(b"A" * offset, ret, elf.sym.win)
            io.sendafter(b"Send your name:\\n", payload)
            print(io.recvall(timeout=2).decode("latin-1"), end="")
        '''),
    ),
    Lesson(
        "ret2libc", "Leak libc and call system", "ret2libc", "RET2LIBC_OK",
        "docs/02-stack.md#23-ret2libc-leak-rebase-call-system",
        "Leak puts@got with a ROP chain, re-enter vuln, then call system('/bin/sh') using the matching libc.",
        ("Stage 1 is pop_rdi, puts@got, puts@plt, then a return to vuln; add ret gadgets for alignment.",
         "libc.address = leaked_puts - libc.sym.puts. Rebuild ROP(libc) after rebasing.",
         "The stage-2 chain ends with system, then a clean exit path. Send a shell command that prints the marker."),
        starter('''
            import os
            from pwn import *

            context.binary = elf = ELF(os.environ["PWN_LAB_BINARY"], checksec=False)
            libc = ELF(os.environ["PWN_LAB_LIBC"], checksec=False)
            io = process(elf.path)
            offset = 72

            # Build and send stage 1: puts(puts@got), followed by vuln.
            stage1 = flat(b"A" * offset)
            io.sendafter(b"Stage input:\\n", stage1)

            # Parse the leak, set libc.address, and locate /bin/sh plus gadgets.
            leaked_puts = 0

            # Build and send stage 2: system('/bin/sh'), then exit cleanly.
            stage2 = flat(b"A" * offset)
            io.sendafter(b"Stage input:\\n", stage2)
            io.sendline(b"echo RET2LIBC_OK; exit")
            print(io.recvall(timeout=3).decode("latin-1"), end="")
        '''),
    ),
    Lesson(
        "format", "Turn a format string into a write", "format", "FORMAT_OK",
        "docs/03-format-string.md#33-from-leaks-to-a-write",
        "Use fmtstr_payload to change target to 0x1337 without overflowing the input buffer.",
        ("Find the positional index of the input buffer with a small %N$p probe.",
         "fmtstr_payload(offset, {elf.sym.target: 0x1337}, write_size='short') builds the write."),
        starter('''
            import os
            from pwn import *

            context.binary = elf = ELF(os.environ["PWN_LAB_BINARY"], checksec=False)
            io = process(elf.path)
            offset = 0  # Replace with the discovered positional format offset.

            payload = b"%p"  # Replace with a targeted write to elf.sym.target.
            io.sendlineafter(b"Enter a format string:\\n", payload)
            print(io.recvall(timeout=2).decode("latin-1"), end="")
        '''),
    ),
    Lesson(
        "canary", "Leak and preserve a stack canary", "canary", "CANARY_OK",
        "docs/03-format-string.md#38-using-a-format-leak-to-bypass-a-canary",
        "Leak the canary in stage 1, place it at the correct frame offset, and return to win in stage 2.",
        ("The supplied build exposes the canary at %11$p; verify it if your compiler differs.",
         "The overflow layout is 40 padding bytes, the 8-byte canary, saved RBP, then the ROP chain."),
        starter('''
            import os
            from pwn import *

            context.binary = elf = ELF(os.environ["PWN_LAB_BINARY"], checksec=False)
            io = process(elf.path)
            position = 11

            io.sendlineafter(b"Leak stage:\\n", f"%{position}$p".encode())
            canary = int(io.recvline().strip(), 16)

            # Preserve the canary and saved-RIP layout, then enter win aligned.
            payload = flat(b"A" * 40, canary)
            io.sendafter(b"Overflow stage:\\n", payload)
            print(io.recvall(timeout=2).decode("latin-1"), end="")
        '''),
    ),
    Lesson(
        "tcache", "Poison a safe-linked tcache list", "tcache", "TCACHE_OK",
        "docs/04-heap.md#46-runnable-safe-linking-tcache-poisoning",
        "Use the UAF to leak a safe-linking key, poison a freed chunk, and allocate over target. Menu helpers are provided.",
        ("A lone freed chunk stores fd == chunk_position >> 12.",
         "After freeing A then B, B's encoded next should be elf.sym.target ^ heap_key.",
         "Two following allocations return B and target. Write 0xdeadbeef, then choose menu option 5."),
        starter('''
            import os
            from pwn import *

            context.binary = elf = ELF(os.environ["PWN_LAB_BINARY"], checksec=False)
            io = process(elf.path)

            def add(index, size=0x80):
                io.sendlineafter(b"choice: ", b"1")
                io.sendlineafter(b"index size: ", str(index).encode())
                io.sendline(str(size).encode())

            def free(index):
                io.sendlineafter(b"choice: ", b"2")
                io.sendlineafter(b"index: ", str(index).encode())

            def edit(index, data):
                io.sendlineafter(b"choice: ", b"3")
                io.sendlineafter(b"index length: ", str(index).encode())
                io.sendline(str(len(data)).encode())
                io.sendafter(b"raw data:\\n", data)

            def show(index):
                io.sendlineafter(b"choice: ", b"4")
                io.sendlineafter(b"index: ", str(index).encode())
                io.recvuntil(b"data:\\n")
                return io.recvn(8)

            # Build the A/B heap sequence, leak the key, and poison B's fd.
            heap_key = 0

            io.sendlineafter(b"choice: ", b"5")
            print(io.recvall(timeout=2).decode("latin-1"), end="")
        '''),
    ),
]

BY_NAME = {lesson.name: lesson for lesson in LESSONS}


def completed() -> set[str]:
    if not PROGRESS.exists():
        return set()
    return set(json.loads(PROGRESS.read_text(encoding="utf-8")).get("completed", []))


def mark_complete(name: str) -> None:
    done = sorted(completed() | {name})
    WORK.mkdir(parents=True, exist_ok=True)
    PROGRESS.write_text(json.dumps({"completed": done}, indent=2) + "\n", encoding="utf-8")


def next_lesson() -> Lesson:
    done = completed()
    return next((lesson for lesson in LESSONS if lesson.name not in done), LESSONS[0])


def list_lessons() -> None:
    done = completed()
    print("\n  STATUS  LESSON      OBJECTIVE")
    for lesson in LESSONS:
        status = "done" if lesson.name in done else "open"
        print(f"  {status:7}  {lesson.name:10}  {lesson.title}")
    print(f"\nWorkspace: {WORK}")


def show_lesson(lesson: Lesson) -> None:
    print(f"\n{lesson.title} ({lesson.name})")
    print("=" * (len(lesson.title) + len(lesson.name) + 3))
    print(f"Task: {lesson.task}")
    print(f"Read: {ROOT / lesson.document.split('#')[0]}")
    print(f"Edit: {WORK / lesson.name / 'solve.py'}")
    print(f"Pass: the real exploit prints {lesson.marker}")


def start_lesson(lesson: Lesson, force: bool = False) -> bool:
    directory = WORK / lesson.name
    target = directory / "solve.py"
    if target.exists() and not force:
        print(f"Keeping existing {target}; edit it directly. Use start --force to replace it.")
        return False
    directory.mkdir(parents=True, exist_ok=True)
    target.write_text(lesson.starter, encoding="utf-8")
    target.chmod(0o755)
    print(f"Created {target}")
    show_lesson(lesson)
    return True


def local_libc(binary: Path) -> str:
    dependencies = subprocess.check_output(["ldd", str(binary)], text=True)
    match = re.search(r"=>\s+(\S*libc\.so\.6)\s", dependencies)
    if not match:
        raise RuntimeError("Could not locate libc with ldd")
    return match.group(1)


def check_lesson(lesson: Lesson) -> bool:
    script = WORK / lesson.name / "solve.py"
    binary = ROOT / "labs/bin" / lesson.binary
    if not script.exists():
        print(f"No solve script yet. Run: python3 tutorial.py start {lesson.name}")
        return False
    if not binary.exists():
        print(f"Missing {binary}. Run: make -C labs {binary.relative_to(ROOT / 'labs')}")
        return False

    env = dict(os.environ, PWN_LAB_BINARY=str(binary), PWNLIB_NOTERM="1")
    if lesson.name == "ret2libc":
        env["PWN_LAB_LIBC"] = local_libc(binary)
    print(f"Running {script} against {binary.name} …")
    try:
        result = subprocess.run(
            [sys.executable, str(script)], cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", timeout=15,
        )
    except subprocess.TimeoutExpired as error:
        output = error.stdout or ""
        print(f"Timed out after 15 seconds.\n{output[-3000:]}")
        return False

    passed = result.returncode == 0 and lesson.marker in result.stdout
    if passed:
        mark_complete(lesson.name)
        print(f"PASS: {lesson.name} produced {lesson.marker}. Progress saved.")
        if len(completed()) == len(LESSONS):
            print("All workshop lessons complete. Try modifying a lab or reproducing it under emulation.")
        else:
            print(f"Next: python3 tutorial.py show {next_lesson().name}")
    else:
        print(f"NOT YET: exit={result.returncode}; expected marker={lesson.marker}")
        print("--- solver output (last 3000 characters) ---")
        print(result.stdout[-3000:].rstrip())
        print(f"Try: python3 tutorial.py hint {lesson.name}")
    return passed


def show_hints(lesson: Lesson) -> None:
    print(f"Hints for {lesson.name}:")
    for index, hint in enumerate(lesson.hints, 1):
        print(f"  {index}. {hint}")


class Workshop(cmd.Cmd):
    intro = "Pwnology workshop. Type 'next' to create your first solve.py.\nUse 'list' for lessons, 'hint' for a nudge, or 'quit' to exit."
    prompt = "pwn> "

    @staticmethod
    def _lesson(argument: str) -> Lesson | None:
        name = argument.strip() or next_lesson().name
        lesson = BY_NAME.get(name)
        if lesson is None:
            print(f"Unknown lesson {name!r}. Choose from: {', '.join(BY_NAME)}")
        return lesson

    def do_list(self, argument: str) -> None:
        """List lessons and completion status."""
        list_lessons()

    def do_show(self, argument: str) -> None:
        """Show a lesson: show ret2win"""
        if lesson := self._lesson(argument):
            show_lesson(lesson)

    def do_start(self, argument: str) -> None:
        """Create an editable starter: start ret2win"""
        if lesson := self._lesson(argument):
            start_lesson(lesson)

    def do_check(self, argument: str) -> None:
        """Run a solve script against its real lab: check ret2win"""
        if lesson := self._lesson(argument):
            check_lesson(lesson)

    def do_hint(self, argument: str) -> None:
        """Show progressive hints: hint ret2win"""
        if lesson := self._lesson(argument):
            show_hints(lesson)

    def do_next(self, argument: str) -> None:
        """Show and initialize the first incomplete lesson."""
        lesson = next_lesson()
        if not (WORK / lesson.name / "solve.py").exists():
            start_lesson(lesson)
        else:
            show_lesson(lesson)

    def do_quit(self, argument: str) -> bool:
        """Exit the workshop."""
        return True

    def do_EOF(self, argument: str) -> bool:
        print()
        return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("list", help="list lessons and progress")
    for name in ("show", "start", "check", "hint"):
        command = subparsers.add_parser(name, help=f"{name} a lesson")
        command.add_argument("lesson", nargs="?", choices=BY_NAME)
        if name == "start":
            command.add_argument("--force", action="store_true", help="replace an existing solve script")
    args = parser.parse_args()

    if args.command is None:
        list_lessons()
        Workshop().cmdloop()
        return 0
    if args.command == "list":
        list_lessons()
        return 0

    lesson = BY_NAME.get(args.lesson) if args.lesson else next_lesson()
    assert lesson is not None  # argparse choices or next_lesson guarantee this.
    if args.command == "show":
        show_lesson(lesson)
        return 0
    if args.command == "hint":
        show_hints(lesson)
        return 0
    if args.command == "start":
        start_lesson(lesson, force=args.force)
        return 0
    return 0 if check_lesson(lesson) else 1


if __name__ == "__main__":
    raise SystemExit(main())
