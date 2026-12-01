# 6. Interactive solve-script workshop

The written chapters explain the techniques; the workshop makes you apply them. It creates incomplete pwntools scripts, runs them against the actual lab binaries, and records which lessons you have completed.

There is no browser interface or extra TUI dependency. The workshop is a small command loop that works in a normal terminal and over SSH.

## Run without cloning

On x86-64 Linux with Python 3, GCC, and Make:

```bash
curl -fsSL https://gr4phite.github.io/pwnology/tutorial.sh | bash
```

The script is self-contained and also available in the repository as `tutorial.sh`. It installs into `~/.local/share/pwnology` by default, creates an isolated Python environment, builds the labs, and launches the workshop. It does not need sudo and preserves `work/` between runs. Set `PWNOLOGY_HOME` to use a different installation directory.

To inspect before execution, download or open `tutorial.sh` in a browser first. To list lessons without entering the interactive loop:

```bash
curl -fsSL https://gr4phite.github.io/pwnology/tutorial.sh | bash -s -- list
```

The bootstrap builds native x86-64 binaries. On ARM Linux, use the [x86-on-ARM guide](08-x86-on-arm.md) to prepare an emulated environment first.

## Start from a cloned repository

Build the labs and activate the Python environment described in [Setup](../README.md#setup), then run:

```bash
python3 tutorial.py
```

A typical session looks like:

```text
pwn> next
pwn> hint ret2win
pwn> check ret2win
pwn> next
pwn> quit
```

The same operations work without entering the command loop:

```bash
python3 tutorial.py list
python3 tutorial.py show ret2win
python3 tutorial.py start ret2win
python3 tutorial.py hint ret2win
python3 tutorial.py check ret2win
```

## The edit–run–inspect loop

For each lesson:

1. Run `start LESSON` to create `work/LESSON/solve.py`.
2. Read the linked chapter and inspect the lab in pwndbg.
3. Replace the starter's incomplete exploit logic with your own.
4. Run `check LESSON` to execute your script against the real target.
5. If it fails, read the last solver output, inspect the relevant state, and request a hint.

The checker requires both a zero exit status and the lesson's expected target result. A passing lesson is stored in `work/progress.json`.

Your existing work is never overwritten by `start`. To deliberately replace a starter from the command line:

```bash
python3 tutorial.py start ret2win --force
```

Use this only when you no longer need the existing script.

## Workshop lessons

| Lesson | Your task | Main concept |
|---|---|---|
| `ret2win` | Overwrite saved RIP and align the stack | Stack layout and control flow |
| `ret2libc` | Leak a GOT entry, rebase libc, and invoke a shell | Two-stage ROP |
| `format` | Change a global with a generated format payload | Arbitrary write |
| `canary` | Leak and restore a canary before ROP | Mitigation bypass through information disclosure |
| `tcache` | Leak a heap key and poison a protected freelist | UAF and safe-linking |

The remaining fastbin and SROP labs in `labs/exploits/` are useful follow-on exercises. Their reference solvers demonstrate the final primitive without adding more required workshop steps.

## What the checker does—and does not do

The workshop runs your script locally with these environment variables:

| Variable | Meaning |
|---|---|
| `PWN_LAB_BINARY` | Absolute path to the lesson's target binary |
| `PWN_LAB_LIBC` | Matching local libc path, supplied to `ret2libc` |
| `PWNLIB_NOTERM` | Disables terminal-specific pwntools output behavior |

It uses a 15-second timeout and prints the tail of failed solver output. This is a learning check, not an adversarial grading system: the goal is to understand and produce the exploit, not to defend against someone spoofing their own local output.

To keep workspaces outside the repository or run an isolated copy:

```bash
PWNOLOGY_WORK=/tmp/my-pwn-work python3 tutorial.py list
```

## A good debugging habit

Do not respond to a failed check by randomly changing the payload. Write down the last known good state:

- Which input stage completed?
- Which address or register is wrong?
- Does the process exit, hang, crash, or trip a mitigation?
- Can you reproduce that state at a pwndbg breakpoint?

Then change one assumption at a time. If you need a reference, compare your approach with `labs/exploits/LESSON.py` **after** attempting the exercise, and explain each difference rather than copying the whole file.
