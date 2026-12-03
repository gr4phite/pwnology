# 6. Interactive solve-script workshop

The written chapters explain the techniques; the workshop turns them into six guided exploit exercises. It starts with target inspection and disassembly, helps you construct and debug each payload, and runs your editable script against the actual lab binary. Completion requires the target-visible success marker, not just a script that exits cleanly.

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

Type `guide` at the `pwn>` prompt. The first ret2win step begins with the first target inspection: build the binary, identify its architecture and mitigations, and observe its normal input and output. Later steps disassemble the vulnerable function, measure the saved-RIP offset, create the starter, construct the payload, debug the control transfer, and explain the first `RET2WIN_OK`. The other lessons assume that foundation and add one technique at a time.

The compact banner states the workshop standard: **Write the exploit. Then explain every qword.** The opening course map shows completed capabilities, the current lesson, and the next useful goal. Every guided step prints its checkpoint and confirms that the position was saved.

A typical session is:

```text
pwn> guide
pwn> step
pwn> start ret2win
pwn> hint ret2win
pwn> check ret2win
pwn> map
pwn> next
pwn> quit
```

Edit the displayed `work/LESSON/solve.py` when a step asks you to construct part of the exploit. Run the step's inspection commands in a second terminal, or leave the workshop with `quit`; your place is already saved.

## Resume and navigate

`guide` resumes the current lesson at its saved step. `guide LESSON` selects a different lesson without resetting its step. The same operations work directly from the shell:

```bash
python3 tutorial.py guide
python3 tutorial.py guide ret2libc
python3 tutorial.py step
python3 tutorial.py step back
python3 tutorial.py step 4
python3 tutorial.py map
```

- `step` advances one guided step in the current lesson.
- `step back` reviews the preceding step.
- `step NUMBER` jumps to a specific step, which is useful when revisiting a technique.
- `next` selects the following lesson in the course and creates its starter if necessary. It moves between lessons rather than between guided steps; after the capstone it wraps to ret2win.
- `list` and its alias `map` show a course progress bar, overall completion, current course position, and the next meaningful goal. The table includes each lesson's saved step, revealed hints, attempt count, completion state, and named capability.
- `show [LESSON]` displays the capability, objective, chapter, editable script, and required marker. With no lesson name, commands operate on the current lesson.

Starting the workshop again resumes `current` from `work/progress.json`; it does not simply choose the first incomplete lesson or return every lesson to step 1. Misspelled interactive commands receive a close-match suggestion when one is available; `help` lists every command.

Status prefixes such as `[STEP]`, `[RUN]`, `[PASS]`, `[FAIL]`, and `[SAVE]` remain meaningful without color. Interactive TTYs use limited ANSI emphasis; set `NO_COLOR` to disable it. Redirected and captured output is always plain, so direct CLI commands remain suitable for automation.

## Hints, checks, and milestones

Hints are progressive:

```bash
python3 tutorial.py hint ret2win       # reveal the next hint only
python3 tutorial.py hint ret2win --all # reveal and review every hint
```

Inside the command loop, use `hint ret2win` and `hint ret2win --all`. Repeating `hint` reveals one more hint until that lesson's hints are exhausted. The revealed count is saved independently for each lesson.

Use `check LESSON` after editing. The checker records every actual solver run as an attempt, whether it passes, fails, or times out. A missing script or binary is reported before execution and does not add an attempt. On success, the lesson is added to `completed`; a failed later edit does not erase that completion.

The first successful check prints a `Capability acquired` milestone, the observed target marker, a short explanation of the proven exploit chain, saved course completion, and a preview of the next lesson. Checking an already completed lesson prints an explicit replay confirmation instead of granting another unlock. All six lessons remain directly selectable at any time; completion never locks navigation, and failed attempts carry no penalty beyond the recorded attempt count.

## The edit–run–inspect loop

For each lesson:

1. Run `guide LESSON` and follow the reconnaissance and disassembly steps.
2. Run `start LESSON` when the guide asks for an editable starter.
3. Replace only the starter's incomplete exploit logic with your own work.
4. Run `check LESSON` to execute your script against the real target.
5. If it fails, read the last solver output, inspect the relevant state, and request one hint.
6. Advance with `step`; move to the following lesson with `next` when ready.

The checker requires both a zero exit status and the lesson's expected target result. For example, ret2win succeeds only when the real `win` function prints `RET2WIN_OK`. The capstone must produce `CAPSTONE_OK` through its libc `system('/bin/sh')` chain.

Your existing work is never overwritten by `start`. If `solve.py` already exists, the command keeps it and tells you to edit it directly. To deliberately replace that one starter from the command line:

```bash
python3 tutorial.py start ret2win --force
```

The interactive form is `start ret2win --force`. Use this only when you no longer need the existing script. Other lessons' scripts, guided steps, hints, attempts, and completions are not reset.

## Saved progress

Progress is saved to `work/progress.json` after navigation, guide/step changes, starts, hint reveals, and checks. The write is atomic, so an interrupted save does not leave a partially written progress file. `solve.py` remains a normal editable file; progress saves never rewrite it.

The JSON contains:

| Field | Meaning |
|---|---|
| `current` | Lesson resumed by `guide` and by commands without a lesson argument |
| `lessons.NAME.step` | Current 1-based guided step for that lesson |
| `lessons.NAME.hints` | Number of hints revealed for that lesson |
| `lessons.NAME.attempts` | Number of passing, failing, and timed-out solver runs |
| `completed` | Lessons whose real target marker and zero exit status have been observed |

An older progress file containing only `{"completed": [...]}` remains valid. Its completions are preserved, the first incomplete lesson becomes current, and missing per-lesson fields start at step 1 with zero hints and attempts. The expanded state is written the next time you perform an action.

To keep workspaces outside the repository or run an isolated copy:

```bash
PWNOLOGY_WORK=/tmp/my-pwn-work python3 tutorial.py list
```

## Workshop lessons

| Lesson | Capability acquired | Target proof |
|---|---|---|
| `ret2win` | Saved-RIP control | An aligned saved-RIP chain reaches `win`, which prints `RET2WIN_OK`. |
| `ret2libc` | Two-stage libc ROP | A `puts@got` disclosure rebases libc before `system('/bin/sh')` runs the `RET2LIBC_OK` command. |
| `format` | Positional format-string write | Generated writes set `target` to `0x1337`, and the target prints `FORMAT_OK`. |
| `canary` | Canary-preserving ROP | A disclosed canary survives the guard check before the aligned chain reaches `win` and prints `CANARY_OK`. |
| `tcache` | Safe-linked tcache poisoning | A UAF leak and encoded freelist pointer redirect allocation to `target`; its `0xdeadbeef` check prints `TCACHE_OK`. |
| `capstone` | Combined PIE and libc ROP | Banner and `puts` disclosures rebase both images before a libc chain runs the `CAPSTONE_OK` shell command. |

The capstone uses binary `capstone` and marker `CAPSTONE_OK`. Its starter parses the initial banner and `puts` disclosures and locates the unique banner bytes with `elf.search`; you still derive both bases, measure the overflow, and construct and debug the final chain.

The tcache-duplication and SROP labs in `labs/exploits/` are useful follow-on exercises. Their reference solvers demonstrate the final primitive without adding more required workshop steps. The heap chapter also covers legacy fastbin duplication as recognition material; glibc 2.43 removed fastbins, so no current-runtime solver claims that primitive.

## What the checker does—and does not do

The workshop runs your script locally with these environment variables:

| Variable | Meaning |
|---|---|
| `PWN_LAB_BINARY` | Absolute path to the lesson's target binary |
| `PWN_LAB_LIBC` | Matching local libc path, supplied to `ret2libc` and `capstone` |
| `PWNLIB_NOTERM` | Disables terminal-specific pwntools output behavior |

It uses a 15-second timeout and prints up to the last 3000 characters of captured output after a failure. Diagnostics use the actual return code and output to distinguish:

- timeout, without claiming to know where execution stopped;
- stack-smashing or canary failure reported by the output;
- crash or EOF indicated by a signal, target output, or solver exception;
- numeric, pointer, or leak parsing exceptions;
- zero solver exit without the required target marker;
- any other nonzero solver exit, without inventing a cause.

Each failed check gives one concrete lesson-specific inspection. A timeout instead asks for debug logging of the last send/receive exchange. A timeout is a recorded failed attempt and leaves the saved lesson, step, hints, and completions usable. This is a learning check, not an adversarial grading system: the goal is to understand and produce the exploit, not to defend against someone spoofing their own local output.

## A good debugging habit

Do not respond to a failed check by randomly changing the payload. Write down the last known good state:

- Which input stage completed?
- Which address or register is wrong?
- Does the process exit, hang, crash, or trip a mitigation?
- Can you reproduce that state at a pwndbg breakpoint?

Then change one assumption at a time. If you need a reference, compare your approach with `labs/exploits/LESSON.py` **after** attempting the exercise, and explain each difference rather than copying the whole file. The capstone reference is `labs/exploits/capstone_exploit.py`; its filename avoids colliding with pwntools' `capstone` disassembler dependency.
