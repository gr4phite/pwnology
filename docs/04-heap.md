# 4. Heap exploitation

On the stack you overwrite a return address. On the heap you lie to the allocator, and it hands you memory you shouldn't own. It's fiddlier than stack work and it depends more on the glibc version, so this chapter says which version each technique assumes.

> **Hands-on:** the safe-linking attack is a guided exercise. Run `python3 tutorial.py guide tcache`.

## 4.1 Understand the allocator object first

`malloc` returns a pointer to user data, but glibc stores metadata immediately before it. A simplified allocated chunk looks like:

| Field | Typical x86-64 size | Meaning |
|---|---:|---|
| `prev_size` | 8 | Previous physical chunk's size, meaningful when previous chunk is free |
| `size` | 8 | Current chunk size plus flags; `PREV_INUSE` is bit 0 |
| user data / `fd` | 8+ | Requested data; many free lists reuse the start as a forward pointer |
| `bk` | 8 when needed | Doubly linked bins such as unsorted/small/large bins use a back pointer |

Requested size is rounded for alignment and metadata. In these labs, a `0x80` request produces a `0x90` chunk; a `0x60` request produces a `0x70` chunk. Verify with pwndbg rather than treating those as universal formulas.

The heap bugs in `labs/src/heap_menu.c` are deliberate:

- `free` leaves the pointer in `chunks[index]`;
- `show` reads a freed chunk (**use-after-free leak**);
- `edit` writes a freed chunk (**UAF write**);
- `free` does not reject an already-freed slot (**double free**).

That gives direct access to allocator metadata. Real challenges may expose only one of these primitives or hide them behind object operations.

## 4.2 Tcache and fastbins are singly linked caches

For common small sizes, glibc reuses recently freed chunks before consulting more general bins.

| Structure | Important properties |
|---|---|
| tcache | Per-thread; traditionally 7 entries per size class by default, 16 in glibc 2.43; tunable; singly linked; introduced in glibc 2.26 |
| fastbins | Legacy small-size singly linked lists; LIFO; present through glibc 2.42 and removed in 2.43 |
| unsorted bin | Initial doubly linked home for many larger frees; useful libc leak through `fd`/`bk` |
| small/large bins | More organized doubly linked size-based bins after sorting |

A freed fastbin/tcache chunk stores its forward pointer in its first user word. Before safe-linking, this is essentially:

```text
head → B → A → NULL
       fd   fd
```

Allocating pops the head. If you overwrite `B->fd` before those allocations, you can make a later allocation return an attacker-chosen address.

## 4.3 Runnable tcache dup: clear the key, then A → B → A

On early tcache versions without robust double-free detection, freeing the same chunk twice created a self-loop. Later versions store a key in a freed entry's second user word and scan for duplicates on a later free when that key matches. The lab's UAF lets us clear that genuine key before creating an `A → B → A` cycle instead:

```text
allocate A, B
free(A); free(B)       # tcache: B → A; both entries have genuine keys
edit(A, 16 zero bytes) # clear A's old protected fd and key through the UAF
free(A)                # key mismatch avoids the duplicate scan; tcache: A → B → A
malloc() three times  # A, B, A
```

The solver writes `DUP_OK` through the first A and reads those bytes through the duplicate A. Two supposedly independent allocations now alias. If one allocation becomes a privileged object and the other remains editable, this can become a data or code-pointer overwrite.

Run the asserted solver:

```bash
python3 labs/exploits/tcache_dup.py
```

This is explicitly a **tcache** lesson, verified on safe-linking glibc 2.43. The key clear bypasses one duplicate-entry check; it does not make every double free exploitable. Later safe-linking, alignment, and allocator-state checks still apply, and glibc 2.42+ can scan all tcache bins when the key matches. A free diverted away from tcache does not itself install a tcache key; old second-word contents must not be confused with a newly written key.

## 4.4 Tcache poisoning without safe-linking

Suppose the bin contains `B → A`, and you have a UAF write to `B`:

```c
*(size_t *)B = target;
```

After poisoning:

```text
tcache head = B → target
malloc() = B
malloc() = target
```

The next write through the second allocation modifies `target`. Requirements include a suitable size class, an aligned writable target, and enough bin entries/count for the allocator to follow the forged link. This is an arbitrary-allocation primitive, not automatically an arbitrary write everywhere.

## 4.5 Safe-linking: why modern exploits need a heap leak

Since glibc 2.32, singly linked tcache/fastbin pointers are protected:

```text
PROTECT_PTR(pos, ptr)   = (pos >> 12) XOR ptr
REVEAL_PTR(protected)   = (pos >> 12) XOR protected
```

`pos` is the location of the `fd` field. Shifting by 12 removes page-offset bits; the same bits normally characterize allocations on that heap page.

When a freed chunk is the only entry, its protected NULL pointer discloses the key:

```text
stored_fd = (chunk_position >> 12) XOR 0
heap_key  = stored_fd
```

To poison a freed chunk `B` so its next pointer is `target`:

```text
B->fd = target XOR (B_position >> 12)
```

If you know the target but not the key, the allocator decodes garbage and eventually crashes or returns a bad address.

## 4.6 Runnable safe-linking tcache poisoning

The lab uses a non-PIE, 16-byte-aligned global `target`. The exploit's goal is to allocate a chunk over `target` and change it to `0xdeadbeef`.

### Step 1: leak the heap key

```python
add(0)          # A, request size 0x80
free(0)
heap_key = u64(show(0))  # A's protected fd is NULL ^ (A >> 12)
```

The program's `show` reads 8 bytes even after `free`, exposing the protected pointer.

### Step 2: build `B → A`

```python
add(0)          # Reclaim A
add(1)          # B, immediately after A in this deterministic layout
free(0)
free(1)         # Head B -> A
```

For a `0x80` request, B is 0x90 bytes after A. Both are on the same page in this fixed lab, so the leaked key also equals `B >> 12`. That same-page fact is a lab layout assumption; a general exploit must derive the exact position/key for the chunk it poisons.

### Step 3: overwrite B's protected `fd`

```python
encoded_target = elf.sym.target ^ heap_key
edit(1, p64(encoded_target))
add(2)          # B
add(3)          # target
edit(3, p64(0xdeadbeef))
```

The first `malloc` removes B and decodes its `fd` as `target`. The second returns `target`, provided alignment/count checks pass. The final edit modifies the global and the menu's check prints `TCACHE_OK`.

Run the full menu protocol implementation:

```bash
python3 labs/exploits/tcache.py
```

In pwndbg, break after each free/edit and inspect:

```gdb
bins
tcache
x/4gx <chunk-user-address>
vis_heap_chunks
```

Look for the stored XOR value, not a raw `target` pointer. Reveal it manually with the leaked key when checking your arithmetic.

## 4.7 Legacy fastbin dup: recognize A → B → A

**This is historical material, not a runnable lab on current glibc.** Classic fastbin code rejected only an immediate double free at the head:

```text
free(A); free(A)  # Detected: old head == A
free(A); free(B); free(A)  # Old check passed because head was B
```

The list became a cycle:

```text
A → B → A → ...
```

Three allocations could therefore return `A, B, A`. This required an actual fastbin list, typically with tcache disabled, full, or absent. Safe-linking versions also protected the fastbin forward pointers, although a simple cycle did not require forging a new target pointer.

**glibc 2.43 removed fastbins and their allocation/consolidation paths.** Changing a fill count or disabling tcache cannot restore them; a small free that misses tcache proceeds through the remaining arena logic instead. Use an explicitly supplied older runtime to study this technique against a real fastbin implementation. Do not mistake an `A → B → A` cycle in tcache for fastbin duplication: the same ownership symptom can arise from different allocator state and integrity checks.

### Fastbin dup versus fastbin poisoning

Dup creates duplicate allocations. A related attack overwrites a fastbin `fd` so a future allocation lands near a chosen target. On safe-linking glibc, that also needs the position key and encoded pointer. The allocator may check that the victim's chunk size matches the fastbin class and that addresses are aligned. A fake target therefore often needs a suitable fake `size` field nearby.

Do not confuse a duplicated pointer with a universal arbitrary allocation: the goal determines which primitive is useful.

## 4.8 Unsorted-bin libc leaks

First ensure the free can reach the unsorted bin: use a non-fastbin chunk whose size is outside the tcache range, or fill/bypass that size class's tcache before freeing it. Also keep another allocated guard chunk after it so it does not merge into the top of the heap. For an ordinary non-mmapped chunk under those conditions, its `fd` and `bk` commonly point into `main_arena` inside libc:

```text
main arena / unsorted head ↔ freed chunk
```

A UAF read of the first user words therefore leaks a libc address. Compute the base using the delta for the **exact libc**:

```python
# MAIN_ARENA_UNSORTED_FD is derived for the supplied libc, not universal.
libc.address = leak - MAIN_ARENA_UNSORTED_FD
```

With an unstripped/debug libc, pwndbg and symbols can reveal the arena relationship. With a stripped libc, determine the offset using the matching debug package or controlled local analysis. Do not copy a delta such as `main_arena+96` into a different version and assume it is correct.

Small chunks normally go to tcache/fastbins and do not produce this leak. A large chunk adjacent to the top may consolidate and lose the expected pointers, which is why a guard allocation matters.

## 4.9 Other heap bugs: reduce them to primitives

- **Heap overflow:** corrupt an adjacent object's data or the next chunk's metadata. Modern size/consolidation checks mean the next step must be tested, not assumed.
- **Off-by-one / poison null byte:** a one-byte overflow can clear `PREV_INUSE` or alter a size low byte. Exploitation depends strongly on chunk layout and version.
- **UAF object hijack:** reallocate a stale object's slot with attacker data, then use a dangling function pointer/vtable or confuse two object types.
- **Double free:** create duplicate ownership or corrupt a freelist; tcache/fastbin behavior determines the exact sequence.
- **Unsorted/large-bin attacks:** manipulate doubly linked metadata for writes or overlaps. These require a clear model of unlink/sorting checks; use the exact glibc source and debugger.
- **House of Force/old hook techniques:** historically targeted top size or malloc hooks. Many are obsolete on current glibc. Learn them when a challenge pins an old version, not as default modern paths.

The most useful mental model is: **what stale pointer or metadata field can I control, and which allocator operation trusts it next?**

## 4.10 Heap debugging checklist

1. Record glibc version and exact libc/loader.
2. Record request size and actual chunk size.
3. Draw each allocation/free and bin head after every operation.
4. Watch both chunk contents and bin counts; a forged pointer without a corresponding count may not be reached.
5. Check 16-byte alignment and fake size fields where required.
6. On safe-linking, identify `pos`, leaked key, raw target, encoded `fd`, and decoded result separately.
7. Expect allocator diagnostics such as `double free detected in tcache`, `unaligned fastbin chunk detected`, or `corrupted size vs. prev_size` to identify the failed assumption.

| Symptom | First thing to verify |
|---|---|
| Freed chunk's first word is zero | It may not be in the expected bin, or the version/path differs |
| Tcache poisoning decodes a nonsensical pointer | Wrong safe-linking `pos >> 12` key |
| Chosen target is rejected | Alignment, size field, bin count, or target writability |
| Double free aborts immediately | Tcache key scan or fastbin head check |
| Large free has no libc pointer | Tcache/fastbin path, top consolidation, mmap, or wrong offset |
| Duplicate-allocation demo behaves differently | Tcache fill/allocation path and glibc version |
