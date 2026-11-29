# E2820 - `av-cam.bin` shard 2E: the `0xF3480000`/`0xF3580000` register object, and why the DST pages stay `LOCATED`

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:**
  - The existing S2E page notes (PR #205 and others) describe two functions:
    - the constructor `0x63a0388c`, which stores `0xF3480000` or `0xF3580000` in an
      object;
    - the read-only dump at `0x63757048`, which prints the three DST units.
  - Those notes leave open "the registers accessed through the object" and the DST
    "writers". This record answers both from the code.
  - The object is used by 39 class methods at `0x63d6a26c..0x63d6a7fe`. Each writes one
    register at `base + off` and reads it back. Together they cover 36 offsets of
    `0xF3480000`/`0xF3580000`, plus fixed sequences on two `0xF3400xxx` registers.
  - No other code uses the object, and no other code loads or constructs an address on
    these pages.
  - For the DST pages `0xF3502000`, `0xF3503000` and `0xF3506000`, the only code that
    references them is the read-only dump. No writer is visible in av-cam.
  - Shard 2E: pages `0xF3480000` and `0xF3580000` `LOCATED` -> `DECOMPILED`; the DST
    pages stay `LOCATED`; 2 functions `UNMAPPED` -> `DECOMPILED` (unmapped 28 -> 26).
- **Related:** the S2E notes for these pages, E2810 and E2815 (the same scan method),
  E1820 (the write-then-read-back pattern), E1840 (load-site false positives).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. "Unit 0" is base `0xF3480000` and "unit 1" is base `0xF3580000`.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The code regions were split into functions as in E2075. Two whole-image scans were
run:

1. **Literal scan.** For every 4-byte-aligned word on the five pages, search for Thumb
   or ARM PC-relative `ldr` instructions that load it, within ±4 KiB.
2. **`movt` scan.** Search every halfword for a Thumb-2 `movt` whose immediate is one of
   `0xF342`, `0xF348`, `0xF34A`, `0xF34B`, `0xF34C`, `0xF350`, `0xF358`, `0xF35C` or
   `0xF35D`, the upper halves of all the pages graded in E2810, E2815 and here.

Callers of the class methods were found both from the index's call edges and by
decoding every `bl`/`b.w` in `0x63d69000..0x63d6c000`.

## 3. Findings

### 3.1 Construction and unit selection

The construction chain is `0x63d6a84c -> 0x63d6a9d2 -> 0x63d6ab6c -> 0x63a0388c`.
`0x63d6a84c` initialises its own fields and passes `obj + 0xc` to `0x63d6a9d2`. The
next two each store their argument in their first word and pass `obj + 4` inward.

`0x63a0388c(obj, cfg)`:

1. Stores `obj[0] = cfg` and `obj[4] = 0`.
2. Calls `0x63d69750(cfg)`, which is `return *cfg`.
3. If that returns 1, stores `obj[8] = 0xF3580000`, `obj[0xc] = 0xF34004C0` and
   `obj[0x10] = 0xF34006C0` (unit 1).
4. Otherwise stores `obj[8] = 0xF3480000`, `obj[0xc] = 0xF34000D0` and
   `obj[0x10] = 0xF34002D0` (unit 0).

So the first word of the configuration record picks the unit.

### 3.2 The class methods

The helpers are `0x63d6a27c(addr, &v)`, which is `*addr = v`, and `0x63d6a266(addr)`,
which is `return *addr`. Every setter below:

1. writes its argument to `obj[8] + off`;
2. reads the same register back;
3. stores the value read back in `obj[4]`.

| Offset from `obj[8]` | Method(s) |
| --- | --- |
| `+0x000` | `0x63d6a7c2` |
| `+0x004`, `+0x010`, `+0x014`, `+0x018` | `0x63d6a7a2`, `0x63d6a782`, `0x63d6a7fe`, `0x63d6a7de` |
| `+0x040`, `+0x044` | `0x63d6a762`, `0x63d6a742` |
| `+0x04C`, `+0x050`, `+0x054`, `+0x058`, `+0x05C`, `+0x060` | `0x63d6a722`, `0x63d6a702`, `0x63d6a6e2`, `0x63d6a6c2`, `0x63d6a6a2`, `0x63d6a682` |
| `+0x100..+0x148`, every 4 bytes (19 registers) | `0x63d6a65e` (`+0x100`) up to `0x63d6a3d6` (`+0x148`), stride `0x24` between methods |
| `+0x158`, `+0x15C`, `+0x160`, `+0x168` | `0x63d6a3b2`, `0x63d6a38e`, `0x63d6a36a`, `0x63d6a346` |

There are 36 setters. In addition:

- **`0x63d6a26c(obj, out)`** stores `*(obj[8] + 0x10)` to `*out`. This is the only
  getter.
- **`0x63d6a282(obj)`** writes `0x105` to `obj[0xc] + 4` and `0x10` to `obj[0x10] + 4`,
  each read back.
- **`0x63d6a2c0(obj)`** writes, in order, each read back:
  1. `0x104` to `obj[0xc] + 4`
  2. `0x10` to `obj[0x10] + 4`
  3. `0xC0000` to `obj[0xc] + 8`
  4. `0x10` to `obj[0x10] + 0`
  5. `5` to `obj[0xc] + 0`

Not written by any method: `+0x008`, `+0x00C`, `+0x01C..+0x03C`, `+0x048`,
`+0x064..+0x0FC`, `+0x14C..+0x154`, `+0x164`.

### 3.3 No other user

The 39 methods have 41 call sites, all inside `0x63d6a200..0x63d6ad40`. The outer
object's methods there are veneers (`adds r0, #4; b.w <inner method>`, for example
`0x63d6a966 -> 0x63d6a7a2` and `0x63d6a9cc -> 0x63d6a346`), so code outside the class
only reaches these registers through the methods listed. The methods are owned by 9R
in the shard model; they are described here but not counted.

### 3.4 Scans of the five pages

| Page | Literal words | Loaded by | Words not loaded |
| --- | ---: | --- | --- |
| `0xF3480000` | 1 | `0x63a038ae` (constructor) | none |
| `0xF3580000` | 2 | `0x63a038a2` (constructor) | `0xF3580B06` at `0x63a140bc` |
| `0xF3502000` | 2 | `0x63757048`, `0x6375704a` (dump) | none |
| `0xF3503000` | 3 | `0x63757074`, `0x63757076` (dump) | `0xF35031AC` at `0x63a219d8` |
| `0xF3506000` | 3 | `0x6375709c`, `0x6375709e` (dump) | `0xF3506829` at `0x63a215a4` |

The three unloaded words were decoded in context. Each is the end of a 16- or 32-bit
instruction (`add.w`, `str.w`, `ldr r1, [r5]`) followed by a `bl` prefix (`0xf358`,
`0xf350`), so they are instruction bytes. No Thumb or ARM `ldr` within ±4 KiB loads them.

Nearby pages hold more literal words: 22 on `0xF3500000`, 41 on `0xF350F000`, 9 on
`0xF3484000`, 40 on `0xF358F000`, and others. No instruction loads any of them.

The `movt` scan found no `movt` with any of the nine upper halves listed in section 2.
So no code builds an address on these pages, or on the AudioIp (E2810) or SA DSP
(E2815) pages, with a `movw`/`movt` pair. This also supports those two records' grades.

### 3.5 The DST pages

The dump at `0x63757048` (true entry 4 bytes before the index function `0x6375704c`)
reads, for each of `0xF3502000` (`DST_HV`), `0xF3503000` (`DST_H`) and `0xF3506000`
(`DST_V`): `+0x000` (`strt`), `+0x008 >> 24` (`status`), `+0x028` (`in`), `+0x02C`
(`out`), `+0x0A0` (`in_cnt`) and `+0x0A8` (`out_cnt`). It prints them through
`0x6393ff0c`. This is the layout already in the page notes.

No other code in av-cam loads, constructs or stores an address on these pages (3.4).
The DST units are therefore either programmed through an address that av-cam receives
at run time, or not programmed by av-cam at all; which one is not established. Because
only six read-only fields are known, the pages stay `LOCATED`.

The index function `0x63756ef0` (shard 2C) ends at `0x6375704c` and so covers the first
two instructions of the dump; that is why an index-based search credits it with
`0xF3502000` loads. It is itself an AIF channel dump (`FW: AIF%d R0..W2`) for pages
`0xF3002000` and `0xF3102000`, and does not touch the DST pages.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2E | `0x6375704c`, `0x63a0388c` | `UNMAPPED` -> `DECOMPILED` (read in full) |
| 2E | pages `0xF3480000`, `0xF3580000` | `LOCATED` -> `DECOMPILED` (all accesses through the object read, 3.2 to 3.4) |
| 2E | pages `0xF3502000`, `0xF3503000`, `0xF3506000` | stay `LOCATED`; notes add the scan result and the absence of any static writer |
| 2E | function counts | unmapped 28 -> 26, decompiled 19 -> 21 |

Before promoting, `git grep` over the whole tree at the base commit found:

- `0x6375704c`, `0x63757048` and `0x63a0388c` only in `docs/avcam-map/shards/S2E_display_audio.json`
  (the page notes and generated function lists);
- the class methods and constructors of 3.1 to 3.3 nowhere.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every register offset, constant, call, caller and scan result above.
- Inferred: that the unloaded words are instruction bytes (decoded in context; no
  loader exists).
- Not established:
  - what the `0xF3480000`/`0xF3580000` block is, or what its registers mean;
  - who writes the DST units;
  - whether code outside av-cam (Linux drivers, another core) touches any of these
    pages;
  - accesses through addresses computed in ways other than literals, `movw`/`movt`
    and the object pointer.

## 7. Next boundary

Read the callers of the outer veneers (for example the sites that reach `0x63d6a966`
and `0x63d6a9cc`) to see the order in which the unit registers are programmed. Then
look for the DST units' configuration in the Linux modules or the other cores.
