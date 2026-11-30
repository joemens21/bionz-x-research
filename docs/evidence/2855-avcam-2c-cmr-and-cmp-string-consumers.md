# E2855 - `av-cam.bin` shard 2C: every `CMR` and `CMP` string load and its consumer

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater (SHA-256 `90d515cf...125e`), using the E0759 SQLite
  index and Capstone 5.0.9 Thumb disassembly. No camera, USB, `/dev/mem`, SD or
  emulator operation was performed.
- **Status:**
  - Shard 2C tags `CMR` (22 strings) and `CMP` (25 strings) were `LOCATED`. E1819 had
    verified 3 `CMR` formats; E1823 had verified 1 `CMP` format.
  - A whole-image scan finds 51 valid PC-relative loads of these 47 strings: 23 for
    `CMR`, 28 for `CMP`. Every string has at least one.
  - The index's `string_ref` table lists only 32 of the 51 loads. It has no load at all
    for 10 of the 22 `CMR` strings and 7 of the 25 `CMP` strings.
  - In all 51 cases, the format pointer is passed in `r0` to a logger:
    - all 23 `CMR` loads go to the common logger `0x6393ff0c`;
    - all 28 `CMP` loads go to the stub logger `0x63c154f4`, which prints nothing
      (E0788).
  - Each site's trigger condition and arguments are read (section 3).
  - Shard 2C: tags `CMR` and `CMP` `LOCATED` -> `DECOMPILED`.
- **Related:** E1819 (`CMR` PI1/PI2/RTG timing), E1823 (`CMP` SuperStableMovie
  completion). E1976 and E1979 read the `[SFRA]` and `[SFRS]` consumers on the
  different `dd8f8d0c` image; that covers the same `CMP` messages at other addresses,
  but did not grade `CMP`. E0788 is the stub logger.

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. "Function" below means the E0759 index function that contains
the load site.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The scan:

1. **Candidates.** For every 4-byte-aligned word `v < 0x02000000` and every target
   string `S`, test whether the halfword at `S - v - 4` is a Thumb `add rd, pc`. If it
   is, search backwards up to 1 KiB for an `ldr rd, [pc, #imm]` that loads that word.
2. **Validation.** Each candidate pair was decoded from the `ldr` to the `add`. It was
   kept only if the `add` lies on an instruction boundary and no instruction in between
   writes `rd`. This kept 51 pairs and rejected 9. In each rejected pair, `rd` was
   overwritten by an earlier `add`, so the far `add` belongs to a different load.
3. **Consumer.** From each `add`, the register was followed through `mov`s to the first
   call or branch.

## 3. Findings

### 3.1 The two loggers

- **`0x63c154f4`** is `push {r0-r3}; movs r0, #0; add sp, #0x10; bx lr`. It discards
  its arguments and prints nothing (E0788).
- **`0x6393ff0c(fmt, ...)`** is the common logger, with 5,630 index call sites from
  2,370 functions. It:
  1. clears a 0x81-byte stack buffer with `0x63ab877c`;
  2. formats `fmt` and its arguments into it with `0x63abea24(buf, 0x81, fmt, va)`;
  3. if the result is not negative, caps the length at 0x80;
  4. calls `0x6393f794(1, buf, len)`.

### 3.2 `CMR`: 22 strings, 23 loads, all to `0x6393ff0c`

| String | Text | Load / `add` | Function | Trigger and arguments |
| --- | --- | --- | --- | --- |
| `0x63f00d7d` | `job_LENS_CMR_ExtInt_PI_dis( intID=%d ) dis_int return %d` | `0x63846826` / `0x6384682a` | `0x63846814` | After `0x635dd324(id)`, `0x635dd308(id)` returns nonzero. Logs `(id, ret)`, returns 0 (otherwise returns 1) |
| `0x63f00d7d` | (same) | `0x6384745c` / `0x63847462` | `0x6384706c` | Second use, when a status byte is nonzero; the byte is then cleared |
| `0x63f00dd5` | `CMR sequence state is UNKNOWN value -> 0x%x` | `0x63846a5e` / `0x63846a62` | `0x638469e6` | After a file/line log (line `0x75A`) and `0x63840d60`; tail-calls the logger with the state |
| `0x63f00e07` | `Timer INIT failed. OsalErr -> %d` | `0x63846d08` / `0x63846d0c` | `0x63846c52` | On the path after the timer set-up call `0x635dd420`; logs an error value held in `r7` |
| `0x63f00e4a` | `Timer CANCEL failed. OsalErr -> %d` | `0x63846f4c` / `0x63846f4e` | `0x63846efa` | When `0x635dd420` returns nonzero, or else when a saved error word is nonzero |
| `0x63f00e77` | `Timer FREE failed. OsalErr -> %d` | `0x63847020` / `0x63847022` | `0x63846efa` | Reached by a branch; the load follows the function's normal return |
| `0x63f00ea2` | `Time of Int PI1 %ld usec` | `0x638473ba` / `0x638473bc` | `0x6384706c` | When the sample differs from the saved word: saves it, logs `0x63d1121e(...) >> 1` (E1819) |
| `0x63f00ec5` | `Time of Int PI2 %ld usec` | `0x638473e4` / `0x638473e6` | `0x6384706c` | Same, for PI2 (E1819) |
| `0x63f00ee8` | `Time of Int RTG %ld usec` | `0x6384740e` / `0x63847410` | `0x6384706c` | Same, for RTG (E1819) |
| `0x63f00f0b` | `Timer START failed. sui_RtgIntCh -> 0x%x` | `0x63847422` / `0x63847426` | `0x6384706c` | Error byte `== 1`; branches with `r1 = 0xFF` to the shared logger call at `0x63847446` |
| `0x63f00f3e` | `Timer START failed. RTG::SetInterruption() returned ERR` | `0x6384742e` / `0x63847430` | `0x6384706c` | Error byte `== 2` |
| `0x63f00f80` | `Timer START failed. OsalErr -> %d` | `0x6384743c` / `0x63847440` | `0x6384706c` | Error byte `== 3`; logs a saved error word |
| `0x63f00fac` | `!! Timer takes over 36msec to Brake CMR (%ld usec)` | `0x638474e6` / `0x638474ea` | `0x6384706c` | When the elapsed value exceeds the limit: increments a 16-bit counter, calls `0x6384b184(0x1814)`, logs `elapsed >> 1` |
| `0x63f00fe9` | `cmrPosInstruction is UNKNOWN value -> 0x%x` | `0x6384754e` / `0x63847554` | `0x6384706c` | After a file/line log (line `0x3A1`) and `0x63840d60`; logs `[obj+0x1A4]`; sets the local state to 2 |
| `0x63f0101e` | `State ended in ERROR, but "errState" is NOT set.` | `0x63847aaa` / `0x63847aac` | `0x6384706c` | After a file/line log (line `0x5CE`) and `0x63840d60` |
| `0x63f01055` | `InOutMoveError = %02x, %02x, %02x` | `0x63847acc` / `0x63847ad0` | `0x6384706c` | After `0x6393e70c(0x20 or 0x1F)` and, conditionally, `0x63846c18(10)`; sets a flag byte to 1; logs three saved values |
| `0x63f01081` | `cmrOnoff_1d is UNKNOWN value -> 0x%x` | `0x63847b44` / `0x63847b48` | `0x6384706c` | After a file/line log (line `0x562`) and `0x63840d60` |
| `0x63f010ac` | `cmrInOutCurrentStatus is UNKNOWN value -> 0x%x` | `0x63847ba4` / `0x63847baa` | `0x6384706c` | After a file/line log (line `0x584`) and `0x63840d60`; logs `[obj+0x4CC]` |
| `0x63f01168` | `Astra<->CMRBonobo Initial 0A Com Err` | `0x6384b910` / `0x6384b912` | `0x6384b4d4` | After `0x6393e70c(0x14)`, on result 1 or a status byte `== 0x10` |
| `0x63f01197` | `Astra<->CMRBonobo Download Err` | `0x6384b942` / `0x6384b944` | `0x6384b4d4` | After `0x6393e70c(0x14)`, when byte `+0x515` is set or the status byte is 1 |
| `0x63f011c0` | `Astra<->CMRBonobo SIO Com Err` | `0x6384b974` / `0x6384b976` | `0x6384b4d4` | After `0x6393e70c(0x13)`, when byte `+0x516` is set or the status byte is 2 |
| `0x63f011e8` | `CMRBonobo Abnormal Elec Currency Err` | `0x6384b9aa` / `0x6384b9ac` | `0x6384b4d4` | After `0x6393e70c(0x15)`, when status bit 2 is set or the status byte is 4 |
| `0x63f01217` | `CMRBonobo Thermistor Err` | `0x6384b9e6` / `0x6384b9e8` | `0x6384b4d4` | After `0x6393e70c(0x16)`, when the reading is out of range (`> 0x1A40` or below the lower bound) or the status byte is 8 |

All texts except the last five begin with `EC: [CMR] ` or `[CMR] `. The last five begin
with `[EC][CMR] `.

`0x63f00f0b` reaches the logger through the shared `bl` at `0x63847446`. That is the
same call used by `0x63f00f80`.

### 3.3 `CMP`: 25 strings, 28 loads, all to `0x63c154f4`

| Function | Loads | Strings (all `***...***` completion messages) |
| --- | ---: | --- |
| `0x63a81374` | 1 | `[SFRS][CMP] SET_PATH_CMP(0x%02x)` |
| `0x63a81cb4` (the `[SFRA][CMD]` dispatcher of E0787) | 9 | `GET_INFO_CMP`, `SET_PATH_CMP(OPEN)`, `SET_SA_NOTIFY_CMP`, `GET_SA_RESULT_CMP`, `SET_JPEG_PARAM_CMP`, `GET_JPEG_CMP`, `CMD_JPEG_CMP`, `CMD_LIVEVIEW_CMP`, `LiveView SET_JPEG_CMP` |
| `0x63a8232c`, `0x63a82d24`, `0x63a83c78` | 1 each | `[SFRA][CMP] SET_PATH_CMP(CLOSE)` (the same string, three loads) |
| `0x63a8323c` | 1 | `SET_PATH_CMP(JPEG CLOSE)` |
| `0x63a84f04`, `0x63a85114` | 1 each | `SET_PATH_CMP(SA CLOSE)` (the same string, two loads) |
| `0x63a88c38` | 1 | `[SFRS][CMP] SET_PATH_EFFECTMOVIEREC_Initialize_COMP` |
| `0x63a88f78` | 3 | `EFFECTMOVIEREC_MANAGER_SRC_RELEASE_DONE`, `_VFX_RELEASE_DONE`, `_FINALIZE_COMP` |
| `0x63a89762` | 6 | `MOTIONSHOTVIDEO_Finalize`, `_RC/SRC_FREECLOSE_DONE`, `_WORKBUFFER_FREECLOSE_DONE`, `_Finalize0`, `_Finalize1`, `_Finalize_COMP` |
| `0x63a8a88e` | 1 | `SUPERSTABLEMOVIE_Initialize_COMP SaAcquiredId:%02d` (E1823) |
| `0x63a8af52` | 1 | `SUPERSTABLEMOVIE_Finalize_COMP` |

`SET_PATH_CMP(OPEN)` (`0x63a81ecc`) reaches the stub through the shared `bl` at
`0x63a82056`. Every other `CMP` load is followed directly by `bl 0x63c154f4` with the
string in `r0`.

The `CMP` messages mark completion points in the SFRA command dispatcher and in the
`SET_PATH_*` close, finalize and release paths of the SFRS sequences (EFFECTMOVIEREC,
MOTIONSHOTVIDEO, SUPERSTABLEMOVIE). Because the logger is the stub, this image prints
none of them.

### 3.4 Index coverage

The index's `string_ref` table records 32 of these 51 loads. All 32 are among the 51
found by the scan. It has no load for 17 strings: 10 `CMR` and 7 `CMP`, such as
`0x63f00dd5`, `0x63f60322` and `0x63f63136`. The scan of section 2 finds all 17.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2C | tag `CMR` | `LOCATED` -> `DECOMPILED`; note summarizes 3.2 |
| 2C | tag `CMP` | `LOCATED` -> `DECOMPILED`; note summarizes 3.3 |

No function counts change. No test in `tests/` reads `S2C_isp_imaging.json`, and no
open pull request touches it at the time of writing.

Before promoting, `git grep` searched the whole tree at `f798ddf9`, including `tests/`,
for `[CMR]`, `[CMP]`, `CMRBonobo` and the tag names. It found:

- E1819 (three `CMR` timing formats);
- E1823 (one `CMP` format);
- E1976 and E1979 (the `[SFRA]`/`[SFRS]` consumers on `dd8f8d0c`, including the
  `[SFRS][CMP]` lines);
- E5005, which lists `CMR` and `CMP` among its map-first queries but does not grade
  them;
- the S2C shard notes.

No record lists all the load sites on this image.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every string, load, `add`, register path, branch condition, call and
  argument above.
- Not read in full:
  - the large functions `0x6384706c` (3,156 bytes) and `0x6384b4d4` (1,964 bytes)
    beyond the branches that lead to each message;
  - `0x63840d60` and `0x6393e70c`, which precede several messages;
  - `0x6393f794`, where the common logger writes.
- Not established:
  - what the `0x6393e70c` codes (`0x13`..`0x16`, `0x1F`, `0x20`) mean;
  - what CMR and CMRBonobo are physically. The strings and E1819 point to a lens-side
    motor and its controller.
- Index functions can merge several real functions (E2075, E2835), so a "function"
  above may contain more than one routine.

## 7. Next boundary

Read `0x6393e70c` and `0x63840d60` to name the error-report path that precedes the
`CMR` messages. Then apply the same census to the remaining 2C tags (`CMP`'s neighbours
`STAPLE` and `Staple`, then `FACE`, `GOLFSHOT` and `TRK`).
