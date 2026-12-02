# Phase 1 Architecture Foundation

## 1. Project Objectives

The objective of this project is to implement **AES-256-GCM** (Advanced Encryption Standard with a 256-bit key in Galois/Counter Mode) in synthesizable Verilog for FPGA deployment.

The implementation follows **NIST FIPS 197** (AES specification) and **NIST SP 800-38D** (GCM specification), structured around modular, independently testable hardware components:

- Separate `.v` module per cryptographic primitive or controller.
- Independent functional verification of every module prior to integration.
- Strict separation between synthesizable RTL and simulation-only verification code.
- Hardware-conscious design accounting for FPGA resource utilization, timing, latency, and synthesis compatibility without assuming unverified shortcuts or unspecified performance targets.

## 2. Target FPGA

- **Device:** Lattice **iCE40UP5K** (iCEBreaker development board).
- No throughput, latency, or clock frequency targets are assumed at this stage; baseline functional correctness is established first before any FPGA-specific optimization.

## 3. HDL Conventions

- **Language Standard:** **Verilog-2005 (IEEE 1364-2005)** exclusively.
- **Language Restrictions:**
  - SystemVerilog constructs and extensions (such as `logic`, `always_comb`, `always_ff`, `enum`, `typedef`, `interface`, `int`, or increment operators like `++`) must **not** be used.
  - All code must remain compatible with **Icarus Verilog** (Verilog-2005 mode), **Verilator** (Verilog-2005 lint mode), browser-based **VeriSim**, and the target FPGA synthesis toolchain.
- **Cryptographic Parameters:**
  - **AES Variant:** AES-256
  - **Data Block Width:** 128 bits
  - **Key Width:** 256 bits
- **Directory Separation:**
  - Synthesizable RTL: `rtl/` (with AES modules under `rtl/aes/`)
  - Simulation-only testbenches: `testbench/` (with AES testbenches under `testbench/aes/`)
  - Architecture and design documentation: `docs/`

## 4. AES State Representation

This project uses the standard **AES column-major byte ordering** defined in NIST FIPS 197, mapped MSB-first onto a 128-bit vector `state[127:0]`:

- `state[127:120]` represents byte `0` (the first input byte).
- `state[119:112]` represents byte `1` (the second input byte).
- Ordering continues sequentially in input-byte order down to `state[7:0]`, which represents byte `15` (the sixteenth input byte).
- The first four bytes (`state[127:96]`) form the first AES column.

In general, input byte $i \in \{0, 1, \dots, 15\}$ occupies bit slice `state[127 - 8*i -: 8]` (i.e., `state[127 - 8*i : 120 - 8*i]`) and maps to AES state matrix element $s_{r,c}$ where row $r = i \bmod 4$ and column $c = \lfloor i / 4 \rfloor$:

| Row \ Col | Column 0 ($c = 0$) | Column 1 ($c = 1$) | Column 2 ($c = 2$) | Column 3 ($c = 3$) |
| :--- | :--- | :--- | :--- | :--- |
| **Row 0 ($r = 0$)** | $s_{0,0}$: `state[127:120]` (Byte 0) | $s_{0,1}$: `state[95:88]` (Byte 4) | $s_{0,2}$: `state[63:56]` (Byte 8) | $s_{0,3}$: `state[31:24]` (Byte 12) |
| **Row 1 ($r = 1$)** | $s_{1,0}$: `state[119:112]` (Byte 1) | $s_{1,1}$: `state[87:80]` (Byte 5) | $s_{1,2}$: `state[55:48]` (Byte 9) | $s_{1,3}$: `state[23:16]` (Byte 13) |
| **Row 2 ($r = 2$)** | $s_{2,0}$: `state[111:104]` (Byte 2) | $s_{2,1}$: `state[79:72]` (Byte 6) | $s_{2,2}$: `state[47:40]` (Byte 10) | $s_{2,3}$: `state[15:8]` (Byte 14) |
| **Row 3 ($r = 3$)** | $s_{3,0}$: `state[103:96]` (Byte 3) | $s_{3,1}$: `state[71:64]` (Byte 7) | $s_{3,2}$: `state[39:32]` (Byte 11) | $s_{3,3}$: `state[7:0]` (Byte 15) |

The same MSB-first byte ordering applies to 256-bit keys (`key[255:0]`), where `key[255:248]` is byte `0` and `key[7:0]` is byte `31`.

## 5. Module Naming Conventions

- **Identifier Style:** Strictly lowercase `snake_case` for all file names, module names, port names, internal nets/registers, parameters, and localparams.
- **File-to-Module Mapping:** Each `.v` file defines one module whose name matches the filename (e.g., `aes_sbox` in `rtl/aes/aes_sbox.v`).
- **Module Prefixes:**
  - Stage 1 AES state-transform RTL modules: `aes_<component>` (e.g., `aes_sbox`, `aes_sub_bytes`, `aes_shift_rows`, `aes_mix_columns`, `aes_add_round_key`).
  - Stage 2 AES-256 key-expansion RTL modules: `rot_word`, `rcon`, `aes256_key_expansion`.
  - Stage 3 AES round & cipher RTL modules: `aes_round`, `aes_final_round`, `aes256_core`.
  - Testbench modules: `tb_<dut_module>` (e.g., `tb_aes_sbox`, `tb_aes_sub_bytes`, `tb_aes_shift_rows`, `tb_aes_mix_columns`, `tb_aes_add_round_key`, `tb_rot_word`, `tb_rcon`, `tb_aes256_key_expansion`, `tb_aes_round`, `tb_aes_final_round`, `tb_aes256_core`).
- **Port Declarations:** Use explicit Verilog-2005 port directions and types (`input wire`, `output wire`, `output reg`) with descriptive lowercase `snake_case` names and consistent bit widths (e.g., `state_in[127:0]` and `state_out[127:0]` for 128-bit state transforms).

## 6. Combinational vs. Sequential Logic Guidelines

### Combinational Logic
- Implement using continuous assignments (`assign`) or `always @(*)` procedural blocks with blocking assignments (`=`).
- Every branch of every `if`/`else` and `case` statement must assign a defined output value—always include a `default` branch or default pre-assignment to prevent inferred latches.
- Purely combinational modules must not contain clocks, resets, or feedback paths.

### Sequential Logic (Future Milestones)
- Implement using `always @(posedge clk)` blocks with non-blocking assignments (`<=`).
- Keep state registers clearly separated from combinational next-state and datapath logic.
- Explicitly document reset polarity and synchronous/asynchronous reset behavior for every sequential module.

### Synthesizability Discipline
- Synthesizable RTL under `rtl/` must never contain simulation delays (`#`), `$display`/`$finish` system tasks, or non-synthesizable testbench constructs.

## 7. Verification Requirements

- **Independent Unit Verification:** Every RTL module must have a dedicated Verilog-2005 testbench and pass functional verification before integration into higher-level modules.
- **Independent Reference Oracles:** Expected outputs must come directly from official standard references (NIST FIPS 197 / NIST SP 800-38D tables and test vectors), never generated by the RTL implementation under test.
- **Exhaustive / Known-Answer Testing:** Where feasible (such as the 8-bit `aes_sbox`), test all possible input combinations; for larger blocks, verify against published NIST test vectors and boundary cases.
- **Clear Reporting:** Testbenches must report exact pass/fail counts and an explicit `PASS` or `FAIL` summary.
- **Live Examples in Action:** Every testbench must print representative input, live DUT output, and expected output examples (including before/after $4 \times 4$ state matrix displays where applicable for 128-bit state transforms) alongside the aggregate test summary.
- **Lint & Compilation Hygiene:** Run strict Verilog-2005 compilation (e.g., Icarus Verilog) and lint checks (e.g., Verilator) and review all warnings and errors.
- **Simulation vs. Hardware:** Passing functional simulation validates logical correctness only; it does not guarantee FPGA timing closure, resource fit, or hardware operation, which must be verified during synthesis and place-and-route stages.

## 8. Milestone Status and Current Implementation

- **Active Phase:** Phase 1, Stage 3 (AES Round Logic) – Milestone 11 (`aes256_core`)
- **Completed / Verified Milestones (Stage 1 – AES Core Transforms):**
  - **Milestone 0 (Architecture Documentation):** Established conventions and state representation in `docs/phase1_architecture.md`.
  - **Milestone 1 (`aes_sbox`):** Implemented combinational lookup-based S-box in `rtl/aes/aes_sbox.v` and testbench in `testbench/aes/tb_aes_sbox.v`. Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `256 / 256` exhaustive tests passed, `3 / 3` sanity checks passed, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
  - **Milestone 2 (`aes_sub_bytes`):** Implemented combinational 128-bit state substitution (`16` parallel `aes_sbox` instances via Verilog-2005 `generate`) in `rtl/aes/aes_sub_bytes.v` and testbench in `testbench/aes/tb_aes_sub_bytes.v`. Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `277 / 277` tests passed, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
  - **Milestone 3 (`aes_shift_rows`):** Implemented combinational zero-logic byte-permutation wiring in `rtl/aes/aes_shift_rows.v` and testbench in `testbench/aes/tb_aes_shift_rows.v`. Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `150 / 150` tests passed, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
  - **Milestone 4 (`aes_mix_columns`):** Implemented combinational 128-bit $\text{GF}(2^8)$ column mixing via factored `xtime` and a Verilog-2005 `generate` loop in `rtl/aes/aes_mix_columns.v` and testbench in `testbench/aes/tb_aes_mix_columns.v`. Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `395 / 395` tests passed with live example and $4 \times 4$ matrix traces, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
  - **Milestone 5 (`aes_add_round_key`):** Implemented combinational 128-bit bitwise XOR in `rtl/aes/aes_add_round_key.v` and testbench in `testbench/aes/tb_aes_add_round_key.v`. Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `520 / 520` tests passed with live example and $4 \times 4$ matrix traces, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
- **Completed / Verified Milestones (Stage 2 – AES-256 Key Expansion):**
  - **Milestone 6 (`rot_word`):** Implemented combinational 32-bit byte rotation (`[a0, a1, a2, a3] -> [a1, a2, a3, a0]`) in `rtl/aes/rot_word.v` and testbench in `testbench/aes/tb_rot_word.v`. Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `296 / 296` tests passed with live example and byte-lane traces, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
  - **Milestone 7 (`rcon`):** Implemented combinational round constant lookup (`Rcon[1..10]`, `0` default for out-of-range) in `rtl/aes/rcon.v` and testbench in `testbench/aes/tb_rcon.v`. Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `23 / 23` tests passed with live examples, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
  - **Milestone 8 (`aes256_key_expansion`):** Implemented iterative sequential AES-256 key expansion (`256`-bit sliding window reusing `rot_word`, `rcon`, and `4` `aes_sbox` instances; synchronous active-high `rst`) in `rtl/aes/aes256_key_expansion.v` and testbench in `testbench/aes/tb_aes256_key_expansion.v`. Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `355 / 355` checks passed with all 15 FIPS 197 Appendix A.3 round keys printed live, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
- **Completed / Verified Milestones (Stage 3 – AES Round Logic):**
  - **Milestone 9 (`aes_round`):** Implemented combinational standard AES round (`SubBytes -> ShiftRows -> MixColumns -> AddRoundKey`) in `rtl/aes/aes_round.v` and testbench in `testbench/aes/tb_aes_round.v`. Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `530 / 530` tests passed with live example and $4 \times 4$ matrix traces, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
  - **Milestone 10 (`aes_final_round`):** Implemented combinational AES final round (`SubBytes -> ShiftRows -> AddRoundKey`, omitting `MixColumns`) in `rtl/aes/aes_final_round.v` and testbench in `testbench/aes/tb_aes_final_round.v`. Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `519 / 519` tests passed with live example and $4 \times 4$ matrix traces, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
- **Stage 3 Roadmap (AES Round Logic):**
  - **Milestone 9:** `rtl/aes/aes_round.v` — Combines `SubBytes`, `ShiftRows`, `MixColumns`, and `AddRoundKey` **[Verified]**.
  - **Milestone 10:** `rtl/aes/aes_final_round.v` — Implements the final round without `MixColumns` **[Verified]**.
  - **Milestone 11:** `rtl/aes/aes256_core.v` — Coordinates all 14 encryption rounds **[Active]**.
- **Scope of Current Milestone (Milestone 11 – `aes256_core`):**
  - Implement `aes256_core` in `rtl/aes/aes256_core.v` as a sequential 15-cycle AES-256 encryption core (synchronous active-high `rst`, 1-cycle `start` pulse, `plaintext[127:0]`, `key[255:0]` → `ciphertext[127:0]`, `busy`, `done`).
  - Integrates `aes256_key_expansion`, `aes_add_round_key` (Round 0), `aes_round` (Rounds 1..13), and `aes_final_round` (Round 14) in lockstep with `round_num` (`0..14`). *(Note for future iCE40UP5K optimization: this functional baseline uses separate `aes_round` and `aes_final_round` instances totaling `36` S-boxes; downstream FPGA optimization can share S-boxes or map them to EBR/composite-field logic before GCM integration.)*
  - Verify independently via `testbench/aes/tb_aes256_core.v` against NIST FIPS 197 Appendix C.3, NIST SP 800-38D Test Cases 13 & 14 (`H` and `E_K(J0)`), boundary/latch-isolation/back-to-back/restart/reset tests, and a multi-key sweep.
- **Deferred to Subsequent Milestones:** GCM/GHASH modules, top-level AES-256-GCM integration, and iCE40UP5K resource optimization/synthesis.
