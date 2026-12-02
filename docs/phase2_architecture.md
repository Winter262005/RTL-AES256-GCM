# Phase 2 Architecture Specification: AES-256-GCM

## 1. Phase 2 Objectives

Phase 2 extends the modular AES-256 encryption engine built in Phase 1 into a complete **AES-256-GCM** (Galois/Counter Mode) authenticated encryption system compliant with **NIST SP 800-38D** and **NIST FIPS 197**.

Phase 2 follows the same engineering principles established in [phase1_architecture.md](phase1_architecture.md):

- One independently testable synthesizable Verilog-2005 module per file under `rtl/gcm/` (and top-level integration under `rtl/` or `rtl/gcm/`).
- Dedicated self-checking Verilog-2005 testbench per module under `testbench/gcm/` with independent reference oracles and live input/output example logging.
- Strict separation between synthesizable RTL and simulation-only verification code.
- Hardware-conscious design targeting Lattice **iCE40UP5K** (iCEBreaker board), without assuming unverified shortcuts or unspecified throughput/frequency requirements prior to synthesis.

### Phase 1 Prerequisite Status

- **Stage 1 & Stage 2 (`aes_sbox`, `aes_sub_bytes`, `aes_shift_rows`, `aes_mix_columns`, `aes_add_round_key`, `rot_word`, `rcon`, `aes256_key_expansion`) and Stage 3 (`aes_round`, `aes_final_round`):** Verified in VeriSim (`iverilog -g2005` / `vvp`).
- **Stage 3 (`aes256_core`):** Implemented in `rtl/aes/aes256_core.v` and `testbench/aes/tb_aes256_core.v` (`15`-cycle synchronous interface: `clk`, synchronous active-high `rst`, `start`, `plaintext[127:0]`, `key[255:0]` → `ciphertext[127:0]`, `busy`, `done`). Functional simulation pass of `aes256_core` should be confirmed before integrating Phase 2 modules with it.

---

## 2. HDL, Compilation, and Interface Conventions

- **HDL Standard:** Strictly **Verilog-2005 (IEEE 1364-2005)** (`iverilog -g2005`, Verilator Verilog-2005 lint mode, browser-based VeriSim, and iCE40 synthesis tools).
- **Naming:** Lowercase `snake_case` for all filenames, module names, ports, signals, parameters, and localparams.
- **Reset & Clocking Convention:** Consistent with Phase 1 sequential modules (`aes256_key_expansion`, `aes256_core`), all Phase 2 sequential logic uses rising-edge clocking (`always @(posedge clk)`) and **synchronous active-high reset (`rst`)**.
- **Include / Multi-File Hygiene:** Modules should avoid unguarded `` `include `` trees that cause diamond redeclaration errors during integration. Either compile all `.v` files explicitly (or with `-y .`) without `` `include ``, or guard every module header with `` `ifndef <MODULE>_V `` / `` `define <MODULE>_V `` ... `` `endif `` if single-command compilation in VeriSim is desired.

---

## 3. Cryptographic Data Representation (NIST SP 800-38D)

### 3.1 MSB-First Block & Bit Mapping in $\text{GF}(2^{128})$

Consistent with Phase 1's 128-bit MSB-first vector convention (`vec[127:120]` = byte `0`, `vec[7:0]` = byte `15`), NIST SP 800-38D maps a 128-bit bitstring $X = X_0 X_1 \dots X_{127}$ to a $\text{GF}(2^{128})$ polynomial in **big-endian bit order** (reflected polynomial convention):

- Bit $X_0$ (`vec[127]`, MSB) is the coefficient of $\alpha^0$ (constant term `1`).
- Bit $X_i$ (`vec[127 - i]`) is the coefficient of $\alpha^i$ for $0 \le i \le 127$.
- Bit $X_{127}$ (`vec[0]`, LSB) is the coefficient of $\alpha^{127}$.

The irreducible defining polynomial is:
$$f(\alpha) = \alpha^{128} + \alpha^7 + \alpha^2 + \alpha + 1$$

In `[127:0]` representation, multiplying by $\alpha$ corresponds to a **right shift by 1 bit** (`>> 1`), and overflow from $\alpha^{127}$ (`vec[0] == 1`) reduces by XORing with the constant:
$$R = 11100001_2 \parallel 0^{120} = \text{128'he1000000\_00000000\_00000000\_00000000}$$

> [!IMPORTANT]
> Because `vec[127]` represents $\alpha^0$ and `vec[0]` represents $\alpha^{127}$, standard integer arithmetic `+ 1` cannot be mixed with $\text{GF}(2^{128})$ reduction unless bit directions are handled explicitly:
> - `inc_32` on counter blocks uses standard unsigned integer addition on `[31:0]`.
> - $\text{GF}(2^{128})$ multiplication inspects `X[127 - i]` (MSB-to-LSB) and shifts `V` **right** (`V >> 1`) checking `V[0]` for reduction with `128'he100...0000`.

### 3.2 IV, Counter Block ($J_0$), and Partial Block Formatting

- **96-bit IV Baseline (NIST SP 800-38D Section 5.2.1.1):** Phase 2 targets the standard 96-bit Initialization Vector (`iv[95:0]`), for which the initial counter block is directly:
  $$J_0 = \text{iv}[95:0] \parallel \text{32'h0000\_0001}$$
  *(Support for non-96-bit IVs via $J_0 = \text{GHASH}_H(\text{IV} \parallel 0^{s+64} \parallel [\text{len}(\text{IV})]_{64})$ is noted as a possible future extension if ever required.)*
- **$\text{inc}_{32}$ Counter Increment:** Increments only the 32-bit suffix modulo $2^{32}$ without carrying into the 96-bit IV prefix:
  $$\text{inc}_{32}(CB) = \{CB[127:32],\; CB[31:0] + 32'\text{d1}\}$$
- **Partial Block Padding & Masking:** For final AAD or plaintext blocks with fewer than 16 valid bytes (`1..15` bytes, or explicit valid-bit/byte count):
  - **AAD final block:** Right-padded with zeros in the unused LSB positions before entering `GHASH`.
  - **Plaintext/Ciphertext final block:** Plaintext is XORed with `E_K(CB_n)`, and **all trailing unused LSB bits of the ciphertext block must be masked to `0`** before entering `GHASH` so unused keystream bits do not corrupt authentication.
- **64-bit Length Block:** Final GHASH block is always:
  $$L = \{\text{aad\_bit\_len}[63:0],\; \text{ct\_bit\_len}[63:0]\}$$
  where both lengths are expressed in **bits** (unsigned big-endian 64-bit integers).

---

## 4. Phase 2 Module Architecture & Implementation Roadmap

Phase 2 consists of six ordered modules (`12` through `17`):

| Order | File | Module Name | Role | Status |
| :---: | :--- | :--- | :--- | :--- |
| 12 | `rtl/gcm/gcm_counter.v` | `gcm_counter` | Generates $J_0$ and increments 32-bit counter blocks ($\text{inc}_{32}$) | **Verified** |
| 13 | `rtl/gcm/gf128_multiplier.v` | `gf128_multiplier` | Performs sequential multiplication in $\text{GF}(2^{128})$ | **Verified** |
| 14 | `rtl/gcm/ghash_core.v` | `ghash_core` | Accumulates $Y_i = (Y_{i-1} \oplus X_i) \cdot H$ over $\text{GF}(2^{128})$ | **Verified** |
| 15 | `rtl/gcm/ghash_controller.v` | `ghash_controller` | Sequences AAD, padded ciphertext, and length blocks through `ghash_core` | **Verified** |
| 16 | `rtl/gcm/gcm_controller.v` | `gcm_controller` | Coordinates `aes256_core`, `gcm_counter`, and `ghash_controller` | **Verified** |
| 17 | `rtl/gcm/aes256_gcm_top.v` | `aes256_gcm_top` | Top-level integration of `aes256_core` and the GCM subsystem | **Verified** |

### System Dataflow Overview

```mermaid
flowchart LR
    TOP["aes256_gcm_top"] --> CTRL["gcm_controller (FSM)"]
    CTRL --> CNT["gcm_counter (J0 / inc32)"]
    CTRL --> AES["aes256_core (15-cycle AES-256)"]
    CNT -->|"CB / J0"| AES
    AES -->|"H = EK(0)"| GCTRL["ghash_controller"]
    AES -->|"EK(J0) / Keystream S_i"| XOR["PT ^ S_i / Tag ^ EK(J0)"]
    XOR -->|"Masked CT C_i"| GCTRL
    GCTRL -->|"128-bit Block X_i"| GCORE["ghash_core (Y_i = (Y_{i-1} ^ X_i) * H)"]
    GCORE --> GFMUL["gf128_multiplier (GF(2^128))"]
    GCORE -->|"Tag Mask S"| XOR
```

### Module Specifications

#### Milestone 12: `gcm_counter` (`rtl/gcm/gcm_counter.v`) **[Verified]**
- **Type:** Sequential (`clk`, synchronous active-high `rst`).
- **Status:** Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `187 / 187` checks passed with live TC14 and 32-bit rollover traces, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
- **Behavior:**
  - `load_iv`: Loads initial counter block $J_0 = \{\text{iv\_in}[95:0], 32'\text{h0000\_0001}\}$ into `counter_out[127:0]`.
  - `load_j0`: Loads an arbitrary 128-bit counter block `j0_in[127:0]` (supporting future non-96-bit IV $J_0$ values and direct 32-bit rollover testing).
  - `inc`: Advances `counter_out[31:0] <= counter_out[31:0] + 32'd1` while holding `counter_out[127:32]` fixed (strict $\text{inc}_{32}$ modulo $2^{32}$ wrap-around with no carry into `counter_out[127:32]`).
  - Priority: `rst` > `load_iv` > `load_j0` > `inc`.

#### Milestone 13: `gf128_multiplier` (`rtl/gcm/gf128_multiplier.v`) **[Verified]**
- **Type:** Sequential iterative multiplier (NIST SP 800-38D Algorithm 1).
- **Status:** Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `3,125 / 3,125` checks passed with live $\text{GF}(2^{128})$ examples, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
- **Architectural Choice (iCE40UP5K Resource Trade-Off):**
  - An unrolled combinational $128 \times 128$ $\text{GF}(2^{128})$ multiplier exceeds the iCE40UP5K's 5,280 LUT4 budget.
  - Baseline design uses a **1-bit-per-cycle iterative** architecture (`128` cycles per multiply) using three 128-bit registers (`z_reg`, `v_reg`, `x_reg`) and a 7-bit counter:
    - Inspects `x_reg[127]` each cycle (`z_reg <= x_reg[127] ? (z_reg ^ v_reg) : z_reg`).
    - Shifts `x_reg` left by 1 (`{x_reg[126:0], 1'b0}`).
    - Shifts `v_reg` right by 1 and conditionally XORs `8'he1` into the top byte `[127:120]` when `v_reg[0] == 1'b1`.
  - **Clean Handshake:** `start` / `busy` / `done` interface isolates internal cycle latency from `ghash_core` and downstream controllers, enabling seamless future upgrades to 4-bit/cycle (`32` cycles) or 8-bit/cycle (`16` cycles) radix multipliers without modifying upstream interfaces.

#### Milestone 14: `ghash_core` (`rtl/gcm/ghash_core.v`) **[Verified]**
- **Type:** Sequential accumulator wrapping `gf128_multiplier` (129 cycles per block: 128 multiply cycles + 1 accumulator register update).
- **Status:** Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `2,736 / 2,736` checks passed with full NIST SP 800-38D TC14 & TC16 GHASH chains, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
- **Behavior:**
  - Holds 128-bit accumulator `ghash_out[127:0]` (cleared to `0` on synchronous `rst` or `clear`; `clear` also resets `gf128_multiplier`).
  - On `block_valid` (1-cycle start pulse with `data_block[127:0]` and hash subkey `h_in[127:0]`): asserts `busy=1` and drives `ghash_out ^ data_block` and `h_in` into `gf128_multiplier`.
  - When `gf128_multiplier` asserts `done`, stores the product into `ghash_out`, clears `busy`, and pulses `block_done` for 1 cycle.

#### Milestone 15: `ghash_controller` (`rtl/gcm/ghash_controller.v`) **[Verified]**
- **Type:** Sequential controller driving `ghash_core`.
- **Status:** Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `49 / 49` checks passed across NIST SP 800-38D TC16, TC14, TC13, partial-block masking, and reset/abort recovery, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
- **Behavior:**
  - Manages the three mandatory GHASH phases per message:
    1. **AAD Blocks (`aad_valid`):** Accepts `0` or more AAD blocks; zero-pads unused LSB bytes based on `valid_bytes[4:0]` (`1..16`, `0` ignored) and accumulates `aad_bit_len[63:0]`.
    2. **Ciphertext Blocks (`ct_valid`):** Accepts `0` or more ciphertext blocks; zero-pads unused LSB bytes based on `valid_bytes[4:0]` and accumulates `ct_bit_len[63:0]`.
    3. **Length Block (`finalize`):** Constructs `{aad_bit_len[63:0], ct_bit_len[63:0]}` and runs the final `ghash_core` step, pulsing `ghash_done=1` with `ghash_result[127:0]`.
  - Interface: `clk`, synchronous active-high `rst`, `msg_start`, `h_in[127:0]`, `aad_valid`, `ct_valid`, `finalize`, `data_in[127:0]`, `valid_bytes[4:0]` → `ready`, `busy`, `ghash_result[127:0]`, `ghash_done`.

#### Milestone 16: `gcm_controller` (`rtl/gcm/gcm_controller.v`) **[Verified]**
- **Type:** Sequential GCM coordinator FSM (drives `aes256_core`, `gcm_counter`, and `ghash_controller` via registered 1-cycle control pulses; integrated at top level in Milestone 17).
- **Status:** Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `42 / 42` checks passed across NIST SP 800-38D TC16, TC14 back-to-back, TC13 empty payload/AAD, 0-byte ignore, and reset recovery, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
- **Behavior (NIST SP 800-38D Algorithm 4):**
  1. **ST_IDLE:** Wait for `start=1`, latch `key_in` and `iv_in`, launch `aes256_core` on `128'h0`, and pulse `cnt_load_iv` ($J_0$).
  2. **ST_GEN_H_WAIT:** Wait for `aes_done`, latch `h_reg <= aes_ct`, pulse `gh_msg_start` with $H$, and launch `aes256_core` on $J_0$.
  3. **ST_GEN_EKJ0_WAIT:** Wait for `aes_done`, latch `ek_j0_reg <= aes_ct`, and enter `ST_WAIT_INPUT`.
  4. **ST_WAIT_INPUT (`in_ready=1`):** Accept `aad_valid` (→ `ST_AAD_WAIT`), `pt_valid` (→ `ST_PAYLOAD_INC` → `ST_PAYLOAD_WAIT_CNT` → `ST_PAYLOAD_AES` → `ST_PAYLOAD_GHASH`, allowing 1 cycle for `gcm_counter` registration, masking unused trailing bytes of `(pt_reg ^ aes_ct)` to `0`, and pulsing `ct_valid` / `ct_out`), or `finish` (→ `ST_LEN_WAIT`).
  5. **ST_LEN_WAIT:** Wait for `gh_done`, output `auth_tag <= gh_result ^ ek_j0_reg`, pulse `done=1`, and return to `ST_IDLE`.

#### Milestone 17: `aes256_gcm_top` (`rtl/gcm/aes256_gcm_top.v`) **[Verified]**
- **Type:** Top-level structural integration module.
- **Status:** Functional simulation passed in VeriSim (`iverilog -g2005` / `vvp`: `84 / 84` checks passed across NIST SP 800-38D TC16, TC15 back-to-back, TC14, TC13, GMAC mode, mixed partial blocks with garbage masking, zero-byte ignore, and reset recovery, `0` failures). Verilator lint and target FPGA synthesis remain downstream checks.
- **Behavior:** Wires `aes256_core`, `gcm_counter`, `ghash_controller` (including `ghash_core` + `gf128_multiplier`), and `gcm_controller` into a unified external block/stream interface for simulation and downstream FPGA synthesis:
  - Inputs: `clk`, synchronous active-high `rst`, `start`, `key_in[255:0]`, `iv_in[95:0]`, `aad_valid`, `pt_valid`, `finish`, `block_in[127:0]`, `block_bytes[4:0]`.
  - Outputs: `in_ready`, `ct_out[127:0]`, `ct_valid`, `ct_bytes[4:0]`, `auth_tag[127:0]`, `busy`, `done`.

---

## 5. Lattice iCE40UP5K Resource & Optimization Plan

1. **Functional Correctness First:** Phase 2 modules (`12`–`17`) are built and verified individually using clean, minimal-area sequential datapaths (such as the 1-bit/cycle `gf128_multiplier` and sequential `gcm_controller` FSM).
2. **Expected Synthesis Bottleneck from Phase 1:** The unoptimized Phase 1 `aes256_core` baseline uses `36` `case`-based `aes_sbox` instances (`16` in `aes_round` + `16` in `aes_final_round` + `4` in `aes256_key_expansion`). Fitting the complete `aes256_gcm_top` into the iCE40UP5K's **5,280 LUT4s** will likely require a dedicated post-functional optimization pass:
   - Unifying `aes_round` and `aes_final_round` to share one set of `16` `aes_sbox` instances (bypassing `aes_mix_columns` on round 14, eliminating 16 S-boxes).
   - Evaluating iCE40 EBR (30 × 4 Kb BRAMs) or composite-field $\text{GF}((2^4)^2)$ S-box implementations to free LUT4s for routing and `gf128_multiplier` upgrades.
3. **Optional Future Enhancements (Post-Baseline):**
   - GCM Decryption / Tag Comparison (`GCTR` + incoming CT into `GHASH` + constant-time tag compare) as an extension to `gcm_controller`.
   - Multi-bit `gf128_multiplier` (4-bit or 8-bit/cycle) or overlapping `aes256_core` with `ghash_core` if higher throughput is needed after area/timing closure.

---

## 6. Phase 2 Verification Strategy

Every Phase 2 module (`12` through `17`) must pass independent simulation verification before moving to the next module:

- **Format:** Strict Verilog-2005 testbenches under `testbench/gcm/tb_<module>.v`, printing live input/output examples in action alongside aggregate pass/fail counts and `RESULT: PASS`/`FAIL`.
- **Reference Standards:**
  - `gcm_counter`: $J_0$ formatting, sequential increments, and 32-bit `0xffff_ffff -> 0x0000_0000` wrap isolation (no carry into `iv[95:0]`).
  - `gf128_multiplier`: Algebraic identities (`0`, polynomial `1` = `128'h8000...0000`, commutativity, $\alpha^{128}$ reduction to `128'he100...0000`) and NIST SP 800-38D intermediate products.
  - `ghash_core` & `ghash_controller`: Multi-block accumulation, empty-AAD/empty-CT length-only hashing, partial-block zero-padding, and NIST SP 800-38D GHASH outputs.
  - `gcm_controller` & `aes256_gcm_top`: Official **NIST SP 800-38D AES-256-GCM Test Cases 13, 14, 15, and 16** (covering empty payload/AAD, full-block payload, multi-block PT+AAD, and partial non-aligned PT+AAD).
