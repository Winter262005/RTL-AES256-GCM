# Phase 3 Architecture Specification: AES-256-GCM Authenticated Decryption

## 1. Phase 3 Objectives

Phase 3 extends the verified **AES-256-GCM** encryption design into a complete **AES-256-GCM Authenticated Decryption (`GCM-AD`)** subsystem in **SystemVerilog-2012 (IEEE 1800-2012)** compliant with **NIST SP 800-38D (Section 7.2, Algorithm 5)** and **NIST FIPS 197**.

Phase 3 preserves all architectural conventions established in [phase1_architecture.md](phase1_architecture.md) and [phase2_architecture.md](phase2_architecture.md):

- Dedicated decryption source hierarchy under `rtl/decrypt/` and matching simulation verification under `testbench/decrypt/`.
- **Zero cryptographic duplication:** Under NIST SP 800-38D Algorithm 5, AES-GCM decryption executes AES-256 strictly in **forward CTR encryption mode** ($P_i = C_i \oplus E_K(\text{inc}_{32}^i(J_0))$) rather than inverse AES cipher rounds. Therefore `rtl/decrypt/` directly reuses the verified modules from Phase 1 and Phase 2:
  - `aes256_core` ([`rtl/aes/aes256.sv`](../rtl/aes/aes256.sv))
  - `gcm_counter` ([`rtl/gcm/gcm/gcm_counter.sv`](../rtl/gcm/gcm/gcm_counter.sv))
  - `ghash_controller` ([`rtl/gcm/ghash/ghash_controller.sv`](../rtl/gcm/ghash/ghash_controller.sv), wrapping `ghash_core` and `gf128_multiplier`)
- Independent unit verification per module (`iverilog -g2012 -Wall` + `vvp`, `verilator --lint-only`, and `yosys -p "read_verilog -sv ..."`) prior to integration.

---

## 2. Folder Structure & Compilation Conventions

```text
rtl/
├── aes/                              # Reused forward AES-256 engine (Phase 1)
├── gcm/                              # Encryption subsystem + shared Counter & GHASH (Phase 2)
└── decrypt/                          # Phase 3: AES-256-GCM Decryption Subsystem
    ├── aes256_gcm_decrypt.sv         # Module: aes256_gcm_decrypt_top (Milestone 21)
    └── gcm/
        ├── gcm_tag_verify.sv         # Module: gcm_tag_verify (Milestone 19)
        └── gcm_decrypt_controller.sv # Module: gcm_decrypt_controller (Milestone 20)

testbench/
├── aes/                              # AES unit testbenches
├── gcm/                              # GCM encryption & shared primitive testbenches
└── decrypt/                          # Phase 3 decryption testbenches
    ├── tb_gcm_tag_verify.sv
    ├── tb_gcm_decrypt_controller.sv
    └── tb_aes256_gcm_decrypt_top.sv
```

- **HDL Standard:** SystemVerilog-2012 (`logic`, `always_comb`, `always_ff`, `typedef enum logic [...]`, `function automatic`, sized `'0` literals).
- **Guard Headers:** Every RTL header uses `` `ifndef <MODULE>_SV `` / `` `define <MODULE>_SV `` ... `` `endif `` so compiling `rtl/decrypt/aes256_gcm_decrypt.sv` works in a single command from the repository root without diamond redeclaration conflicts.
- **Reset & Clocking:** Rising-edge clocking (`always_ff @(posedge clk)`) with **synchronous active-high reset (`rst`)**.

---

## 3. Authenticated Decryption Dataflow (NIST SP 800-38D Algorithm 5)

```mermaid
flowchart LR
    HOST["Host Stream<br/>(key, iv, AAD, CT, tag_in)"] --> DCTRL["gcm_decrypt_controller"]
    DCTRL --> CNT["gcm_counter<br/>(J0 / inc32)"]
    DCTRL --> AES["aes256_core<br/>(Forward 15-cyc AES-256)"]
    CNT -->|"CB_i / J0"| AES
    AES -->|"H = EK(0)"| GCTRL["ghash_controller"]
    HOST -->|"Masked CT C_i"| GCTRL
    AES -->|"Keystream S_i"| PXOR["masked(C_i ^ S_i) -> pt_out"]
    DCTRL --> PXOR
    GCTRL -->|"GHASH S"| TAGV["gcm_tag_verify<br/>(T' = S ^ EK(J0),<br/>T' == tag_in)"]
    AES -->|"EK(J0)"| TAGV
    TAGV -->|"computed_tag, tag_valid"| DCTRL
```

### Key Behavioral Differences vs. Encryption (`Algorithm 4` vs. `Algorithm 5`)

1. **GHASH Payload Source:** `gcm_decrypt_controller` hashes the **incoming masked ciphertext $C_i$** (`ct_reg`) into `ghash_controller`—never the decrypted plaintext $P_i$.
2. **Partial Block Masking (`ct_bytes < 16`):** Trailing unused LSB bytes beyond `clamped_bytes` on the incoming ciphertext are masked to `0` prior to `ghash_controller`, and trailing unused keystream bytes in `ct_reg ^ aes_ct` are masked to `0` on `pt_out[127:0]`.
3. **Trailer Tag Verification (`finish=1`):** At the end of the stream, pulsing `finish=1` with `tag_in[127:0]` latches the expected tag `tag_reg` and triggers length-block GHASH finalization (`{aad_bit_len[63:0], ct_bit_len[63:0]}`).
4. **Constant-Time Tag Check & Plaintext Streaming:** Plaintext blocks `pt_out[127:0]` / `pt_bytes[4:0]` stream out with 1-cycle `pt_valid=1` pulses per ciphertext block (preserving the zero-BRAM streaming footprint for Lattice **iCE40UP5K**). When `gh_done` arrives, `gcm_tag_verify` computes $T' = S \oplus E_K(J_0)$ and checks constant-time equality `tag_valid = ~(|(T' ^ tag_reg))`, asserting `done=1` with `tag_valid` and `computed_tag`. Downstream consumers must discard streamed plaintext whenever `tag_valid == 1'b0`.

---

## 4. Phase 3 Milestones (`18`–`21`)

| Milestone | File | Module Name | Role | Status |
| :---: | :--- | :--- | :--- | :--- |
| **18** | `docs/phase3_architecture.md` | — | Phase 3 decryption folder design & milestone roadmap | **Verified** |
| **19** | `rtl/decrypt/gcm/gcm_tag_verify.sv` | `gcm_tag_verify` | Combinational $T' = S \oplus E_K(J_0)$ & constant-time comparator (`392 / 392` checks PASS) | **Verified** |
| **20** | `rtl/decrypt/gcm/gcm_decrypt_controller.sv` | `gcm_decrypt_controller` | 10-state FSM orchestrating `aes256_core`, `gcm_counter`, `ghash_controller`, `gcm_tag_verify` (`72 / 72` checks PASS) | **Verified** |
| **21** | `rtl/decrypt/aes256_gcm_decrypt.sv` | `aes256_gcm_decrypt_top` | Top-level AES-256-GCM authenticated decryption integration (`103 / 103` checks PASS) | **Verified** |

---

## 5. Verification Plan (`testbench/decrypt/`)

- **Milestone 19 (`tb_gcm_tag_verify`):** Exact match checks on NIST SP 800-38D TC13–TC16 tags, single-bit flip rejection at MSB `[127]`, middle bits, and LSB `[0]`, all-zeros/all-ones sweeps, and randomized pass/fail sweeps.
- **Milestone 20 (`tb_gcm_decrypt_controller`):** Independent FIPS-197 AES-256 & GF($2^{128}$) GHASH behavioral models verifying TC16 (20B AAD + 60B CT with partial trailing garbage), TC15, TC14, TC13, `tag_in` corruption rejection (`tag_valid=0`), ciphertext modification rejection (`tag_valid=0`), `block_bytes=0` ignore, back-to-back `done` launch, and synchronous `rst` abort recovery.
- **Milestone 21 (`tb_aes256_gcm_decrypt_top`):** End-to-end integration against official NIST SP 800-38D AES-256-GCM vectors (TC16, TC15 back-to-back, TC14, TC13, GMAC 20B AAD + 0B CT, mixed 7B AAD + 5B CT partial blocks) plus negative authentication tests (tampered tag, tampered ciphertext byte, tampered AAD byte), `block_bytes=0` ignore, and mid-flight synchronous `rst` recovery.
