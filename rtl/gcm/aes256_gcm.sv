// ============================================================================
// Module: aes256_gcm_top
// Description:
//   Top-level structural integration for the AES-256-GCM authenticated
//   encryption engine compliant with NIST FIPS 197 and NIST SP 800-38D
//   (96-bit IV, 256-bit key, 128-bit authentication tag).
//
//   Integrates:
//     - gcm_controller   : Coordinator FSM
//     - aes256_core      : 15-cycle AES-256 block cipher engine
//     - gcm_counter      : J0 generator and 32-bit inc_32 counter
//     - ghash_controller : AAD, ciphertext, and length-block GHASH sequencer
//                          (wrapping ghash_core and gf128_multiplier)
//
//   Host Protocol (synchronous active-high reset rst):
//     1. Pulse start=1 for 1 clock cycle with key_in[255:0] and iv_in[95:0].
//     2. Wait for in_ready=1, then stream zero or more AAD blocks (aad_valid=1)
//        followed by zero or more plaintext blocks (pt_valid=1) with
//        block_in[127:0] and block_bytes[4:0] (1..16 bytes, MSB-first).
//        Each plaintext block emits masked ct_out[127:0], ct_bytes[4:0], and
//        a 1-cycle ct_valid=1 pulse before in_ready returns high.
//     3. When in_ready=1 after the final block, pulse finish=1 for 1 cycle.
//     4. done pulses high for 1 cycle with auth_tag[127:0] and busy=0.
// ============================================================================

`ifndef AES256_GCM_TOP_SV
`define AES256_GCM_TOP_SV

`include "rtl/aes/aes256.sv"
`include "rtl/gcm/gcm/gcm_counter.sv"
`include "rtl/gcm/ghash/ghash_controller.sv"
`include "rtl/gcm/gcm/gcm_controller.sv"

module aes256_gcm_top (
    input  logic         clk,
    input  logic         rst,
    input  logic         start,
    input  logic [255:0] key_in,
    input  logic [95:0]  iv_in,
    input  logic         aad_valid,
    input  logic         pt_valid,
    input  logic         finish,
    input  logic [127:0] block_in,
    input  logic [4:0]   block_bytes,
    output logic         in_ready,
    output logic [127:0] ct_out,
    output logic         ct_valid,
    output logic [4:0]   ct_bytes,
    output logic [127:0] auth_tag,
    output logic         busy,
    output logic         done
);

    // AES-256 core interconnect
    logic         aes_start;
    logic [127:0] aes_pt;
    logic [255:0] aes_key;
    logic [127:0] aes_ct;
    logic         aes_busy;
    logic         aes_done;

    // GCM counter interconnect
    logic         cnt_load_iv;
    logic         cnt_inc;
    logic [95:0]  cnt_iv_in;
    logic [127:0] cnt_counter_out;

    // GHASH controller interconnect
    logic         gh_msg_start;
    logic [127:0] gh_h_in;
    logic         gh_aad_valid;
    logic         gh_ct_valid;
    logic         gh_finalize;
    logic [127:0] gh_data_in;
    logic [4:0]   gh_valid_bytes;
    logic         gh_ready;
    logic         gh_busy;
    logic [127:0] gh_result;
    logic         gh_done;

    gcm_controller u_gcm_controller (
        .clk             (clk),
        .rst             (rst),
        .start           (start),
        .key_in          (key_in),
        .iv_in           (iv_in),
        .aad_valid       (aad_valid),
        .pt_valid        (pt_valid),
        .finish          (finish),
        .block_in        (block_in),
        .block_bytes     (block_bytes),
        .in_ready        (in_ready),
        .ct_out          (ct_out),
        .ct_valid        (ct_valid),
        .ct_bytes        (ct_bytes),
        .auth_tag        (auth_tag),
        .busy            (busy),
        .done            (done),
        .aes_start       (aes_start),
        .aes_pt          (aes_pt),
        .aes_key         (aes_key),
        .aes_ct          (aes_ct),
        .aes_done        (aes_done),
        .cnt_load_iv     (cnt_load_iv),
        .cnt_inc         (cnt_inc),
        .cnt_iv_in       (cnt_iv_in),
        .cnt_counter_out (cnt_counter_out),
        .gh_msg_start    (gh_msg_start),
        .gh_h_in         (gh_h_in),
        .gh_aad_valid    (gh_aad_valid),
        .gh_ct_valid     (gh_ct_valid),
        .gh_finalize     (gh_finalize),
        .gh_data_in      (gh_data_in),
        .gh_valid_bytes  (gh_valid_bytes),
        .gh_ready        (gh_ready),
        .gh_result       (gh_result),
        .gh_done         (gh_done)
    );

    aes256_core u_aes256_core (
        .clk        (clk),
        .rst        (rst),
        .start      (aes_start),
        .plaintext  (aes_pt),
        .key        (aes_key),
        .ciphertext (aes_ct),
        .busy       (aes_busy),
        .done       (aes_done)
    );

    gcm_counter u_gcm_counter (
        .clk         (clk),
        .rst         (rst),
        .load_iv     (cnt_load_iv),
        .load_j0     (1'b0),
        .inc         (cnt_inc),
        .iv_in       (cnt_iv_in),
        .j0_in       (128'h0),
        .counter_out (cnt_counter_out)
    );

    ghash_controller u_ghash_controller (
        .clk          (clk),
        .rst          (rst),
        .msg_start    (gh_msg_start),
        .h_in         (gh_h_in),
        .aad_valid    (gh_aad_valid),
        .ct_valid     (gh_ct_valid),
        .finalize     (gh_finalize),
        .data_in      (gh_data_in),
        .valid_bytes  (gh_valid_bytes),
        .ready        (gh_ready),
        .busy         (gh_busy),
        .ghash_result (gh_result),
        .ghash_done   (gh_done)
    );

endmodule

`endif
