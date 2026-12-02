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

`ifndef AES256_GCM_TOP_V
`define AES256_GCM_TOP_V

`include "rtl/aes/aes256.v"
`include "rtl/gcm/gcm/gcm_counter.v"
`include "rtl/gcm/ghash/ghash_controller.v"
`include "rtl/gcm/gcm/gcm_controller.v"

module aes256_gcm_top (
    input  wire         clk,
    input  wire         rst,
    input  wire         start,
    input  wire [255:0] key_in,
    input  wire [95:0]  iv_in,
    input  wire         aad_valid,
    input  wire         pt_valid,
    input  wire         finish,
    input  wire [127:0] block_in,
    input  wire [4:0]   block_bytes,
    output wire         in_ready,
    output wire [127:0] ct_out,
    output wire         ct_valid,
    output wire [4:0]   ct_bytes,
    output wire [127:0] auth_tag,
    output wire         busy,
    output wire         done
);

    // AES-256 core interconnect
    wire         aes_start;
    wire [127:0] aes_pt;
    wire [255:0] aes_key;
    wire [127:0] aes_ct;
    wire         aes_busy;
    wire         aes_done;

    // GCM counter interconnect
    wire         cnt_load_iv;
    wire         cnt_inc;
    wire [95:0]  cnt_iv_in;
    wire [127:0] cnt_counter_out;

    // GHASH controller interconnect
    wire         gh_msg_start;
    wire [127:0] gh_h_in;
    wire         gh_aad_valid;
    wire         gh_ct_valid;
    wire         gh_finalize;
    wire [127:0] gh_data_in;
    wire [4:0]   gh_valid_bytes;
    wire         gh_ready;
    wire         gh_busy;
    wire [127:0] gh_result;
    wire         gh_done;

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
