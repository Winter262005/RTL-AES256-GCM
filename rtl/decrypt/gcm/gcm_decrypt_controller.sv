// ============================================================================
// Module: gcm_decrypt_controller
// Description:
//   Coordinator FSM for AES-256-GCM authenticated decryption per
//   NIST SP 800-38D (Section 7.2, Algorithm 5, 96-bit IV).
//   Orchestrates forward aes256_core, gcm_counter, ghash_controller, and
//   gcm_tag_verify via registered 1-cycle handshake pulses.
//
//   Host Protocol (synchronous active-high reset rst):
//     1. Pulse start=1 with key_in[255:0] and iv_in[95:0] (both latched).
//     2. Controller computes H = E_K(0^128) and E_K(J0), initializes
//        gcm_counter (J0) and ghash_controller (H), then asserts in_ready=1.
//     3. While in_ready=1:
//          - Pulse aad_valid=1 with block_in & block_bytes (1..16) per AAD block.
//          - Pulse ct_valid=1 with block_in & block_bytes (1..16) per CT block;
//            pt_out[127:0], pt_bytes[4:0], and 1-cycle pt_valid pulse emit
//            the masked plaintext block while feeding masked CT to GHASH.
//          - Pulse finish=1 with tag_in[127:0] after all AAD and CT blocks
//            (including 0 blocks) to hash the length block and verify
//            computed_tag == tag_in via constant-time gcm_tag_verify.
//     4. done pulses high for 1 cycle when computed_tag and tag_valid are valid.
//        Downstream consumers must discard streamed plaintext if tag_valid=0.
// ============================================================================

`ifndef GCM_DECRYPT_CONTROLLER_SV
`define GCM_DECRYPT_CONTROLLER_SV

`include "rtl/decrypt/gcm/gcm_tag_verify.sv"

module gcm_decrypt_controller (
    input  logic         clk,
    input  logic         rst,

    // Host control & streaming interface
    input  logic         start,
    input  logic [255:0] key_in,
    input  logic [95:0]  iv_in,
    input  logic         aad_valid,
    input  logic         ct_valid,
    input  logic         finish,
    input  logic [127:0] block_in,
    input  logic [4:0]   block_bytes,
    input  logic [127:0] tag_in,
    output logic         in_ready,
    output logic [127:0] pt_out,
    output logic         pt_valid,
    output logic [4:0]   pt_bytes,
    output logic [127:0] computed_tag,
    output logic         tag_valid,
    output logic         busy,
    output logic         done,

    // AES-256 forward core interface (CTR / H / E_K(J0))
    output logic         aes_start,
    output logic [127:0] aes_pt,
    output logic [255:0] aes_key,
    input  logic [127:0] aes_ct,
    input  logic         aes_done,

    // GCM counter interface
    output logic         cnt_load_iv,
    output logic         cnt_inc,
    output logic [95:0]  cnt_iv_in,
    input  logic [127:0] cnt_counter_out,

    // GHASH controller interface
    output logic         gh_msg_start,
    output logic [127:0] gh_h_in,
    output logic         gh_aad_valid,
    output logic         gh_ct_valid,
    output logic         gh_finalize,
    output logic [127:0] gh_data_in,
    output logic [4:0]   gh_valid_bytes,
    input  logic         gh_ready,
    input  logic [127:0] gh_result,
    input  logic         gh_done
);

    typedef enum logic [3:0] {
        ST_IDLE             = 4'd0,
        ST_GEN_H_WAIT       = 4'd1,
        ST_GEN_EKJ0_WAIT    = 4'd2,
        ST_WAIT_INPUT       = 4'd3,
        ST_AAD_WAIT         = 4'd4,
        ST_PAYLOAD_INC      = 4'd5,
        ST_PAYLOAD_AES      = 4'd6,
        ST_PAYLOAD_GHASH    = 4'd7,
        ST_LEN_WAIT         = 4'd8,
        ST_PAYLOAD_WAIT_CNT = 4'd9
    } gcm_dec_state_t;

    gcm_dec_state_t state;
    logic [255:0]   key_reg;
    logic [95:0]    iv_reg;
    logic [127:0]   h_reg;
    logic [127:0]   ek_j0_reg;
    logic [127:0]   tag_reg;
    logic [127:0]   ct_reg;
    logic [4:0]     ct_bytes_reg;

    logic [4:0]     clamped_bytes;
    logic           has_block_data;
    logic [127:0]   masked_in;
    logic [127:0]   raw_pt;
    logic [127:0]   masked_pt;

    logic [127:0]   verify_computed_tag;
    logic           verify_tag_valid;

    // Zero-mask unused trailing LSB bytes beyond nbytes (1..16)
    function automatic logic [127:0] mask_128_by_bytes(
        input logic [127:0] blk,
        input logic [4:0]   nbytes
    );
        logic [127:0] byte_mask;
        begin
            byte_mask = '0;
            for (int k = 0; k < 16; k++) begin
                if ({27'd0, nbytes} > k) begin
                    byte_mask[127 - (8 * k) -: 8] = 8'hff;
                end
            end
            mask_128_by_bytes = blk & byte_mask;
        end
    endfunction

    assign clamped_bytes  = (block_bytes > 5'd16) ? 5'd16 : block_bytes;
    assign has_block_data = (clamped_bytes != 5'd0);
    assign masked_in      = mask_128_by_bytes(block_in, clamped_bytes);
    assign raw_pt         = ct_reg ^ aes_ct;
    assign masked_pt      = mask_128_by_bytes(raw_pt, ct_bytes_reg);

    assign aes_key   = key_reg;
    assign cnt_iv_in = iv_reg;
    assign gh_h_in   = h_reg;
    assign in_ready  = (state == ST_WAIT_INPUT) && gh_ready && !start;
    assign busy      = (state != ST_IDLE);

    gcm_tag_verify u_tag_verify (
        .ghash_s      (gh_result),
        .ek_j0        (ek_j0_reg),
        .expected_tag (tag_reg),
        .computed_tag (verify_computed_tag),
        .tag_valid    (verify_tag_valid)
    );

    always_ff @(posedge clk) begin
        if (rst) begin
            state          <= ST_IDLE;
            key_reg        <= 256'h0;
            iv_reg         <= 96'h0;
            h_reg          <= 128'h0;
            ek_j0_reg      <= 128'h0;
            tag_reg        <= 128'h0;
            ct_reg         <= 128'h0;
            ct_bytes_reg   <= 5'd0;
            pt_out         <= 128'h0;
            pt_valid       <= 1'b0;
            pt_bytes       <= 5'd0;
            computed_tag   <= 128'h0;
            tag_valid      <= 1'b0;
            done           <= 1'b0;
            aes_start      <= 1'b0;
            aes_pt         <= 128'h0;
            cnt_load_iv    <= 1'b0;
            cnt_inc        <= 1'b0;
            gh_msg_start   <= 1'b0;
            gh_aad_valid   <= 1'b0;
            gh_ct_valid    <= 1'b0;
            gh_finalize    <= 1'b0;
            gh_data_in     <= 128'h0;
            gh_valid_bytes <= 5'd0;
        end else if (start) begin
            key_reg        <= key_in;
            iv_reg         <= iv_in;
            h_reg          <= 128'h0;
            ek_j0_reg      <= 128'h0;
            tag_reg        <= 128'h0;
            ct_reg         <= 128'h0;
            ct_bytes_reg   <= 5'd0;
            pt_valid       <= 1'b0;
            computed_tag   <= 128'h0;
            tag_valid      <= 1'b0;
            done           <= 1'b0;
            aes_pt         <= 128'h0;
            aes_start      <= 1'b1;
            cnt_load_iv    <= 1'b1;
            cnt_inc        <= 1'b0;
            gh_msg_start   <= 1'b0;
            gh_aad_valid   <= 1'b0;
            gh_ct_valid    <= 1'b0;
            gh_finalize    <= 1'b0;
            state          <= ST_GEN_H_WAIT;
        end else begin
            // Default 1-cycle pulse deassertions
            pt_valid     <= 1'b0;
            done         <= 1'b0;
            aes_start    <= 1'b0;
            cnt_load_iv  <= 1'b0;
            cnt_inc      <= 1'b0;
            gh_msg_start <= 1'b0;
            gh_aad_valid <= 1'b0;
            gh_ct_valid  <= 1'b0;
            gh_finalize  <= 1'b0;

            case (state)
                ST_IDLE: begin
                    state <= ST_IDLE;
                end

                ST_GEN_H_WAIT: begin
                    if (aes_done && !aes_start) begin
                        h_reg        <= aes_ct;
                        aes_pt       <= cnt_counter_out;
                        aes_start    <= 1'b1;
                        gh_msg_start <= 1'b1;
                        state        <= ST_GEN_EKJ0_WAIT;
                    end
                end

                ST_GEN_EKJ0_WAIT: begin
                    if (aes_done && !aes_start) begin
                        ek_j0_reg <= aes_ct;
                        state     <= ST_WAIT_INPUT;
                    end
                end

                ST_WAIT_INPUT: begin
                    if (gh_ready) begin
                        if (aad_valid && has_block_data) begin
                            gh_data_in     <= masked_in;
                            gh_valid_bytes <= clamped_bytes;
                            gh_aad_valid   <= 1'b1;
                            state          <= ST_AAD_WAIT;
                        end else if (!aad_valid && ct_valid && has_block_data) begin
                            ct_reg       <= masked_in;
                            ct_bytes_reg <= clamped_bytes;
                            cnt_inc      <= 1'b1;
                            state        <= ST_PAYLOAD_INC;
                        end else if (!aad_valid && !ct_valid && finish) begin
                            tag_reg     <= tag_in;
                            gh_finalize <= 1'b1;
                            state       <= ST_LEN_WAIT;
                        end
                    end
                end

                ST_AAD_WAIT: begin
                    if (gh_ready && !gh_aad_valid) begin
                        state <= ST_WAIT_INPUT;
                    end
                end

                // Allow 1 clock edge for gcm_counter to register cnt_inc before sampling cnt_counter_out
                ST_PAYLOAD_INC: begin
                    state <= ST_PAYLOAD_WAIT_CNT;
                end

                ST_PAYLOAD_WAIT_CNT: begin
                    aes_pt    <= cnt_counter_out;
                    aes_start <= 1'b1;
                    state     <= ST_PAYLOAD_AES;
                end

                ST_PAYLOAD_AES: begin
                    if (aes_done && !aes_start) begin
                        pt_out         <= masked_pt;
                        pt_bytes       <= ct_bytes_reg;
                        pt_valid       <= 1'b1;
                        gh_data_in     <= ct_reg;
                        gh_valid_bytes <= ct_bytes_reg;
                        gh_ct_valid    <= 1'b1;
                        state          <= ST_PAYLOAD_GHASH;
                    end
                end

                ST_PAYLOAD_GHASH: begin
                    if (gh_ready && !gh_ct_valid) begin
                        state <= ST_WAIT_INPUT;
                    end
                end

                ST_LEN_WAIT: begin
                    if (gh_done && !gh_finalize) begin
                        computed_tag <= verify_computed_tag;
                        tag_valid    <= verify_tag_valid;
                        done         <= 1'b1;
                        state        <= ST_IDLE;
                    end
                end

                default: begin
                    state <= ST_IDLE;
                end
            endcase
        end
    end

endmodule

`endif
