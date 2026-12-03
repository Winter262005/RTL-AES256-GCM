// ============================================================================
// Module: ghash_controller
// Description:
//   Sequencer for NIST SP 800-38D GHASH message formatting (Algorithm 4).
//   Drives ghash_core over AAD blocks, ciphertext blocks, and the final
//   128-bit length block {aad_bit_len[63:0], ct_bit_len[63:0]}.
//
//   Interface Protocol (synchronous active-high reset rst):
//     - Pulse msg_start=1 for 1 clock cycle with h_in[127:0] to begin a new
//       message (clears accumulator and bit-length counters).
//     - When ready=1:
//         * Pulse aad_valid=1 with data_in[127:0] and valid_bytes (1..16) to
//           hash an AAD block (trailing bytes > valid_bytes are zero-masked).
//         * Pulse ct_valid=1 with data_in[127:0] and valid_bytes (1..16) to
//           hash a ciphertext block (trailing bytes > valid_bytes are zeroed).
//         * Pulse finalize=1 to hash the 128-bit bit-length block.
//       Note: valid_bytes=0 on aad_valid/ct_valid is safely ignored; >16
//       clamps to 16.
//     - ghash_done pulses high for 1 cycle when the length block completes,
//       with final S on ghash_result[127:0].
// ============================================================================

`ifndef GHASH_CONTROLLER_SV
`define GHASH_CONTROLLER_SV

`include "rtl/gcm/ghash/ghash_core.sv"

module ghash_controller (
    input  logic         clk,
    input  logic         rst,
    input  logic         msg_start,
    input  logic [127:0] h_in,
    input  logic         aad_valid,
    input  logic         ct_valid,
    input  logic         finalize,
    input  logic [127:0] data_in,
    input  logic [4:0]   valid_bytes,
    output logic         ready,
    output logic         busy,
    output logic [127:0] ghash_result,
    output logic         ghash_done
);

    typedef enum logic [1:0] {
        ST_IDLE       = 2'd0,
        ST_HASH_BLOCK = 2'd1,
        ST_HASH_LEN   = 2'd2
    } ghash_state_t;

    ghash_state_t state;
    logic [127:0] h_reg;
    logic [63:0]  aad_bit_len;
    logic [63:0]  ct_bit_len;

    logic [4:0]   clamped_bytes;
    logic         has_data;
    logic [127:0] masked_data;
    logic         do_aad;
    logic         do_ct;
    logic         do_len;

    logic         core_clear;
    logic         core_valid;
    logic [127:0] core_data;
    logic [127:0] core_ghash_out;
    logic         core_done;

    assign clamped_bytes = (valid_bytes > 5'd16) ? 5'd16 : valid_bytes;
    assign has_data      = (clamped_bytes != 5'd0);

    genvar b_idx;
    generate
        for (b_idx = 0; b_idx < 16; b_idx = b_idx + 1) begin : gen_byte_mask
            assign masked_data[127 - (8 * b_idx) : 120 - (8 * b_idx)] =
                ({27'd0, clamped_bytes} > b_idx) ?
                data_in[127 - (8 * b_idx) : 120 - (8 * b_idx)] : 8'h00;
        end
    endgenerate

    assign do_aad = (state == ST_IDLE) && !msg_start && aad_valid && has_data;
    assign do_ct  = (state == ST_IDLE) && !msg_start && !aad_valid && ct_valid && has_data;
    assign do_len = (state == ST_IDLE) && !msg_start && !aad_valid && !ct_valid && finalize;

    assign core_clear = rst || msg_start;
    assign core_valid = do_aad || do_ct || do_len;
    assign core_data  = do_len ? {aad_bit_len, ct_bit_len} : masked_data;

    assign ready        = (state == ST_IDLE);
    assign busy         = (state != ST_IDLE);
    assign ghash_result = core_ghash_out;

    ghash_core u_ghash_core (
        .clk         (clk),
        .rst         (rst),
        .clear       (core_clear),
        .block_valid (core_valid),
        .h_in        (h_reg),
        .data_block  (core_data),
        .ghash_out   (core_ghash_out),
        .busy        (),
        .block_done  (core_done)
    );

    always_ff @(posedge clk) begin
        if (rst) begin
            state       <= ST_IDLE;
            h_reg       <= '0;
            aad_bit_len <= 64'd0;
            ct_bit_len  <= 64'd0;
            ghash_done  <= 1'b0;
        end else if (msg_start) begin
            state       <= ST_IDLE;
            h_reg       <= h_in;
            aad_bit_len <= 64'd0;
            ct_bit_len  <= 64'd0;
            ghash_done  <= 1'b0;
        end else begin
            ghash_done <= 1'b0;
            case (state)
                ST_IDLE: begin
                    if (do_aad) begin
                        aad_bit_len <= aad_bit_len + {56'd0, clamped_bytes, 3'b000};
                        state       <= ST_HASH_BLOCK;
                    end else if (do_ct) begin
                        ct_bit_len  <= ct_bit_len + {56'd0, clamped_bytes, 3'b000};
                        state       <= ST_HASH_BLOCK;
                    end else if (do_len) begin
                        state       <= ST_HASH_LEN;
                    end
                end

                ST_HASH_BLOCK: begin
                    if (core_done) begin
                        state <= ST_IDLE;
                    end
                end

                ST_HASH_LEN: begin
                    if (core_done) begin
                        state      <= ST_IDLE;
                        ghash_done <= 1'b1;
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
