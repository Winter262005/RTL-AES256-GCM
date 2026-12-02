// ============================================================================
// Module: ghash_core
// Description:
//   Sequential GHASH accumulator per NIST SP 800-38D (Section 6.4, Alg. 2).
//   Computes Y_i = (Y_{i-1} ^ X_i) * H in GF(2^128), starting from Y_0 = 0.
//
//   Protocol (synchronous active-high reset rst):
//     - Assert clear=1 for 1 clock cycle to zero ghash_out for a new message.
//     - Pulse block_valid=1 for 1 clock cycle (when busy=0) with data_block
//       and hash subkey h_in; busy asserts high for 129 clock cycles.
//     - On cycle 129, ghash_out updates with (Y_prev ^ data_block) * H,
//       busy drops low, and block_done pulses high for 1 clock cycle.
// ============================================================================

`ifndef GHASH_CORE_V
`define GHASH_CORE_V

`include "rtl/gcm/gcm/gf128_multiplier.v"

module ghash_core (
    input  wire         clk,
    input  wire         rst,
    input  wire         clear,
    input  wire         block_valid,
    input  wire [127:0] h_in,
    input  wire [127:0] data_block,
    output reg  [127:0] ghash_out,
    output wire         busy,
    output reg          block_done
);

    reg active;

    wire         mul_rst;
    wire         mul_start;
    wire [127:0] mul_x;
    wire [127:0] mul_z_out;
    wire         mul_done;

    assign mul_rst   = rst || clear;
    assign mul_start = block_valid && !clear && !active;
    assign mul_x     = ghash_out ^ data_block;
    assign busy      = active;

    gf128_multiplier u_gf128_mul (
        .clk   (clk),
        .rst   (mul_rst),
        .start (mul_start),
        .x_in  (mul_x),
        .y_in  (h_in),
        .z_out (mul_z_out),
        .busy  (),
        .done  (mul_done)
    );

    always @(posedge clk) begin
        if (rst) begin
            ghash_out  <= 128'h0;
            active     <= 1'b0;
            block_done <= 1'b0;
        end else if (clear) begin
            ghash_out  <= 128'h0;
            active     <= 1'b0;
            block_done <= 1'b0;
        end else begin
            block_done <= 1'b0;
            if (!active) begin
                if (block_valid) begin
                    active <= 1'b1;
                end
            end else if (mul_done) begin
                ghash_out  <= mul_z_out;
                active     <= 1'b0;
                block_done <= 1'b1;
            end
        end
    end

endmodule

`endif
