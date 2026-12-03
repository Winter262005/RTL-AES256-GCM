// ============================================================================
// Module: gcm_counter
// Description:
//   AES-GCM counter block generator and inc_32 incrementer per NIST SP 800-38D
//   (Sections 6.2 & 7.1).
//
//   Behavior (synchronous active-high reset rst):
//     - load_iv=1: Loads J0 = {iv_in[95:0], 32'h0000_0001} (96-bit IV mode).
//     - load_j0=1: Loads an arbitrary 128-bit initial counter block j0_in.
//     - inc=1    : Computes inc_32(counter_out), incrementing only the lower
//                  32 bits modulo 2^32 while preserving counter_out[127:32].
//     - Priority : rst > load_iv > load_j0 > inc (holds state otherwise).
// ============================================================================

`ifndef GCM_COUNTER_SV
`define GCM_COUNTER_SV

module gcm_counter (
    input  logic         clk,
    input  logic         rst,
    input  logic         load_iv,
    input  logic         load_j0,
    input  logic         inc,
    input  logic [95:0]  iv_in,
    input  logic [127:0] j0_in,
    output logic [127:0] counter_out
);

    always_ff @(posedge clk) begin
        if (rst) begin
            counter_out <= '0;
        end else if (load_iv) begin
            counter_out <= {iv_in, 32'h0000_0001};
        end else if (load_j0) begin
            counter_out <= j0_in;
        end else if (inc) begin
            counter_out <= {counter_out[127:32], counter_out[31:0] + 32'd1};
        end
    end

endmodule

`endif
