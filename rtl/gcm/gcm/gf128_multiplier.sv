// ============================================================================
// Module: gf128_multiplier
// Description:
//   Sequential iterative multiplier in GF(2^128) per NIST SP 800-38D
//   (Section 6.3, Algorithm 1), using big-endian bit mapping:
//     - Bit [127] corresponds to alpha^0 (constant term 1)
//     - Bit [0]   corresponds to alpha^127
//     - Irreducible polynomial: alpha^128 + alpha^7 + alpha^2 + alpha + 1
//       (right-shift reduction constant 8'he1 on top byte [127:120]).
//
//   Protocol (synchronous active-high reset rst):
//     - Pulse start=1 for 1 clock cycle with operands x_in[127:0], y_in[127:0]
//       (latched on the start edge).
//     - Executes 128 iterations (1 bit per clock cycle) with busy=1.
//     - On cycle 128, done pulses high for 1 clock cycle, busy clears, and
//       z_out[127:0] holds the product until the next multiplication or rst.
// ============================================================================

`ifndef GF128_MULTIPLIER_SV
`define GF128_MULTIPLIER_SV

module gf128_multiplier (
    input  logic         clk,
    input  logic         rst,
    input  logic         start,
    input  logic [127:0] x_in,
    input  logic [127:0] y_in,
    output logic [127:0] z_out,
    output logic         busy,
    output logic         done
);

    logic [127:0] z_reg;
    logic [127:0] v_reg;
    logic [127:0] x_reg;
    logic [6:0]   bit_cnt;

    logic [127:0] z_next;
    logic [127:0] v_shifted;
    logic [127:0] v_next;

    assign z_next    = x_reg[127] ? (z_reg ^ v_reg) : z_reg;
    assign v_shifted = {1'b0, v_reg[127:1]};
    assign v_next    = v_reg[0] ? {v_shifted[127:120] ^ 8'he1, v_shifted[119:0]} : v_shifted;

    always_ff @(posedge clk) begin
        if (rst) begin
            z_reg   <= '0;
            v_reg   <= '0;
            x_reg   <= '0;
            z_out   <= '0;
            bit_cnt <= 7'd0;
            busy    <= 1'b0;
            done    <= 1'b0;
        end else if (start) begin
            z_reg   <= '0;
            v_reg   <= y_in;
            x_reg   <= x_in;
            bit_cnt <= 7'd0;
            busy    <= 1'b1;
            done    <= 1'b0;
        end else begin
            done <= 1'b0;
            if (busy) begin
                z_reg <= z_next;
                v_reg <= v_next;
                x_reg <= {x_reg[126:0], 1'b0};
                if (bit_cnt == 7'd127) begin
                    z_out   <= z_next;
                    busy    <= 1'b0;
                    done    <= 1'b1;
                    bit_cnt <= 7'd0;
                end else begin
                    bit_cnt <= bit_cnt + 7'd1;
                end
            end
        end
    end

endmodule

`endif
