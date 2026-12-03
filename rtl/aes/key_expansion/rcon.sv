// ============================================================================
// Module: rcon
// Description:
//   Combinational AES round constant (Rcon) generator per NIST FIPS 197
//   (Section 5.2). Maps 1-based round constant index rcon_idx[3:0] (1..10;
//   AES-256 uses 1..7) to the 32-bit word {RC[rcon_idx], 24'h000000}, where
//   RC[j] = x^(j-1) in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.
//   Out-of-range indices (0, 11..15) deterministically output 32'h00000000.
// ============================================================================

`ifndef RCON_SV
`define RCON_SV

module rcon (
    input  logic [3:0]  rcon_idx,
    output logic [31:0] rcon_out
);

    logic [7:0] rc_byte;

    always_comb begin
        case (rcon_idx)
            4'd1:    rc_byte = 8'h01;
            4'd2:    rc_byte = 8'h02;
            4'd3:    rc_byte = 8'h04;
            4'd4:    rc_byte = 8'h08;
            4'd5:    rc_byte = 8'h10;
            4'd6:    rc_byte = 8'h20;
            4'd7:    rc_byte = 8'h40;
            4'd8:    rc_byte = 8'h80;
            4'd9:    rc_byte = 8'h1b;
            4'd10:   rc_byte = 8'h36;
            default: rc_byte = 8'h00;
        endcase
    end

    assign rcon_out = {rc_byte, 24'h000000};

endmodule

`endif
