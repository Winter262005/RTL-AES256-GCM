// ============================================================================
// Module: rot_word
// Description:
//   Combinational AES RotWord transformation per NIST FIPS 197 (Section 5.2).
//   Cyclically rotates a 32-bit word left by one byte:
//     [a0, a1, a2, a3] -> [a1, a2, a3, a0]
//   where a0 is word_in[31:24] and a3 is word_in[7:0].
// ============================================================================

`ifndef ROT_WORD_SV
`define ROT_WORD_SV

module rot_word (
    input  logic [31:0] word_in,
    output logic [31:0] word_out
);

    assign word_out = {word_in[23:0], word_in[31:24]};

endmodule

`endif
