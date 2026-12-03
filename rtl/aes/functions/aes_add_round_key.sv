// ============================================================================
// Module: aes_add_round_key
// Description:
//   Combinational AES AddRoundKey transformation per NIST FIPS 197.
//   Adds the 128-bit round key to the 128-bit column-major state vector
//   via bitwise XOR in GF(2^8).
// ============================================================================

`ifndef AES_ADD_ROUND_KEY_SV
`define AES_ADD_ROUND_KEY_SV

module aes_add_round_key (
    input  logic [127:0] state_in,
    input  logic [127:0] round_key,
    output logic [127:0] state_out
);

    assign state_out = state_in ^ round_key;

endmodule

`endif
