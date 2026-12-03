// ============================================================================
// Module: aes_mix_columns
// Description:
//   Combinational AES MixColumns transformation per NIST FIPS 197.
//   Multiplies each of the four 4-byte columns independently over GF(2^8)
//   (irreducible polynomial x^8 + x^4 + x^3 + x + 1, reduction 8'h1b) by the
//   fixed MDS matrix using factored xtime terms:
//     t   = s0 ^ s1 ^ s2 ^ s3
//     s0' = s0 ^ t ^ xtime(s0 ^ s1)
//     s1' = s1 ^ t ^ xtime(s1 ^ s2)
//     s2' = s2 ^ t ^ xtime(s2 ^ s3)
//     s3' = s3 ^ t ^ xtime(s3 ^ s0)
// ============================================================================

`ifndef AES_MIX_COLUMNS_SV
`define AES_MIX_COLUMNS_SV

module aes_mix_columns (
    input  logic [127:0] state_in,
    output logic [127:0] state_out
);

    // Multiply a byte by {02} in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1
    function automatic logic [7:0] xtime(input logic [7:0] b);
        begin
            xtime = b[7] ? ({b[6:0], 1'b0} ^ 8'h1b) : {b[6:0], 1'b0};
        end
    endfunction

    genvar col_idx;

    generate
        for (col_idx = 0; col_idx < 4; col_idx = col_idx + 1) begin : gen_mix_col
            logic [31:0] col_in;
            logic [7:0]  s0;
            logic [7:0]  s1;
            logic [7:0]  s2;
            logic [7:0]  s3;
            logic [7:0]  t;
            logic [7:0]  x01;
            logic [7:0]  x12;
            logic [7:0]  x23;
            logic [7:0]  x30;

            assign col_in = state_in[127 - (32 * col_idx) : 96 - (32 * col_idx)];
            assign s0     = col_in[31:24];
            assign s1     = col_in[23:16];
            assign s2     = col_in[15:8];
            assign s3     = col_in[7:0];

            assign t   = s0 ^ s1 ^ s2 ^ s3;
            assign x01 = xtime(s0 ^ s1);
            assign x12 = xtime(s1 ^ s2);
            assign x23 = xtime(s2 ^ s3);
            assign x30 = xtime(s3 ^ s0);

            assign state_out[127 - (32 * col_idx) : 96 - (32 * col_idx)] = {
                s0 ^ t ^ x01,
                s1 ^ t ^ x12,
                s2 ^ t ^ x23,
                s3 ^ t ^ x30
            };
        end
    endgenerate

endmodule

`endif
