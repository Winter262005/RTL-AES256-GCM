// ============================================================================
// Module: aes_sub_bytes
// Description:
//   Combinational AES SubBytes transformation per NIST FIPS 197.
//   Applies the 8-bit aes_sbox substitution independently to each of the
//   16 bytes of the 128-bit column-major state vector.
// ============================================================================

`ifndef AES_SUB_BYTES_SV
`define AES_SUB_BYTES_SV

`include "rtl/aes/functions/aes_sbox.sv"

module aes_sub_bytes (
    input  logic [127:0] state_in,
    output logic [127:0] state_out
);

    genvar byte_idx;

    generate
        for (byte_idx = 0; byte_idx < 16; byte_idx = byte_idx + 1) begin : gen_sbox
            aes_sbox u_sbox (
                .in_byte  (state_in[127 - (8 * byte_idx) : 120 - (8 * byte_idx)]),
                .out_byte (state_out[127 - (8 * byte_idx) : 120 - (8 * byte_idx)])
            );
        end
    endgenerate

endmodule

`endif
