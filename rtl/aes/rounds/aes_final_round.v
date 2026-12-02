// ============================================================================
// Module: aes_final_round
// Description:
//   Combinational AES final encryption round per NIST FIPS 197 (Section 5.1,
//   Round Nr; Round 14 for AES-256), omitting MixColumns.
//   Composes:
//     state_in -> aes_sub_bytes -> aes_shift_rows
//              -> aes_add_round_key(round_key) -> state_out
// ============================================================================

`ifndef AES_FINAL_ROUND_V
`define AES_FINAL_ROUND_V

`include "rtl/aes/functions/aes_sub_bytes.v"
`include "rtl/aes/functions/aes_shift_rows.v"
`include "rtl/aes/functions/aes_add_round_key.v"

module aes_final_round (
    input  wire [127:0] state_in,
    input  wire [127:0] round_key,
    output wire [127:0] state_out
);

    wire [127:0] sub_out;
    wire [127:0] shift_out;

    aes_sub_bytes u_sub_bytes (
        .state_in  (state_in),
        .state_out (sub_out)
    );

    aes_shift_rows u_shift_rows (
        .state_in  (sub_out),
        .state_out (shift_out)
    );

    aes_add_round_key u_add_round_key (
        .state_in  (shift_out),
        .round_key (round_key),
        .state_out (state_out)
    );

endmodule

`endif
