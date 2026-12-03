// ============================================================================
// Module: aes_shift_rows
// Description:
//   Combinational AES ShiftRows transformation per NIST FIPS 197.
//   Cyclically shifts each row r (0..3) left by r bytes on a 128-bit
//   column-major AES state vector:
//     Col 0 output bytes <- input bytes { 0,  5, 10, 15}
//     Col 1 output bytes <- input bytes { 4,  9, 14,  3}
//     Col 2 output bytes <- input bytes { 8, 13,  2,  7}
//     Col 3 output bytes <- input bytes {12,  1,  6, 11}
// ============================================================================

`ifndef AES_SHIFT_ROWS_SV
`define AES_SHIFT_ROWS_SV

module aes_shift_rows (
    input  logic [127:0] state_in,
    output logic [127:0] state_out
);

    assign state_out = {
        // Column 0: s'[0,0]=s[0,0], s'[1,0]=s[1,1], s'[2,0]=s[2,2], s'[3,0]=s[3,3]
        state_in[127:120], // Byte  0 -> Byte  0
        state_in[87:80],   // Byte  5 -> Byte  1
        state_in[47:40],   // Byte 10 -> Byte  2
        state_in[7:0],     // Byte 15 -> Byte  3

        // Column 1: s'[0,1]=s[0,1], s'[1,1]=s[1,2], s'[2,1]=s[2,3], s'[3,1]=s[3,0]
        state_in[95:88],   // Byte  4 -> Byte  4
        state_in[55:48],   // Byte  9 -> Byte  5
        state_in[15:8],    // Byte 14 -> Byte  6
        state_in[103:96],  // Byte  3 -> Byte  7

        // Column 2: s'[0,2]=s[0,2], s'[1,2]=s[1,3], s'[2,2]=s[2,0], s'[3,2]=s[3,1]
        state_in[63:56],   // Byte  8 -> Byte  8
        state_in[23:16],   // Byte 13 -> Byte  9
        state_in[111:104], // Byte  2 -> Byte 10
        state_in[71:64],   // Byte  7 -> Byte 11

        // Column 3: s'[0,3]=s[0,3], s'[1,3]=s[1,0], s'[2,3]=s[2,1], s'[3,3]=s[3,2]
        state_in[31:24],   // Byte 12 -> Byte 12
        state_in[119:112], // Byte  1 -> Byte 13
        state_in[79:72],   // Byte  6 -> Byte 14
        state_in[39:32]    // Byte 11 -> Byte 15
    };

endmodule

`endif
