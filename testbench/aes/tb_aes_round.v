// ============================================================================
// Testbench: tb_aes_round
// Description:
//   Self-checking Verilog-2005 testbench for aes_round.
//   Verifies:
//     1. Live examples in action: NIST FIPS 197 Appendix B Round 1 (with 4x4
//        state matrices) and Appendix C.3 AES-256 Rounds 1..13 progression.
//     2. Boundary patterns (all 8'h00, all 8'hff, all 8'h52 cancellation).
//     3. Walking-1 bit sweeps across all 128 bits of state_in and round_key.
//     4. Multi-pattern 256-vector diffusion sweep against an independent
//        NIST FIPS 197 single-round reference oracle.
// ============================================================================

module tb_aes_round;

    reg  [127:0] state_in;
    reg  [127:0] round_key;
    wire [127:0] state_out;

    reg  [7:0]   ref_sbox [0:255];
    reg  [127:0] appc3_in  [1:13];
    reg  [127:0] appc3_rk  [1:13];
    reg  [127:0] appc3_exp [1:13];

    reg  [127:0] vec_in;
    reg  [127:0] vec_key;
    reg  [127:0] vec_exp;
    reg  [7:0]   b_in;
    reg  [7:0]   b_key;
    integer      r;
    integer      blk;
    integer      lane;
    integer      bit_pos;
    integer      tmp_in;
    integer      tmp_key;
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    aes_round dut (
        .state_in  (state_in),
        .round_key (round_key),
        .state_out (state_out)
    );

    function [7:0] ref_gf_mul2;
        input [7:0] a;
        begin
            ref_gf_mul2 = a[7] ? ({a[6:0], 1'b0} ^ 8'h1b) : {a[6:0], 1'b0};
        end
    endfunction

    // Independent FIPS 197 single-round reference oracle:
    // SubBytes -> ShiftRows -> MixColumns (textbook {02}/{03}) -> AddRoundKey
    task compute_expected_round;
        input  [127:0] st;
        input  [127:0] rk;
        output [127:0] exp_st;
        reg    [7:0]   sb [0:15];
        reg    [7:0]   sr [0:15];
        reg    [127:0] mc;
        reg    [7:0]   b0;
        reg    [7:0]   b1;
        reg    [7:0]   b2;
        reg    [7:0]   b3;
        reg    [7:0]   m2_0;
        reg    [7:0]   m2_1;
        reg    [7:0]   m2_2;
        reg    [7:0]   m2_3;
        reg    [31:0]  col_out;
        integer        idx;
        integer        c;
        begin
            // 1. SubBytes across all 16 column-major bytes
            sb[0]  = ref_sbox[st[127:120]];
            sb[1]  = ref_sbox[st[119:112]];
            sb[2]  = ref_sbox[st[111:104]];
            sb[3]  = ref_sbox[st[103:96]];
            sb[4]  = ref_sbox[st[95:88]];
            sb[5]  = ref_sbox[st[87:80]];
            sb[6]  = ref_sbox[st[79:72]];
            sb[7]  = ref_sbox[st[71:64]];
            sb[8]  = ref_sbox[st[63:56]];
            sb[9]  = ref_sbox[st[55:48]];
            sb[10] = ref_sbox[st[47:40]];
            sb[11] = ref_sbox[st[39:32]];
            sb[12] = ref_sbox[st[31:24]];
            sb[13] = ref_sbox[st[23:16]];
            sb[14] = ref_sbox[st[15:8]];
            sb[15] = ref_sbox[st[7:0]];

            // 2. ShiftRows
            sr[0]  = sb[0];  sr[1]  = sb[5];  sr[2]  = sb[10]; sr[3]  = sb[15];
            sr[4]  = sb[4];  sr[5]  = sb[9];  sr[6]  = sb[14]; sr[7]  = sb[3];
            sr[8]  = sb[8];  sr[9]  = sb[13]; sr[10] = sb[2];  sr[11] = sb[7];
            sr[12] = sb[12]; sr[13] = sb[1];  sr[14] = sb[6];  sr[15] = sb[11];

            // 3. MixColumns
            mc = 128'h0;
            for (c = 0; c < 4; c = c + 1) begin
                idx  = c * 4;
                b0   = sr[idx];
                b1   = sr[idx + 1];
                b2   = sr[idx + 2];
                b3   = sr[idx + 3];
                m2_0 = ref_gf_mul2(b0);
                m2_1 = ref_gf_mul2(b1);
                m2_2 = ref_gf_mul2(b2);
                m2_3 = ref_gf_mul2(b3);
                col_out = {
                    m2_0 ^ (m2_1 ^ b1) ^ b2 ^ b3,
                    b0   ^ m2_1 ^ (m2_2 ^ b2) ^ b3,
                    b0   ^ b1   ^ m2_2 ^ (m2_3 ^ b3),
                    (m2_0 ^ b0) ^ b1 ^ b2 ^ m2_3
                };
                mc = {mc[95:0], col_out};
            end

            // 4. AddRoundKey
            exp_st = mc ^ rk;
        end
    endtask

    task print_state_matrix;
        input [127:0] st;
        begin
            $display("    Row 0: %h %h %h %h", st[127:120], st[95:88],  st[63:56], st[31:24]);
            $display("    Row 1: %h %h %h %h", st[119:112], st[87:80],  st[55:48], st[23:16]);
            $display("    Row 2: %h %h %h %h", st[111:104], st[79:72],  st[47:40], st[15:8]);
            $display("    Row 3: %h %h %h %h", st[103:96],  st[71:64],  st[39:32], st[7:0]);
        end
    endtask

    task check_vector;
        input [127:0] test_in;
        input [127:0] test_key;
        input [127:0] exp_out;
        input         verbose;
        begin
            state_in  = test_in;
            round_key = test_key;
            #1;
            total_count = total_count + 1;
            if (state_out === exp_out) begin
                pass_count = pass_count + 1;
                if (verbose) begin
                    $display("EXAMPLE PASS (vec %0d):", total_count);
                    $display("  in  = 128'h%h", test_in);
                    $display("  key = 128'h%h", test_key);
                    $display("  out = 128'h%h", state_out);
                    $display("  exp = 128'h%h", exp_out);
                end
            end else begin
                fail_count = fail_count + 1;
                $display("FAIL (vec %0d): in=128'h%h key=128'h%h expected=128'h%h got=128'h%h",
                         total_count, test_in, test_key, exp_out, state_out);
            end
        end
    endtask

    initial begin
        state_in    = 128'h0;
        round_key   = 128'h0;
        vec_in      = 128'h0;
        vec_key     = 128'h0;
        vec_exp     = 128'h0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        // Independent NIST FIPS 197 forward S-box reference table
        ref_sbox[8'h00] = 8'h63; ref_sbox[8'h01] = 8'h7c; ref_sbox[8'h02] = 8'h77; ref_sbox[8'h03] = 8'h7b;
        ref_sbox[8'h04] = 8'hf2; ref_sbox[8'h05] = 8'h6b; ref_sbox[8'h06] = 8'h6f; ref_sbox[8'h07] = 8'hc5;
        ref_sbox[8'h08] = 8'h30; ref_sbox[8'h09] = 8'h01; ref_sbox[8'h0a] = 8'h67; ref_sbox[8'h0b] = 8'h2b;
        ref_sbox[8'h0c] = 8'hfe; ref_sbox[8'h0d] = 8'hd7; ref_sbox[8'h0e] = 8'hab; ref_sbox[8'h0f] = 8'h76;
        ref_sbox[8'h10] = 8'hca; ref_sbox[8'h11] = 8'h82; ref_sbox[8'h12] = 8'hc9; ref_sbox[8'h13] = 8'h7d;
        ref_sbox[8'h14] = 8'hfa; ref_sbox[8'h15] = 8'h59; ref_sbox[8'h16] = 8'h47; ref_sbox[8'h17] = 8'hf0;
        ref_sbox[8'h18] = 8'had; ref_sbox[8'h19] = 8'hd4; ref_sbox[8'h1a] = 8'ha2; ref_sbox[8'h1b] = 8'haf;
        ref_sbox[8'h1c] = 8'h9c; ref_sbox[8'h1d] = 8'ha4; ref_sbox[8'h1e] = 8'h72; ref_sbox[8'h1f] = 8'hc0;
        ref_sbox[8'h20] = 8'hb7; ref_sbox[8'h21] = 8'hfd; ref_sbox[8'h22] = 8'h93; ref_sbox[8'h23] = 8'h26;
        ref_sbox[8'h24] = 8'h36; ref_sbox[8'h25] = 8'h3f; ref_sbox[8'h26] = 8'hf7; ref_sbox[8'h27] = 8'hcc;
        ref_sbox[8'h28] = 8'h34; ref_sbox[8'h29] = 8'ha5; ref_sbox[8'h2a] = 8'he5; ref_sbox[8'h2b] = 8'hf1;
        ref_sbox[8'h2c] = 8'h71; ref_sbox[8'h2d] = 8'hd8; ref_sbox[8'h2e] = 8'h31; ref_sbox[8'h2f] = 8'h15;
        ref_sbox[8'h30] = 8'h04; ref_sbox[8'h31] = 8'hc7; ref_sbox[8'h32] = 8'h23; ref_sbox[8'h33] = 8'hc3;
        ref_sbox[8'h34] = 8'h18; ref_sbox[8'h35] = 8'h96; ref_sbox[8'h36] = 8'h05; ref_sbox[8'h37] = 8'h9a;
        ref_sbox[8'h38] = 8'h07; ref_sbox[8'h39] = 8'h12; ref_sbox[8'h3a] = 8'h80; ref_sbox[8'h3b] = 8'he2;
        ref_sbox[8'h3c] = 8'heb; ref_sbox[8'h3d] = 8'h27; ref_sbox[8'h3e] = 8'hb2; ref_sbox[8'h3f] = 8'h75;
        ref_sbox[8'h40] = 8'h09; ref_sbox[8'h41] = 8'h83; ref_sbox[8'h42] = 8'h2c; ref_sbox[8'h43] = 8'h1a;
        ref_sbox[8'h44] = 8'h1b; ref_sbox[8'h45] = 8'h6e; ref_sbox[8'h46] = 8'h5a; ref_sbox[8'h47] = 8'ha0;
        ref_sbox[8'h48] = 8'h52; ref_sbox[8'h49] = 8'h3b; ref_sbox[8'h4a] = 8'hd6; ref_sbox[8'h4b] = 8'hb3;
        ref_sbox[8'h4c] = 8'h29; ref_sbox[8'h4d] = 8'he3; ref_sbox[8'h4e] = 8'h2f; ref_sbox[8'h4f] = 8'h84;
        ref_sbox[8'h50] = 8'h53; ref_sbox[8'h51] = 8'hd1; ref_sbox[8'h52] = 8'h00; ref_sbox[8'h53] = 8'hed;
        ref_sbox[8'h54] = 8'h20; ref_sbox[8'h55] = 8'hfc; ref_sbox[8'h56] = 8'hb1; ref_sbox[8'h57] = 8'h5b;
        ref_sbox[8'h58] = 8'h6a; ref_sbox[8'h59] = 8'hcb; ref_sbox[8'h5a] = 8'hbe; ref_sbox[8'h5b] = 8'h39;
        ref_sbox[8'h5c] = 8'h4a; ref_sbox[8'h5d] = 8'h4c; ref_sbox[8'h5e] = 8'h58; ref_sbox[8'h5f] = 8'hcf;
        ref_sbox[8'h60] = 8'hd0; ref_sbox[8'h61] = 8'hef; ref_sbox[8'h62] = 8'haa; ref_sbox[8'h63] = 8'hfb;
        ref_sbox[8'h64] = 8'h43; ref_sbox[8'h65] = 8'h4d; ref_sbox[8'h66] = 8'h33; ref_sbox[8'h67] = 8'h85;
        ref_sbox[8'h68] = 8'h45; ref_sbox[8'h69] = 8'hf9; ref_sbox[8'h6a] = 8'h02; ref_sbox[8'h6b] = 8'h7f;
        ref_sbox[8'h6c] = 8'h50; ref_sbox[8'h6d] = 8'h3c; ref_sbox[8'h6e] = 8'h9f; ref_sbox[8'h6f] = 8'ha8;
        ref_sbox[8'h70] = 8'h51; ref_sbox[8'h71] = 8'ha3; ref_sbox[8'h72] = 8'h40; ref_sbox[8'h73] = 8'h8f;
        ref_sbox[8'h74] = 8'h92; ref_sbox[8'h75] = 8'h9d; ref_sbox[8'h76] = 8'h38; ref_sbox[8'h77] = 8'hf5;
        ref_sbox[8'h78] = 8'hbc; ref_sbox[8'h79] = 8'hb6; ref_sbox[8'h7a] = 8'hda; ref_sbox[8'h7b] = 8'h21;
        ref_sbox[8'h7c] = 8'h10; ref_sbox[8'h7d] = 8'hff; ref_sbox[8'h7e] = 8'hf3; ref_sbox[8'h7f] = 8'hd2;
        ref_sbox[8'h80] = 8'hcd; ref_sbox[8'h81] = 8'h0c; ref_sbox[8'h82] = 8'h13; ref_sbox[8'h83] = 8'hec;
        ref_sbox[8'h84] = 8'h5f; ref_sbox[8'h85] = 8'h97; ref_sbox[8'h86] = 8'h44; ref_sbox[8'h87] = 8'h17;
        ref_sbox[8'h88] = 8'hc4; ref_sbox[8'h89] = 8'ha7; ref_sbox[8'h8a] = 8'h7e; ref_sbox[8'h8b] = 8'h3d;
        ref_sbox[8'h8c] = 8'h64; ref_sbox[8'h8d] = 8'h5d; ref_sbox[8'h8e] = 8'h19; ref_sbox[8'h8f] = 8'h73;
        ref_sbox[8'h90] = 8'h60; ref_sbox[8'h91] = 8'h81; ref_sbox[8'h92] = 8'h4f; ref_sbox[8'h93] = 8'hdc;
        ref_sbox[8'h94] = 8'h22; ref_sbox[8'h95] = 8'h2a; ref_sbox[8'h96] = 8'h90; ref_sbox[8'h97] = 8'h88;
        ref_sbox[8'h98] = 8'h46; ref_sbox[8'h99] = 8'hee; ref_sbox[8'h9a] = 8'hb8; ref_sbox[8'h9b] = 8'h14;
        ref_sbox[8'h9c] = 8'hde; ref_sbox[8'h9d] = 8'h5e; ref_sbox[8'h9e] = 8'h0b; ref_sbox[8'h9f] = 8'hdb;
        ref_sbox[8'ha0] = 8'he0; ref_sbox[8'ha1] = 8'h32; ref_sbox[8'ha2] = 8'h3a; ref_sbox[8'ha3] = 8'h0a;
        ref_sbox[8'ha4] = 8'h49; ref_sbox[8'ha5] = 8'h06; ref_sbox[8'ha6] = 8'h24; ref_sbox[8'ha7] = 8'h5c;
        ref_sbox[8'ha8] = 8'hc2; ref_sbox[8'ha9] = 8'hd3; ref_sbox[8'haa] = 8'hac; ref_sbox[8'hab] = 8'h62;
        ref_sbox[8'hac] = 8'h91; ref_sbox[8'had] = 8'h95; ref_sbox[8'hae] = 8'he4; ref_sbox[8'haf] = 8'h79;
        ref_sbox[8'hb0] = 8'he7; ref_sbox[8'hb1] = 8'hc8; ref_sbox[8'hb2] = 8'h37; ref_sbox[8'hb3] = 8'h6d;
        ref_sbox[8'hb4] = 8'h8d; ref_sbox[8'hb5] = 8'hd5; ref_sbox[8'hb6] = 8'h4e; ref_sbox[8'hb7] = 8'ha9;
        ref_sbox[8'hb8] = 8'h6c; ref_sbox[8'hb9] = 8'h56; ref_sbox[8'hba] = 8'hf4; ref_sbox[8'hbb] = 8'hea;
        ref_sbox[8'hbc] = 8'h65; ref_sbox[8'hbd] = 8'h7a; ref_sbox[8'hbe] = 8'hae; ref_sbox[8'hbf] = 8'h08;
        ref_sbox[8'hc0] = 8'hba; ref_sbox[8'hc1] = 8'h78; ref_sbox[8'hc2] = 8'h25; ref_sbox[8'hc3] = 8'h2e;
        ref_sbox[8'hc4] = 8'h1c; ref_sbox[8'hc5] = 8'ha6; ref_sbox[8'hc6] = 8'hb4; ref_sbox[8'hc7] = 8'hc6;
        ref_sbox[8'hc8] = 8'he8; ref_sbox[8'hc9] = 8'hdd; ref_sbox[8'hca] = 8'h74; ref_sbox[8'hcb] = 8'h1f;
        ref_sbox[8'hcc] = 8'h4b; ref_sbox[8'hcd] = 8'hbd; ref_sbox[8'hce] = 8'h8b; ref_sbox[8'hcf] = 8'h8a;
        ref_sbox[8'hd0] = 8'h70; ref_sbox[8'hd1] = 8'h3e; ref_sbox[8'hd2] = 8'hb5; ref_sbox[8'hd3] = 8'h66;
        ref_sbox[8'hd4] = 8'h48; ref_sbox[8'hd5] = 8'h03; ref_sbox[8'hd6] = 8'hf6; ref_sbox[8'hd7] = 8'h0e;
        ref_sbox[8'hd8] = 8'h61; ref_sbox[8'hd9] = 8'h35; ref_sbox[8'hda] = 8'h57; ref_sbox[8'hdb] = 8'hb9;
        ref_sbox[8'hdc] = 8'h86; ref_sbox[8'hdd] = 8'hc1; ref_sbox[8'hde] = 8'h1d; ref_sbox[8'hdf] = 8'h9e;
        ref_sbox[8'he0] = 8'he1; ref_sbox[8'he1] = 8'hf8; ref_sbox[8'he2] = 8'h98; ref_sbox[8'he3] = 8'h11;
        ref_sbox[8'he4] = 8'h69; ref_sbox[8'he5] = 8'hd9; ref_sbox[8'he6] = 8'h8e; ref_sbox[8'he7] = 8'h94;
        ref_sbox[8'he8] = 8'h9b; ref_sbox[8'he9] = 8'h1e; ref_sbox[8'hea] = 8'h87; ref_sbox[8'heb] = 8'he9;
        ref_sbox[8'hec] = 8'hce; ref_sbox[8'hed] = 8'h55; ref_sbox[8'hee] = 8'h28; ref_sbox[8'hef] = 8'hdf;
        ref_sbox[8'hf0] = 8'h8c; ref_sbox[8'hf1] = 8'ha1; ref_sbox[8'hf2] = 8'h89; ref_sbox[8'hf3] = 8'h0d;
        ref_sbox[8'hf4] = 8'hbf; ref_sbox[8'hf5] = 8'he6; ref_sbox[8'hf6] = 8'h42; ref_sbox[8'hf7] = 8'h68;
        ref_sbox[8'hf8] = 8'h41; ref_sbox[8'hf9] = 8'h99; ref_sbox[8'hfa] = 8'h2d; ref_sbox[8'hfb] = 8'h0f;
        ref_sbox[8'hfc] = 8'hb0; ref_sbox[8'hfd] = 8'h54; ref_sbox[8'hfe] = 8'hbb; ref_sbox[8'hff] = 8'h16;

        // NIST FIPS 197 Appendix C.3 (AES-256) Rounds 1..13 vectors
        appc3_in[1]   = 128'h00102030_40506070_8090a0b0_c0d0e0f0;
        appc3_rk[1]   = 128'h10111213_14151617_18191a1b_1c1d1e1f;
        appc3_exp[1]  = 128'h4f637606_43e0aa85_efa72132_01a4e705;

        appc3_in[2]   = 128'h4f637606_43e0aa85_efa72132_01a4e705;
        appc3_rk[2]   = 128'ha573c29f_a176c498_a97fce93_a572c09c;
        appc3_exp[2]  = 128'h1859fbc2_8a1c00a0_78ed8aad_c42f6109;

        appc3_in[3]   = 128'h1859fbc2_8a1c00a0_78ed8aad_c42f6109;
        appc3_rk[3]   = 128'h1651a8cd_0244beda_1a5da4c1_0640bade;
        appc3_exp[3]  = 128'h975c66c1_cb9f3fa8_a93a28df_8ee10f63;

        appc3_in[4]   = 128'h975c66c1_cb9f3fa8_a93a28df_8ee10f63;
        appc3_rk[4]   = 128'hae87dff0_0ff11b68_a68ed5fb_03fc1567;
        appc3_exp[4]  = 128'h1c05f271_a417e04f_f921c5c1_04701554;

        appc3_in[5]   = 128'h1c05f271_a417e04f_f921c5c1_04701554;
        appc3_rk[5]   = 128'h6de1f148_6fa54f92_75f8eb53_73b8518d;
        appc3_exp[5]  = 128'hc357aae1_1b45b7b0_a2c7bd28_a8dc99fa;

        appc3_in[6]   = 128'hc357aae1_1b45b7b0_a2c7bd28_a8dc99fa;
        appc3_rk[6]   = 128'hc656827f_c9a79917_6f294cec_6cd5598b;
        appc3_exp[6]  = 128'h7f074143_cb4e243e_c10c815d_8375d54c;

        appc3_in[7]   = 128'h7f074143_cb4e243e_c10c815d_8375d54c;
        appc3_rk[7]   = 128'h3de23a75_524775e7_27bf9eb4_5407cf39;
        appc3_exp[7]  = 128'hd653a469_6ca0bc0f_5acaab5d_b96c5e7d;

        appc3_in[8]   = 128'hd653a469_6ca0bc0f_5acaab5d_b96c5e7d;
        appc3_rk[8]   = 128'h0bdc905f_c27b0948_ad5245a4_c1871c2f;
        appc3_exp[8]  = 128'h5aa85839_5fd28d7d_05e1a388_68f3b9c5;

        appc3_in[9]   = 128'h5aa85839_5fd28d7d_05e1a388_68f3b9c5;
        appc3_rk[9]   = 128'h45f5a660_17b2d387_300d4d33_640a820a;
        appc3_exp[9]  = 128'h4a824851_c57e7e47_643de50c_2af3e8c9;

        appc3_in[10]  = 128'h4a824851_c57e7e47_643de50c_2af3e8c9;
        appc3_rk[10]  = 128'h7ccff71c_beb4fe54_13e6bbf0_d261a7df;
        appc3_exp[10] = 128'hc14907f6_ca3b3aa0_70e9aa31_3b52b5ec;

        appc3_in[11]  = 128'hc14907f6_ca3b3aa0_70e9aa31_3b52b5ec;
        appc3_rk[11]  = 128'hf01afafe_e7a82979_d7a5644a_b3afe640;
        appc3_exp[11] = 128'h5f9c6abf_bac634aa_50409fa7_66677653;

        appc3_in[12]  = 128'h5f9c6abf_bac634aa_50409fa7_66677653;
        appc3_rk[12]  = 128'h2541fe71_9bf50025_8813bbd5_5a721c0a;
        appc3_exp[12] = 128'h51660495_43539503_14fb86e4_01922521;

        appc3_in[13]  = 128'h51660495_43539503_14fb86e4_01922521;
        appc3_rk[13]  = 128'h4e5a6699_a9f24fe0_7e572baa_cdf8cdea;
        appc3_exp[13] = 128'h627bceb9_999d5aaa_c945ecf4_23f56da5;

        // 1. Live examples in action: FIPS 197 Appendix B Round 1 & Appendix C.3 Rounds 1..13
        $display("=== AES Standard Round Examples in Action ===");
        check_vector(
            128'h193de3be_a0f4e22b_9ac68d2a_e9f84808,
            128'ha0fafe17_88542cb1_23a33939_2a6c7605,
            128'ha49c7ff2_689f352b_6b5bea43_026a5049,
            1'b1
        );
        $display("  Input 4x4 State Matrix (FIPS 197 App. B Round 1):");
        print_state_matrix(state_in);
        $display("  Output 4x4 State Matrix (after full AES Round):");
        print_state_matrix(state_out);

        for (r = 1; r <= 13; r = r + 1) begin
            if ((r == 1) || (r == 2) || (r == 13)) begin
                check_vector(appc3_in[r], appc3_rk[r], appc3_exp[r], 1'b1);
            end else begin
                check_vector(appc3_in[r], appc3_rk[r], appc3_exp[r], 1'b0);
            end
        end

        // 2. Boundary patterns
        check_vector(
            128'h00000000_00000000_00000000_00000000,
            128'h00000000_00000000_00000000_00000000,
            128'h63636363_63636363_63636363_63636363,
            1'b0
        );
        check_vector(
            128'h00000000_00000000_00000000_00000000,
            128'h63636363_63636363_63636363_63636363,
            128'h00000000_00000000_00000000_00000000,
            1'b0
        );
        check_vector(
            128'hffffffff_ffffffff_ffffffff_ffffffff,
            128'h00000000_00000000_00000000_00000000,
            128'h16161616_16161616_16161616_16161616,
            1'b0
        );
        check_vector(
            128'h52525252_52525252_52525252_52525252,
            128'h01234567_89abcdef_fedcba98_76543210,
            128'h01234567_89abcdef_fedcba98_76543210,
            1'b0
        );

        // 3. Walking-1 bit sweep across all 128 bits of state_in
        vec_key = 128'h2b7e1516_28aed2a6_abf71588_09cf4f3c;
        for (bit_pos = 0; bit_pos < 128; bit_pos = bit_pos + 1) begin
            vec_in = (128'h00000000_00000000_00000000_00000001 << bit_pos);
            compute_expected_round(vec_in, vec_key, vec_exp);
            check_vector(vec_in, vec_key, vec_exp, 1'b0);
        end

        // 4. Walking-1 bit sweep across all 128 bits of round_key
        vec_in = 128'h193de3be_a0f4e22b_9ac68d2a_e9f84808;
        for (bit_pos = 0; bit_pos < 128; bit_pos = bit_pos + 1) begin
            vec_key = (128'h00000000_00000000_00000000_00000001 << bit_pos);
            compute_expected_round(vec_in, vec_key, vec_exp);
            check_vector(vec_in, vec_key, vec_exp, 1'b0);
        end

        // 5. Multi-pattern 256-vector diffusion sweep
        for (blk = 0; blk < 256; blk = blk + 1) begin
            for (lane = 0; lane < 16; lane = lane + 1) begin
                tmp_in  = blk + (lane * 11);
                tmp_key = (255 - blk) + (lane * 23);
                b_in    = tmp_in[7:0];
                b_key   = tmp_key[7:0];
                vec_in  = {vec_in[119:0],  b_in};
                vec_key = {vec_key[119:0], b_key};
            end
            compute_expected_round(vec_in, vec_key, vec_exp);
            check_vector(vec_in, vec_key, vec_exp, 1'b0);
        end

        $display("----------------------------------------");
        $display("AES Standard Round Test Summary");
        $display("Total Tests : %0d", total_count);
        $display("Passed      : %0d", pass_count);
        $display("Failed      : %0d", fail_count);
        if ((pass_count == total_count) && (fail_count == 0)) begin
            $display("RESULT: PASS");
        end else begin
            $display("RESULT: FAIL");
        end
        $display("----------------------------------------");

        $finish;
    end

endmodule
