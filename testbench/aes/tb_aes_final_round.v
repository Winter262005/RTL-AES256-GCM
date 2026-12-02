// ============================================================================
// Testbench: tb_aes_final_round
// Description:
//   Self-checking Verilog-2005 testbench for aes_final_round.
//   Verifies:
//     1. Live examples in action: NIST FIPS 197 Appendix C.3 Round 14
//        (with 4x4 state matrices), Appendix B Round 10, and NIST SP 800-38D
//        Test Case 14 H (Round 14).
//     2. Boundary patterns (all 8'h00, all 8'hff, sequential 00..0f without
//        MixColumns).
//     3. Walking-1 bit sweeps across all 128 bits of state_in and round_key.
//     4. Multi-pattern 256-vector sweep against an independent final-round
//        reference oracle (SubBytes -> ShiftRows -> AddRoundKey).
// ============================================================================

module tb_aes_final_round;

    reg  [127:0] state_in;
    reg  [127:0] round_key;
    wire [127:0] state_out;

    reg  [7:0]   ref_sbox [0:255];
    reg  [127:0] vec_in;
    reg  [127:0] vec_key;
    reg  [127:0] vec_exp;
    reg  [7:0]   b_in;
    reg  [7:0]   b_key;
    integer      blk;
    integer      lane;
    integer      bit_pos;
    integer      tmp_in;
    integer      tmp_key;
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    aes_final_round dut (
        .state_in  (state_in),
        .round_key (round_key),
        .state_out (state_out)
    );

    // Independent FIPS 197 final-round reference oracle (no MixColumns):
    // SubBytes -> ShiftRows -> AddRoundKey
    task compute_expected_final_round;
        input  [127:0] st;
        input  [127:0] rk;
        output [127:0] exp_st;
        reg    [7:0]   sb [0:15];
        reg    [127:0] sr_vec;
        begin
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

            sr_vec = {
                sb[0],  sb[5],  sb[10], sb[15],
                sb[4],  sb[9],  sb[14], sb[3],
                sb[8],  sb[13], sb[2],  sb[7],
                sb[12], sb[1],  sb[6],  sb[11]
            };

            exp_st = sr_vec ^ rk;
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

        // 1. Live examples in action
        $display("=== AES Final Round Examples in Action ===");
        // NIST FIPS 197 Appendix C.3 (AES-256) Round 14 -> Ciphertext
        check_vector(
            128'h627bceb9_999d5aaa_c945ecf4_23f56da5,
            128'h24fc79cc_bf0979e9_371ac23c_6d68de36,
            128'h8ea2b7ca_516745bf_eafc4990_4b496089,
            1'b1
        );
        $display("  Input 4x4 State Matrix (FIPS 197 App. C.3 Round 14):");
        print_state_matrix(state_in);
        $display("  Output 4x4 State Matrix (AES-256 Ciphertext):");
        print_state_matrix(state_out);

        // NIST FIPS 197 Appendix B (AES-128) Round 10 -> Ciphertext
        check_vector(
            128'heb40f21e_592e3884_8ba113e7_1bc342d2,
            128'hd014f9a8_c9ee2589_e13f0cc8_b6630ca6,
            128'h3925841d_02dc09fb_dc118597_196a0b32,
            1'b1
        );

        // NIST SP 800-38D Test Case 14 H = E_K(0) Round 14 -> H
        check_vector(
            128'hac3ba028_c39c6d88_1f787298_04452702,
            128'h3d60b272_570874df_0ee67b68_75d0e691,
            128'hacbef205_79b4b8eb_ce889bac_8732dad7,
            1'b1
        );

        // 2. Boundary patterns (no MixColumns verified directly via 00..0f)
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
            128'h00010203_04050607_08090a0b_0c0d0e0f,
            128'h00000000_00000000_00000000_00000000,
            128'h636b6776_f201ab7b_30d777c5_fe7c6f2b,
            1'b0
        );

        // 3. Walking-1 bit sweep across all 128 bits of state_in
        vec_key = 128'h24fc79cc_bf0979e9_371ac23c_6d68de36;
        for (bit_pos = 0; bit_pos < 128; bit_pos = bit_pos + 1) begin
            vec_in = (128'h00000000_00000000_00000000_00000001 << bit_pos);
            compute_expected_final_round(vec_in, vec_key, vec_exp);
            check_vector(vec_in, vec_key, vec_exp, 1'b0);
        end

        // 4. Walking-1 bit sweep across all 128 bits of round_key
        vec_in = 128'h627bceb9_999d5aaa_c945ecf4_23f56da5;
        for (bit_pos = 0; bit_pos < 128; bit_pos = bit_pos + 1) begin
            vec_key = (128'h00000000_00000000_00000000_00000001 << bit_pos);
            compute_expected_final_round(vec_in, vec_key, vec_exp);
            check_vector(vec_in, vec_key, vec_exp, 1'b0);
        end

        // 5. Multi-pattern 256-vector sweep
        for (blk = 0; blk < 256; blk = blk + 1) begin
            for (lane = 0; lane < 16; lane = lane + 1) begin
                tmp_in  = blk + (lane * 15);
                tmp_key = (255 - blk) + (lane * 19);
                b_in    = tmp_in[7:0];
                b_key   = tmp_key[7:0];
                vec_in  = {vec_in[119:0],  b_in};
                vec_key = {vec_key[119:0], b_key};
            end
            compute_expected_final_round(vec_in, vec_key, vec_exp);
            check_vector(vec_in, vec_key, vec_exp, 1'b0);
        end

        $display("----------------------------------------");
        $display("AES Final Round Test Summary");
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
