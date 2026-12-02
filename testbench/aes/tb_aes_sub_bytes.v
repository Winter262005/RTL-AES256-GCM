// ============================================================================
// Testbench: tb_aes_sub_bytes
// Description:
//   Self-checking Verilog-2005 testbench for aes_sub_bytes.
//   Verifies:
//     1. Official NIST FIPS 197 SubBytes vectors (Appendix B & Appendix C.3).
//     2. Boundary uniform patterns (all 8'h00, all 8'hff, all 8'h53).
//     3. Walking byte-lane isolation across all 16 column-major byte lanes.
//     4. Rotated 256-block sweep testing all 256 byte values in every lane.
// ============================================================================

module tb_aes_sub_bytes;

    reg  [127:0] state_in;
    wire [127:0] state_out;

    reg  [7:0]   expected_sbox [0:255];
    reg  [127:0] vec_in;
    reg  [127:0] vec_exp;
    reg  [7:0]   byte_val;
    integer      blk;
    integer      lane;
    integer      tmp;
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    aes_sub_bytes dut (
        .state_in  (state_in),
        .state_out (state_out)
    );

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
        input [127:0] exp_out;
        input         verbose;
        begin
            state_in = test_in;
            #1;
            total_count = total_count + 1;
            if (state_out === exp_out) begin
                pass_count = pass_count + 1;
                if (verbose) begin
                    $display("EXAMPLE PASS (vec %0d):", total_count);
                    $display("  in  = 128'h%h", test_in);
                    $display("  out = 128'h%h", state_out);
                    $display("  exp = 128'h%h", exp_out);
                end
            end else begin
                fail_count = fail_count + 1;
                $display("FAIL (vec %0d): in=128'h%h expected=128'h%h got=128'h%h",
                         total_count, test_in, exp_out, state_out);
            end
        end
    endtask

    initial begin
        state_in    = 128'h00000000_00000000_00000000_00000000;
        vec_in      = 128'h0;
        vec_exp     = 128'h0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        // Independent NIST FIPS 197 forward S-box reference table
        expected_sbox[8'h00] = 8'h63;
        expected_sbox[8'h01] = 8'h7c;
        expected_sbox[8'h02] = 8'h77;
        expected_sbox[8'h03] = 8'h7b;
        expected_sbox[8'h04] = 8'hf2;
        expected_sbox[8'h05] = 8'h6b;
        expected_sbox[8'h06] = 8'h6f;
        expected_sbox[8'h07] = 8'hc5;
        expected_sbox[8'h08] = 8'h30;
        expected_sbox[8'h09] = 8'h01;
        expected_sbox[8'h0a] = 8'h67;
        expected_sbox[8'h0b] = 8'h2b;
        expected_sbox[8'h0c] = 8'hfe;
        expected_sbox[8'h0d] = 8'hd7;
        expected_sbox[8'h0e] = 8'hab;
        expected_sbox[8'h0f] = 8'h76;
        expected_sbox[8'h10] = 8'hca;
        expected_sbox[8'h11] = 8'h82;
        expected_sbox[8'h12] = 8'hc9;
        expected_sbox[8'h13] = 8'h7d;
        expected_sbox[8'h14] = 8'hfa;
        expected_sbox[8'h15] = 8'h59;
        expected_sbox[8'h16] = 8'h47;
        expected_sbox[8'h17] = 8'hf0;
        expected_sbox[8'h18] = 8'had;
        expected_sbox[8'h19] = 8'hd4;
        expected_sbox[8'h1a] = 8'ha2;
        expected_sbox[8'h1b] = 8'haf;
        expected_sbox[8'h1c] = 8'h9c;
        expected_sbox[8'h1d] = 8'ha4;
        expected_sbox[8'h1e] = 8'h72;
        expected_sbox[8'h1f] = 8'hc0;
        expected_sbox[8'h20] = 8'hb7;
        expected_sbox[8'h21] = 8'hfd;
        expected_sbox[8'h22] = 8'h93;
        expected_sbox[8'h23] = 8'h26;
        expected_sbox[8'h24] = 8'h36;
        expected_sbox[8'h25] = 8'h3f;
        expected_sbox[8'h26] = 8'hf7;
        expected_sbox[8'h27] = 8'hcc;
        expected_sbox[8'h28] = 8'h34;
        expected_sbox[8'h29] = 8'ha5;
        expected_sbox[8'h2a] = 8'he5;
        expected_sbox[8'h2b] = 8'hf1;
        expected_sbox[8'h2c] = 8'h71;
        expected_sbox[8'h2d] = 8'hd8;
        expected_sbox[8'h2e] = 8'h31;
        expected_sbox[8'h2f] = 8'h15;
        expected_sbox[8'h30] = 8'h04;
        expected_sbox[8'h31] = 8'hc7;
        expected_sbox[8'h32] = 8'h23;
        expected_sbox[8'h33] = 8'hc3;
        expected_sbox[8'h34] = 8'h18;
        expected_sbox[8'h35] = 8'h96;
        expected_sbox[8'h36] = 8'h05;
        expected_sbox[8'h37] = 8'h9a;
        expected_sbox[8'h38] = 8'h07;
        expected_sbox[8'h39] = 8'h12;
        expected_sbox[8'h3a] = 8'h80;
        expected_sbox[8'h3b] = 8'he2;
        expected_sbox[8'h3c] = 8'heb;
        expected_sbox[8'h3d] = 8'h27;
        expected_sbox[8'h3e] = 8'hb2;
        expected_sbox[8'h3f] = 8'h75;
        expected_sbox[8'h40] = 8'h09;
        expected_sbox[8'h41] = 8'h83;
        expected_sbox[8'h42] = 8'h2c;
        expected_sbox[8'h43] = 8'h1a;
        expected_sbox[8'h44] = 8'h1b;
        expected_sbox[8'h45] = 8'h6e;
        expected_sbox[8'h46] = 8'h5a;
        expected_sbox[8'h47] = 8'ha0;
        expected_sbox[8'h48] = 8'h52;
        expected_sbox[8'h49] = 8'h3b;
        expected_sbox[8'h4a] = 8'hd6;
        expected_sbox[8'h4b] = 8'hb3;
        expected_sbox[8'h4c] = 8'h29;
        expected_sbox[8'h4d] = 8'he3;
        expected_sbox[8'h4e] = 8'h2f;
        expected_sbox[8'h4f] = 8'h84;
        expected_sbox[8'h50] = 8'h53;
        expected_sbox[8'h51] = 8'hd1;
        expected_sbox[8'h52] = 8'h00;
        expected_sbox[8'h53] = 8'hed;
        expected_sbox[8'h54] = 8'h20;
        expected_sbox[8'h55] = 8'hfc;
        expected_sbox[8'h56] = 8'hb1;
        expected_sbox[8'h57] = 8'h5b;
        expected_sbox[8'h58] = 8'h6a;
        expected_sbox[8'h59] = 8'hcb;
        expected_sbox[8'h5a] = 8'hbe;
        expected_sbox[8'h5b] = 8'h39;
        expected_sbox[8'h5c] = 8'h4a;
        expected_sbox[8'h5d] = 8'h4c;
        expected_sbox[8'h5e] = 8'h58;
        expected_sbox[8'h5f] = 8'hcf;
        expected_sbox[8'h60] = 8'hd0;
        expected_sbox[8'h61] = 8'hef;
        expected_sbox[8'h62] = 8'haa;
        expected_sbox[8'h63] = 8'hfb;
        expected_sbox[8'h64] = 8'h43;
        expected_sbox[8'h65] = 8'h4d;
        expected_sbox[8'h66] = 8'h33;
        expected_sbox[8'h67] = 8'h85;
        expected_sbox[8'h68] = 8'h45;
        expected_sbox[8'h69] = 8'hf9;
        expected_sbox[8'h6a] = 8'h02;
        expected_sbox[8'h6b] = 8'h7f;
        expected_sbox[8'h6c] = 8'h50;
        expected_sbox[8'h6d] = 8'h3c;
        expected_sbox[8'h6e] = 8'h9f;
        expected_sbox[8'h6f] = 8'ha8;
        expected_sbox[8'h70] = 8'h51;
        expected_sbox[8'h71] = 8'ha3;
        expected_sbox[8'h72] = 8'h40;
        expected_sbox[8'h73] = 8'h8f;
        expected_sbox[8'h74] = 8'h92;
        expected_sbox[8'h75] = 8'h9d;
        expected_sbox[8'h76] = 8'h38;
        expected_sbox[8'h77] = 8'hf5;
        expected_sbox[8'h78] = 8'hbc;
        expected_sbox[8'h79] = 8'hb6;
        expected_sbox[8'h7a] = 8'hda;
        expected_sbox[8'h7b] = 8'h21;
        expected_sbox[8'h7c] = 8'h10;
        expected_sbox[8'h7d] = 8'hff;
        expected_sbox[8'h7e] = 8'hf3;
        expected_sbox[8'h7f] = 8'hd2;
        expected_sbox[8'h80] = 8'hcd;
        expected_sbox[8'h81] = 8'h0c;
        expected_sbox[8'h82] = 8'h13;
        expected_sbox[8'h83] = 8'hec;
        expected_sbox[8'h84] = 8'h5f;
        expected_sbox[8'h85] = 8'h97;
        expected_sbox[8'h86] = 8'h44;
        expected_sbox[8'h87] = 8'h17;
        expected_sbox[8'h88] = 8'hc4;
        expected_sbox[8'h89] = 8'ha7;
        expected_sbox[8'h8a] = 8'h7e;
        expected_sbox[8'h8b] = 8'h3d;
        expected_sbox[8'h8c] = 8'h64;
        expected_sbox[8'h8d] = 8'h5d;
        expected_sbox[8'h8e] = 8'h19;
        expected_sbox[8'h8f] = 8'h73;
        expected_sbox[8'h90] = 8'h60;
        expected_sbox[8'h91] = 8'h81;
        expected_sbox[8'h92] = 8'h4f;
        expected_sbox[8'h93] = 8'hdc;
        expected_sbox[8'h94] = 8'h22;
        expected_sbox[8'h95] = 8'h2a;
        expected_sbox[8'h96] = 8'h90;
        expected_sbox[8'h97] = 8'h88;
        expected_sbox[8'h98] = 8'h46;
        expected_sbox[8'h99] = 8'hee;
        expected_sbox[8'h9a] = 8'hb8;
        expected_sbox[8'h9b] = 8'h14;
        expected_sbox[8'h9c] = 8'hde;
        expected_sbox[8'h9d] = 8'h5e;
        expected_sbox[8'h9e] = 8'h0b;
        expected_sbox[8'h9f] = 8'hdb;
        expected_sbox[8'ha0] = 8'he0;
        expected_sbox[8'ha1] = 8'h32;
        expected_sbox[8'ha2] = 8'h3a;
        expected_sbox[8'ha3] = 8'h0a;
        expected_sbox[8'ha4] = 8'h49;
        expected_sbox[8'ha5] = 8'h06;
        expected_sbox[8'ha6] = 8'h24;
        expected_sbox[8'ha7] = 8'h5c;
        expected_sbox[8'ha8] = 8'hc2;
        expected_sbox[8'ha9] = 8'hd3;
        expected_sbox[8'haa] = 8'hac;
        expected_sbox[8'hab] = 8'h62;
        expected_sbox[8'hac] = 8'h91;
        expected_sbox[8'had] = 8'h95;
        expected_sbox[8'hae] = 8'he4;
        expected_sbox[8'haf] = 8'h79;
        expected_sbox[8'hb0] = 8'he7;
        expected_sbox[8'hb1] = 8'hc8;
        expected_sbox[8'hb2] = 8'h37;
        expected_sbox[8'hb3] = 8'h6d;
        expected_sbox[8'hb4] = 8'h8d;
        expected_sbox[8'hb5] = 8'hd5;
        expected_sbox[8'hb6] = 8'h4e;
        expected_sbox[8'hb7] = 8'ha9;
        expected_sbox[8'hb8] = 8'h6c;
        expected_sbox[8'hb9] = 8'h56;
        expected_sbox[8'hba] = 8'hf4;
        expected_sbox[8'hbb] = 8'hea;
        expected_sbox[8'hbc] = 8'h65;
        expected_sbox[8'hbd] = 8'h7a;
        expected_sbox[8'hbe] = 8'hae;
        expected_sbox[8'hbf] = 8'h08;
        expected_sbox[8'hc0] = 8'hba;
        expected_sbox[8'hc1] = 8'h78;
        expected_sbox[8'hc2] = 8'h25;
        expected_sbox[8'hc3] = 8'h2e;
        expected_sbox[8'hc4] = 8'h1c;
        expected_sbox[8'hc5] = 8'ha6;
        expected_sbox[8'hc6] = 8'hb4;
        expected_sbox[8'hc7] = 8'hc6;
        expected_sbox[8'hc8] = 8'he8;
        expected_sbox[8'hc9] = 8'hdd;
        expected_sbox[8'hca] = 8'h74;
        expected_sbox[8'hcb] = 8'h1f;
        expected_sbox[8'hcc] = 8'h4b;
        expected_sbox[8'hcd] = 8'hbd;
        expected_sbox[8'hce] = 8'h8b;
        expected_sbox[8'hcf] = 8'h8a;
        expected_sbox[8'hd0] = 8'h70;
        expected_sbox[8'hd1] = 8'h3e;
        expected_sbox[8'hd2] = 8'hb5;
        expected_sbox[8'hd3] = 8'h66;
        expected_sbox[8'hd4] = 8'h48;
        expected_sbox[8'hd5] = 8'h03;
        expected_sbox[8'hd6] = 8'hf6;
        expected_sbox[8'hd7] = 8'h0e;
        expected_sbox[8'hd8] = 8'h61;
        expected_sbox[8'hd9] = 8'h35;
        expected_sbox[8'hda] = 8'h57;
        expected_sbox[8'hdb] = 8'hb9;
        expected_sbox[8'hdc] = 8'h86;
        expected_sbox[8'hdd] = 8'hc1;
        expected_sbox[8'hde] = 8'h1d;
        expected_sbox[8'hdf] = 8'h9e;
        expected_sbox[8'he0] = 8'he1;
        expected_sbox[8'he1] = 8'hf8;
        expected_sbox[8'he2] = 8'h98;
        expected_sbox[8'he3] = 8'h11;
        expected_sbox[8'he4] = 8'h69;
        expected_sbox[8'he5] = 8'hd9;
        expected_sbox[8'he6] = 8'h8e;
        expected_sbox[8'he7] = 8'h94;
        expected_sbox[8'he8] = 8'h9b;
        expected_sbox[8'he9] = 8'h1e;
        expected_sbox[8'hea] = 8'h87;
        expected_sbox[8'heb] = 8'he9;
        expected_sbox[8'hec] = 8'hce;
        expected_sbox[8'hed] = 8'h55;
        expected_sbox[8'hee] = 8'h28;
        expected_sbox[8'hef] = 8'hdf;
        expected_sbox[8'hf0] = 8'h8c;
        expected_sbox[8'hf1] = 8'ha1;
        expected_sbox[8'hf2] = 8'h89;
        expected_sbox[8'hf3] = 8'h0d;
        expected_sbox[8'hf4] = 8'hbf;
        expected_sbox[8'hf5] = 8'he6;
        expected_sbox[8'hf6] = 8'h42;
        expected_sbox[8'hf7] = 8'h68;
        expected_sbox[8'hf8] = 8'h41;
        expected_sbox[8'hf9] = 8'h99;
        expected_sbox[8'hfa] = 8'h2d;
        expected_sbox[8'hfb] = 8'h0f;
        expected_sbox[8'hfc] = 8'hb0;
        expected_sbox[8'hfd] = 8'h54;
        expected_sbox[8'hfe] = 8'hbb;
        expected_sbox[8'hff] = 8'h16;

        // 1. Official NIST FIPS 197 known-answer SubBytes vectors (examples in action)
        $display("=== AES SubBytes Examples in Action ===");
        // Appendix B, Round 1 SubBytes
        check_vector(
            128'h193de3be_a0f4e22b_9ac68d2a_e9f84808,
            128'hd42711ae_e0bf98f1_b8b45de5_1e415230,
            1'b1
        );
        $display("  Input 4x4 State Matrix (FIPS 197 App. B):");
        print_state_matrix(state_in);
        $display("  Output 4x4 State Matrix (after SubBytes):");
        print_state_matrix(state_out);

        // Appendix C.3 (AES-256), Round 1 SubBytes
        check_vector(
            128'h00102030_40506070_8090a0b0_c0d0e0f0,
            128'h63cab704_0953d051_cd60e0e7_ba70e18c,
            1'b1
        );

        // 2. Boundary uniform patterns
        check_vector(
            128'h00000000_00000000_00000000_00000000,
            128'h63636363_63636363_63636363_63636363,
            1'b0
        );
        check_vector(
            128'hffffffff_ffffffff_ffffffff_ffffffff,
            128'h16161616_16161616_16161616_16161616,
            1'b0
        );
        check_vector(
            128'h53535353_53535353_53535353_53535353,
            128'hedededed_edededed_edededed_edededed,
            1'b0
        );

        // 3. Walking byte-lane isolation across all 16 column-major lanes
        for (blk = 0; blk < 16; blk = blk + 1) begin
            for (lane = 0; lane < 16; lane = lane + 1) begin
                if (lane == blk) begin
                    byte_val = 8'h53;
                end else begin
                    byte_val = 8'h00;
                end
                vec_in  = {vec_in[119:0],  byte_val};
                vec_exp = {vec_exp[119:0], expected_sbox[byte_val]};
            end
            check_vector(vec_in, vec_exp, 1'b0);
        end

        // 4. Exhaustive 256-byte sweep across every one of the 16 byte lanes
        for (blk = 0; blk < 256; blk = blk + 1) begin
            for (lane = 0; lane < 16; lane = lane + 1) begin
                tmp      = blk + lane;
                byte_val = tmp[7:0];
                vec_in   = {vec_in[119:0],  byte_val};
                vec_exp  = {vec_exp[119:0], expected_sbox[byte_val]};
            end
            check_vector(vec_in, vec_exp, 1'b0);
        end

        $display("----------------------------------------");
        $display("AES SubBytes Test Summary");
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
