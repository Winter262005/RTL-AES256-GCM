// ============================================================================
// Testbench: tb_aes256_key_expansion
// Description:
//   Self-checking Verilog-2005 testbench for aes256_key_expansion.
//   Verifies:
//     1. Live examples in action: NIST FIPS 197 Appendix A.3 / C.3 256-bit
//        key printing all 15 expanded round keys rk[0..14] vs expected.
//     2. Boundary 256-bit keys (all 8'h00, all 8'hff) and NIST SP 800-38D
//        Test Case 14 key against an independent FIPS 197 60-word oracle.
//     3. Mid-expansion restart via start pulse and synchronous rst recovery.
//     4. Multi-key sweep across 16 diverse 256-bit keys (240 round-key checks).
// ============================================================================

module tb_aes256_key_expansion;

    reg          clk;
    reg          rst;
    reg          start;
    reg  [255:0] key_in;
    wire [127:0] round_key;
    wire [3:0]   round_num;
    wire         valid;
    wire         done;

    reg  [7:0]   ref_sbox [0:255];
    reg  [31:0]  ref_rcon [1:7];
    reg  [127:0] exp_rk   [0:14];
    reg  [31:0]  exp_w    [0:59];

    reg  [255:0] test_key;
    reg  [7:0]   kbyte;
    integer      k_idx;
    integer      b_idx;
    integer      tmp;
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    aes256_key_expansion dut (
        .clk       (clk),
        .rst       (rst),
        .start     (start),
        .key_in    (key_in),
        .round_key (round_key),
        .round_num (round_num),
        .valid     (valid),
        .done      (done)
    );

    // 10-unit period clock
    initial begin
        clk = 1'b0;
        forever #5 clk = ~clk;
    end

    // Independent FIPS 197 SubWord helper using testbench reference S-box
    function [31:0] ref_sub_word;
        input [31:0] w;
        begin
            ref_sub_word = {
                ref_sbox[w[31:24]],
                ref_sbox[w[23:16]],
                ref_sbox[w[15:8]],
                ref_sbox[w[7:0]]
            };
        end
    endfunction

    // Independent FIPS 197 full 60-word AES-256 key expansion oracle
    task compute_expected_schedule;
        input [255:0] k;
        integer       i;
        reg   [31:0]  temp;
        reg   [31:0]  rot_w;
        begin
            exp_w[0] = k[255:224];
            exp_w[1] = k[223:192];
            exp_w[2] = k[191:160];
            exp_w[3] = k[159:128];
            exp_w[4] = k[127:96];
            exp_w[5] = k[95:64];
            exp_w[6] = k[63:32];
            exp_w[7] = k[31:0];

            for (i = 8; i < 60; i = i + 1) begin
                temp = exp_w[i - 1];
                if ((i % 8) == 0) begin
                    rot_w = {temp[23:0], temp[31:24]};
                    temp  = ref_sub_word(rot_w) ^ ref_rcon[i / 8];
                end else if ((i % 8) == 4) begin
                    temp  = ref_sub_word(temp);
                end
                exp_w[i] = exp_w[i - 8] ^ temp;
            end

            for (i = 0; i < 15; i = i + 1) begin
                exp_rk[i] = {
                    exp_w[(4 * i)],
                    exp_w[(4 * i) + 1],
                    exp_w[(4 * i) + 2],
                    exp_w[(4 * i) + 3]
                };
            end
        end
    endtask

    task record_check;
        input cond;
        begin
            total_count = total_count + 1;
            if (cond) begin
                pass_count = pass_count + 1;
            end else begin
                fail_count = fail_count + 1;
            end
        end
    endtask

    // Drive a 256-bit key and verify all 15 streamed round keys + idle deassert
    task run_key_schedule_test;
        input [255:0] k;
        input         verbose;
        integer       r;
        reg           exp_done;
        begin
            compute_expected_schedule(k);

            if (verbose) begin
                $display("  input_key = 256'h%h", k);
            end

            @(negedge clk);
            key_in = k;
            start  = 1'b1;

            @(posedge clk);
            #1;
            if ((valid === 1'b1) && (round_num === 4'd0) &&
                (round_key === exp_rk[0]) && (done === 1'b0)) begin
                record_check(1'b1);
                if (verbose) begin
                    $display("  rk[ 0] = 128'h%h (exp=128'h%h) valid=%b done=%b [PASS]",
                             round_key, exp_rk[0], valid, done);
                end
            end else begin
                record_check(1'b0);
                $display("FAIL rk[0]: valid=%b round_num=%0d done=%b got=128'h%h exp=128'h%h",
                         valid, round_num, done, round_key, exp_rk[0]);
            end

            @(negedge clk);
            start = 1'b0;

            for (r = 1; r < 15; r = r + 1) begin
                @(posedge clk);
                #1;
                exp_done = (r == 14) ? 1'b1 : 1'b0;
                if ((valid === 1'b1) && (round_num === r[3:0]) &&
                    (round_key === exp_rk[r]) && (done === exp_done)) begin
                    record_check(1'b1);
                    if (verbose) begin
                        $display("  rk[%2d] = 128'h%h (exp=128'h%h) valid=%b done=%b [PASS]",
                                 r, round_key, exp_rk[r], valid, done);
                    end
                end else begin
                    record_check(1'b0);
                    $display("FAIL rk[%0d]: valid=%b round_num=%0d done=%b got=128'h%h exp=128'h%h",
                             r, valid, round_num, done, round_key, exp_rk[r]);
                end
            end

            // Verify idle state on the cycle after done
            @(posedge clk);
            #1;
            if ((valid === 1'b0) && (done === 1'b0) && (round_key === 128'h0)) begin
                record_check(1'b1);
            end else begin
                record_check(1'b0);
                $display("FAIL idle after done: valid=%b done=%b round_key=128'h%h",
                         valid, done, round_key);
            end
        end
    endtask

    initial begin
        rst         = 1'b1;
        start       = 1'b0;
        key_in      = 256'h0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        // Independent NIST FIPS 197 Rcon[1..7]
        ref_rcon[1] = 32'h01000000;
        ref_rcon[2] = 32'h02000000;
        ref_rcon[3] = 32'h04000000;
        ref_rcon[4] = 32'h08000000;
        ref_rcon[5] = 32'h10000000;
        ref_rcon[6] = 32'h20000000;
        ref_rcon[7] = 32'h40000000;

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

        // Hold synchronous reset for 2 cycles and verify clean reset outputs
        @(posedge clk);
        @(posedge clk);
        #1;
        record_check((valid === 1'b0) && (done === 1'b0) &&
                     (round_num === 4'd0) && (round_key === 128'h0));
        @(negedge clk);
        rst = 1'b0;

        // 1. Live example in action: NIST FIPS 197 Appendix A.3 / C.3 key
        $display("=== AES-256 Key Expansion Example in Action (FIPS 197 App. A.3) ===");
        run_key_schedule_test(
            256'h00010203_04050607_08090a0b_0c0d0e0f_10111213_14151617_18191a1b_1c1d1e1f,
            1'b1
        );

        // Explicit hardcoded cross-check of final round key rk[14] from FIPS 197 App. C.3
        record_check(exp_rk[14] === 128'h24fc79cc_bf0979e9_371ac23c_6d68de36);

        // 2. Boundary keys and NIST SP 800-38D Test Case 14 key
        run_key_schedule_test(256'h0, 1'b0);
        run_key_schedule_test(
            256'hffffffff_ffffffff_ffffffff_ffffffff_ffffffff_ffffffff_ffffffff_ffffffff,
            1'b0
        );
        run_key_schedule_test(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            1'b0
        );

        // 3. Mid-expansion restart (interrupt Key A at round 4, start Key B immediately)
        @(negedge clk);
        key_in = 256'h0;
        start  = 1'b1;
        @(posedge clk);
        @(negedge clk);
        start = 1'b0;
        repeat (4) @(posedge clk);

        run_key_schedule_test(
            256'h00010203_04050607_08090a0b_0c0d0e0f_10111213_14151617_18191a1b_1c1d1e1f,
            1'b0
        );

        // 4. Synchronous reset recovery mid-expansion
        @(negedge clk);
        key_in = 256'hffffffff_ffffffff_ffffffff_ffffffff_ffffffff_ffffffff_ffffffff_ffffffff;
        start  = 1'b1;
        @(posedge clk);
        @(negedge clk);
        start = 1'b0;
        repeat (3) @(posedge clk);
        @(negedge clk);
        rst = 1'b1;
        @(posedge clk);
        #1;
        record_check((valid === 1'b0) && (done === 1'b0) &&
                     (round_num === 4'd0) && (round_key === 128'h0));
        @(negedge clk);
        rst = 1'b0;
        run_key_schedule_test(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            1'b0
        );

        // 5. Multi-key sweep across 16 diverse 256-bit keys
        for (k_idx = 0; k_idx < 16; k_idx = k_idx + 1) begin
            test_key = 256'h0;
            for (b_idx = 0; b_idx < 32; b_idx = b_idx + 1) begin
                tmp      = (k_idx * 16) + (b_idx * 9) + k_idx;
                kbyte    = tmp[7:0];
                test_key = {test_key[247:0], kbyte};
            end
            run_key_schedule_test(test_key, 1'b0);
        end

        $display("----------------------------------------");
        $display("AES-256 Key Expansion Test Summary");
        $display("Total Checks : %0d", total_count);
        $display("Passed       : %0d", pass_count);
        $display("Failed       : %0d", fail_count);
        if ((pass_count == total_count) && (fail_count == 0)) begin
            $display("RESULT: PASS");
        end else begin
            $display("RESULT: FAIL");
        end
        $display("----------------------------------------");

        $finish;
    end

endmodule
