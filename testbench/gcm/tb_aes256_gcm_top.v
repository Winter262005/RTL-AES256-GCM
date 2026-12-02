// ============================================================================
// Testbench: tb_aes256_gcm_top
// Description:
//   Self-checking end-to-end Verilog-2005 integration testbench for
//   aes256_gcm_top (aes256_core + gcm_counter + ghash_controller +
//   ghash_core + gf128_multiplier + gcm_controller).
//
//   Coverage:
//     1. NIST SP 800-38D Test Case 16 (20B AAD + 60B PT, partial-block
//        trailing garbage masking on 4B AAD and 12B PT/CT).
//     2. NIST SP 800-38D Test Case 15 (0B AAD + 64B PT, back-to-back on done).
//     3. NIST SP 800-38D Test Case 14 (0B AAD + 16B zero PT, K=0, IV=0).
//     4. NIST SP 800-38D Test Case 13 (0B AAD + 0B PT empty message).
//     5. GMAC mode (20B AAD + 0B PT).
//     6. Non-aligned mixed partial AAD (7B) + partial PT (5B) with garbage
//        trailing bytes and distinct 256-bit key / 96-bit IV.
//     7. Zero-byte block_bytes=0 ignore check.
//     8. Mid-operation synchronous rst abort & full recovery check (TC14).
// ============================================================================

module tb_aes256_gcm_top;

    reg          clk;
    reg          rst;
    reg          start;
    reg  [255:0] key_in;
    reg  [95:0]  iv_in;
    reg          aad_valid;
    reg          pt_valid;
    reg          finish;
    reg  [127:0] block_in;
    reg  [4:0]   block_bytes;

    wire         in_ready;
    wire [127:0] ct_out;
    wire         ct_valid;
    wire [4:0]   ct_bytes;
    wire [127:0] auth_tag;
    wire         busy;
    wire         done;

    reg  [127:0] got_ct [0:3];
    reg  [4:0]   got_cb [0:3];
    reg  [127:0] exp_ct [0:3];
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    aes256_gcm_top dut (
        .clk         (clk),
        .rst         (rst),
        .start       (start),
        .key_in      (key_in),
        .iv_in       (iv_in),
        .aad_valid   (aad_valid),
        .pt_valid    (pt_valid),
        .finish      (finish),
        .block_in    (block_in),
        .block_bytes (block_bytes),
        .in_ready    (in_ready),
        .ct_out      (ct_out),
        .ct_valid    (ct_valid),
        .ct_bytes    (ct_bytes),
        .auth_tag    (auth_tag),
        .busy        (busy),
        .done        (done)
    );

    initial clk = 1'b0;
    always #5 clk = ~clk;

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

    task start_session;
        input [255:0] k_val;
        input [95:0]  iv_val;
        input         verbose;
        integer       cyc;
        reg           unexpected_ct;
        begin
            if (verbose) begin
                $display("  Key        = 256'h%h", k_val);
                $display("  IV         = 96'h%h", iv_val);
            end
            unexpected_ct = 1'b0;
            @(negedge clk);
            key_in = k_val;
            iv_in  = iv_val;
            start  = 1'b1;
            @(posedge clk);
            #1;
            record_check((busy === 1'b1) && (in_ready === 1'b0) && (done === 1'b0));
            @(negedge clk);
            start  = 1'b0;
            key_in = 256'h0;
            iv_in  = 96'h0;
            for (cyc = 0; cyc < 100; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (ct_valid !== 1'b0) unexpected_ct = 1'b1;
                if (in_ready === 1'b1) cyc = 100;
            end
            record_check((in_ready === 1'b1) && !unexpected_ct);
        end
    endtask

    task send_aad;
        input [127:0] blk;
        input [4:0]   nbytes;
        input [1:0]   slot;
        input         verbose;
        integer       cyc;
        reg           unexpected_ct;
        begin
            if (verbose) begin
                $display("  AAD[%0d] (%0dB)     = 128'h%h", slot, nbytes, blk);
            end
            unexpected_ct = 1'b0;
            @(negedge clk);
            block_in    = blk;
            block_bytes = nbytes;
            aad_valid   = 1'b1;
            @(posedge clk);
            #1;
            record_check((in_ready === 1'b0) && (ct_valid === 1'b0));
            @(negedge clk);
            aad_valid   = 1'b0;
            block_in    = 128'h0;
            block_bytes = 5'd0;
            for (cyc = 0; cyc < 200; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (ct_valid !== 1'b0) unexpected_ct = 1'b1;
                if (in_ready === 1'b1) cyc = 200;
            end
            record_check((in_ready === 1'b1) && !unexpected_ct);
        end
    endtask

    task send_pt;
        input [127:0] blk;
        input [4:0]   nbytes;
        input [1:0]   slot;
        input         verbose;
        integer       cyc;
        integer       ct_pulses;
        begin
            ct_pulses = 0;
            @(negedge clk);
            block_in    = blk;
            block_bytes = nbytes;
            pt_valid    = 1'b1;
            @(posedge clk);
            #1;
            record_check((in_ready === 1'b0) && (ct_valid === 1'b0));
            @(negedge clk);
            pt_valid    = 1'b0;
            block_in    = 128'h0;
            block_bytes = 5'd0;
            for (cyc = 0; cyc < 220; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (ct_valid === 1'b1) begin
                    got_ct[slot] = ct_out;
                    got_cb[slot] = ct_bytes;
                    ct_pulses    = ct_pulses + 1;
                end
                if (in_ready === 1'b1) cyc = 220;
            end
            record_check((ct_pulses == 1) && (in_ready === 1'b1));
            if (verbose) begin
                $display("  Plaintext[%0d]  (%0dB) = 128'h%h", slot, nbytes, blk);
                $display("  Ciphertext[%0d] (%0dB) = 128'h%h", slot, got_cb[slot], got_ct[slot]);
            end
        end
    endtask

    task finish_session;
        input [127:0] exp_tag;
        input         check_pulse_drop;
        input         verbose;
        integer       cyc;
        begin
            @(negedge clk);
            finish = 1'b1;
            @(posedge clk);
            #1;
            record_check(in_ready === 1'b0);
            @(negedge clk);
            finish = 1'b0;
            for (cyc = 0; cyc < 200; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (done === 1'b1) cyc = 200;
            end
            if ((done === 1'b1) && (busy === 1'b0) && (auth_tag === exp_tag)) begin
                record_check(1'b1);
                if (verbose) begin
                    $display("  [TOP PASS] auth_tag=128'h%h (exp=128'h%h)", auth_tag, exp_tag);
                end
            end else begin
                record_check(1'b0);
                $display("FAIL top finish: done=%b busy=%b tag=128'h%h exp=128'h%h",
                         done, busy, auth_tag, exp_tag);
            end
            if (check_pulse_drop) begin
                @(posedge clk);
                #1;
                record_check((done === 1'b0) && (busy === 1'b0) && (auth_tag === exp_tag));
            end
        end
    endtask

    initial begin
        rst         = 1'b1;
        start       = 1'b0;
        key_in      = 256'h0;
        iv_in       = 96'h0;
        aad_valid   = 1'b0;
        pt_valid    = 1'b0;
        finish      = 1'b0;
        block_in    = 128'h0;
        block_bytes = 5'd0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        @(posedge clk);
        @(posedge clk);
        #1;
        record_check((busy === 1'b0) && (done === 1'b0) && (in_ready === 1'b0) && (ct_valid === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        $display("=== AES-256-GCM Top-Level Examples in Action ===");

        // 1. NIST SP 800-38D Test Case 16 (20B AAD + 60B PT)
        $display("[NIST SP 800-38D TC16: 20B AAD + 60B PT]");
        exp_ct[0] = 128'h522dc1f0_99567d07_f47f37a3_2a84427d;
        exp_ct[1] = 128'h643a8cdc_bfe5c0c9_7598a2bd_2555d1aa;
        exp_ct[2] = 128'h8cb08e48_590dbb3d_a7b08b10_56828838;
        exp_ct[3] = 128'hc5f61e63_93ba7a0a_bcc9f662_00000000;

        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888,
            1'b1
        );
        send_aad(128'hfeedface_deadbeef_feedface_deadbeef, 5'd16, 2'd0, 1'b1);
        send_aad(128'habaddad2_ffffffff_ffffffff_ffffffff, 5'd4,  2'd1, 1'b1);
        send_pt(128'hd9313225_f88406e5_a55909c5_aff5269a, 5'd16, 2'd0, 1'b1);
        send_pt(128'h86a7a953_1534f7da_2e4c303d_8a318a72, 5'd16, 2'd1, 1'b1);
        send_pt(128'h1c3c0c95_95680953_2fcf0e24_49a6b525, 5'd16, 2'd2, 1'b1);
        send_pt(128'hb16aedf5_aa0de657_ba637b39_deadbeef, 5'd12, 2'd3, 1'b1);

        record_check((got_ct[0] === exp_ct[0]) && (got_cb[0] === 5'd16));
        record_check((got_ct[1] === exp_ct[1]) && (got_cb[1] === 5'd16));
        record_check((got_ct[2] === exp_ct[2]) && (got_cb[2] === 5'd16));
        record_check((got_ct[3] === exp_ct[3]) && (got_cb[3] === 5'd12));
        $display("  CT0 = 128'h%h", got_ct[0]);
        $display("  CT3 = 128'h%h (12 valid bytes, trailing 4B masked)", got_ct[3]);
        // Omit check_pulse_drop here so TC15 launches immediately on the done==1 cycle
        finish_session(128'h76fc6ece_0f4e1768_cddf8853_bb2d551b, 1'b0, 1'b1);

        // 2. NIST SP 800-38D Test Case 15 (0B AAD + 64B PT, launched back-to-back on done)
        $display("[NIST SP 800-38D TC15: 0B AAD + 64B PT (back-to-back)]");
        exp_ct[3] = 128'hc5f61e63_93ba7a0a_bcc9f662_898015ad;
        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888,
            1'b1
        );
        send_pt(128'hd9313225_f88406e5_a55909c5_aff5269a, 5'd16, 2'd0, 1'b1);
        send_pt(128'h86a7a953_1534f7da_2e4c303d_8a318a72, 5'd16, 2'd1, 1'b1);
        send_pt(128'h1c3c0c95_95680953_2fcf0e24_49a6b525, 5'd16, 2'd2, 1'b1);
        send_pt(128'hb16aedf5_aa0de657_ba637b39_1aafd255, 5'd16, 2'd3, 1'b1);

        record_check(got_ct[0] === exp_ct[0]);
        record_check(got_ct[1] === exp_ct[1]);
        record_check(got_ct[2] === exp_ct[2]);
        record_check(got_ct[3] === exp_ct[3]);
        finish_session(128'hb094dac5_d93471bd_ec1a5022_70e3cc6c, 1'b1, 1'b1);

        // 3. NIST SP 800-38D Test Case 14 (0B AAD + 16B zero PT, K=0, IV=0)
        $display("[NIST SP 800-38D TC14: 0B AAD + 16B zero PT (K=0, IV=0)]");
        start_session(256'h0, 96'h0, 1'b1);
        send_pt(128'h0, 5'd16, 2'd0, 1'b1);
        record_check((got_ct[0] === 128'hcea7403d_4d606b6e_074ec5d3_baf39d18) &&
                     (got_cb[0] === 5'd16));
        $display("  CT0 = 128'h%h", got_ct[0]);
        finish_session(128'hd0d1c8a7_99996bf0_265b98b5_d48ab919, 1'b1, 1'b1);

        // 4. NIST SP 800-38D Test Case 13 (0B AAD + 0B PT, K=0, IV=0)
        $display("[NIST SP 800-38D TC13: Empty AAD & PT (K=0, IV=0)]");
        start_session(256'h0, 96'h0, 1'b1);
        finish_session(128'h530f8afb_c74536b9_a963b4f1_c4cb738b, 1'b1, 1'b1);

        // 5. GMAC Mode (20B AAD + 0B PT)
        $display("[GMAC Mode: 20B AAD + 0B PT]");
        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888,
            1'b1
        );
        send_aad(128'hfeedface_deadbeef_feedface_deadbeef, 5'd16, 2'd0, 1'b1);
        send_aad(128'habaddad2_ffffffff_ffffffff_ffffffff, 5'd4,  2'd1, 1'b1);
        finish_session(128'h9f6be076_03c0b0bd_12728540_63e9c9ba, 1'b1, 1'b1);

        // 6. Non-aligned Mixed Partial AAD (7B) + Partial PT (5B) with trailing garbage
        $display("[Mixed Partial: 7B AAD + 5B PT]");
        start_session(
            256'h00010203_04050607_08090a0b_0c0d0e0f_10111213_14151617_18191a1b_1c1d1e1f,
            96'ha1b2c3d4_e5f60708_090a0b0c,
            1'b1
        );
        send_aad(128'h11223344_556677de_adbeef01_23456789, 5'd7, 2'd0, 1'b1);
        send_pt(128'haabbccdd_eecafeba_be123456_7890abcd, 5'd5, 2'd0, 1'b1);
        record_check((got_ct[0] === 128'h3a730901_03000000_00000000_00000000) &&
                     (got_cb[0] === 5'd5));
        $display("  CT0 = 128'h%h (5 valid bytes, trailing 11B masked)", got_ct[0]);
        finish_session(128'h28a19ce8_44fb05ec_20fdb788_288526f4, 1'b1, 1'b1);

        // 7. Zero-byte block_bytes=0 ignore check + mid-operation synchronous rst recovery
        start_session(256'h0, 96'h0, 1'b0);
        @(negedge clk);
        block_in    = 128'hffffffff_ffffffff_ffffffff_ffffffff;
        block_bytes = 5'd0;
        aad_valid   = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b1);
        @(negedge clk);
        aad_valid = 1'b0;
        pt_valid  = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b1);
        @(negedge clk);
        pt_valid = 1'b0;

        // Trigger active encryption, abort mid-flight with rst, then verify clean TC14 pass
        block_in    = 128'h01234567_89abcdef_01234567_89abcdef;
        block_bytes = 5'd16;
        pt_valid    = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b0);
        @(negedge clk);
        pt_valid = 1'b0;
        @(posedge clk);
        @(posedge clk);
        @(negedge clk);
        rst = 1'b1;
        @(posedge clk);
        #1;
        record_check((busy === 1'b0) && (done === 1'b0) && (in_ready === 1'b0) && (ct_valid === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        // Re-run TC14 immediately after reset abort to confirm clean internal state
        start_session(256'h0, 96'h0, 1'b0);
        send_pt(128'h0, 5'd16, 2'd0, 1'b0);
        record_check(got_ct[0] === 128'hcea7403d_4d606b6e_074ec5d3_baf39d18);
        finish_session(128'hd0d1c8a7_99996bf0_265b98b5_d48ab919, 1'b1, 1'b0);

        $display("----------------------------------------");
        $display("AES-256-GCM Top Test Summary");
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
