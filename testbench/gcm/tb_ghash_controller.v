// ============================================================================
// Testbench: tb_ghash_controller
// Description:
//   Self-checking Verilog-2005 testbench for ghash_controller.
//   Verifies:
//     1. Live examples in action:
//        - NIST SP 800-38D Test Case 16 (20-byte AAD + 60-byte CT, including
//          non-zero trailing garbage bytes on partial blocks to verify masking).
//        - NIST SP 800-38D Test Case 14 (0 AAD + 64-byte CT).
//     2. NIST SP 800-38D Test Case 13 (0 AAD + 0 CT empty message).
//     3. AAD-only partial 7-byte message and zero-byte valid_bytes ignore check.
//     4. Mid-message abort via msg_start and synchronous rst recovery.
// ============================================================================

module tb_ghash_controller;

    reg          clk;
    reg          rst;
    reg          msg_start;
    reg  [127:0] h_in;
    reg          aad_valid;
    reg          ct_valid;
    reg          finalize;
    reg  [127:0] data_in;
    reg  [4:0]   valid_bytes;
    wire         ready;
    wire         busy;
    wire [127:0] ghash_result;
    wire         ghash_done;

    reg  [127:0] h_tc16;
    reg  [127:0] ek_j0_tc14;
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    ghash_controller dut (
        .clk          (clk),
        .rst          (rst),
        .msg_start    (msg_start),
        .h_in         (h_in),
        .aad_valid    (aad_valid),
        .ct_valid     (ct_valid),
        .finalize     (finalize),
        .data_in      (data_in),
        .valid_bytes  (valid_bytes),
        .ready        (ready),
        .busy         (busy),
        .ghash_result (ghash_result),
        .ghash_done   (ghash_done)
    );

    initial begin
        clk = 1'b0;
        forever #5 clk = ~clk;
    end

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

    task start_message;
        input [127:0] h_val;
        begin
            @(negedge clk);
            h_in      = h_val;
            msg_start = 1'b1;
            @(posedge clk);
            #1;
            record_check((ready === 1'b1) && (busy === 1'b0) &&
                         (ghash_result === 128'h0) && (ghash_done === 1'b0));
            @(negedge clk);
            msg_start = 1'b0;
            h_in      = 128'h0;
        end
    endtask

    task send_aad_block;
        input [127:0] blk;
        input [4:0]   nbytes;
        integer       cyc;
        begin
            @(negedge clk);
            data_in     = blk;
            valid_bytes = nbytes;
            aad_valid   = 1'b1;
            @(posedge clk);
            #1;
            record_check((ready === 1'b0) && (busy === 1'b1) && (ghash_done === 1'b0));
            @(negedge clk);
            aad_valid   = 1'b0;
            data_in     = 128'h0;
            valid_bytes = 5'd0;

            for (cyc = 0; cyc < 200; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (ready === 1'b1) begin
                    cyc = 200;
                end
            end
            record_check((ready === 1'b1) && (busy === 1'b0) && (ghash_done === 1'b0));
        end
    endtask

    task send_ct_block;
        input [127:0] blk;
        input [4:0]   nbytes;
        integer       cyc;
        begin
            @(negedge clk);
            data_in     = blk;
            valid_bytes = nbytes;
            ct_valid    = 1'b1;
            @(posedge clk);
            #1;
            record_check((ready === 1'b0) && (busy === 1'b1) && (ghash_done === 1'b0));
            @(negedge clk);
            ct_valid    = 1'b0;
            data_in     = 128'h0;
            valid_bytes = 5'd0;

            for (cyc = 0; cyc < 200; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (ready === 1'b1) begin
                    cyc = 200;
                end
            end
            record_check((ready === 1'b1) && (busy === 1'b0) && (ghash_done === 1'b0));
        end
    endtask

    task finish_message;
        input [127:0] exp_s;
        input         verbose;
        integer       cyc;
        begin
            @(negedge clk);
            finalize = 1'b1;
            @(posedge clk);
            #1;
            record_check((ready === 1'b0) && (busy === 1'b1) && (ghash_done === 1'b0));
            @(negedge clk);
            finalize = 1'b0;

            for (cyc = 0; cyc < 200; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (ghash_done === 1'b1) begin
                    cyc = 200;
                end
            end

            if ((ghash_done === 1'b1) && (ready === 1'b1) && (busy === 1'b0) &&
                (ghash_result === exp_s)) begin
                record_check(1'b1);
                if (verbose) begin
                    $display("  [GHASH DONE] S=128'h%h (exp=128'h%h)", ghash_result, exp_s);
                end
            end else begin
                record_check(1'b0);
                $display("FAIL finalize: done=%b ready=%b busy=%b got=128'h%h exp=128'h%h",
                         ghash_done, ready, busy, ghash_result, exp_s);
            end

            // Verify ghash_done returns low on idle cycle
            @(posedge clk);
            #1;
            record_check((ghash_done === 1'b0) && (ghash_result === exp_s));
        end
    endtask

    initial begin
        rst         = 1'b1;
        msg_start   = 1'b0;
        h_in        = 128'h0;
        aad_valid   = 1'b0;
        ct_valid    = 1'b0;
        finalize    = 1'b0;
        data_in     = 128'h0;
        valid_bytes = 5'd0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        h_tc16     = 128'hacbef205_79b4b8eb_ce889bac_8732dad7;
        ek_j0_tc14 = 128'hfd2caa16_a5832e76_aa132c14_53eeda7e;

        @(posedge clk);
        @(posedge clk);
        #1;
        record_check((ready === 1'b1) && (busy === 1'b0) &&
                     (ghash_result === 128'h0) && (ghash_done === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        // 1. Live Example A: NIST SP 800-38D Test Case 16
        //    (20-byte AAD + 60-byte CT, non-zero garbage in masked trailing bytes)
        $display("=== GHASH Controller Examples in Action ===");
        $display("[NIST SP 800-38D TC16: 20B AAD + 60B CT + Length Block]");
        start_message(h_tc16);
        send_aad_block(128'hfeedface_deadbeef_feedface_deadbeef, 5'd16);
        send_aad_block(128'habaddad2_ffffffff_ffffffff_ffffffff, 5'd4);
        send_ct_block(128'h522dc1f0_99567d07_f47f37a3_2a84427d, 5'd16);
        send_ct_block(128'h643a8cdc_bfe5c0c9_7598a2bd_2555d1aa, 5'd16);
        send_ct_block(128'h8cb08e48_590dbb3d_a7b08b10_56828838, 5'd16);
        send_ct_block(128'hc5f61e63_93ba7a0a_bcc9f662_deadbeef, 5'd12);
        finish_message(128'h8bd0c4d8_aacd391e_67cca447_e8c38f65, 1'b1);
        record_check((ghash_result ^ ek_j0_tc14) === 128'h76fc6ece_0f4e1768_cddf8853_bb2d551b);
        $display("  [TC16 Tag Check] S ^ E_K(J0) = 128'h%h (exp=128'h76fc6ece0f4e1768cddf8853bb2d551b)",
                 ghash_result ^ ek_j0_tc14);

        // 2. Live Example B: NIST SP 800-38D Test Case 14 (0 AAD + 64B CT)
        $display("[NIST SP 800-38D TC14: 0B AAD + 64B CT + Length Block]");
        start_message(h_tc16);
        send_ct_block(128'h522dc1f0_99567d07_f47f37a3_2a84427d, 5'd16);
        send_ct_block(128'h643a8cdc_bfe5c0c9_7598a2bd_2555d1aa, 5'd16);
        send_ct_block(128'h8cb08e48_590dbb3d_a7b08b10_56828838, 5'd16);
        send_ct_block(128'hc5f61e63_93ba7a0a_bcc9f662_898015ad, 5'd16);
        finish_message(128'h4db870d3_7cb75fcb_46097c36_230d1612, 1'b1);
        record_check((ghash_result ^ ek_j0_tc14) === 128'hb094dac5_d93471bd_ec1a5022_70e3cc6c);
        $display("  [TC14 Tag Check] S ^ E_K(J0) = 128'h%h (exp=128'hb094dac5d93471bdec1a502270e3cc6c)",
                 ghash_result ^ ek_j0_tc14);

        // 3. NIST SP 800-38D Test Case 13 (0 AAD + 0 CT empty message)
        start_message(128'hdc95c078_a2408989_ad48a214_92842087);
        finish_message(128'h00000000_00000000_00000000_00000000, 1'b0);

        // 4. AAD-only 7-byte block + zero-byte valid_bytes ignore check
        start_message(h_tc16);
        // Zero-byte aad_valid must stay in ST_IDLE and be ignored
        @(negedge clk);
        data_in     = 128'hffffffff_ffffffff_ffffffff_ffffffff;
        valid_bytes = 5'd0;
        aad_valid   = 1'b1;
        @(posedge clk);
        #1;
        record_check((ready === 1'b1) && (busy === 1'b0) && (ghash_result === 128'h0));
        @(negedge clk);
        aad_valid = 1'b0;

        send_aad_block(128'h11223344_556677aa_bbbbcccc_ddddeeee, 5'd7);
        finish_message(128'hd9a95f25_2f7472af_5829ff93_39fb1f28, 1'b0);

        // 5. Mid-message abort via msg_start & synchronous rst recovery
        start_message(h_tc16);
        @(negedge clk);
        data_in     = 128'h12345678_9abcdef0_12345678_9abcdef0;
        valid_bytes = 5'd16;
        aad_valid   = 1'b1;
        @(posedge clk);
        @(negedge clk);
        aad_valid = 1'b0;
        repeat (20) @(posedge clk);
        // Abort and immediately start empty message -> must yield 0
        start_message(h_tc16);
        finish_message(128'h00000000_00000000_00000000_00000000, 1'b0);

        // Synchronous rst mid-hash
        start_message(h_tc16);
        @(negedge clk);
        data_in     = 128'h01020304_05060708_090a0b0c_0d0e0f10;
        valid_bytes = 5'd16;
        ct_valid    = 1'b1;
        @(posedge clk);
        @(negedge clk);
        ct_valid = 1'b0;
        repeat (15) @(posedge clk);
        @(negedge clk);
        rst = 1'b1;
        @(posedge clk);
        #1;
        record_check((ready === 1'b1) && (busy === 1'b0) &&
                     (ghash_result === 128'h0) && (ghash_done === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        $display("----------------------------------------");
        $display("GHASH Controller Test Summary");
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
