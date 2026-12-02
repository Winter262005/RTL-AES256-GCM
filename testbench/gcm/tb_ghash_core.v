// ============================================================================
// Testbench: tb_ghash_core
// Description:
//   Self-checking Verilog-2005 testbench for ghash_core.
//   Verifies:
//     1. Live examples in action: full NIST SP 800-38D Test Case 14 GHASH
//        chain (4 ciphertext blocks + length block -> S) and Test Case 16
//        GHASH chain (2 AAD + 4 ciphertext + length block -> S).
//     2. Message isolation via clear=1 between messages.
//     3. Back-to-back block submission on block_done=1 and early input clear.
//     4. Mid-accumulation clear abort and synchronous rst recovery.
//     5. Multi-block chained sweep against an independent GHASH oracle.
// ============================================================================

module tb_ghash_core;

    reg          clk;
    reg          rst;
    reg          clear;
    reg          block_valid;
    reg  [127:0] h_in;
    reg  [127:0] data_block;
    wire [127:0] ghash_out;
    wire         busy;
    wire         block_done;

    reg  [127:0] ref_y;
    reg  [127:0] test_h;
    reg  [127:0] test_blk;
    reg  [7:0]   b_val;
    integer      blk_idx;
    integer      i;
    integer      tmp;
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    ghash_core dut (
        .clk         (clk),
        .rst         (rst),
        .clear       (clear),
        .block_valid (block_valid),
        .h_in        (h_in),
        .data_block  (data_block),
        .ghash_out   (ghash_out),
        .busy        (busy),
        .block_done  (block_done)
    );

    initial begin
        clk = 1'b0;
        forever #5 clk = ~clk;
    end

    // Independent NIST SP 800-38D Algorithm 1 + Algorithm 2 reference step
    task compute_expected_ghash_step;
        input  [127:0] y_prev;
        input  [127:0] x_blk;
        input  [127:0] h_val;
        output [127:0] y_next;
        reg    [127:0] a;
        reg    [127:0] z;
        reg    [127:0] v;
        integer        bit_i;
        begin
            a = y_prev ^ x_blk;
            z = 128'h0;
            v = h_val;
            for (bit_i = 0; bit_i < 128; bit_i = bit_i + 1) begin
                if (a[127 - bit_i]) begin
                    z = z ^ v;
                end
                if (v[0]) begin
                    v = ({1'b0, v[127:1]} ^ 128'he1000000_00000000_00000000_00000000);
                end else begin
                    v = {1'b0, v[127:1]};
                end
            end
            y_next = z;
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

    task clear_ghash;
        begin
            @(negedge clk);
            clear = 1'b1;
            @(posedge clk);
            #1;
            record_check((ghash_out === 128'h0) && (busy === 1'b0) && (block_done === 1'b0));
            @(negedge clk);
            clear = 1'b0;
            ref_y = 128'h0;
        end
    endtask

    task feed_ghash_block;
        input [127:0] blk;
        input [127:0] h_key;
        input [127:0] exp_y;
        input         clear_inputs_early;
        input         verbose;
        integer       cyc;
        begin
            @(negedge clk);
            data_block  = blk;
            h_in        = h_key;
            block_valid = 1'b1;

            @(posedge clk);
            #1;
            record_check((busy === 1'b1) && (block_done === 1'b0));

            @(negedge clk);
            block_valid = 1'b0;
            if (clear_inputs_early) begin
                data_block = 128'h0;
                h_in       = 128'h0;
            end

            for (cyc = 1; cyc <= 128; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                record_check((busy === 1'b1) && (block_done === 1'b0));
            end

            // Cycle 129: ghash_out updates, busy drops, block_done pulses high
            @(posedge clk);
            #1;
            if ((block_done === 1'b1) && (busy === 1'b0) && (ghash_out === exp_y)) begin
                record_check(1'b1);
                if (verbose) begin
                    $display("  [GHASH PASS] blk=128'h%h -> Y=128'h%h (exp=128'h%h)",
                             blk, ghash_out, exp_y);
                end
            end else begin
                record_check(1'b0);
                $display("FAIL ghash: done=%b busy=%b got=128'h%h exp=128'h%h",
                         block_done, busy, ghash_out, exp_y);
            end
            ref_y = exp_y;
        end
    endtask

    initial begin
        rst         = 1'b1;
        clear       = 1'b0;
        block_valid = 1'b0;
        h_in        = 128'h0;
        data_block  = 128'h0;
        ref_y       = 128'h0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        @(posedge clk);
        @(posedge clk);
        #1;
        record_check((ghash_out === 128'h0) && (busy === 1'b0) && (block_done === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        // 1. Live Example A: Full NIST SP 800-38D Test Case 14 GHASH Chain
        $display("=== GHASH Core Examples in Action ===");
        $display("[NIST SP 800-38D TC14 GHASH Chain]");
        test_h = 128'hacbef205_79b4b8eb_ce889bac_8732dad7;
        clear_ghash();
        feed_ghash_block(128'h522dc1f0_99567d07_f47f37a3_2a84427d, test_h, 128'hfcbefb78_635d598e_ddaf9823_10670f35, 1'b1, 1'b1);
        feed_ghash_block(128'h643a8cdc_bfe5c0c9_7598a2bd_2555d1aa, test_h, 128'h29de8123_09d3116a_6eff7ec8_44484f3e, 1'b0, 1'b1);
        feed_ghash_block(128'h8cb08e48_590dbb3d_a7b08b10_56828838, test_h, 128'h45fad9de_eda9ea56_1b8f199c_3613845b, 1'b0, 1'b1);
        feed_ghash_block(128'hc5f61e63_93ba7a0a_bcc9f662_898015ad, test_h, 128'hed95f8e1_64bf3213_febc740f_0bd9c6af, 1'b0, 1'b1);
        feed_ghash_block(128'h00000000_00000000_00000000_00000200, test_h, 128'h4db870d3_7cb75fcb_46097c36_230d1612, 1'b0, 1'b1);

        // Verify block_done drops low on idle cycle while ghash_out remains valid
        @(posedge clk);
        #1;
        record_check((block_done === 1'b0) && (busy === 1'b0) &&
                     (ghash_out === 128'h4db870d3_7cb75fcb_46097c36_230d1612));

        // 2. Live Example B: Full NIST SP 800-38D Test Case 16 GHASH Chain (AAD + CT + LEN)
        $display("[NIST SP 800-38D TC16 GHASH Chain]");
        clear_ghash();
        feed_ghash_block(128'hfeedface_deadbeef_feedface_deadbeef, test_h, 128'h5165d242_c2592c0a_6375e262_2cf925d2, 1'b0, 1'b1);
        feed_ghash_block(128'habaddad2_00000000_00000000_00000000, test_h, 128'h8efa30ce_83298b85_fe71abef_c0cdd01d, 1'b0, 1'b0);
        feed_ghash_block(128'h522dc1f0_99567d07_f47f37a3_2a84427d, test_h, 128'habe07e0b_b6235417_7480b550_f9f6cdcc, 1'b0, 1'b0);
        feed_ghash_block(128'h643a8cdc_bfe5c0c9_7598a2bd_2555d1aa, test_h, 128'h3978e4f1_41b95f3b_4699756b_1c3c2082, 1'b0, 1'b0);
        feed_ghash_block(128'h8cb08e48_590dbb3d_a7b08b10_56828838, test_h, 128'h8abf3c48_901debe7_6837d8a0_5c7d6e87, 1'b0, 1'b0);
        feed_ghash_block(128'hc5f61e63_93ba7a0a_bcc9f662_00000000, test_h, 128'h9249beaf_520c48b9_12fa120b_bf391dc8, 1'b0, 1'b0);
        feed_ghash_block(128'h00000000_000000a0_00000000_000001e0, test_h, 128'h8bd0c4d8_aacd391e_67cca447_e8c38f65, 1'b0, 1'b1);

        // 3. Mid-accumulation clear abort check (clear asserted at cycle 25)
        @(negedge clk);
        data_block  = 128'hffffffff_ffffffff_ffffffff_ffffffff;
        h_in        = test_h;
        block_valid = 1'b1;
        @(posedge clk);
        @(negedge clk);
        block_valid = 1'b0;
        repeat (25) @(posedge clk);
        clear_ghash();

        // Confirm clean accumulation immediately after mid-run clear
        feed_ghash_block(128'h522dc1f0_99567d07_f47f37a3_2a84427d, test_h, 128'hfcbefb78_635d598e_ddaf9823_10670f35, 1'b0, 1'b0);

        // 4. Synchronous rst recovery mid-accumulation
        @(negedge clk);
        data_block  = 128'h11223344_55667788_99aabbcc_ddeeff00;
        h_in        = test_h;
        block_valid = 1'b1;
        @(posedge clk);
        @(negedge clk);
        block_valid = 1'b0;
        repeat (15) @(posedge clk);
        @(negedge clk);
        rst = 1'b1;
        @(posedge clk);
        #1;
        record_check((ghash_out === 128'h0) && (busy === 1'b0) && (block_done === 1'b0));
        @(negedge clk);
        rst   = 1'b0;
        ref_y = 128'h0;

        // 5. Multi-block chained sweep (8 blocks under alternate H)
        test_h = 128'hdc95c078_a2408989_ad48a214_92842087;
        for (blk_idx = 0; blk_idx < 8; blk_idx = blk_idx + 1) begin
            test_blk = 128'h0;
            for (i = 0; i < 16; i = i + 1) begin
                tmp      = (blk_idx * 41) + (i * 17) + 9;
                b_val    = tmp[7:0];
                test_blk = {test_blk[119:0], b_val};
            end
            compute_expected_ghash_step(ref_y, test_blk, test_h, ref_y);
            feed_ghash_block(test_blk, test_h, ref_y, 1'b0, 1'b0);
        end

        $display("----------------------------------------");
        $display("GHASH Core Test Summary");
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
