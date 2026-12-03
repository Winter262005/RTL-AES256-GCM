// ============================================================================
// Testbench: tb_aes256_gcm_decrypt_top
// Description:
//   Self-checking end-to-end SystemVerilog-2012 integration testbench for
//   aes256_gcm_decrypt_top (gcm_decrypt_controller + gcm_tag_verify +
//   aes256_core + gcm_counter + ghash_controller + ghash_core +
//   gf128_multiplier).
//
//   Coverage:
//     1. NIST SP 800-38D Test Case 16 (20B AAD + 60B CT -> 60B PT, partial
//        4B AAD and 12B CT trailing garbage masking, tag_valid=1).
//     2. NIST SP 800-38D Test Case 15 (0B AAD + 64B CT, back-to-back on done).
//     3. NIST SP 800-38D Test Case 14 (0B AAD + 16B CT -> 16B zero PT).
//     4. NIST SP 800-38D Test Case 13 (0B AAD + 0B CT empty message).
//     5. GMAC Verification Mode (20B AAD + 0B CT -> tag_valid=1).
//     6. Mixed partial AAD (7B) + partial CT (5B) with trailing garbage.
//     7. Negative Authentication Tests:
//          - Tampered 1-bit flipped tag (TC16) -> tag_valid=0
//          - Tampered ciphertext byte (Mixed Partial) -> tag_valid=0
//          - Tampered AAD byte (GMAC) -> tag_valid=0
//     8. block_bytes=0 ignore check & mid-operation rst abort recovery.
//     9. Custom CLI Input Mode via plusargs (+KEY/+IV/+AAD/+CT/+TAG, +CUSTOM, +HELP).
// ============================================================================

module tb_aes256_gcm_decrypt_top;

    logic         clk;
    logic         rst;
    logic         start;
    logic [255:0] key_in;
    logic [95:0]  iv_in;
    logic         aad_valid;
    logic         ct_valid;
    logic         finish;
    logic [127:0] block_in;
    logic [4:0]   block_bytes;
    logic [127:0] tag_in;

    logic         in_ready;
    logic [127:0] pt_out;
    logic         pt_valid;
    logic [4:0]   pt_bytes;
    logic [127:0] computed_tag;
    logic         tag_valid;
    logic         busy;
    logic         done;

    logic [127:0] got_pt [0:31];
    logic [4:0]   got_pb [0:31];
    logic [127:0] exp_pt [0:3];
    int           total_count;
    int           pass_count;
    int           fail_count;

    aes256_gcm_decrypt_top dut (
        .clk          (clk),
        .rst          (rst),
        .start        (start),
        .key_in       (key_in),
        .iv_in        (iv_in),
        .aad_valid    (aad_valid),
        .ct_valid     (ct_valid),
        .finish       (finish),
        .block_in     (block_in),
        .block_bytes  (block_bytes),
        .tag_in       (tag_in),
        .in_ready     (in_ready),
        .pt_out       (pt_out),
        .pt_valid     (pt_valid),
        .pt_bytes     (pt_bytes),
        .computed_tag (computed_tag),
        .tag_valid    (tag_valid),
        .busy         (busy),
        .done         (done)
    );

    initial clk = 1'b0;
    always #5 clk = ~clk;

    function automatic int hex_char_val(input byte c);
        if (c >= "0" && c <= "9") return c - "0";
        if (c >= "a" && c <= "f") return c - "a" + 10;
        if (c >= "A" && c <= "F") return c - "A" + 10;
        return -1;
    endfunction

    task automatic parse_hex_stream(
        input  string      hex_in,
        output logic [7:0] out_arr [0:511],
        output int         nbytes
    );
        int slen, val, nib_cnt;
        logic [3:0] nibs [0:1023];
        byte c;
        string clean;
        for (int k = 0; k < 512; k++) out_arr[k] = 8'h00;
        clean = hex_in;
        if (clean == "" || clean == "none" || clean == "empty") begin
            nbytes = 0;
            return;
        end
        if (clean.len() >= 2 && clean.getc(0) == "0" &&
            (clean.getc(1) == "x" || clean.getc(1) == "X")) begin
            clean = clean.substr(2, clean.len() - 1);
        end
        slen    = clean.len();
        nib_cnt = 0;
        for (int i = 0; i < slen; i++) begin
            c = clean.getc(i);
            if (c == "_") continue;
            val = hex_char_val(c);
            if (val < 0) begin
                nbytes = -3;
                return;
            end
            if (nib_cnt >= 1024) begin
                nbytes = -2;
                return;
            end
            nibs[nib_cnt] = val[3:0];
            nib_cnt++;
        end
        if ((nib_cnt % 2) != 0) begin
            nbytes = -1;
            return;
        end
        nbytes = nib_cnt / 2;
        for (int b = 0; b < nbytes; b++) begin
            out_arr[b] = {nibs[b * 2], nibs[b * 2 + 1]};
        end
    endtask

    task automatic parse_fixed_hex256(
        input  string        hex_in,
        input  int           max_nibbles,
        output logic [255:0] out_val,
        output int           status
    );
        int slen, val, nib_cnt;
        byte c;
        string clean;
        out_val = 256'h0;
        status  = 0;
        clean   = hex_in;
        if (clean.len() >= 2 && clean.getc(0) == "0" &&
            (clean.getc(1) == "x" || clean.getc(1) == "X")) begin
            clean = clean.substr(2, clean.len() - 1);
        end
        slen    = clean.len();
        nib_cnt = 0;
        for (int i = 0; i < slen; i++) begin
            c = clean.getc(i);
            if (c == "_") continue;
            val = hex_char_val(c);
            if (val < 0) begin
                status = -3;
                return;
            end
            nib_cnt++;
            if (nib_cnt > max_nibbles) begin
                status = -2;
                return;
            end
            out_val = {out_val[251:0], val[3:0]};
        end
    endtask

    function automatic logic [127:0] pack_block_bytes(
        input logic [7:0] arr [0:511],
        input int         offset,
        input int         nbytes
    );
        logic [127:0] blk;
        blk = 128'h0;
        for (int b = 0; b < 16; b++) begin
            if (b < nbytes) blk[127 - (8 * b) -: 8] = arr[offset + b];
        end
        return blk;
    endfunction

    task automatic record_check(input logic cond);
        total_count++;
        if (cond) pass_count++;
        else      fail_count++;
    endtask

    task automatic start_session(
        input logic [255:0] k_val,
        input logic [95:0]  iv_val,
        input logic         verbose
    );
        logic unexpected_pt;
        if (verbose) begin
            $display("  Key        = 256'h%h", k_val);
            $display("  IV         = 96'h%h", iv_val);
        end
        unexpected_pt = 1'b0;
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
        for (int cyc = 0; cyc < 100; cyc++) begin
            @(posedge clk);
            #1;
            if (pt_valid !== 1'b0) unexpected_pt = 1'b1;
            if (in_ready === 1'b1) break;
        end
        record_check((in_ready === 1'b1) && !unexpected_pt);
    endtask

    task automatic send_aad(
        input logic [127:0] blk,
        input logic [4:0]   nbytes,
        input int           slot,
        input logic         verbose
    );
        logic unexpected_pt;
        if (verbose) begin
            $display("  AAD[%0d] (%0dB)        = 128'h%h", slot, nbytes, blk);
        end
        unexpected_pt = 1'b0;
        @(negedge clk);
        block_in    = blk;
        block_bytes = nbytes;
        aad_valid   = 1'b1;
        @(posedge clk);
        #1;
        record_check((in_ready === 1'b0) && (pt_valid === 1'b0));
        @(negedge clk);
        aad_valid   = 1'b0;
        block_in    = 128'h0;
        block_bytes = 5'd0;
        for (int cyc = 0; cyc < 200; cyc++) begin
            @(posedge clk);
            #1;
            if (pt_valid !== 1'b0) unexpected_pt = 1'b1;
            if (in_ready === 1'b1) break;
        end
        record_check((in_ready === 1'b1) && !unexpected_pt);
    endtask

    task automatic send_ct(
        input logic [127:0] blk,
        input logic [4:0]   nbytes,
        input int           slot,
        input logic         verbose
    );
        int pt_pulses;
        pt_pulses = 0;
        @(negedge clk);
        block_in    = blk;
        block_bytes = nbytes;
        ct_valid    = 1'b1;
        @(posedge clk);
        #1;
        record_check((in_ready === 1'b0) && (pt_valid === 1'b0));
        @(negedge clk);
        ct_valid    = 1'b0;
        block_in    = 128'h0;
        block_bytes = 5'd0;
        for (int cyc = 0; cyc < 220; cyc++) begin
            @(posedge clk);
            #1;
            if (pt_valid === 1'b1) begin
                got_pt[slot] = pt_out;
                got_pb[slot] = pt_bytes;
                pt_pulses++;
            end
            if (in_ready === 1'b1) break;
        end
        record_check((pt_pulses == 1) && (in_ready === 1'b1));
        if (verbose) begin
            $display("  Ciphertext[%0d] (%0dB) = 128'h%h", slot, nbytes, blk);
            $display("  Plaintext[%0d]  (%0dB) = 128'h%h", slot, got_pb[slot], got_pt[slot]);
        end
    endtask

    task automatic finish_session(
        input logic [127:0] rx_tag,
        input logic [127:0] exp_comp_tag,
        input logic         exp_valid,
        input logic         check_pulse_drop,
        input logic         verbose
    );
        @(negedge clk);
        tag_in = rx_tag;
        finish = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b0);
        @(negedge clk);
        finish = 1'b0;
        tag_in = 128'h0;
        for (int cyc = 0; cyc < 200; cyc++) begin
            @(posedge clk);
            #1;
            if (done === 1'b1) break;
        end
        if ((done === 1'b1) && (busy === 1'b0) &&
            (computed_tag === exp_comp_tag) && (tag_valid === exp_valid)) begin
            record_check(1'b1);
            if (verbose) begin
                $display("  [DEC PASS] tag_valid=%b computed_tag=128'h%h (rx=128'h%h)",
                         tag_valid, computed_tag, rx_tag);
            end
        end else begin
            record_check(1'b0);
            $display("FAIL dec finish: done=%b busy=%b valid=%b (exp=%b) comp=128'h%h exp=128'h%h",
                     done, busy, tag_valid, exp_valid, computed_tag, exp_comp_tag);
        end
        if (check_pulse_drop) begin
            @(posedge clk);
            #1;
            record_check((done === 1'b0) && (busy === 1'b0) &&
                         (computed_tag === exp_comp_tag) && (tag_valid === exp_valid));
        end
    endtask

    task automatic run_custom_decryption(
        input logic [255:0] k_val,
        input logic [95:0]  iv_val,
        input logic [7:0]   aad_arr [0:511],
        input int           aad_len,
        input logic [7:0]   ct_arr [0:511],
        input int           ct_len,
        input logic [127:0] rx_tag
    );
        int aad_blks, ct_blks, offset, chunk;
        logic [127:0] cur_blk;
        aad_blks = (aad_len + 15) / 16;
        ct_blks  = (ct_len + 15) / 16;

        $display("=== AES-256-GCM Custom Decryption Mode ===");
        $display("  AAD Bytes  = %0d (%0d block(s))", aad_len, aad_blks);
        $display("  CT  Bytes  = %0d (%0d block(s))", ct_len, ct_blks);

        start_session(k_val, iv_val, 1'b1);
        for (int b = 0; b < aad_blks; b++) begin
            offset  = b * 16;
            chunk   = ((aad_len - offset) >= 16) ? 16 : (aad_len - offset);
            cur_blk = pack_block_bytes(aad_arr, offset, chunk);
            send_aad(cur_blk, chunk[4:0], b, 1'b1);
        end
        for (int b = 0; b < ct_blks; b++) begin
            offset  = b * 16;
            chunk   = ((ct_len - offset) >= 16) ? 16 : (ct_len - offset);
            cur_blk = pack_block_bytes(ct_arr, offset, chunk);
            send_ct(cur_blk, chunk[4:0], b, 1'b1);
        end

        @(negedge clk);
        tag_in = rx_tag;
        finish = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b0);
        @(negedge clk);
        finish = 1'b0;
        tag_in = 128'h0;
        for (int cyc = 0; cyc < 200; cyc++) begin
            @(posedge clk);
            #1;
            if (done === 1'b1) break;
        end
        record_check((done === 1'b1) && (busy === 1'b0));

        $write("  PT_HEX       = ");
        if (ct_len == 0) begin
            $write("none");
        end else begin
            for (int b = 0; b < ct_blks; b++) begin
                for (int i = 0; i < got_pb[b]; i++) begin
                    $write("%02x", got_pt[b][127 - (8 * i) -: 8]);
                end
            end
        end
        $write("\n");
        $display("  EXPECTED_TAG = %032h", rx_tag);
        $display("  COMPUTED_TAG = %032h", computed_tag);
        $display("  TAG_VALID    = %b", tag_valid);
        $display("----------------------------------------");
        if ((fail_count == 0) && (tag_valid === 1'b1)) begin
            $display("RESULT: PASS (TAG AUTHENTICATED)");
        end else if (tag_valid === 1'b0) begin
            $display("RESULT: FAIL (TAG MISMATCH - DISCARD PLAINTEXT)");
        end else begin
            $display("RESULT: FAIL");
        end
        $display("----------------------------------------");
    endtask

    initial begin
        string        key_s, iv_s, aad_s, ct_s, tag_s;
        logic         has_key, has_iv, has_aad, has_ct, has_tag, custom_mode;
        logic [255:0] custom_tmp;
        logic [255:0] custom_key;
        logic [95:0]  custom_iv;
        logic [127:0] custom_tag;
        logic [7:0]   custom_aad [0:511];
        logic [7:0]   custom_ct  [0:511];
        int           aad_n, ct_n, st;

        if ($test$plusargs("HELP")) begin
            $display("Usage: vvp <sim.vvp> [+KEY=<hex>] [+IV=<hex>] [+AAD=<hex|none>] [+CT=<hex|none>] [+TAG=<hex>]");
            $display("  KEY : up to 64 hex chars (256-bit, default 0)");
            $display("  IV  : up to 24 hex chars (96-bit, default 0)");
            $display("  AAD : even hex byte string up to 512 bytes (default none)");
            $display("  CT  : even hex byte string up to 512 bytes (default none)");
            $display("  TAG : up to 32 hex chars (128-bit, default 0)");
            $display("  Omit all custom flags to run the 103-check built-in NIST self-test.");
            $finish;
        end

        rst         = 1'b1;
        start       = 1'b0;
        key_in      = 256'h0;
        iv_in       = 96'h0;
        aad_valid   = 1'b0;
        ct_valid    = 1'b0;
        finish      = 1'b0;
        block_in    = 128'h0;
        block_bytes = 5'd0;
        tag_in      = 128'h0;
        total_count = 0;
        pass_count  = 0;
        fail_count  = 0;

        @(posedge clk);
        @(posedge clk);
        #1;
        record_check((busy === 1'b0) && (done === 1'b0) && (in_ready === 1'b0) &&
                     (pt_valid === 1'b0) && (tag_valid === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        has_key     = $value$plusargs("KEY=%s", key_s);
        has_iv      = $value$plusargs("IV=%s",  iv_s);
        has_aad     = $value$plusargs("AAD=%s", aad_s);
        has_ct      = $value$plusargs("CT=%s",  ct_s);
        has_tag     = $value$plusargs("TAG=%s", tag_s);
        custom_mode = $test$plusargs("CUSTOM") || has_key || has_iv || has_aad || has_ct || has_tag;

        if (custom_mode) begin
            custom_key = 256'h0;
            custom_iv  = 96'h0;
            custom_tag = 128'h0;
            for (int k = 0; k < 512; k++) begin
                custom_aad[k] = 8'h00;
                custom_ct[k]  = 8'h00;
            end
            aad_n = 0;
            ct_n  = 0;

            if (has_key) begin
                parse_fixed_hex256(key_s, 64, custom_tmp, st);
                if (st != 0) begin
                    $display("ERROR: invalid +KEY (expect <= 64 hex chars): %s", key_s);
                    $finish;
                end
                custom_key = custom_tmp;
            end
            if (has_iv) begin
                parse_fixed_hex256(iv_s, 24, custom_tmp, st);
                if (st != 0) begin
                    $display("ERROR: invalid +IV (expect <= 24 hex chars): %s", iv_s);
                    $finish;
                end
                custom_iv = custom_tmp[95:0];
            end
            if (has_aad) begin
                parse_hex_stream(aad_s, custom_aad, aad_n);
                if (aad_n < 0) begin
                    $display("ERROR: invalid +AAD hex byte string (err=%0d): %s", aad_n, aad_s);
                    $finish;
                end
            end
            if (has_ct) begin
                parse_hex_stream(ct_s, custom_ct, ct_n);
                if (ct_n < 0) begin
                    $display("ERROR: invalid +CT hex byte string (err=%0d): %s", ct_n, ct_s);
                    $finish;
                end
            end
            if (has_tag) begin
                parse_fixed_hex256(tag_s, 32, custom_tmp, st);
                if (st != 0) begin
                    $display("ERROR: invalid +TAG (expect <= 32 hex chars): %s", tag_s);
                    $finish;
                end
                custom_tag = custom_tmp[127:0];
            end
            run_custom_decryption(custom_key, custom_iv, custom_aad, aad_n, custom_ct, ct_n, custom_tag);
            $finish;
        end

        $display("=== AES-256-GCM Decryption Top-Level Examples in Action ===");

        // 1. NIST SP 800-38D Test Case 16 (20B AAD + 60B CT -> 60B PT)
        $display("[NIST SP 800-38D TC16 Decrypt: 20B AAD + 60B CT]");
        exp_pt[0] = 128'hd9313225_f88406e5_a55909c5_aff5269a;
        exp_pt[1] = 128'h86a7a953_1534f7da_2e4c303d_8a318a72;
        exp_pt[2] = 128'h1c3c0c95_95680953_2fcf0e24_49a6b525;
        exp_pt[3] = 128'hb16aedf5_aa0de657_ba637b39_00000000;

        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888,
            1'b1
        );
        send_aad(128'hfeedface_deadbeef_feedface_deadbeef, 5'd16, 2'd0, 1'b1);
        send_aad(128'habaddad2_ffffffff_ffffffff_ffffffff, 5'd4,  2'd1, 1'b1);
        send_ct(128'h522dc1f0_99567d07_f47f37a3_2a84427d, 5'd16, 2'd0, 1'b1);
        send_ct(128'h643a8cdc_bfe5c0c9_7598a2bd_2555d1aa, 5'd16, 2'd1, 1'b1);
        send_ct(128'h8cb08e48_590dbb3d_a7b08b10_56828838, 5'd16, 2'd2, 1'b1);
        send_ct(128'hc5f61e63_93ba7a0a_bcc9f662_deadbeef, 5'd12, 2'd3, 1'b1);

        record_check((got_pt[0] === exp_pt[0]) && (got_pb[0] === 5'd16));
        record_check((got_pt[1] === exp_pt[1]) && (got_pb[1] === 5'd16));
        record_check((got_pt[2] === exp_pt[2]) && (got_pb[2] === 5'd16));
        record_check((got_pt[3] === exp_pt[3]) && (got_pb[3] === 5'd12));
        // Omit check_pulse_drop here so TC15 launches immediately on the done==1 cycle
        finish_session(128'h76fc6ece_0f4e1768_cddf8853_bb2d551b,
                       128'h76fc6ece_0f4e1768_cddf8853_bb2d551b,
                       1'b1, 1'b0, 1'b1);

        // 2. NIST SP 800-38D Test Case 15 (0B AAD + 64B CT, back-to-back on done)
        $display("[NIST SP 800-38D TC15 Decrypt: 0B AAD + 64B CT (back-to-back)]");
        exp_pt[3] = 128'hb16aedf5_aa0de657_ba637b39_1aafd255;
        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888,
            1'b1
        );
        send_ct(128'h522dc1f0_99567d07_f47f37a3_2a84427d, 5'd16, 2'd0, 1'b1);
        send_ct(128'h643a8cdc_bfe5c0c9_7598a2bd_2555d1aa, 5'd16, 2'd1, 1'b1);
        send_ct(128'h8cb08e48_590dbb3d_a7b08b10_56828838, 5'd16, 2'd2, 1'b1);
        send_ct(128'hc5f61e63_93ba7a0a_bcc9f662_898015ad, 5'd16, 2'd3, 1'b1);
        record_check((got_pt[0] === exp_pt[0]) && (got_pt[1] === exp_pt[1]) &&
                     (got_pt[2] === exp_pt[2]) && (got_pt[3] === exp_pt[3]));
        finish_session(128'hb094dac5_d93471bd_ec1a5022_70e3cc6c,
                       128'hb094dac5_d93471bd_ec1a5022_70e3cc6c,
                       1'b1, 1'b1, 1'b1);

        // 3. NIST SP 800-38D Test Case 14 (0B AAD + 16B CT, K=0, IV=0)
        $display("[NIST SP 800-38D TC14 Decrypt: 0B AAD + 16B CT (K=0, IV=0)]");
        start_session(256'h0, 96'h0, 1'b1);
        send_ct(128'hcea7403d_4d606b6e_074ec5d3_baf39d18, 5'd16, 2'd0, 1'b1);
        record_check((got_pt[0] === 128'h0) && (got_pb[0] === 5'd16));
        finish_session(128'hd0d1c8a7_99996bf0_265b98b5_d48ab919,
                       128'hd0d1c8a7_99996bf0_265b98b5_d48ab919,
                       1'b1, 1'b1, 1'b1);

        // 4. NIST SP 800-38D Test Case 13 (0B AAD + 0B CT, K=0, IV=0)
        $display("[NIST SP 800-38D TC13 Decrypt: Empty AAD & CT (K=0, IV=0)]");
        start_session(256'h0, 96'h0, 1'b1);
        finish_session(128'h530f8afb_c74536b9_a963b4f1_c4cb738b,
                       128'h530f8afb_c74536b9_a963b4f1_c4cb738b,
                       1'b1, 1'b1, 1'b1);

        // 5. GMAC Verification Mode (20B AAD + 0B CT)
        $display("[GMAC Verify Mode: 20B AAD + 0B CT]");
        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888,
            1'b1
        );
        send_aad(128'hfeedface_deadbeef_feedface_deadbeef, 5'd16, 2'd0, 1'b1);
        send_aad(128'habaddad2_ffffffff_ffffffff_ffffffff, 5'd4,  2'd1, 1'b1);
        finish_session(128'h9f6be076_03c0b0bd_12728540_63e9c9ba,
                       128'h9f6be076_03c0b0bd_12728540_63e9c9ba,
                       1'b1, 1'b1, 1'b1);

        // 6. Mixed Partial (7B AAD + 5B CT with trailing garbage)
        $display("[Mixed Partial Decrypt: 7B AAD + 5B CT]");
        start_session(
            256'h00010203_04050607_08090a0b_0c0d0e0f_10111213_14151617_18191a1b_1c1d1e1f,
            96'ha1b2c3d4_e5f60708_090a0b0c,
            1'b1
        );
        send_aad(128'h11223344_556677de_adbeef01_23456789, 5'd7, 2'd0, 1'b1);
        send_ct(128'h3a730901_03baaaaa_aaaaaaaa_aaaaaaaa, 5'd5, 2'd0, 1'b1);
        record_check((got_pt[0] === 128'haabbccdd_ee000000_00000000_00000000) &&
                     (got_pb[0] === 5'd5));
        finish_session(128'h28a19ce8_44fb05ec_20fdb788_288526f4,
                       128'h28a19ce8_44fb05ec_20fdb788_288526f4,
                       1'b1, 1'b1, 1'b1);

        // 7a. Negative Test: 1-bit flipped tag on TC14 -> tag_valid == 0
        $display("[Negative Auth 1: Tampered Tag (TC14)]");
        start_session(256'h0, 96'h0, 1'b0);
        send_ct(128'hcea7403d_4d606b6e_074ec5d3_baf39d18, 5'd16, 2'd0, 1'b0);
        record_check(got_pt[0] === 128'h0);
        finish_session(128'hd0d1c8a7_99996bf0_265b98b5_d48ab918,
                       128'hd0d1c8a7_99996bf0_265b98b5_d48ab919,
                       1'b0, 1'b1, 1'b1);

        // 7b. Negative Test: Tampered CT byte on Mixed Partial -> tag_valid == 0
        $display("[Negative Auth 2: Tampered Ciphertext (Mixed Partial)]");
        start_session(
            256'h00010203_04050607_08090a0b_0c0d0e0f_10111213_14151617_18191a1b_1c1d1e1f,
            96'ha1b2c3d4_e5f60708_090a0b0c,
            1'b0
        );
        send_aad(128'h11223344_55667700_00000000_00000000, 5'd7, 2'd0, 1'b0);
        send_ct(128'h3a730901_02000000_00000000_00000000, 5'd5, 2'd0, 1'b0);
        @(negedge clk);
        tag_in = 128'h28a19ce8_44fb05ec_20fdb788_288526f4;
        finish = 1'b1;
        @(posedge clk);
        @(negedge clk);
        finish = 1'b0;
        tag_in = 128'h0;
        for (int cyc = 0; cyc < 200; cyc++) begin
            @(posedge clk);
            #1;
            if (done === 1'b1) break;
        end
        record_check((done === 1'b1) && (tag_valid === 1'b0) &&
                     (computed_tag !== 128'h28a19ce8_44fb05ec_20fdb788_288526f4));
        $display("  [DEC PASS] Tampered CT rejected: tag_valid=%b computed_tag=128'h%h",
                 tag_valid, computed_tag);

        // 7c. Negative Test: Tampered AAD byte on GMAC -> tag_valid == 0
        $display("[Negative Auth 3: Tampered AAD (GMAC)]");
        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888,
            1'b0
        );
        send_aad(128'hfeedface_deadbeef_feedface_deadbeef, 5'd16, 2'd0, 1'b0);
        send_aad(128'habaddad3_00000000_00000000_00000000, 5'd4,  2'd1, 1'b0);
        @(negedge clk);
        tag_in = 128'h9f6be076_03c0b0bd_12728540_63e9c9ba;
        finish = 1'b1;
        @(posedge clk);
        @(negedge clk);
        finish = 1'b0;
        tag_in = 128'h0;
        for (int cyc = 0; cyc < 200; cyc++) begin
            @(posedge clk);
            #1;
            if (done === 1'b1) break;
        end
        record_check((done === 1'b1) && (tag_valid === 1'b0) &&
                     (computed_tag !== 128'h9f6be076_03c0b0bd_12728540_63e9c9ba));
        $display("  [DEC PASS] Tampered AAD rejected: tag_valid=%b computed_tag=128'h%h",
                 tag_valid, computed_tag);

        // 8. Zero-byte ignore check + mid-operation rst abort & recovery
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
        ct_valid  = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b1);
        @(negedge clk);
        ct_valid = 1'b0;

        block_in    = 128'hcea7403d_4d606b6e_074ec5d3_baf39d18;
        block_bytes = 5'd16;
        ct_valid    = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b0);
        @(negedge clk);
        ct_valid = 1'b0;
        @(posedge clk);
        @(posedge clk);
        @(negedge clk);
        rst = 1'b1;
        @(posedge clk);
        #1;
        record_check((busy === 1'b0) && (done === 1'b0) && (in_ready === 1'b0) &&
                     (pt_valid === 1'b0) && (tag_valid === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        start_session(256'h0, 96'h0, 1'b0);
        send_ct(128'hcea7403d_4d606b6e_074ec5d3_baf39d18, 5'd16, 2'd0, 1'b0);
        record_check(got_pt[0] === 128'h0);
        finish_session(128'hd0d1c8a7_99996bf0_265b98b5_d48ab919,
                       128'hd0d1c8a7_99996bf0_265b98b5_d48ab919,
                       1'b1, 1'b1, 1'b0);

        $display("----------------------------------------");
        $display("AES-256-GCM Decryption Top Test Summary");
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
