// ============================================================================
// Testbench: tb_gcm_controller
// Description:
//   Self-checking standalone Verilog-2005 testbench for gcm_controller.
//   Uses internal behavioral NIST-compliant AES-256, counter, and GHASH
//   models inside the testbench to test gcm_controller independently:
//     1. Live examples in action:
//        - NIST SP 800-38D Test Case 16 (20B AAD + 60B PT, trailing garbage
//          masking on partial 4B AAD and 12B PT/CT blocks).
//        - NIST SP 800-38D Test Case 14 (0B AAD + 64B PT).
//     2. NIST SP 800-38D Test Case 13 (0B AAD + 0B PT empty message).
//     3. 0-byte valid_bytes ignore check & back-to-back session on done.
//     4. Mid-session abort via start and synchronous rst recovery.
// ============================================================================

module tb_gcm_controller;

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

    // Submodule interconnects (driven by behavioral models in this unit TB)
    wire         aes_start;
    wire [127:0] aes_pt;
    wire [255:0] aes_key;
    reg  [127:0] aes_ct;
    reg          aes_done;

    wire         cnt_load_iv;
    wire         cnt_inc;
    wire [95:0]  cnt_iv_in;
    reg  [127:0] cnt_counter_out;

    wire         gh_msg_start;
    wire [127:0] gh_h_in;
    wire         gh_aad_valid;
    wire         gh_ct_valid;
    wire         gh_finalize;
    wire [127:0] gh_data_in;
    wire [4:0]   gh_valid_bytes;
    reg          gh_ready;
    reg  [127:0] gh_result;
    reg          gh_done;

    // Behavioral model internal state & reference tables
    reg  [7:0]   ref_sbox [0:255];
    reg  [31:0]  ref_rcon [1:7];
    reg  [3:0]   aes_cnt;
    reg          aes_busy_m;
    reg  [127:0] aes_pt_latched;
    reg  [255:0] aes_key_latched;

    reg  [127:0] gh_h_latched;
    reg  [63:0]  gh_aad_bits;
    reg  [63:0]  gh_ct_bits;
    reg  [2:0]   gh_cnt;
    reg          gh_busy_m;
    reg          gh_is_len;
    reg  [127:0] gh_next_y;

    reg  [127:0] got_ct [0:3];
    reg  [4:0]   got_cb [0:3];
    integer      total_count;
    integer      pass_count;
    integer      fail_count;

    gcm_controller dut (
        .clk             (clk),
        .rst             (rst),
        .start           (start),
        .key_in          (key_in),
        .iv_in           (iv_in),
        .aad_valid       (aad_valid),
        .pt_valid        (pt_valid),
        .finish          (finish),
        .block_in        (block_in),
        .block_bytes     (block_bytes),
        .in_ready        (in_ready),
        .ct_out          (ct_out),
        .ct_valid        (ct_valid),
        .ct_bytes        (ct_bytes),
        .auth_tag        (auth_tag),
        .busy            (busy),
        .done            (done),
        .aes_start       (aes_start),
        .aes_pt          (aes_pt),
        .aes_key         (aes_key),
        .aes_ct          (aes_ct),
        .aes_done        (aes_done),
        .cnt_load_iv     (cnt_load_iv),
        .cnt_inc         (cnt_inc),
        .cnt_iv_in       (cnt_iv_in),
        .cnt_counter_out (cnt_counter_out),
        .gh_msg_start    (gh_msg_start),
        .gh_h_in         (gh_h_in),
        .gh_aad_valid    (gh_aad_valid),
        .gh_ct_valid     (gh_ct_valid),
        .gh_finalize     (gh_finalize),
        .gh_data_in      (gh_data_in),
        .gh_valid_bytes  (gh_valid_bytes),
        .gh_ready        (gh_ready),
        .gh_result       (gh_result),
        .gh_done         (gh_done)
    );

    initial begin
        clk = 1'b0;
        forever #5 clk = ~clk;
    end

    // Behavioral AES-256 function (FIPS 197) for unit-testing gcm_controller
    function [31:0] fn_sub_word;
        input [31:0] w;
        begin
            fn_sub_word = {
                ref_sbox[w[31:24]],
                ref_sbox[w[23:16]],
                ref_sbox[w[15:8]],
                ref_sbox[w[7:0]]
            };
        end
    endfunction

    function [7:0] fn_mul2;
        input [7:0] a;
        begin
            fn_mul2 = a[7] ? ({a[6:0], 1'b0} ^ 8'h1b) : {a[6:0], 1'b0};
        end
    endfunction

    task beh_aes256_encrypt;
        input  [127:0] pt_in;
        input  [255:0] k_in;
        output [127:0] ct_res;
        reg    [31:0]  w [0:59];
        reg    [127:0] rk;
        reg    [127:0] st;
        reg    [7:0]   sb [0:15];
        reg    [7:0]   sr [0:15];
        reg    [127:0] mc;
        reg    [31:0]  tmp_w;
        reg    [31:0]  rot_w;
        reg    [7:0]   b0;
        reg    [7:0]   b1;
        reg    [7:0]   b2;
        reg    [7:0]   b3;
        reg    [7:0]   m0;
        reg    [7:0]   m1;
        reg    [7:0]   m2;
        reg    [7:0]   m3;
        reg    [31:0]  col_o;
        integer        idx;
        integer        r;
        integer        c;
        begin
            w[0] = k_in[255:224]; w[1] = k_in[223:192];
            w[2] = k_in[191:160]; w[3] = k_in[159:128];
            w[4] = k_in[127:96];  w[5] = k_in[95:64];
            w[6] = k_in[63:32];   w[7] = k_in[31:0];
            for (idx = 8; idx < 60; idx = idx + 1) begin
                tmp_w = w[idx - 1];
                if ((idx % 8) == 0) begin
                    rot_w = {tmp_w[23:0], tmp_w[31:24]};
                    tmp_w = fn_sub_word(rot_w) ^ ref_rcon[idx / 8];
                end else if ((idx % 8) == 4) begin
                    tmp_w = fn_sub_word(tmp_w);
                end
                w[idx] = w[idx - 8] ^ tmp_w;
            end
            st = pt_in ^ {w[0], w[1], w[2], w[3]};
            for (r = 1; r <= 13; r = r + 1) begin
                sb[0]  = ref_sbox[st[127:120]]; sb[1]  = ref_sbox[st[119:112]];
                sb[2]  = ref_sbox[st[111:104]]; sb[3]  = ref_sbox[st[103:96]];
                sb[4]  = ref_sbox[st[95:88]];   sb[5]  = ref_sbox[st[87:80]];
                sb[6]  = ref_sbox[st[79:72]];   sb[7]  = ref_sbox[st[71:64]];
                sb[8]  = ref_sbox[st[63:56]];   sb[9]  = ref_sbox[st[55:48]];
                sb[10] = ref_sbox[st[47:40]];   sb[11] = ref_sbox[st[39:32]];
                sb[12] = ref_sbox[st[31:24]];   sb[13] = ref_sbox[st[23:16]];
                sb[14] = ref_sbox[st[15:8]];    sb[15] = ref_sbox[st[7:0]];

                sr[0]  = sb[0];  sr[1]  = sb[5];  sr[2]  = sb[10]; sr[3]  = sb[15];
                sr[4]  = sb[4];  sr[5]  = sb[9];  sr[6]  = sb[14]; sr[7]  = sb[3];
                sr[8]  = sb[8];  sr[9]  = sb[13]; sr[10] = sb[2];  sr[11] = sb[7];
                sr[12] = sb[12]; sr[13] = sb[1];  sr[14] = sb[6];  sr[15] = sb[11];

                mc = 128'h0;
                for (c = 0; c < 4; c = c + 1) begin
                    idx   = c * 4;
                    b0    = sr[idx]; b1 = sr[idx + 1]; b2 = sr[idx + 2]; b3 = sr[idx + 3];
                    m0    = fn_mul2(b0); m1 = fn_mul2(b1); m2 = fn_mul2(b2); m3 = fn_mul2(b3);
                    col_o = {m0 ^ m1 ^ b1 ^ b2 ^ b3, b0 ^ m1 ^ m2 ^ b2 ^ b3,
                             b0 ^ b1 ^ m2 ^ m3 ^ b3, m0 ^ b0 ^ b1 ^ b2 ^ m3};
                    mc = {mc[95:0], col_o};
                end
                rk = {w[(4*r)], w[(4*r)+1], w[(4*r)+2], w[(4*r)+3]};
                st = mc ^ rk;
            end
            sb[0]  = ref_sbox[st[127:120]]; sb[1]  = ref_sbox[st[119:112]];
            sb[2]  = ref_sbox[st[111:104]]; sb[3]  = ref_sbox[st[103:96]];
            sb[4]  = ref_sbox[st[95:88]];   sb[5]  = ref_sbox[st[87:80]];
            sb[6]  = ref_sbox[st[79:72]];   sb[7]  = ref_sbox[st[71:64]];
            sb[8]  = ref_sbox[st[63:56]];   sb[9]  = ref_sbox[st[55:48]];
            sb[10] = ref_sbox[st[47:40]];   sb[11] = ref_sbox[st[39:32]];
            sb[12] = ref_sbox[st[31:24]];   sb[13] = ref_sbox[st[23:16]];
            sb[14] = ref_sbox[st[15:8]];    sb[15] = ref_sbox[st[7:0]];
            mc = {sb[0], sb[5], sb[10], sb[15], sb[4], sb[9], sb[14], sb[3],
                  sb[8], sb[13], sb[2], sb[7], sb[12], sb[1], sb[6], sb[11]};
            ct_res = mc ^ {w[56], w[57], w[58], w[59]};
        end
    endtask

    task beh_ghash_step;
        input  [127:0] y_prev;
        input  [127:0] x_blk;
        input  [127:0] h_val;
        output [127:0] y_out;
        reg    [127:0] a;
        reg    [127:0] z;
        reg    [127:0] v;
        integer        bit_i;
        begin
            a = y_prev ^ x_blk;
            z = 128'h0;
            v = h_val;
            for (bit_i = 0; bit_i < 128; bit_i = bit_i + 1) begin
                if (a[127 - bit_i]) z = z ^ v;
                if (v[0]) v = ({1'b0, v[127:1]} ^ 128'he1000000_00000000_00000000_00000000);
                else      v = {1'b0, v[127:1]};
            end
            y_out = z;
        end
    endtask

    function [127:0] beh_mask_bytes;
        input [127:0] blk;
        input [4:0]   nbytes;
        integer       k;
        reg   [127:0] r_val;
        reg   [7:0]   cb;
        begin
            r_val = 128'h0;
            for (k = 0; k < 16; k = k + 1) begin
                case (k)
                    0: cb = blk[127:120]; 1: cb = blk[119:112];
                    2: cb = blk[111:104]; 3: cb = blk[103:96];
                    4: cb = blk[95:88];   5: cb = blk[87:80];
                    6: cb = blk[79:72];   7: cb = blk[71:64];
                    8: cb = blk[63:56];   9: cb = blk[55:48];
                    10: cb = blk[47:40];  11: cb = blk[39:32];
                    12: cb = blk[31:24];  13: cb = blk[23:16];
                    14: cb = blk[15:8];   default: cb = blk[7:0];
                endcase
                if ({27'd0, nbytes} <= k) cb = 8'h00;
                r_val = {r_val[119:0], cb};
            end
            beh_mask_bytes = r_val;
        end
    endfunction

    // Behavioral AES-256 core model (15-cycle latency)
    always @(posedge clk) begin
        if (rst) begin
            aes_ct          <= 128'h0;
            aes_done        <= 1'b0;
            aes_cnt         <= 4'd0;
            aes_busy_m      <= 1'b0;
            aes_pt_latched  <= 128'h0;
            aes_key_latched <= 256'h0;
        end else if (aes_start) begin
            aes_pt_latched  <= aes_pt;
            aes_key_latched <= aes_key;
            aes_cnt         <= 4'd0;
            aes_busy_m      <= 1'b1;
            aes_done        <= 1'b0;
        end else begin
            aes_done <= 1'b0;
            if (aes_busy_m) begin
                if (aes_cnt == 4'd14) begin
                    beh_aes256_encrypt(aes_pt_latched, aes_key_latched, aes_ct);
                    aes_busy_m <= 1'b0;
                    aes_done   <= 1'b1;
                    aes_cnt    <= 4'd0;
                end else begin
                    aes_cnt <= aes_cnt + 4'd1;
                end
            end
        end
    end

    // Behavioral gcm_counter model
    always @(posedge clk) begin
        if (rst) begin
            cnt_counter_out <= 128'h0;
        end else if (cnt_load_iv) begin
            cnt_counter_out <= {cnt_iv_in, 32'h0000_0001};
        end else if (cnt_inc) begin
            cnt_counter_out <= {cnt_counter_out[127:32], cnt_counter_out[31:0] + 32'd1};
        end
    end

    // Behavioral ghash_controller model (3-cycle block latency)
    always @(posedge clk) begin
        if (rst) begin
            gh_ready     <= 1'b1;
            gh_result    <= 128'h0;
            gh_done      <= 1'b0;
            gh_h_latched <= 128'h0;
            gh_aad_bits  <= 64'd0;
            gh_ct_bits   <= 64'd0;
            gh_cnt       <= 3'd0;
            gh_busy_m    <= 1'b0;
            gh_is_len    <= 1'b0;
            gh_next_y    <= 128'h0;
        end else if (gh_msg_start) begin
            gh_ready     <= 1'b1;
            gh_result    <= 128'h0;
            gh_done      <= 1'b0;
            gh_h_latched <= gh_h_in;
            gh_aad_bits  <= 64'd0;
            gh_ct_bits   <= 64'd0;
            gh_cnt       <= 3'd0;
            gh_busy_m    <= 1'b0;
            gh_is_len    <= 1'b0;
        end else begin
            gh_done <= 1'b0;
            if (!gh_busy_m) begin
                if (gh_aad_valid) begin
                    gh_aad_bits <= gh_aad_bits + {56'd0, gh_valid_bytes, 3'b000};
                    beh_ghash_step(gh_result, beh_mask_bytes(gh_data_in, gh_valid_bytes),
                                   gh_h_latched, gh_next_y);
                    gh_ready  <= 1'b0;
                    gh_busy_m <= 1'b1;
                    gh_is_len <= 1'b0;
                    gh_cnt    <= 3'd0;
                end else if (gh_ct_valid) begin
                    gh_ct_bits <= gh_ct_bits + {56'd0, gh_valid_bytes, 3'b000};
                    beh_ghash_step(gh_result, beh_mask_bytes(gh_data_in, gh_valid_bytes),
                                   gh_h_latched, gh_next_y);
                    gh_ready  <= 1'b0;
                    gh_busy_m <= 1'b1;
                    gh_is_len <= 1'b0;
                    gh_cnt    <= 3'd0;
                end else if (gh_finalize) begin
                    beh_ghash_step(gh_result, {gh_aad_bits, gh_ct_bits},
                                   gh_h_latched, gh_next_y);
                    gh_ready  <= 1'b0;
                    gh_busy_m <= 1'b1;
                    gh_is_len <= 1'b1;
                    gh_cnt    <= 3'd0;
                end
            end else begin
                if (gh_cnt == 3'd2) begin
                    gh_result <= gh_next_y;
                    gh_ready  <= 1'b1;
                    gh_busy_m <= 1'b0;
                    if (gh_is_len) begin
                        gh_done <= 1'b1;
                    end
                end else begin
                    gh_cnt <= gh_cnt + 3'd1;
                end
            end
        end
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

    task start_session;
        input [255:0] k_val;
        input [95:0]  iv_val;
        integer       cyc;
        begin
            @(negedge clk);
            key_in = k_val;
            iv_in  = iv_val;
            start  = 1'b1;
            @(posedge clk);
            #1;
            record_check((busy === 1'b1) && (in_ready === 1'b0));
            @(negedge clk);
            start  = 1'b0;
            key_in = 256'h0;
            iv_in  = 96'h0;
            for (cyc = 0; cyc < 50; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (in_ready === 1'b1) cyc = 50;
            end
            record_check(in_ready === 1'b1);
        end
    endtask

    task send_aad;
        input [127:0] blk;
        input [4:0]   nbytes;
        integer       cyc;
        begin
            @(negedge clk);
            block_in    = blk;
            block_bytes = nbytes;
            aad_valid   = 1'b1;
            @(posedge clk);
            #1;
            record_check(in_ready === 1'b0);
            @(negedge clk);
            aad_valid   = 1'b0;
            block_in    = 128'h0;
            block_bytes = 5'd0;
            for (cyc = 0; cyc < 30; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (in_ready === 1'b1) cyc = 30;
            end
            record_check(in_ready === 1'b1);
        end
    endtask

    task send_pt;
        input [127:0] blk;
        input [4:0]   nbytes;
        input [1:0]   slot;
        integer       cyc;
        reg           saw_ct;
        begin
            saw_ct = 1'b0;
            @(negedge clk);
            block_in    = blk;
            block_bytes = nbytes;
            pt_valid    = 1'b1;
            @(posedge clk);
            #1;
            record_check(in_ready === 1'b0);
            @(negedge clk);
            pt_valid    = 1'b0;
            block_in    = 128'h0;
            block_bytes = 5'd0;
            for (cyc = 0; cyc < 40; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (ct_valid === 1'b1) begin
                    got_ct[slot] = ct_out;
                    got_cb[slot] = ct_bytes;
                    saw_ct       = 1'b1;
                end
                if (in_ready === 1'b1) cyc = 40;
            end
            record_check(saw_ct && (in_ready === 1'b1));
        end
    endtask

    task finish_session;
        input [127:0] exp_tag;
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
            for (cyc = 0; cyc < 30; cyc = cyc + 1) begin
                @(posedge clk);
                #1;
                if (done === 1'b1) cyc = 30;
            end
            if ((done === 1'b1) && (busy === 1'b0) && (auth_tag === exp_tag)) begin
                record_check(1'b1);
                if (verbose) begin
                    $display("  [GCM PASS] auth_tag=128'h%h (exp=128'h%h)", auth_tag, exp_tag);
                end
            end else begin
                record_check(1'b0);
                $display("FAIL gcm finish: done=%b busy=%b tag=128'h%h exp=128'h%h",
                         done, busy, auth_tag, exp_tag);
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

        ref_rcon[1] = 32'h01000000; ref_rcon[2] = 32'h02000000;
        ref_rcon[3] = 32'h04000000; ref_rcon[4] = 32'h08000000;
        ref_rcon[5] = 32'h10000000; ref_rcon[6] = 32'h20000000;
        ref_rcon[7] = 32'h40000000;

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

        @(posedge clk);
        @(posedge clk);
        #1;
        record_check((busy === 1'b0) && (done === 1'b0) && (in_ready === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        // 1. Live Example A: NIST SP 800-38D Test Case 16 (20B AAD + 60B PT)
        $display("=== GCM Controller Examples in Action ===");
        $display("[NIST SP 800-38D TC16]");
        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888
        );
        send_aad(128'hfeedface_deadbeef_feedface_deadbeef, 5'd16);
        send_aad(128'habaddad2_ffffffff_ffffffff_ffffffff, 5'd4);
        send_pt(128'hd9313225_f88406e5_a55909c5_aff5269a, 5'd16, 2'd0);
        send_pt(128'h86a7a953_1534f7da_2e4c303d_8a318a72, 5'd16, 2'd1);
        send_pt(128'h1c3c0c95_95680953_2fcf0e24_49a6b525, 5'd16, 2'd2);
        send_pt(128'hb16aedf5_aa0de657_ba637b39_deadbeef, 5'd12, 2'd3);

        record_check(got_ct[0] === 128'h522dc1f0_99567d07_f47f37a3_2a84427d);
        record_check(got_ct[1] === 128'h643a8cdc_bfe5c0c9_7598a2bd_2555d1aa);
        record_check(got_ct[2] === 128'h8cb08e48_590dbb3d_a7b08b10_56828838);
        record_check((got_ct[3] === 128'hc5f61e63_93ba7a0a_bcc9f662_00000000) &&
                     (got_cb[3] === 5'd12));
        $display("  CT0 = 128'h%h", got_ct[0]);
        $display("  CT3 = 128'h%h (12 valid bytes, trailing 4B masked)", got_ct[3]);
        finish_session(128'h76fc6ece_0f4e1768_cddf8853_bb2d551b, 1'b1);

        // 2. Live Example B: NIST SP 800-38D Test Case 14 (0B AAD + 64B PT)
        //    Launched immediately on done==1 cycle (back-to-back session test)
        $display("[NIST SP 800-38D TC14 (back-to-back)]");
        start_session(
            256'hfeffe992_8665731c_6d6a8f94_67308308_feffe992_8665731c_6d6a8f94_67308308,
            96'hcafebabe_facedbad_decaf888
        );
        send_pt(128'hd9313225_f88406e5_a55909c5_aff5269a, 5'd16, 2'd0);
        send_pt(128'h86a7a953_1534f7da_2e4c303d_8a318a72, 5'd16, 2'd1);
        send_pt(128'h1c3c0c95_95680953_2fcf0e24_49a6b525, 5'd16, 2'd2);
        send_pt(128'hb16aedf5_aa0de657_ba637b39_1aafd255, 5'd16, 2'd3);
        record_check(got_ct[3] === 128'hc5f61e63_93ba7a0a_bcc9f662_898015ad);
        finish_session(128'hb094dac5_d93471bd_ec1a5022_70e3cc6c, 1'b1);

        // 3. NIST SP 800-38D Test Case 13 (0B AAD + 0B PT empty message)
        $display("[NIST SP 800-38D TC13 (empty AAD & PT)]");
        start_session(256'h0, 96'h0);
        finish_session(128'h530f8afb_c74536b9_a963b4f1_c4cb738b, 1'b1);

        // 4. Zero-byte ignore check + mid-session abort & synchronous rst recovery
        start_session(256'h0, 96'h0);
        @(negedge clk);
        block_in    = 128'hffffffff_ffffffff_ffffffff_ffffffff;
        block_bytes = 5'd0;
        pt_valid    = 1'b1;
        @(posedge clk);
        #1;
        record_check(in_ready === 1'b1);
        @(negedge clk);
        pt_valid = 1'b0;

        // Abort with rst and verify clean reset
        @(negedge clk);
        rst = 1'b1;
        @(posedge clk);
        #1;
        record_check((busy === 1'b0) && (done === 1'b0) && (in_ready === 1'b0));
        @(negedge clk);
        rst = 1'b0;

        $display("----------------------------------------");
        $display("GCM Controller Test Summary");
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
