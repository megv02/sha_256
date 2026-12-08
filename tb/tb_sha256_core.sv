`timescale 1ns/1ps

module tb_sha256_core;

  parameter DUMP_VCD    = 0;     // set to 1 to write a waveform file
  localparam EXP_CYCLES = 65;    // init edge + 64 rounds + done edge

  //----------------------------------------------------------------
  // DUT signals
  //----------------------------------------------------------------
  reg          clk     = 1'b0;
  reg          reset_n = 1'b0;
  reg          init    = 1'b0;
  reg          next    = 1'b0;
  reg          mode    = 1'b1;
  reg  [511:0] block   = 512'h0;
  wire         ready;
  wire [255:0] digest;
  wire         digest_valid;

  sha256_core dut (
    .clk(clk), .reset_n(reset_n),
    .init(init), .next(next), .mode(mode), .block(block),
    .ready(ready), .digest(digest), .digest_valid(digest_valid)
  );

  always #5 clk = ~clk;

  //----------------------------------------------------------------
  // Bookkeeping
  //----------------------------------------------------------------
  integer errors     = 0;
  integer checks     = 0;
  integer blocks_run = 0;
  integer min_cyc    = 100000;
  integer max_cyc    = 0;
  integer seed       = 12345;

  //----------------------------------------------------------------
  // Reference model storage
  //----------------------------------------------------------------
  reg [31:0]  K   [0:63];
  reg [31:0]  rw  [0:63];
  reg [31:0]  rh  [0:7];
  reg [7:0]   msg [0:1023];
  reg [7:0]   pad [0:1279];
  reg [511:0] tmp_blk;
  integer     nblk;

  //----------------------------------------------------------------
  // Functions
  //----------------------------------------------------------------
  function [31:0] rotr;
    input [31:0] x;
    input [4:0]  n;
    begin
      rotr = (x >> n) | (x << (32 - n));
    end
  endfunction

  function [511:0] rand512;
    input dummy;
    integer i;
    reg [511:0] tmp;
    begin
      for (i = 0; i < 16; i = i + 1)
        tmp[32*i +: 32] = $random(seed);
      rand512 = tmp;
    end
  endfunction

  //----------------------------------------------------------------
  // Constant table (FIPS 180-4, K[0..63])
  //----------------------------------------------------------------
  task init_k;
    begin
      K[0]=32'h428a2f98; K[1]=32'h71374491; K[2]=32'hb5c0fbcf; K[3]=32'he9b5dba5;
      K[4]=32'h3956c25b; K[5]=32'h59f111f1; K[6]=32'h923f82a4; K[7]=32'hab1c5ed5;
      K[8]=32'hd807aa98; K[9]=32'h12835b01; K[10]=32'h243185be; K[11]=32'h550c7dc3;
      K[12]=32'h72be5d74; K[13]=32'h80deb1fe; K[14]=32'h9bdc06a7; K[15]=32'hc19bf174;
      K[16]=32'he49b69c1; K[17]=32'hefbe4786; K[18]=32'h0fc19dc6; K[19]=32'h240ca1cc;
      K[20]=32'h2de92c6f; K[21]=32'h4a7484aa; K[22]=32'h5cb0a9dc; K[23]=32'h76f988da;
      K[24]=32'h983e5152; K[25]=32'ha831c66d; K[26]=32'hb00327c8; K[27]=32'hbf597fc7;
      K[28]=32'hc6e00bf3; K[29]=32'hd5a79147; K[30]=32'h06ca6351; K[31]=32'h14292967;
      K[32]=32'h27b70a85; K[33]=32'h2e1b2138; K[34]=32'h4d2c6dfc; K[35]=32'h53380d13;
      K[36]=32'h650a7354; K[37]=32'h766a0abb; K[38]=32'h81c2c92e; K[39]=32'h92722c85;
      K[40]=32'ha2bfe8a1; K[41]=32'ha81a664b; K[42]=32'hc24b8b70; K[43]=32'hc76c51a3;
      K[44]=32'hd192e819; K[45]=32'hd6990624; K[46]=32'hf40e3585; K[47]=32'h106aa070;
      K[48]=32'h19a4c116; K[49]=32'h1e376c08; K[50]=32'h2748774c; K[51]=32'h34b0bcb5;
      K[52]=32'h391c0cb3; K[53]=32'h4ed8aa4a; K[54]=32'h5b9cca4f; K[55]=32'h682e6ff3;
      K[56]=32'h748f82ee; K[57]=32'h78a5636f; K[58]=32'h84c87814; K[59]=32'h8cc70208;
      K[60]=32'h90befffa; K[61]=32'ha4506ceb; K[62]=32'hbef9a3f7; K[63]=32'hc67178f2;
    end
  endtask

  //----------------------------------------------------------------
  // Reference model
  //----------------------------------------------------------------
  task ref_init(input m);     // m=1: SHA-256, m=0: SHA-224
    begin
      if (m) begin
        rh[0]=32'h6a09e667; rh[1]=32'hbb67ae85; rh[2]=32'h3c6ef372; rh[3]=32'ha54ff53a;
        rh[4]=32'h510e527f; rh[5]=32'h9b05688c; rh[6]=32'h1f83d9ab; rh[7]=32'h5be0cd19;
      end else begin
        rh[0]=32'hc1059ed8; rh[1]=32'h367cd507; rh[2]=32'h3070dd17; rh[3]=32'hf70e5939;
        rh[4]=32'hffc00b31; rh[5]=32'h68581511; rh[6]=32'h64f98fa7; rh[7]=32'hbefa4fa4;
      end
    end
  endtask

  task ref_compress(input [511:0] blk);
    integer t;
    reg [31:0] a, b, c, d, e, f, g, h;
    reg [31:0] s0, s1, ch, maj, t1, t2;
    begin
      for (t = 0; t < 16; t = t + 1)
        rw[t] = blk[511 - 32*t -: 32];
      for (t = 16; t < 64; t = t + 1) begin
        s0 = rotr(rw[t-15], 7)  ^ rotr(rw[t-15], 18) ^ (rw[t-15] >> 3);
        s1 = rotr(rw[t-2], 17)  ^ rotr(rw[t-2], 19)  ^ (rw[t-2]  >> 10);
        rw[t] = s1 + rw[t-7] + s0 + rw[t-16];
      end
      a = rh[0]; b = rh[1]; c = rh[2]; d = rh[3];
      e = rh[4]; f = rh[5]; g = rh[6]; h = rh[7];
      for (t = 0; t < 64; t = t + 1) begin
        s1  = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        ch  = (e & f) ^ ((~e) & g);
        t1  = h + s1 + ch + K[t] + rw[t];
        s0  = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        maj = (a & b) ^ (a & c) ^ (b & c);
        t2  = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
      end
      rh[0] = rh[0] + a; rh[1] = rh[1] + b; rh[2] = rh[2] + c; rh[3] = rh[3] + d;
      rh[4] = rh[4] + e; rh[5] = rh[5] + f; rh[6] = rh[6] + g; rh[7] = rh[7] + h;
    end
  endtask

  //----------------------------------------------------------------
  // Message handling and padding
  //----------------------------------------------------------------
  task load_text(input [8*128-1:0] s, input integer len);
    integer i;
    begin
      for (i = 0; i < len; i = i + 1)
        msg[i] = s[8*(len-1-i) +: 8];
    end
  endtask

  task gen_msg(input integer len);
    integer i;
    begin
      for (i = 0; i < len; i = i + 1)
        msg[i] = $random(seed);
    end
  endtask

  task build_pad(input integer len);
    integer i, nb;
    reg [63:0] bits;
    begin
      nb = (len + 9 + 63) / 64;
      for (i = 0; i < nb*64; i = i + 1) pad[i] = 8'h00;
      for (i = 0; i < len; i = i + 1)   pad[i] = msg[i];
      pad[len] = 8'h80;
      bits = len * 8;
      for (i = 0; i < 8; i = i + 1)
        pad[nb*64 - 1 - i] = bits[8*i +: 8];
      nblk = nb;
    end
  endtask

  task pack_block(input integer idx);
    integer j;
    begin
      for (j = 0; j < 64; j = j + 1)
        tmp_blk[511 - 8*j -: 8] = pad[64*idx + j];
    end
  endtask

  //----------------------------------------------------------------
  // DUT driver
  //
  // Starts one block (init for the first block, next otherwise),
  // checks the protocol while busy, and returns the digest and
  // the number of cycles from start to done.
  // poke=1 drives junk init/next/block during the rounds and
  // scrambles block/mode right after the start edge.
  //----------------------------------------------------------------
  task run_block(input [511:0] blk, input first, input m, input poke,
                 output [255:0] dig, output [31:0] n);
    begin
      repeat ($unsigned($random(seed)) % 4) @(negedge clk);

      if (ready !== 1'b1) begin
        errors = errors + 1;
        $display("ERROR @%0t: core not ready before command", $time);
      end

      @(negedge clk);
      block = blk;
      mode  = m;
      init  = first;
      next  = ~first;
      @(negedge clk);                       // start edge has been sampled
      init  = 1'b0;
      next  = 1'b0;
      block = rand512(0);                   // core must only use block at start
      mode  = ~m;                           // core must only use mode at start

      n = 0;
      while ((digest_valid !== 1'b1) && (n < 200)) begin
        if (ready !== 1'b0) begin
          errors = errors + 1;
          $display("ERROR @%0t: ready high while busy (cycle %0d)", $time, n);
        end
        if (digest_valid !== 1'b0) begin
          errors = errors + 1;
          $display("ERROR @%0t: digest_valid high while busy (cycle %0d)", $time, n);
        end
        if (poke && (n > 3) && (n < 60)) begin
          init  = $random(seed);            // junk commands during rounds
          next  = $random(seed);
          block = rand512(0);
        end else begin
          init = 1'b0;
          next = 1'b0;
        end
        @(negedge clk);
        n = n + 1;
      end

      dig = digest;

      if (n >= 200) begin
        errors = errors + 1;
        $display("ERROR @%0t: timeout waiting for digest_valid", $time);
      end
      if (ready !== 1'b1) begin
        errors = errors + 1;
        $display("ERROR @%0t: ready not restored after done", $time);
      end
      if (n != EXP_CYCLES) begin
        errors = errors + 1;
        $display("ERROR @%0t: operation took %0d cycles, expected %0d",
                 $time, n, EXP_CYCLES);
      end
      if (n < min_cyc) min_cyc = n;
      if (n > max_cyc) max_cyc = n;
      blocks_run = blocks_run + 1;
    end
  endtask

  //----------------------------------------------------------------
  // Full message: pad, hash block by block on the DUT, compare
  // every block against the reference model.
  //----------------------------------------------------------------
  task run_message(input integer len, input m, input poke,
                   output [255:0] dig, output [255:0] rv);
    integer i;
    reg [255:0] expv;
    reg [31:0]  n;
    begin
      build_pad(len);
      ref_init(m);
      dig = 256'h0;
      expv = 256'h0;
      for (i = 0; i < nblk; i = i + 1) begin
        pack_block(i);
        ref_compress(tmp_blk);
        expv = {rh[0], rh[1], rh[2], rh[3], rh[4], rh[5], rh[6], rh[7]};
        run_block(tmp_blk, (i == 0), m, poke, dig, n);
        if (dig !== expv) begin
          errors = errors + 1;
          $display("ERROR len=%0d mode=%0d block %0d/%0d: got %h expected %h",
                   len, m, i, nblk-1, dig, expv);
        end
      end
      rv = expv;
      checks = checks + 1;
    end
  endtask

  //----------------------------------------------------------------
  // Known-answer check against a NIST value.
  // For SHA-224 only the top 224 bits are the hash output.
  //----------------------------------------------------------------
  task check_kat(input [8*40-1:0] name, input m,
                 input [255:0] dig, input [255:0] rv, input [255:0] want);
    reg dut_ok, ref_ok;
    begin
      dut_ok = m ? (dig === want) : (dig[255:32] === want[255:32]);
      ref_ok = m ? (rv  === want) : (rv[255:32]  === want[255:32]);
      checks = checks + 1;
      if (!ref_ok)
        $display("NOTE: reference model disagrees with NIST vector %0s (testbench bug)", name);
      if (dut_ok)
        $display("PASS  %0s", name);
      else begin
        errors = errors + 1;
        $display("FAIL  %0s  got %h  want %h", name, dig, want);
      end
    end
  endtask

  task check_hold(input integer cycles);
    reg [255:0] d0;
    integer i;
    begin
      d0 = digest;
      for (i = 0; i < cycles; i = i + 1) begin
        @(negedge clk);
        if (digest !== d0 || digest_valid !== 1'b1 || ready !== 1'b1) begin
          errors = errors + 1;
          $display("ERROR @%0t: output changed while idle", $time);
        end
      end
    end
  endtask

  task apply_reset;
    begin
      reset_n = 1'b0;
      repeat (3) @(negedge clk);
      reset_n = 1'b1;
      @(negedge clk);
    end
  endtask

  //----------------------------------------------------------------
  // Reset in the middle of a block, then normal operation again
  //----------------------------------------------------------------
  task reset_midway;
    reg [255:0] d, r;
    begin
      load_text("abc", 3);
      build_pad(3);
      pack_block(0);
      @(negedge clk);
      block = tmp_blk; mode = 1'b1; init = 1'b1;
      @(negedge clk);
      init = 1'b0;
      repeat (20) @(negedge clk);
      reset_n = 1'b0;
      repeat (2) @(negedge clk);
      reset_n = 1'b1;
      @(negedge clk);
      if (ready !== 1'b1 || digest_valid !== 1'b0) begin
        errors = errors + 1;
        $display("ERROR: state not cleared by reset");
      end else
        $display("PASS  reset in the middle of a block");
      load_text("abc", 3);
      run_message(3, 1'b1, 1'b0, d, r);
      check_kat("SHA-256 abc after reset", 1'b1, d, r,
                256'hba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad);
    end
  endtask

  //----------------------------------------------------------------
  // One million 'a' (15,625 full blocks + one padding block)
  //----------------------------------------------------------------
  task run_million(input [8*40-1:0] name, input m, input [255:0] want);
    integer i;
    reg [255:0] dig;
    reg [31:0]  n;
    reg [511:0] a_blk, last_blk;
    begin
      a_blk    = {16{32'h61616161}};
      last_blk = 512'h0;
      last_blk[511 -: 32] = 32'h80000000;
      last_blk[31:0]      = 32'h007a1200;     // length = 8,000,000 bits
      for (i = 0; i < 15625; i = i + 1)
        run_block(a_blk, (i == 0), m, 1'b0, dig, n);
      run_block(last_blk, 1'b0, m, 1'b0, dig, n);
      check_kat(name, m, dig, want, want);
    end
  endtask

  //----------------------------------------------------------------
  // Test groups
  //----------------------------------------------------------------
  task test_len(input integer len);
    integer k;
    reg [255:0] d, r;
    begin
      for (k = 0; k < 2; k = k + 1) begin
        gen_msg(len);
        run_message(len, k[0], 1'b0, d, r);
      end
    end
  endtask

  task test_random(input integer count);
    integer i, len;
    reg [255:0] d, r;
    reg m;
    begin
      for (i = 0; i < count; i = i + 1) begin
        len = $unsigned($random(seed)) % 300;
        m   = $random(seed);
        gen_msg(len);
        run_message(len, m, 1'b1, d, r);
      end
    end
  endtask

  //----------------------------------------------------------------
  // Waveform (optional)
  //----------------------------------------------------------------
  initial begin
    if (DUMP_VCD) begin
      $dumpfile("tb_sha256_core.vcd");
      $dumpvars(0, tb_sha256_core);
    end
  end

  //----------------------------------------------------------------
  // Watchdog
  //----------------------------------------------------------------
  initial begin
    #1000000000;
    $display("TIMEOUT: simulation did not finish");
    $finish;
  end

  //----------------------------------------------------------------
  // Main sequence
  //----------------------------------------------------------------
  initial begin : main
    reg [255:0] d, r;
    init_k;
    apply_reset;

    // 1. State after reset
    if (ready !== 1'b1 || digest_valid !== 1'b0) begin
      errors = errors + 1;
      $display("ERROR: bad state after reset");
    end

    // 2. Known-answer tests
    load_text("", 0);
    run_message(0, 1'b1, 1'b0, d, r);
    check_kat("SHA-256 empty", 1'b1, d, r,
              256'he3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855);
    check_hold(10);

    load_text("abc", 3);
    run_message(3, 1'b1, 1'b0, d, r);
    check_kat("SHA-256 abc", 1'b1, d, r,
              256'hba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad);

    load_text("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56);
    run_message(56, 1'b1, 1'b0, d, r);
    check_kat("SHA-256 448-bit (2 blocks)", 1'b1, d, r,
              256'h248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1);

    load_text("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112);
    run_message(112, 1'b1, 1'b0, d, r);
    check_kat("SHA-256 896-bit (3 blocks)", 1'b1, d, r,
              256'hcf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1);

    load_text("", 0);
    run_message(0, 1'b0, 1'b0, d, r);
    check_kat("SHA-224 empty", 1'b0, d, r,
              {224'hd14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f, 32'h0});

    load_text("abc", 3);
    run_message(3, 1'b0, 1'b0, d, r);
    check_kat("SHA-224 abc", 1'b0, d, r,
              {224'h23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7, 32'h0});

    load_text("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56);
    run_message(56, 1'b0, 1'b0, d, r);
    check_kat("SHA-224 448-bit (2 blocks)", 1'b0, d, r,
              {224'h75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525, 32'h0});

    // 3. Padding-boundary lengths, both modes
    test_len(0);   test_len(1);   test_len(2);   test_len(3);
    test_len(54);  test_len(55);  test_len(56);  test_len(57);
    test_len(63);  test_len(64);  test_len(65);
    test_len(111); test_len(112);
    test_len(119); test_len(120);
    test_len(127); test_len(128); test_len(129);
    test_len(191); test_len(192);
    test_len(255); test_len(256);

    // 4. Random messages with junk inputs and idle gaps
    test_random(200);

    // 5. Reset in the middle of a block
    reset_midway;

    // 6. One million 'a'
    run_million("SHA-256 1M 'a'", 1'b1,
                256'hcdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0);
    run_million("SHA-224 1M 'a'", 1'b0,
                {224'h20794655980c91d8bbb4c1ea97618a4bf03f42581948b2ee4ee7ad67, 32'h0});

    // 7. Summary
    $display("------------------------------------------------------------");
    $display("checks           : %0d", checks);
    $display("blocks processed : %0d", blocks_run);
    $display("cycles per block : min %0d, max %0d (expected %0d)",
             min_cyc, max_cyc, EXP_CYCLES);
    $display("errors           : %0d", errors);
    if (errors == 0) $display("RESULT: ALL TESTS PASSED");
    else             $display("RESULT: FAILED with %0d errors", errors);
    $finish;
  end

endmodule
