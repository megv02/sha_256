`default_nettype none
module sha256_core(
                   input wire            clk,
                   input wire            reset_n,
                   input wire            init,
                   input wire            next,
                   input wire            mode,
                   input wire [511 : 0]  block,
                   output wire           ready,
                   output wire [255 : 0] digest,
                   output wire           digest_valid
                  );

  //----------------------------------------------------------------
  // Constants
  //----------------------------------------------------------------
  localparam SHA224_H0_0 = 32'hc1059ed8;
  localparam SHA224_H0_1 = 32'h367cd507;
  localparam SHA224_H0_2 = 32'h3070dd17;
  localparam SHA224_H0_3 = 32'hf70e5939;
  localparam SHA224_H0_4 = 32'hffc00b31;
  localparam SHA224_H0_5 = 32'h68581511;
  localparam SHA224_H0_6 = 32'h64f98fa7;
  localparam SHA224_H0_7 = 32'hbefa4fa4;
  localparam SHA256_H0_0 = 32'h6a09e667;
  localparam SHA256_H0_1 = 32'hbb67ae85;
  localparam SHA256_H0_2 = 32'h3c6ef372;
  localparam SHA256_H0_3 = 32'ha54ff53a;
  localparam SHA256_H0_4 = 32'h510e527f;
  localparam SHA256_H0_5 = 32'h9b05688c;
  localparam SHA256_H0_6 = 32'h1f83d9ab;
  localparam SHA256_H0_7 = 32'h5be0cd19;
  localparam SHA256_K0   = 32'h428a2f98;   // K[0], used for K[0]+W[0]
  localparam SHA256_ROUNDS = 63;
  localparam CTRL_IDLE   = 0;
  localparam CTRL_ROUNDS = 1;
  localparam CTRL_DONE   = 2;

  //----------------------------------------------------------------
  // Functions
  //----------------------------------------------------------------
  function [31 : 0] rotr32;
    input [31 : 0] x;
    input [4 : 0]  n;
    begin
      rotr32 = (x >> n) | (x << (6'd32 - n));
    end
  endfunction

  function [31 : 0] big_sigma0;
    input [31 : 0] x;
    begin
      big_sigma0 = rotr32(x, 5'd2) ^ rotr32(x, 5'd13) ^ rotr32(x, 5'd22);
    end
  endfunction

  function [31 : 0] big_sigma1;
    input [31 : 0] x;
    begin
      big_sigma1 = rotr32(x, 5'd6) ^ rotr32(x, 5'd11) ^ rotr32(x, 5'd25);
    end
  endfunction

  //----------------------------------------------------------------
  // Registers including update variables and write enables.
  //----------------------------------------------------------------
  reg [31 : 0] a_reg, b_reg, c_reg, d_reg, e_reg, f_reg, g_reg, h_reg;
  reg [31 : 0] a_new, b_new, c_new, d_new, e_new, f_new, g_new, h_new;
  reg          a_h_we;
  reg [31 : 0] H0_reg, H1_reg, H2_reg, H3_reg, H4_reg, H5_reg, H6_reg, H7_reg;
  reg [31 : 0] H0_new, H1_new, H2_new, H3_new, H4_new, H5_new, H6_new, H7_new;
  reg          H_we;
  reg [31 : 0] kw_reg;          // K[t] + W[t] for the current round
  reg [31 : 0] kw_new;
  reg          kw_we;
  reg [5 : 0]  t_ctr_reg;
  reg [5 : 0]  t_ctr_new;
  reg          t_ctr_we;
  reg          t_ctr_inc;
  reg          t_ctr_rst;
  reg          digest_valid_reg;
  reg          digest_valid_new;
  reg          digest_valid_we;
  reg [1 : 0]  sha256_ctrl_reg;
  reg [1 : 0]  sha256_ctrl_new;
  reg          sha256_ctrl_we;

  //----------------------------------------------------------------
  // Control signals.
  //----------------------------------------------------------------
  reg digest_init;
  reg digest_update;
  reg state_init;
  reg state_update;
  reg first_block;
  reg ready_flag;
  reg w_init;
  reg w_next;

  //----------------------------------------------------------------
  // Wires.
  //----------------------------------------------------------------
  wire [31 : 0] w_ahead;         // W[t+1] from the schedule window
  wire [31 : 0] k_next;          // K[t+1] from the constant table
  wire [5 : 0]  t_next;
  wire [31 : 0] sum1;
  wire [31 : 0] sum0;
  wire [31 : 0] ch;
  wire [31 : 0] maj;

  wire [31 : 0] c1_s, c1_c, c2_s, c2_c, c3_s, c3_c;
  wire [31 : 0] c4_s, c4_c, c5_s, c5_c, c6_s, c6_c;
  wire [31 : 0] a_sum;           // new a = T1 + T2
  wire [31 : 0] e_sum;           // new e = d + T1

  assign t_next = t_ctr_reg + 6'd1;

  //----------------------------------------------------------------
  // Module instantiations.
  //----------------------------------------------------------------
  sha256_k_constants k_constants_inst(
                                      .round(t_next),
                                      .K(k_next)
                                     );

  sha256_w_mem w_mem_inst(
                          .clk(clk),
                          .reset_n(reset_n),
                          .block(block),
                          .init(w_init),
                          .shift(w_next),
                          .w_ahead(w_ahead)
                         );

  //----------------------------------------------------------------
  // Round function inputs.
  //----------------------------------------------------------------
  assign sum1 = big_sigma1(e_reg);
  assign ch   = (e_reg & f_reg) ^ ((~e_reg) & g_reg);
  assign sum0 = big_sigma0(a_reg);
  assign maj  = (a_reg & b_reg) ^ (a_reg & c_reg) ^ (b_reg & c_reg);

  //----------------------------------------------------------------
  // Carry-save adder tree.
  //
  // a_new = h + sum1 + ch + kw + sum0 + maj
  // e_new = d + h + sum1 + ch + kw
  //----------------------------------------------------------------
  // Shared level: h + sum1 + ch
  sha256_csa32 csa1(.x(h_reg), .y(sum1), .z(ch), .s(c1_s), .c(c1_c));

  // kw + sum0 + maj
  sha256_csa32 csa2(.x(kw_reg), .y(sum0), .z(maj), .s(c2_s), .c(c2_c));

  // a path: (c1_s + c1_c + c2_s) then (+ c2_c)
  sha256_csa32 csa3(.x(c1_s), .y(c1_c), .z(c2_s), .s(c3_s), .c(c3_c));
  sha256_csa32 csa4(.x(c3_s), .y(c3_c), .z(c2_c), .s(c4_s), .c(c4_c));

  // e path: (c1_s + c1_c + d) then (+ kw)
  sha256_csa32 csa5(.x(c1_s), .y(c1_c), .z(d_reg), .s(c5_s), .c(c5_c));
  sha256_csa32 csa6(.x(c5_s), .y(c5_c), .z(kw_reg), .s(c6_s), .c(c6_c));

  // One carry-propagate adder per output
  assign a_sum = c4_s + c4_c;
  assign e_sum = c6_s + c6_c;

  //----------------------------------------------------------------
  // Concurrent connectivity for ports.
  //----------------------------------------------------------------
  assign ready        = ready_flag;
  assign digest       = {H0_reg, H1_reg, H2_reg, H3_reg,
                         H4_reg, H5_reg, H6_reg, H7_reg};
  assign digest_valid = digest_valid_reg;

  //----------------------------------------------------------------
  // reg_update
  //----------------------------------------------------------------
  always @ (posedge clk or negedge reset_n)
    begin : reg_update
      if (!reset_n)
        begin
          a_reg            <= 32'h0;
          b_reg            <= 32'h0;
          c_reg            <= 32'h0;
          d_reg            <= 32'h0;
          e_reg            <= 32'h0;
          f_reg            <= 32'h0;
          g_reg            <= 32'h0;
          h_reg            <= 32'h0;
          H0_reg           <= 32'h0;
          H1_reg           <= 32'h0;
          H2_reg           <= 32'h0;
          H3_reg           <= 32'h0;
          H4_reg           <= 32'h0;
          H5_reg           <= 32'h0;
          H6_reg           <= 32'h0;
          H7_reg           <= 32'h0;
          kw_reg           <= 32'h0;
          digest_valid_reg <= 0;
          t_ctr_reg        <= 6'h0;
          sha256_ctrl_reg  <= CTRL_IDLE;
        end
      else
        begin
          if (a_h_we)
            begin
              a_reg <= a_new;
              b_reg <= b_new;
              c_reg <= c_new;
              d_reg <= d_new;
              e_reg <= e_new;
              f_reg <= f_new;
              g_reg <= g_new;
              h_reg <= h_new;
            end
          if (H_we)
            begin
              H0_reg <= H0_new;
              H1_reg <= H1_new;
              H2_reg <= H2_new;
              H3_reg <= H3_new;
              H4_reg <= H4_new;
              H5_reg <= H5_new;
              H6_reg <= H6_new;
              H7_reg <= H7_new;
            end
          if (kw_we)
            kw_reg <= kw_new;
          if (t_ctr_we)
            t_ctr_reg <= t_ctr_new;
          if (digest_valid_we)
            digest_valid_reg <= digest_valid_new;
          if (sha256_ctrl_we)
            sha256_ctrl_reg <= sha256_ctrl_new;
        end
    end // reg_update

  //----------------------------------------------------------------
  // kw_logic
  //
  // Precomputes K[t]+W[t] one round ahead.
  //   Init:   kw = K[0] + W[0], W[0] comes from the block input.
  //   Rounds: kw = K[t+1] + W[t+1], W[t+1] is window position 1.
  //----------------------------------------------------------------
  always @*
    begin : kw_logic
      kw_we  = 0;
      kw_new = 32'h0;
      if (w_init)
        begin
          kw_we  = 1;
          kw_new = SHA256_K0 + block[511 : 480];
        end
      if (w_next)
        begin
          kw_we  = 1;
          kw_new = k_next + w_ahead;
        end
    end // kw_logic

  //----------------------------------------------------------------
  // digest_logic
  //----------------------------------------------------------------
  always @*
    begin : digest_logic
      H0_new = 32'h0;
      H1_new = 32'h0;
      H2_new = 32'h0;
      H3_new = 32'h0;
      H4_new = 32'h0;
      H5_new = 32'h0;
      H6_new = 32'h0;
      H7_new = 32'h0;
      H_we   = 0;
      if (digest_init)
        begin
          H_we = 1;
          if (mode)
            begin
              H0_new = SHA256_H0_0;
              H1_new = SHA256_H0_1;
              H2_new = SHA256_H0_2;
              H3_new = SHA256_H0_3;
              H4_new = SHA256_H0_4;
              H5_new = SHA256_H0_5;
              H6_new = SHA256_H0_6;
              H7_new = SHA256_H0_7;
            end
          else
            begin
              H0_new = SHA224_H0_0;
              H1_new = SHA224_H0_1;
              H2_new = SHA224_H0_2;
              H3_new = SHA224_H0_3;
              H4_new = SHA224_H0_4;
              H5_new = SHA224_H0_5;
              H6_new = SHA224_H0_6;
              H7_new = SHA224_H0_7;
            end
        end
      if (digest_update)
        begin
          H0_new = H0_reg + a_reg;
          H1_new = H1_reg + b_reg;
          H2_new = H2_reg + c_reg;
          H3_new = H3_reg + d_reg;
          H4_new = H4_reg + e_reg;
          H5_new = H5_reg + f_reg;
          H6_new = H6_reg + g_reg;
          H7_new = H7_reg + h_reg;
          H_we   = 1;
        end
    end // digest_logic

  //----------------------------------------------------------------
  // state_logic
  //----------------------------------------------------------------
  always @*
    begin : state_logic
      a_new  = 32'h0;
      b_new  = 32'h0;
      c_new  = 32'h0;
      d_new  = 32'h0;
      e_new  = 32'h0;
      f_new  = 32'h0;
      g_new  = 32'h0;
      h_new  = 32'h0;
      a_h_we = 0;
      if (state_init)
        begin
          a_h_we = 1;
          if (first_block)
            begin
              if (mode)
                begin
                  a_new = SHA256_H0_0;
                  b_new = SHA256_H0_1;
                  c_new = SHA256_H0_2;
                  d_new = SHA256_H0_3;
                  e_new = SHA256_H0_4;
                  f_new = SHA256_H0_5;
                  g_new = SHA256_H0_6;
                  h_new = SHA256_H0_7;
                end
              else
                begin
                  a_new = SHA224_H0_0;
                  b_new = SHA224_H0_1;
                  c_new = SHA224_H0_2;
                  d_new = SHA224_H0_3;
                  e_new = SHA224_H0_4;
                  f_new = SHA224_H0_5;
                  g_new = SHA224_H0_6;
                  h_new = SHA224_H0_7;
                end
            end
          else
            begin
              a_new = H0_reg;
              b_new = H1_reg;
              c_new = H2_reg;
              d_new = H3_reg;
              e_new = H4_reg;
              f_new = H5_reg;
              g_new = H6_reg;
              h_new = H7_reg;
            end
        end
      if (state_update)
        begin
          a_new  = a_sum;
          b_new  = a_reg;
          c_new  = b_reg;
          d_new  = c_reg;
          e_new  = e_sum;
          f_new  = e_reg;
          g_new  = f_reg;
          h_new  = g_reg;
          a_h_we = 1;
        end
    end // state_logic

  //----------------------------------------------------------------
  // t_ctr
  //----------------------------------------------------------------
  always @*
    begin : t_ctr
      t_ctr_new = 0;
      t_ctr_we  = 0;
      if (t_ctr_rst)
        begin
          t_ctr_new = 0;
          t_ctr_we  = 1;
        end
      if (t_ctr_inc)
        begin
          t_ctr_new = t_ctr_reg + 1'b1;
          t_ctr_we  = 1;
        end
    end // t_ctr

  //----------------------------------------------------------------
  // sha256_ctrl_fsm
  //----------------------------------------------------------------
  always @*
    begin : sha256_ctrl_fsm
      digest_init      = 0;
      digest_update    = 0;
      state_init       = 0;
      state_update     = 0;
      first_block      = 0;
      ready_flag       = 0;
      w_init           = 0;
      w_next           = 0;
      t_ctr_inc        = 0;
      t_ctr_rst        = 0;
      digest_valid_new = 0;
      digest_valid_we  = 0;
      sha256_ctrl_new  = CTRL_IDLE;
      sha256_ctrl_we   = 0;
      case (sha256_ctrl_reg)
        CTRL_IDLE:
          begin
            ready_flag = 1;
            if (init)
              begin
                digest_init      = 1;
                w_init           = 1;
                state_init       = 1;
                first_block      = 1;
                t_ctr_rst        = 1;
                digest_valid_new = 0;
                digest_valid_we  = 1;
                sha256_ctrl_new  = CTRL_ROUNDS;
                sha256_ctrl_we   = 1;
              end
            if (next)
              begin
                t_ctr_rst        = 1;
                w_init           = 1;
                state_init       = 1;
                digest_valid_new = 0;
                digest_valid_we  = 1;
                sha256_ctrl_new  = CTRL_ROUNDS;
                sha256_ctrl_we   = 1;
              end
          end
        CTRL_ROUNDS:
          begin
            w_next       = 1;
            state_update = 1;
            t_ctr_inc    = 1;
            if (t_ctr_reg == SHA256_ROUNDS)
              begin
                sha256_ctrl_new = CTRL_DONE;
                sha256_ctrl_we  = 1;
              end
          end
        CTRL_DONE:
          begin
            digest_update    = 1;
            digest_valid_new = 1;
            digest_valid_we  = 1;
            sha256_ctrl_new  = CTRL_IDLE;
            sha256_ctrl_we   = 1;
          end
      endcase
    end // sha256_ctrl_fsm

endmodule // sha256_core
