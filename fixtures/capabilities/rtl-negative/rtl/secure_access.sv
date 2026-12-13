module secure_access(input logic clk, input logic reset_n, input logic authorized, output logic debug_enable);
  always_ff @(posedge clk or negedge reset_n) begin
    if (!reset_n) debug_enable <= 1'b0;
    else debug_enable <= 1'b0;
  end
endmodule
