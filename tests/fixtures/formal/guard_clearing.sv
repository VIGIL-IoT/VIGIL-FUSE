module guard_clearing (
    input logic clk,
    input logic rst_n,
    input logic auth_ok,
    input logic debug_req,
    output logic debug_enable
);
    always_ff @(posedge clk) begin
        if (!rst_n) debug_enable <= 1'b0;
        else debug_enable <= auth_ok && debug_req;
    end
endmodule
