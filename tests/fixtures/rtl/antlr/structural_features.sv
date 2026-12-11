module leaf #(
    parameter int WIDTH = 1
) (
    input logic request,
    output logic result
);
    assign result = request;
endmodule

module access_ctrl #(
    parameter int WIDTH = 4
) (
    input logic clk,
    input logic rst_n,
    input logic auth_ok,
    input logic debug_req,
    output logic debug_enable,
    output logic [WIDTH-1:0] state_o
);
    logic [WIDTH-1:0] state;
    logic next_state;
    logic leaf_result;

    leaf #(.WIDTH(WIDTH)) u_leaf (
        .request(debug_req),
        .result(leaf_result)
    );

    always_comb begin
        if (auth_ok) begin
            next_state = 1'b1;
        end else begin
            next_state = 1'b0;
        end
        case (next_state)
            1'b1: state_o = state;
            default: state_o = '0;
        endcase
    end

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            debug_enable <= 1'b0;
        end else if (auth_ok) begin
            debug_enable <= debug_req;
        end else begin
            debug_enable <= 1'b0;
        end
    end
endmodule
