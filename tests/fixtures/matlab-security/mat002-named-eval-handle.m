function runEvaluation
code = input("Code: ", "s");
handler = @eval;
handler(code);
end
