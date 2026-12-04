function runEvaluation
reader = @input;
code = reader("Code: ", "s");
eval(code);
end
