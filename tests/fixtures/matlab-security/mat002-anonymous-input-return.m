function runEvaluation
reader = @() input("Code: ", "s");
code = feval(reader);
eval(code);
end
