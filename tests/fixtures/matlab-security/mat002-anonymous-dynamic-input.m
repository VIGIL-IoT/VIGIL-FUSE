function runEvaluation
reader = @() feval("input", "Code: ", "s");
code = feval(reader);
eval(code);
end
