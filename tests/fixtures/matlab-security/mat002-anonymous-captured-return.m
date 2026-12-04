function runEvaluation
code = input("Code: ", "s");
reader = @() code;
code = feval(reader);
eval(code);
end
