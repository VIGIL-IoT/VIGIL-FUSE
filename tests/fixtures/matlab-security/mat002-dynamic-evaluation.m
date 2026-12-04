function runEvaluation()
expression = input("Expression: ", "s");
code = char(expression);
evalin("base", code);
end
