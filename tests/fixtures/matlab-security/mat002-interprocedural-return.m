function expression = readExpression()
expression = input("Code:", "s");
end
function runEvaluation()
expression = readExpression();
eval(expression);
end
