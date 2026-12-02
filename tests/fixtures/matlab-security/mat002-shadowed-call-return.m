function runEvaluation
expression = eval("fixed");
evalin("base", expression);
end
function output = eval(~)
output = getExpression();
end
