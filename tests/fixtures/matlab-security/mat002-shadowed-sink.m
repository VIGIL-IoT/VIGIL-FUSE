function runWithParameter(eval)
value = input("Code: ", "s");
eval(value);
handler = @eval;
handler(value);
end
