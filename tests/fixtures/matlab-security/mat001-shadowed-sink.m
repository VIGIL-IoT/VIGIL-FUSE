function runWithParameter(system)
value = input("Value: ", "s");
system(value);
handler = @system;
handler(value);
end
