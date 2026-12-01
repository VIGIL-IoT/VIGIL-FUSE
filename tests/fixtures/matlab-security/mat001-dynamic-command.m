function runCommand()
raw = input("Value: ", "s");
alias = raw;
command = sprintf("tool --user=%s", alias);
system(command);
end
