function makeCommandHandler()
command = input("Command: ", "s");
handler = @() system(command);
end
