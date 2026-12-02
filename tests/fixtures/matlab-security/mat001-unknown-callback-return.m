function result = replace_callback(~)
result = @() "safe";
end
function run
command = input("Command:", "s");
handler = replace_callback(@system);
handler(command);
end
