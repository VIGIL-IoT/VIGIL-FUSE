function runConversion()
raw = getenv("VIGIL_COMMAND");
command = char(string(raw));
unix(command);
end
