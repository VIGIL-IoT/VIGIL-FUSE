function result = parse_lines(source)
parts = ["prefix", ...
    source, ...
    "suffix"];
formatter = @(value) sprintf("%s", value);
result = formatter(parts(1));
    function nested = append(value)
        nested = value + "!";
    end
end
