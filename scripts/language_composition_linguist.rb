require "json"
require "optparse"
require "digest"
require "rugged"
require "linguist"

options = { repo: "/repo", ref: "HEAD" }
OptionParser.new do |parser|
  parser.on("--repo PATH") { |value| options[:repo] = value }
  parser.on("--ref REF") { |value| options[:ref] = value }
end.parse!

repository = Rugged::Repository.new(options[:repo])
object = repository.rev_parse(options[:ref])
object = object.target if object.is_a?(Rugged::Tag)
tree = object.is_a?(Rugged::Tree) ? object : object.tree
files = []
inputs = []
excluded = %w[assets/generated/language-composition.json assets/generated/language-composition.svg]

tree.walk(:preorder) do |directory, entry|
  next unless entry[:type] == :blob

  path = File.join(directory, entry[:name]).tr("\\", "/").sub(%r{\A/}, "")
  next if excluded.include?(path)

  inputs << [path, entry[:oid], entry[:filemode]]
  blob = Linguist::LazyBlob.new(repository, entry[:oid], path)
  begin
    language = blob.language
  rescue StandardError => error
    raise "failed to classify #{path.inspect}: #{error.message}"
  end
  files << {
    path: path,
    bytes: blob.size,
    language: language&.name,
    color: language&.color,
    text: blob.text?,
    generated: blob.generated?,
    vendored: blob.vendored?,
    mime_type: blob.mime_type,
  }
end

puts JSON.generate(
  {
    input_sha256: Digest::SHA256.hexdigest(JSON.generate(inputs.sort)),
    excluded_paths: excluded,
    files: files.sort_by { |file| file[:path] },
  },
)
