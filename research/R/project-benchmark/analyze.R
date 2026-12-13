#!/usr/bin/env Rscript

required_packages <- c("jsonlite", "ggplot2", "svglite")
missing_packages <- required_packages[
  !vapply(required_packages, requireNamespace, logical(1), quietly = TRUE)
]
if (length(missing_packages)) {
  stop(sprintf("Missing locked R packages: %s", paste(missing_packages, collapse = ", ")))
}

parse_arguments <- function(arguments) {
  parsed <- list(check = FALSE, input = NULL, output_dir = NULL)
  index <- 1L
  while (index <= length(arguments)) {
    argument <- arguments[[index]]
    if (identical(argument, "--check")) {
      parsed$check <- TRUE
      index <- index + 1L
    } else if (argument %in% c("--input", "--output-dir") && index < length(arguments)) {
      parsed[[if (argument == "--input") "input" else "output_dir"]] <- arguments[[index + 1L]]
      index <- index + 2L
    } else {
      stop(sprintf("Unsupported or incomplete argument: %s", argument))
    }
  }
  parsed
}

`%||%` <- function(value, fallback) if (is.null(value)) fallback else value

project_root <- normalizePath(file.path(getwd(), "..", "..", ".."), mustWork = TRUE)
arguments <- parse_arguments(commandArgs(trailingOnly = TRUE))
input_path <- arguments$input %||% file.path(project_root, "reports", "project-benchmark", "current.json")
output_dir <- arguments$output_dir %||% file.path(project_root, "reports", "project-benchmark")

input_path <- normalizePath(input_path, mustWork = TRUE)
if (arguments$check) {
  output_dir <- tempfile("fuse-project-benchmark-check-")
} else {
  dir.create(output_dir, recursive = TRUE, showWarnings = FALSE)
}

payload <- jsonlite::fromJSON(input_path, simplifyVector = FALSE)
scopes <- payload$engine$scopes
if (!length(scopes)) stop("The canonical benchmark has no engine scopes")

files <- vapply(scopes, function(item) as.numeric(item$files_scanned), numeric(1))
bytes <- vapply(scopes, function(item) as.numeric(item$source_bytes_read), numeric(1))
medians <- vapply(
  scopes,
  function(item) as.numeric(item$wall_time_seconds$median),
  numeric(1)
)
repository_ids <- vapply(scopes, function(item) as.character(item$repository_id), character(1))
total_files <- sum(files)
total_bytes <- sum(bytes)
aggregate_seconds <- sum(medians)
coverage <- payload$controlled_coverage
rtl <- payload$rtl
cases <- coverage$cases
expected <- vapply(cases, function(item) item$expected_signal %||% "", character(1))
observed <- vapply(cases, function(item) item$observed_signal %||% "", character(1))
eligible <- expected %in% c("finding", "no_finding")
expected_matches <- sum(expected[eligible] == observed[eligible])

analysis <- list(
  schema_version = "fuse_project_benchmark_analysis_v1",
  benchmark_sha256 = payload$analysis_summary$benchmark_sha256,
  engine = list(
    repository_count = length(unique(repository_ids)),
    scope_count = length(scopes),
    total_files = total_files,
    total_bytes = total_bytes,
    aggregate_median_seconds = round(aggregate_seconds, 6),
    aggregate_files_per_second = if (aggregate_seconds > 0) round(total_files / aggregate_seconds, 3) else NULL,
    aggregate_mebibytes_per_second = if (aggregate_seconds > 0) round(total_bytes / 1048576 / aggregate_seconds, 6) else NULL
  ),
  controlled_coverage = list(
    case_count = as.numeric(coverage$case_count),
    supported_cases = as.numeric(coverage$supported_cases),
    partial_cases = as.numeric(coverage$partial_cases),
    expected_abstentions = as.numeric(coverage$expected_abstentions),
    unsupported_cases = as.numeric(coverage$unsupported_cases),
    expected_signal_matches = expected_matches,
    expected_signal_match_eligible = sum(eligible)
  ),
  rtl = list(
    selected_files = as.numeric(rtl$selected_files),
    native_elapsed_ms = as.numeric(rtl$summary$native$elapsed_ms),
    antlr_elapsed_ms = as.numeric(rtl$summary$antlr$elapsed_ms)
  ),
  formal_status = payload$formal$status,
  release_comparison_status = payload$release_comparison$status
)

flatten <- function(value, prefix = "") {
  result <- list()
  if (is.list(value)) {
    for (name in sort(names(value))) {
      key <- if (nzchar(prefix)) paste(prefix, name, sep = ".") else name
      result <- c(result, flatten(value[[name]], key))
    }
  } else {
    result[[prefix]] <- value
  }
  result
}

parity <- function(left, right) {
  left_values <- flatten(left)
  right_values <- flatten(right)
  if (!identical(sort(names(left_values)), sort(names(right_values)))) return(FALSE)
  all(vapply(names(left_values), function(name) {
    isTRUE(all.equal(left_values[[name]], right_values[[name]], tolerance = 1e-9))
  }, logical(1)))
}

if (!parity(analysis, payload$analysis_summary)) {
  stop("R aggregates do not match the Python canonical summary")
}

r_packages <- setNames(
  vapply(required_packages, function(package) as.character(packageVersion(package)), character(1)),
  required_packages
)
summary_artifact <- list(
  analysis = analysis,
  r = list(version = R.version.string, packages = as.list(r_packages))
)

format_integer <- function(value) format(as.numeric(value), big.mark = ",", scientific = FALSE, trim = TRUE)
format_seconds <- function(value) sprintf("%.3f s", as.numeric(value))
safe_cell <- function(value) {
  value <- gsub("|", " ", as.character(value), fixed = TRUE)
  value <- gsub("\r", " ", value, fixed = TRUE)
  gsub("\n", " ", value, fixed = TRUE)
}

scope_table <- data.frame(
  repository = vapply(scopes, function(item) item$repository_id, character(1)),
  files = files,
  bytes = bytes,
  seconds = medians,
  files_per_second = vapply(
    scopes,
    function(item) as.numeric(item$files_per_second_at_median %||% 0),
    numeric(1)
  ),
  peak_rss = vapply(
    scopes,
    function(item) as.numeric(item$process_tree_rss_bytes$maximum),
    numeric(1)
  ) / 1048576,
  stringsAsFactors = FALSE
)

render_markdown <- function() {
  lines <- c(
    "# FUSE project benchmark",
    "",
    sprintf("Generated: %s", payload$benchmark$generated_at_utc),
    sprintf("FUSE: `%s` at `%s`", payload$benchmark$fuse_version, payload$benchmark$fuse_sha %||% "unknown"),
    sprintf("Machine: %s / %s / Python %s", payload$benchmark$machine$operating_system, payload$benchmark$machine$architecture, payload$benchmark$machine$python_version),
    sprintf("Pinned repositories: %d; measured scopes: %d", payload$benchmark$corpus$repository_count, length(scopes)),
    sprintf("Total scanned: %s files and %s bytes (%s MiB)", format_integer(total_files), format_integer(total_bytes), sprintf("%.3f", total_bytes / 1048576)),
    sprintf("Aggregate throughput: %s files/s across summed per-scope median times", format_integer(analysis$engine$aggregate_files_per_second)),
    "",
    "## Engine measurements",
    "",
    "| Repository | Files | Bytes | Median | Files/s | Peak sampled process RSS (MiB) |",
    "|---|---:|---:|---:|---:|---:|"
  )
  for (index in seq_len(nrow(scope_table))) {
    row <- scope_table[index, ]
    lines <- c(lines, sprintf(
      "| %s | %s | %s | %s | %s | %.2f |",
      safe_cell(row$repository), format_integer(row$files), format_integer(row$bytes),
      format_seconds(row$seconds), format_integer(row$files_per_second), row$peak_rss
    ))
  }
  lines <- c(
    lines,
    "",
    "The runner used one warmup and three measured repetitions by default. Process-tree RSS is sampled at the recorded interval and can miss shorter peaks. Finding totals describe scan observations, not detection accuracy.",
    "",
    "## Controlled security coverage",
    "",
    sprintf("Cases: %s. Supported: %s. Partial: %s. Expected abstentions: %s. Unsupported: %s.",
      format_integer(coverage$case_count), format_integer(coverage$supported_cases),
      format_integer(coverage$partial_cases), format_integer(coverage$expected_abstentions),
      format_integer(coverage$unsupported_cases)),
    sprintf("Expected signal matches: %s of %s eligible controlled cases.",
      format_integer(analysis$controlled_coverage$expected_signal_matches),
      format_integer(analysis$controlled_coverage$expected_signal_match_eligible)),
    "",
    safe_cell(coverage$interpretation),
    "",
    "## RTL parser comparison",
    "",
    sprintf("Corpus: `%s`; files: %s.", payload$rtl$corpus_version, format_integer(payload$rtl$selected_files)),
    sprintf("Native parser: %s ms. ANTLR parser: %s ms.",
      sprintf("%.3f", analysis$rtl$native_elapsed_ms), sprintf("%.3f", analysis$rtl$antlr_elapsed_ms)),
    "Statuses, diagnostics, and extracted module, port, signal, assignment, process, and instance counts are preserved in the canonical JSON.",
    "",
    "## Other sections",
    "",
    sprintf("- Formal: `%s`. %s", payload$formal$status, safe_cell(payload$formal$reason)),
    sprintf("- Active validation: `%s`. %s", payload$active_validation$status, safe_cell(payload$active_validation$policy_note)),
    sprintf("- Determinism: `%s` across %s scopes; manifest, finding IDs, coverage, and normalized reports are tracked independently.", payload$determinism$status, format_integer(payload$determinism$scope_count)),
    sprintf("- Report generation: JSON `%s`, TXT `%s`, SARIF `%s`, PDF `%s`.", payload$report_generation$json$status, payload$report_generation$txt$status, payload$report_generation$sarif$status, payload$report_generation$pdf$status),
    sprintf("- Packaging: `%s`; wheel %s bytes, sdist %s bytes.", payload$packaging$status, format_integer(payload$packaging$wheel$size_bytes %||% 0), format_integer(payload$packaging$sdist$size_bytes %||% 0)),
    sprintf("- Cross-release comparison: `%s`. %s", payload$release_comparison$status, safe_cell(payload$release_comparison$reason)),
    "",
    "## Platform matrix",
    "",
    "| Platform | Tests | Wheel install | Core scan | Doctor |",
    "|---|---|---|---|---|"
  )
  for (name in c("windows", "linux", "macos")) {
    row <- payload$cross_platform[[name]]
    lines <- c(lines, sprintf("| %s | %s | %s | %s | %s |", name, row$tests, row$wheel_install, row$core_scan, row$doctor))
  }
  lines <- c(lines, "", "No composite FUSE score is calculated.")
  lines
}

render_chart <- function(name, plot) {
  path <- file.path(output_dir, "charts", name)
  dir.create(dirname(path), recursive = TRUE, showWarnings = FALSE)
  svglite::svglite(path, width = 10, height = 5)
  print(plot)
  grDevices::dev.off()
  path
}

charts <- list()
base_theme <- ggplot2::theme_minimal(base_size = 11) + ggplot2::theme(panel.grid.minor = ggplot2::element_blank())
if (nrow(scope_table) > 0) {
  charts[["scan-throughput.svg"]] <- render_chart(
    "scan-throughput.svg",
    ggplot2::ggplot(scope_table, ggplot2::aes(x = reorder(repository, files_per_second), y = files_per_second)) +
      ggplot2::geom_col(fill = "#187782") + ggplot2::coord_flip() + base_theme +
      ggplot2::labs(title = "FUSE scan throughput", x = NULL, y = "Files per second at scope median")
  )
  charts[["scan-time-vs-size.svg"]] <- render_chart(
    "scan-time-vs-size.svg",
    ggplot2::ggplot(scope_table, ggplot2::aes(x = bytes / 1048576, y = seconds, label = repository)) +
      ggplot2::geom_point(color = "#345a89", size = 3) + ggplot2::geom_text(nudge_y = 0.03, check_overlap = TRUE) +
      base_theme + ggplot2::labs(title = "Scan time and source size", x = "Scanned source (MiB)", y = "Median runtime (seconds)")
  )
  charts[["memory-by-repository.svg"]] <- render_chart(
    "memory-by-repository.svg",
    ggplot2::ggplot(scope_table, ggplot2::aes(x = reorder(repository, peak_rss), y = peak_rss)) +
      ggplot2::geom_col(fill = "#69599a") + ggplot2::coord_flip() + base_theme +
      ggplot2::labs(title = "Peak sampled process-tree RSS", x = NULL, y = "MiB")
  )
}
coverage_table <- data.frame(
  category = c("Supported", "Partial", "Expected abstention", "Unsupported", "Expected signal match"),
  count = c(
    coverage$supported_cases,
    coverage$partial_cases,
    coverage$expected_abstentions,
    coverage$unsupported_cases,
    coverage$expected_signal_matches
  ),
  stringsAsFactors = FALSE
)
charts[["controlled-coverage.svg"]] <- render_chart(
  "controlled-coverage.svg",
  ggplot2::ggplot(coverage_table, ggplot2::aes(x = reorder(category, count), y = count)) +
    ggplot2::geom_col(fill = "#b56b3c") + ggplot2::coord_flip() + base_theme +
    ggplot2::labs(title = "Controlled security coverage", x = NULL, y = "Case count")
)
rtl_coverage <- function(value, parser) {
  entries <- value$summary[[parser]]$coverage
  if (!length(entries)) return(data.frame(parser = character(), status = character(), count = integer()))
  data.frame(
    parser = parser,
    status = names(entries),
    count = vapply(entries, as.numeric, numeric(1)),
    stringsAsFactors = FALSE
  )
}
rtl_status <- rbind(rtl_coverage(payload$rtl, "native"), rtl_coverage(payload$rtl, "antlr"))
if (nrow(rtl_status) > 0) {
  charts[["rtl-parser-comparison.svg"]] <- render_chart(
    "rtl-parser-comparison.svg",
    ggplot2::ggplot(rtl_status, ggplot2::aes(x = status, y = count, fill = parser)) +
      ggplot2::geom_col(position = "dodge") + base_theme +
      ggplot2::labs(title = "RTL parser coverage status", x = "Status", y = "File count", fill = "Parser")
  )
}

summary_path <- file.path(output_dir, "analysis-summary.json")
markdown_path <- file.path(output_dir, "current.md")
jsonlite::write_json(
  summary_artifact,
  summary_path,
  auto_unbox = TRUE,
  pretty = TRUE,
  null = "null",
  digits = NA
)
writeLines(render_markdown(), markdown_path, useBytes = TRUE)

if (arguments$check) {
  source_dir <- dirname(input_path)
  expected_paths <- c(
    "analysis-summary.json",
    "current.md",
    file.path("charts", names(charts))
  )
  for (relative in expected_paths) {
    generated <- file.path(output_dir, relative)
    committed <- file.path(source_dir, relative)
    if (!file.exists(committed)) stop(sprintf("Generated artifact is missing: %s", relative))
    if (!identical(readBin(generated, "raw", n = file.info(generated)$size), readBin(committed, "raw", n = file.info(committed)$size))) {
      stop(sprintf("Generated artifact is stale: %s", relative))
    }
  }
  unlink(output_dir, recursive = TRUE)
}

cat(sprintf(
  "R %s; jsonlite %s; ggplot2 %s; svglite %s; checked %d chart(s)\n",
  getRversion(), r_packages[["jsonlite"]], r_packages[["ggplot2"]], r_packages[["svglite"]], length(charts)
))
