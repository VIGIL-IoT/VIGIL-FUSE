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
maturity_values <- vapply(
  cases,
  function(item) if (is.null(item$maturity_level)) NA_integer_ else as.integer(item$maturity_level),
  integer(1)
)
if (anyNA(maturity_values)) stop("Every v2 controlled coverage case must record a maturity level")
maturity_levels <- sort(unique(maturity_values))
maturity_distribution <- lapply(maturity_levels, function(level) {
  list(level = level, case_count = sum(maturity_values == level))
})
outcome_counts <- lapply(coverage$outcome_counts, function(item) {
  list(outcome = item$outcome, case_count = as.numeric(item$case_count))
})
capability_coverage <- payload$capability_coverage
capability_label_counts <- lapply(capability_coverage$label_counts, function(item) {
  list(label = item$label, capability_count = as.numeric(item$capability_count))
})
formal_cases <- payload$formal$cases %||% list()
formal_agreement <- payload$formal$solver_agreement %||% list()
formal_regression <- payload$formal$regression %||% list()
scope_file_rates <- vapply(
  scopes,
  function(item) as.numeric(item$files_per_second_at_median %||% NA_real_),
  numeric(1)
)
scope_mib_rates <- vapply(
  scopes,
  function(item) as.numeric(item$mebibytes_per_second_at_median %||% NA_real_),
  numeric(1)
)
rtl_corpora <- lapply(rtl$corpora, function(item) {
  list(
    id = item$id,
    selected_files = as.numeric(item$selected_files),
    native_elapsed_ms = as.numeric(item$summary$native$elapsed_ms),
    antlr_elapsed_ms = as.numeric(item$summary$antlr$elapsed_ms)
  )
})
startup_commands <- lapply(payload$startup_overhead$commands, function(item) {
  list(
    command = item$command,
    status = item$status,
    median_seconds = if (is.null(item$median_seconds)) NULL else as.numeric(item$median_seconds)
  )
})
release_comparison_aggregate <- payload$release_comparison$aggregate %||% NULL

analysis <- list(
  schema_version = "fuse_project_benchmark_analysis_v2",
  benchmark_sha256 = payload$analysis_summary$benchmark_sha256,
  release_artifact_size_bytes = if (is.null(payload$benchmark$release_artifact)) {
    NULL
  } else {
    as.numeric(payload$benchmark$release_artifact$size_bytes)
  },
  engine = list(
    repository_count = length(unique(repository_ids)),
    scope_count = length(scopes),
    total_files = total_files,
    total_bytes = total_bytes,
    aggregate_median_seconds = round(aggregate_seconds, 6),
    aggregate_files_per_second = if (aggregate_seconds > 0) round(total_files / aggregate_seconds, 3) else NULL,
    aggregate_mebibytes_per_second = if (aggregate_seconds > 0) round(total_bytes / 1048576 / aggregate_seconds, 6) else NULL,
    median_scope_files_per_second = if (all(is.finite(scope_file_rates))) round(stats::median(scope_file_rates), 3) else NULL,
    median_scope_mebibytes_per_second = if (all(is.finite(scope_mib_rates))) round(stats::median(scope_mib_rates), 6) else NULL
  ),
  controlled_coverage = list(
    case_count = as.numeric(coverage$case_count),
    supported_cases = as.numeric(coverage$supported_cases),
    partial_cases = as.numeric(coverage$partial_cases),
    expected_abstentions = as.numeric(coverage$expected_abstentions),
    unsupported_cases = as.numeric(coverage$unsupported_cases),
    outcome_counts = outcome_counts,
    expected_signal_matches = expected_matches,
    expected_signal_match_eligible = sum(eligible),
    maturity_distribution = maturity_distribution
  ),
  capability_coverage = list(
    capability_count = as.numeric(capability_coverage$capability_count),
    label_counts = capability_label_counts
  ),
  rtl = list(
    selected_files = as.numeric(rtl$selected_files),
    corpus_count = length(rtl_corpora),
    native_elapsed_ms = as.numeric(rtl$summary$native$elapsed_ms),
    antlr_elapsed_ms = as.numeric(rtl$summary$antlr$elapsed_ms),
    corpora = rtl_corpora
  ),
  startup_overhead = list(
    status = payload$startup_overhead$status,
    commands = startup_commands
  ),
  formal = list(
    case_count = if (identical(payload$formal$status, "MEASURED")) length(formal_cases) else NULL,
    comparable_cases = formal_agreement$comparable_cases %||% NULL,
    agreements = formal_agreement$agreements %||% NULL,
    disagreements = formal_agreement$disagreements %||% NULL,
    not_comparable_cases = formal_agreement$not_comparable_cases %||% NULL,
    regression_passed = formal_regression$passed %||% NULL,
    regression_failed = formal_regression$failed %||% NULL,
    regression_skipped = formal_regression$skipped %||% NULL,
    regression_elapsed_seconds = formal_regression$elapsed_seconds %||% NULL
  ),
  formal_status = payload$formal$status,
  cross_platform = payload$cross_platform,
  platform_evidence_count = length(payload$platform_evidence$checks),
  release_comparison_status = payload$release_comparison$status,
  release_comparison = list(
    comparable_scope_count = as.numeric(payload$release_comparison$comparable_scope_count),
    aggregate = release_comparison_aggregate
  )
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

format_integer <- function(value) {
  if (is.null(value) || length(value) == 0L || !is.finite(suppressWarnings(as.numeric(value)[[1]]))) return("NOT_MEASURED")
  format(as.numeric(value), big.mark = ",", scientific = FALSE, trim = TRUE)
}
format_seconds <- function(value) {
  if (is.null(value) || length(value) == 0L || !is.finite(suppressWarnings(as.numeric(value)[[1]]))) return("NOT_MEASURED")
  sprintf("%.3f s", as.numeric(value))
}
format_rate <- function(value) {
  if (is.null(value) || length(value) == 0L || !is.finite(suppressWarnings(as.numeric(value)[[1]]))) return("NOT_MEASURED")
  sprintf("%.1f", as.numeric(value))
}
format_mib <- function(value) {
  if (is.null(value) || length(value) == 0L || !is.finite(suppressWarnings(as.numeric(value)[[1]]))) return("NOT_MEASURED")
  sprintf("%.2f", as.numeric(value))
}
safe_cell <- function(value) {
  value <- paste(as.character(value), collapse = " ")
  for (character in c("|", "\r", "\n", "[", "]", "<", ">", "*", "_", "`", "\\", "&", "#", "!", "(", ")", "$", "{", "}", "~")) {
    value <- gsub(character, " ", value, fixed = TRUE)
  }
  trimws(gsub("[[:space:]]+", " ", value))
}

safe_relative_link <- function(value) {
  value <- as.character(value)
  if (length(value) != 1L || is.na(value) || !nzchar(value)) return("")
  if (grepl("\\\\", value) || startsWith(value, "/") ||
      grepl("^[A-Za-z][A-Za-z0-9+.-]*:", value)) return("")
  parts <- strsplit(value, "/", fixed = TRUE)[[1]]
  if (any(parts %in% c("", ".", "..")) || !grepl("^[A-Za-z0-9._/-]+$", value)) return("")
  value
}

safe_github_blob_link <- function(revision, path) {
  revision <- as.character(revision)
  if (length(revision) != 1L || is.na(revision) ||
      !grepl("^[0-9a-f]{40}$", revision)) return("")
  path <- safe_relative_link(path)
  if (!nzchar(path)) return("")
  sprintf("https://github.com/VIGIL-IoT/VIGIL-FUSE/blob/%s/%s", revision, path)
}

safe_github_job <- function(value) {
  value <- as.character(value)
  if (grepl("^https://github\\.com/VIGIL-IoT/VIGIL-FUSE/actions/runs/[0-9]+/job/[0-9]+$", value)) value else ""
}

scope_table <- data.frame(
  repository = vapply(scopes, function(item) item$repository_id, character(1)),
  files = files,
  bytes = bytes,
  seconds = medians,
  files_per_second = vapply(
    scopes,
    function(item) as.numeric(item$files_per_second_at_median %||% NA_real_),
    numeric(1)
  ),
  mebibytes_per_second = vapply(
    scopes,
    function(item) as.numeric(item$mebibytes_per_second_at_median %||% NA_real_),
    numeric(1)
  ),
  peak_rss = vapply(
    scopes,
    function(item) as.numeric(item$process_tree_rss_bytes$maximum %||% NA_real_),
    numeric(1)
  ) / 1048576,
  stringsAsFactors = FALSE
)

render_markdown <- function() {
  artifact <- payload$benchmark$release_artifact
  distribution_details <- if (is.null(artifact)) {
    "source tree"
  } else {
    sprintf("%s wheel `%s` (%s bytes, SHA-256 `%s`; %s)",
      safe_cell(artifact$source), safe_cell(artifact$file_name), format_integer(artifact$size_bytes),
      safe_cell(artifact$sha256), safe_cell(artifact$source_url))
  }
  machine <- payload$benchmark$machine
  physical_cores <- machine$physical_cpu_count %||% "not measured"
  memory_mib <- if (is.null(machine$memory_bytes)) {
    "not measured"
  } else {
    sprintf("%.2f GiB", as.numeric(machine$memory_bytes) / 1073741824)
  }
  lines <- c(
    "# FUSE project benchmark",
    "",
    sprintf("Generated: %s", safe_cell(payload$benchmark$generated_at_utc)),
    sprintf("FUSE: `%s` at `%s`", safe_cell(payload$benchmark$fuse_version), safe_cell(payload$benchmark$fuse_sha %||% "unknown")),
    sprintf("Distribution measured: `%s` (%s)", safe_cell(payload$benchmark$distribution_mode), distribution_details),
    sprintf("Benchmark harness: `%s`; source tree `%s`.", safe_cell(payload$benchmark$harness_sha %||% "unknown"), safe_cell(payload$benchmark$fuse_source_tree_oid %||% "unknown")),
    sprintf("Machine: %s / %s / %s / %s physical, %s logical cores / %s memory / Python %s",
      safe_cell(machine$operating_system), safe_cell(machine$architecture), safe_cell(machine$processor), safe_cell(physical_cores),
      safe_cell(machine$logical_cpu_count), safe_cell(memory_mib), safe_cell(machine$python_version)),
    sprintf("Benchmark method `%s`; corpus `%s` (%s); %d pinned repositories and %d measured scopes.",
      safe_cell(payload$benchmark$method_version), safe_cell(payload$benchmark$corpus$corpus_version),
      safe_cell(payload$benchmark$corpus$sha256), payload$benchmark$corpus$repository_count, length(scopes)),
    sprintf("Total scanned: %s files and %s bytes (%s MiB)", format_integer(total_files), format_integer(total_bytes), sprintf("%.3f", total_bytes / 1048576)),
    sprintf("Median across repository scopes: %s files/s and %s MiB/s (N=%d).",
      format_rate(analysis$engine$median_scope_files_per_second),
      format_rate(analysis$engine$median_scope_mebibytes_per_second), length(scopes)),
    sprintf("Size-weighted aggregate: %s files/s across summed scope medians.", format_rate(analysis$engine$aggregate_files_per_second)),
    "This purposive engineering cohort does not estimate real-world security accuracy. Candidate observations are not confirmed vulnerabilities.",
    "",
    "## Engine measurements",
    "",
    "| Repository | Files | Bytes | Skipped | Median | Files/s | MiB/s | Peak sampled process RSS (MiB) | Candidate observations | Coverage |",
    "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|"
  )
  for (index in seq_len(nrow(scope_table))) {
    row <- scope_table[index, ]
    lines <- c(lines, sprintf(
      "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |",
      safe_cell(row$repository), format_integer(row$files), format_integer(row$bytes),
      format_integer(scopes[[index]]$files_skipped), format_seconds(row$seconds),
      format_rate(row$files_per_second), format_rate(row$mebibytes_per_second),
      format_mib(row$peak_rss), format_integer(scopes[[index]]$finding_count),
      safe_cell(scopes[[index]]$native_analysis_status)
    ))
  }
  lines <- c(
    lines,
    "",
    sprintf("Each scope used %d warmups and %d measured repetitions with a %s timeout; network access and optional external analyzers were disabled. Process-tree RSS was sampled every %s ms and can miss shorter peaks.",
      payload$benchmark$method$warmups, payload$benchmark$method$measured_repetitions,
      format_seconds(payload$benchmark$method$timeout_seconds), payload$benchmark$method$rss_sample_interval_ms),
    "Candidate observations are unadjudicated engineering telemetry, not vulnerability counts or security accuracy.",
    "",
    "### Pinned repository provenance",
    "",
    "| Repository | Purpose | Commit | License identifier | License file |",
    "|---|---|---|---|---|"
  )
  for (repository in payload$benchmark$corpus$repositories) {
    lines <- c(lines, sprintf(
      "| %s | %s | `%s` | `%s` | `%s` |",
      safe_cell(repository$name), safe_cell(repository$purpose), safe_cell(repository$commit),
      safe_cell(repository$license_spdx), safe_cell(repository$license_path)
    ))
  }
  lines <- c(
    lines,
    "",
    "`NOASSERTION` is GitHub's license API result for the pinned commit and does not state a license conclusion.",
    "",
    "### CLI startup overhead",
    "",
    safe_cell(payload$startup_overhead$reason),
    "",
    "| Command | Status | Warmups | Runs | Median | Min | Max | MAD |",
    "|---|---|---:|---:|---:|---:|---:|---:|"
  )
  if (length(payload$startup_overhead$commands) == 0L) {
    lines <- c(lines, "| NOT_TESTED | NOT_TESTED | 0 | 0 | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED | NOT_MEASURED |")
  } else {
    for (item in payload$startup_overhead$commands) {
      lines <- c(lines, sprintf(
        "| `%s` | %s | %s | %s | %s | %s | %s | %s |",
        safe_cell(item$command), safe_cell(item$status), format_integer(item$warmups),
        format_integer(item$measured_repetitions), format_seconds(item$median_seconds),
        format_seconds(item$minimum_seconds), format_seconds(item$maximum_seconds),
        format_seconds(item$median_absolute_deviation_seconds)
      ))
    }
  }
  lines <- c(
    lines,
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
    "| Fixture outcome | Cases | Share |",
    "|---|---:|---:|"
  )
  for (item in coverage$outcome_counts) {
    share <- if (coverage$case_count > 0) 100 * item$case_count / coverage$case_count else 0
    lines <- c(lines, sprintf("| %s | %s | %.1f%% |", safe_cell(item$outcome), format_integer(item$case_count), share))
  }
  lines <- c(
    lines,
    "",
    "| Maturity level | Cases |",
    "|---:|---:|"
  )
  for (item in coverage$maturity_distribution) {
    lines <- c(lines, sprintf("| %s | %s |", item$level, format_integer(item$case_count)))
  }
  lines <- c(
    lines,
    "",
    safe_cell(coverage$interpretation),
    "",
    "## Declared capability coverage",
    "",
    safe_cell(payload$capability_coverage$interpretation),
    "",
    "| Capability | Label | Execution classes |",
    "|---|---|---|"
  )
  for (item in payload$capability_coverage$capabilities) {
    lines <- c(lines, sprintf(
      "| %s | %s | %s |",
      safe_cell(item$id), safe_cell(item$label), safe_cell(paste(item$execution_classes, collapse = ", "))
    ))
  }
  lines <- c(
    lines,
    "",
    "## RTL parser comparison",
    "",
    sprintf("RTL corpus `%s`, hash `%s`; %s selected files across three bounded cohorts.",
      safe_cell(payload$rtl$corpus_version), safe_cell(payload$rtl$corpus_sha256), format_integer(payload$rtl$selected_files)),
    "Parse state and extraction counts are reported per cohort. They do not establish parser equivalence or full SystemVerilog grammar support.",
    "",
    "| Cohort | Parser | Files | Parse states | Syntax diagnostics | Units | Modules | Ports | Signals | Assignments | Conditions | Processes | Instances | Security evidence | Runtime (ms) |",
    "|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
  )
  for (corpus in payload$rtl$corpora) {
    for (parser in c("native", "antlr")) {
      item <- corpus$summary[[parser]]
      state_text <- paste(sprintf("%s=%s", names(item$coverage), vapply(item$coverage, format_integer, character(1))), collapse = ", ")
      lines <- c(lines, sprintf(
        "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %.3f |",
        safe_cell(corpus$name), toupper(parser), format_integer(item$files), safe_cell(state_text),
        format_integer(item$metrics$syntax_errors %||% 0),
        format_integer(item$metrics$units %||% 0), format_integer(item$metrics$modules %||% 0),
        format_integer(item$metrics$ports %||% 0), format_integer(item$metrics$signals %||% 0),
        format_integer(item$metrics$assignments %||% 0), format_integer(item$metrics$conditions %||% 0),
        format_integer(item$metrics$processes %||% 0), format_integer(item$metrics$instances %||% 0),
        format_integer(item$metrics$security_evidence %||% 0), as.numeric(item$elapsed_ms)
      ))
    }
  }
  lines <- c(
    lines,
    "",
    "### Structural count differences",
    "",
    "Delta is ANTLR count minus native count. Counts describe each parser's output and do not classify a parser as correct.",
    "",
    "| Cohort | Structure | Native | ANTLR | Delta |",
    "|---|---|---:|---:|---:|"
  )
  for (corpus in payload$rtl$corpora) {
    for (metric in c("modules", "ports", "signals", "assignments", "processes", "instances")) {
      native_value <- as.numeric(corpus$summary$native$metrics[[metric]] %||% 0)
      antlr_value <- as.numeric(corpus$summary$antlr$metrics[[metric]] %||% 0)
      lines <- c(lines, sprintf(
        "| %s | %s | %s | %s | %s |",
        safe_cell(corpus$name), metric, format_integer(native_value), format_integer(antlr_value),
        format_integer(antlr_value - native_value)
      ))
    }
  }
  source_rows <- unlist(lapply(payload$rtl$corpora, function(corpus) {
    lapply(corpus$sources, function(source) list(corpus = corpus$name, source = source))
  }), recursive = FALSE)
  if (length(source_rows) > 0L) {
    lines <- c(lines, "", "### Pinned external RTL source records", "", "| Cohort | Source | Repository | Revision | License |", "|---|---|---|---|---|")
    for (entry in source_rows) {
      source <- entry$source
      lines <- c(lines, sprintf(
        "| %s | `%s` | %s | `%s` | %s |",
        safe_cell(entry$corpus), safe_cell(source$source_path), safe_cell(source$repository),
        safe_cell(source$revision), safe_cell(source$license_spdx)
      ))
    }
  }
  lines <- c(
    lines,
    "",
    "The small real RTL sources are pinned snapshots whose Git blob hashes are checked before parsing. The OpenTitan cohort contains one bounded alert-handler file; no whole-repository scan is implied."
  )
  if (identical(payload$formal$status, "MEASURED")) {
    evidence_path <- safe_relative_link(payload$formal$evidence)
    evidence_url <- safe_github_blob_link(payload$benchmark$harness_sha, evidence_path)
    evidence_line <- if (nzchar(evidence_url)) {
      sprintf("Evidence: [`%s`](%s), SHA-256 `%s` at harness SHA `%s`; tested FUSE SHA `%s`.",
        safe_cell(payload$formal$evidence), evidence_url,
        safe_cell(payload$formal$evidence_sha256), safe_cell(payload$benchmark$harness_sha),
        safe_cell(payload$formal$fuse_sha))
    } else {
      sprintf("Evidence link unavailable: `%s`; SHA-256 `%s`; tested FUSE SHA `%s`.",
        safe_cell(payload$formal$evidence), safe_cell(payload$formal$evidence_sha256),
        safe_cell(payload$formal$fuse_sha))
    }
    lines <- c(
      lines,
      "",
      "## Formal validation",
      "",
      evidence_line,
      sprintf("Selected regression: %s modules; %s passed, %s failed, %s skipped in %.2f s. Bound: %s transitions.",
        format_integer(payload$formal$regression$module_count), format_integer(payload$formal$regression$passed),
        format_integer(payload$formal$regression$failed), format_integer(payload$formal$regression$skipped),
        as.numeric(payload$formal$regression$elapsed_seconds), format_integer(payload$formal$bound_transitions)),
      sprintf("Solver agreement: %s/%s comparable cases; %s inconclusive cases are excluded from agreement counts.",
        format_integer(payload$formal$solver_agreement$agreements),
        format_integer(payload$formal$solver_agreement$comparable_cases),
        format_integer(payload$formal$solver_agreement$not_comparable_cases)),
      safe_cell(payload$formal$limitation),
      "",
      "| Fixture | Backend | Bound | Outcome | Runtime | Trace produced | Artifact bytes |",
      "|---|---|---:|---|---:|---|---:|"
    )
    for (case in payload$formal$cases) {
      for (result in case$backend_results) {
        runtime <- if (is.null(result$runtime_seconds)) "NOT_REPORTED" else format_seconds(result$runtime_seconds)
        trace <- if (is.null(result$trace_produced)) "NOT_REPORTED" else safe_cell(result$trace_produced)
        artifact_size <- if (is.null(result$artifact_size_bytes)) "NOT_REPORTED" else format_integer(result$artifact_size_bytes)
        lines <- c(lines, sprintf(
          "| `%s` | %s | %s | `%s` | %s | %s | %s |",
          safe_cell(basename(case$fixture)), safe_cell(result$backend),
          format_integer(payload$formal$bound_transitions), safe_cell(result$result), runtime, trace, artifact_size
        ))
      }
    }
    lines <- c(lines, sprintf("Model-incomplete fixture: `%s`.", safe_cell(payload$formal$model_incomplete_fixture)))
  } else {
    lines <- c(lines, "", "## Formal validation", "", sprintf("`%s`: %s", safe_cell(payload$formal$status), safe_cell(payload$formal$reason)))
  }
  active_policy <- payload$active_validation
  tls_lab <- active_policy$tls_lab %||% list()
  lines <- c(
    lines,
    "",
    "## Active validation policy",
    "",
    sprintf("Authorization policy invariants: %s/%s passed, %s failed.",
      format_integer(active_policy$policy_cases_passed %||% 0),
      format_integer(active_policy$policy_case_count %||% 0),
      format_integer(active_policy$policy_cases_failed %||% 0)),
    safe_cell(active_policy$policy_note),
    sprintf("Live target runs in this benchmark: %s.", format_integer(active_policy$live_target_runs %||% 0)),
    sprintf("Historical TLS lab record: `%s`; authorization %s; image digest %s; protocol observations %s; runtime %s.",
      safe_cell(tls_lab$status %||% "NOT_RECORDED"),
      safe_cell(tls_lab$authorization_state %||% "not recorded"),
      safe_cell(tls_lab$image_digest_verification %||% "not recorded"),
      if (is.null(tls_lab$protocol_observations)) "not retained" else safe_cell(paste(tls_lab$protocol_observations, collapse = ", ")),
      if (is.null(tls_lab$runtime_seconds)) "not retained" else format_seconds(tls_lab$runtime_seconds)),
    "",
    "| Policy case | Expected | Observed | Status |",
    "|---|---|---|---|"
  )
  for (item in active_policy$policy_cases %||% list()) {
    lines <- c(lines, sprintf(
      "| %s | %s | %s | %s |",
      safe_cell(item$case_id), safe_cell(item$expected), safe_cell(item$observed), safe_cell(item$status)
    ))
  }
  lines <- c(
    lines,
    "",
    "## Other sections",
    "",
    sprintf("- Active validation: `%s`. %s", safe_cell(payload$active_validation$status), safe_cell(payload$active_validation$policy_note)),
    sprintf("- Determinism: `%s` across %s scopes; manifest, finding IDs, coverage, and normalized reports are tracked independently.", safe_cell(payload$determinism$status), format_integer(payload$determinism$scope_count)),
    sprintf("- Report generation: JSON `%s`, TXT `%s`, SARIF `%s`, PDF `%s`.", safe_cell(payload$report_generation$json$status), safe_cell(payload$report_generation$txt$status), safe_cell(payload$report_generation$sarif$status), safe_cell(payload$report_generation$pdf$status)),
    sprintf("- Packaging: `%s`; wheel %s bytes, sdist %s bytes.", safe_cell(payload$packaging$status), format_integer(payload$packaging$wheel$size_bytes %||% 0), format_integer(payload$packaging$sdist$size_bytes %||% 0)),
    if (identical(payload$release_comparison$status, "MEASURED")) {
      aggregate <- payload$release_comparison$aggregate
      ratio <- as.numeric(aggregate$speedup_baseline_over_candidate)
      relative_change <- if (is.finite(ratio) && ratio > 0) 100 * (1 / ratio - 1) else NA_real_
      direction <- if (!is.finite(relative_change) || relative_change == 0) "unchanged" else if (relative_change > 0) "slower" else "faster"
      sprintf("- Cross-release comparison: `%s`; summed medians were %s on 0.6.0 and %s on 0.7.0rc2, so the candidate was %.1f%% %s. Baseline/candidate ratio %.3f. %s",
        safe_cell(payload$release_comparison$status),
        format_seconds(aggregate$baseline_summed_median_seconds),
        format_seconds(aggregate$candidate_summed_median_seconds),
        abs(relative_change), direction, ratio, safe_cell(payload$release_comparison$reason))
    } else {
      sprintf("- Cross-release comparison: `%s`. %s", safe_cell(payload$release_comparison$status), safe_cell(payload$release_comparison$reason))
    },
    "",
    "## Platform matrix",
    "",
    "| Platform | Tests | Wheel install | Core scan | Doctor | pip check |",
    "|---|---|---|---|---|---|"
  )
  for (name in c("windows", "linux", "macos")) {
    row <- payload$cross_platform[[name]]
    lines <- c(lines, sprintf("| %s | %s | %s | %s | %s | %s |", safe_cell(name), safe_cell(row$tests), safe_cell(row$wheel_install), safe_cell(row$core_scan), safe_cell(row$doctor), safe_cell(row$pip_check %||% "NOT_TESTED")))
  }
  lines <- c(
    lines,
    "",
    "### Optional extra installation checks",
    "",
    "| Extra | Clean install | Campaign evidence |",
    "|---|---|---|",
    "| `antlr` | NOT_TESTED | ANTLR parser ran in the RTL comparison; a clean extra install was not run. |",
    "| `cliui` | NOT_TESTED | No clean extra install was run. |",
    "| `matlab` | NOT_TESTED | No clean extra install was run. |",
    "| `esp-idf` | NOT_TESTED | No clean extra install was run. |",
    "| `research` | NOT_TESTED | No clean extra install was run. |",
    "",
    "### Dedicated doctor and failure semantics cohorts",
    "",
    "Hosted doctor smoke checks passed on Windows, Linux, and macOS. The following dedicated controlled cohorts were NOT_RUN in this project benchmark:",
    "",
    "| Cohort | Status |",
    "|---|---|",
    "| Doctor state cases for missing tools, NOT_PROBED, unreachable Docker, and absent models | NOT_RUN |",
    "| Optional analyzer timeout, unavailable, unsupported, failed, and zero finding distinctions | NOT_RUN |",
    "| Zero findings with complete, partial, unavailable, or unsupported coverage | NOT_RUN |",
    "| Malformed RTL/JSON, corrupt binary, invalid config, oversized input, timeout, and cancellation cleanup | NOT_RUN |"
  )
  lines <- c(lines, "", "### Hosted Python matrix checks", "")
  if (length(payload$platform_evidence$checks) == 0) {
    lines <- c(lines, "No hosted platform matrix evidence was supplied for this benchmark run.")
  } else {
    lines <- c(lines, "| Platform | Python | Job | Status | Evidence |", "|---|---:|---|---|---|")
    for (item in payload$platform_evidence$checks) {
      job_url <- safe_github_job(item$url)
      job_label <- safe_cell(item$job_name)
      evidence_link <- if (nzchar(job_url)) sprintf("[%s](%s)", job_label, job_url) else job_label
      lines <- c(lines, sprintf(
        "| %s | %s | %s | %s | %s |",
        safe_cell(item$platform), safe_cell(item$python_version), safe_cell(item$kind), safe_cell(item$status), evidence_link
      ))
    }
    lines <- c(
      lines,
      "",
      sprintf("The hosted checks ran at `%s`; the recorded FUSE source tree is `%s`.",
        safe_cell(payload$platform_evidence$source_commit), safe_cell(payload$platform_evidence$source_tree_oid))
    )
  }
  lines <- c(lines, "", "No composite FUSE score is calculated.", "", "## Charts", "")
  chart_labels <- c(
    "scan-throughput.svg" = "Files per second by repository",
    "scan-mib-throughput.svg" = "MiB per second by repository",
    "scan-time-vs-size.svg" = "Scan time versus source size",
    "memory-by-repository.svg" = "Sampled process memory by repository",
    "startup-overhead.svg" = "CLI startup overhead",
    "controlled-coverage.svg" = "Controlled fixture outcomes",
    "coverage-maturity.svg" = "Controlled fixture maturity",
    "capability-labels.svg" = "Declared capability labels",
    "rtl-parser-comparison.svg" = "RTL parser coverage states",
    "rtl-structure-comparison.svg" = "RTL extracted structure comparison",
    "rtl-runtime.svg" = "RTL parser runtime by cohort",
    "release-comparison.svg" = "Comparable 0.6 and 0.7 core scan times",
    "release-package-size.svg" = "Published wheel size by release",
    "formal-outcomes.svg" = "Bounded formal outcomes",
    "report-generation.svg" = "Report generation size and time",
    "platform-matrix.svg" = "Platform and Python checks"
  )
  for (chart_name in names(chart_labels)) {
    if (chart_name %in% names(charts)) {
      lines <- c(lines, sprintf("![%s](charts/%s)", chart_labels[[chart_name]], chart_name), "")
    }
  }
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
  file_rate_rows <- scope_table[is.finite(scope_table$files_per_second), , drop = FALSE]
  if (nrow(file_rate_rows) > 0) {
    charts[["scan-throughput.svg"]] <- render_chart(
      "scan-throughput.svg",
      ggplot2::ggplot(file_rate_rows, ggplot2::aes(x = reorder(repository, files_per_second), y = files_per_second)) +
        ggplot2::geom_col(fill = "#187782") + ggplot2::coord_flip() + base_theme +
        ggplot2::labs(title = "FUSE scan throughput", subtitle = "Per-repository scope medians", x = NULL, y = "Files per second")
    )
  }
  mib_rate_rows <- scope_table[is.finite(scope_table$mebibytes_per_second), , drop = FALSE]
  if (nrow(mib_rate_rows) > 0) {
    charts[["scan-mib-throughput.svg"]] <- render_chart(
      "scan-mib-throughput.svg",
      ggplot2::ggplot(mib_rate_rows, ggplot2::aes(x = reorder(repository, mebibytes_per_second), y = mebibytes_per_second)) +
        ggplot2::geom_col(fill = "#345a89") + ggplot2::coord_flip() + base_theme +
        ggplot2::labs(title = "FUSE source throughput", subtitle = "Per-repository scope medians", x = NULL, y = "MiB per second")
    )
  }
  charts[["scan-time-vs-size.svg"]] <- render_chart(
    "scan-time-vs-size.svg",
    ggplot2::ggplot(scope_table, ggplot2::aes(x = bytes / 1048576, y = seconds, label = repository)) +
      ggplot2::geom_point(color = "#345a89", size = 3) + ggplot2::geom_text(nudge_y = 0.03, check_overlap = TRUE) +
      base_theme + ggplot2::labs(title = "Scan time and source size", x = "Scanned source (MiB)", y = "Median runtime (seconds)")
  )
  rss_rows <- scope_table[is.finite(scope_table$peak_rss), , drop = FALSE]
  if (nrow(rss_rows) > 0) {
    charts[["memory-by-repository.svg"]] <- render_chart(
      "memory-by-repository.svg",
      ggplot2::ggplot(rss_rows, ggplot2::aes(x = reorder(repository, peak_rss), y = peak_rss)) +
        ggplot2::geom_col(fill = "#69599a") + ggplot2::coord_flip() + base_theme +
        ggplot2::labs(title = "Peak sampled process-tree RSS", x = NULL, y = "MiB")
    )
  }
}
startup_table <- do.call(rbind, lapply(payload$startup_overhead$commands, function(item) {
  data.frame(
    command = item$command,
    median_seconds = as.numeric(item$median_seconds %||% NA_real_),
    stringsAsFactors = FALSE
  )
}))
if (!is.null(startup_table) && nrow(startup_table) > 0L && any(is.finite(startup_table$median_seconds))) {
  startup_table <- startup_table[is.finite(startup_table$median_seconds), , drop = FALSE]
  charts[["startup-overhead.svg"]] <- render_chart(
    "startup-overhead.svg",
    ggplot2::ggplot(startup_table, ggplot2::aes(x = command, y = median_seconds)) +
      ggplot2::geom_col(fill = "#187782") + base_theme +
      ggplot2::labs(title = "Installed CLI startup overhead", x = NULL, y = "Median process start-to-exit seconds")
  )
}
coverage_table <- data.frame(
  outcome = vapply(coverage$outcome_counts, function(item) item$outcome, character(1)),
  count = vapply(coverage$outcome_counts, function(item) as.numeric(item$case_count), numeric(1)),
  stringsAsFactors = FALSE
)
coverage_table$percent <- if (sum(coverage_table$count) > 0) 100 * coverage_table$count / sum(coverage_table$count) else 0
charts[["controlled-coverage.svg"]] <- render_chart(
  "controlled-coverage.svg",
  ggplot2::ggplot(coverage_table, ggplot2::aes(x = "All controlled cases", y = count, fill = outcome)) +
    ggplot2::geom_col(width = 0.65) +
    ggplot2::geom_text(ggplot2::aes(label = sprintf("%s (%.1f%%)", format_integer(count), percent)),
      position = ggplot2::position_stack(vjust = 0.5), size = 3, color = "white") +
    ggplot2::coord_flip() + base_theme +
    ggplot2::labs(title = "Controlled fixture outcomes", subtitle = "Counts and shares of the frozen fixture set", x = NULL, y = "Case count", fill = "Outcome")
)
maturity_table <- data.frame(
  level = vapply(coverage$maturity_distribution, function(item) as.numeric(item$level), numeric(1)),
  case_count = vapply(coverage$maturity_distribution, function(item) as.numeric(item$case_count), numeric(1))
)
charts[["coverage-maturity.svg"]] <- render_chart(
  "coverage-maturity.svg",
  ggplot2::ggplot(maturity_table, ggplot2::aes(x = factor(level), y = case_count)) +
    ggplot2::geom_col(fill = "#547d72") + base_theme +
    ggplot2::labs(title = "Controlled fixture maturity", subtitle = "Levels describe evidence depth, not accuracy", x = "Maturity level", y = "Case count")
)
capability_table <- data.frame(
  label = vapply(capability_coverage$label_counts, function(item) item$label, character(1)),
  capability_count = vapply(capability_coverage$label_counts, function(item) as.numeric(item$capability_count), numeric(1)),
  stringsAsFactors = FALSE
)
charts[["capability-labels.svg"]] <- render_chart(
  "capability-labels.svg",
  ggplot2::ggplot(capability_table, ggplot2::aes(x = reorder(label, capability_count), y = capability_count)) +
    ggplot2::geom_col(fill = "#69599a") + ggplot2::coord_flip() + base_theme +
    ggplot2::labs(title = "Declared FUSE capability labels", subtitle = "Support-matrix categories, not a security score", x = NULL, y = "Declared capabilities")
)
rtl_status <- do.call(rbind, lapply(payload$rtl$corpora, function(corpus) {
  do.call(rbind, lapply(c("native", "antlr"), function(parser) {
    entries <- corpus$summary[[parser]]$coverage
    if (!length(entries)) return(NULL)
    data.frame(
      corpus = corpus$id,
      parser = toupper(parser),
      status = toupper(names(entries)),
      count = vapply(entries, as.numeric, numeric(1)),
      stringsAsFactors = FALSE
    )
  }))
}))
if (!is.null(rtl_status) && nrow(rtl_status) > 0) {
  charts[["rtl-parser-comparison.svg"]] <- render_chart(
    "rtl-parser-comparison.svg",
    ggplot2::ggplot(rtl_status, ggplot2::aes(x = parser, y = count, fill = status)) +
      ggplot2::geom_col(position = "stack") + ggplot2::facet_wrap(~corpus, scales = "free_y") + base_theme +
      ggplot2::labs(title = "RTL parse-state distribution by corpus", subtitle = "Native tokenizer and ANTLR process the same files within each cohort", x = "Parser", y = "File count", fill = "Parse state")
  )
}
rtl_chart_metrics <- c("modules", "ports", "signals", "assignments", "processes", "instances")
rtl_structure <- do.call(rbind, lapply(payload$rtl$corpora, function(corpus) {
  do.call(rbind, lapply(rtl_chart_metrics, function(metric) {
    data.frame(
      corpus = corpus$id,
      category = metric,
      parser = c("NATIVE", "ANTLR"),
      count = c(
        as.numeric(corpus$summary$native$metrics[[metric]] %||% 0),
        as.numeric(corpus$summary$antlr$metrics[[metric]] %||% 0)
      ),
      stringsAsFactors = FALSE
    )
  }))
}))
charts[["rtl-structure-comparison.svg"]] <- render_chart(
  "rtl-structure-comparison.svg",
  ggplot2::ggplot(rtl_structure, ggplot2::aes(x = category, y = count, fill = parser)) +
    ggplot2::geom_col(position = "dodge") + ggplot2::facet_wrap(~corpus, scales = "free_y") + base_theme +
    ggplot2::labs(title = "RTL structure extracted by corpus", subtitle = "Raw structural counts; parser equivalence is not claimed", x = NULL, y = "Extracted items", fill = "Parser") +
    ggplot2::theme(axis.text.x = ggplot2::element_text(angle = 25, hjust = 1))
)
rtl_runtime <- do.call(rbind, lapply(payload$rtl$corpora, function(corpus) {
  data.frame(
    corpus = corpus$id,
    parser = c("NATIVE", "ANTLR"),
    elapsed_ms = c(
      as.numeric(corpus$summary$native$elapsed_ms),
      as.numeric(corpus$summary$antlr$elapsed_ms)
    ),
    stringsAsFactors = FALSE
  )
}))
charts[["rtl-runtime.svg"]] <- render_chart(
  "rtl-runtime.svg",
  ggplot2::ggplot(rtl_runtime, ggplot2::aes(x = corpus, y = elapsed_ms, fill = parser)) +
    ggplot2::geom_col(position = "dodge") + base_theme +
    ggplot2::labs(title = "RTL parser runtime by corpus", x = NULL, y = "Elapsed milliseconds", fill = "Parser") +
    ggplot2::theme(axis.text.x = ggplot2::element_text(angle = 20, hjust = 1))
)
if (identical(payload$release_comparison$status, "MEASURED")) {
  comparable_scopes <- Filter(function(item) isTRUE(item$comparable), payload$release_comparison$scopes)
  if (length(comparable_scopes) > 0L) {
    release_rows <- do.call(rbind, lapply(comparable_scopes, function(item) {
      data.frame(
        repository = item$repository_id,
        release = c(payload$release_comparison$required_comparison$baseline_version,
          payload$release_comparison$required_comparison$candidate_version),
        median_seconds = c(as.numeric(item$baseline_median_seconds), as.numeric(item$candidate_median_seconds)),
        stringsAsFactors = FALSE
      )
    }))
    charts[["release-comparison.svg"]] <- render_chart(
      "release-comparison.svg",
      ggplot2::ggplot(release_rows, ggplot2::aes(x = repository, y = median_seconds, fill = release)) +
        ggplot2::geom_col(position = "dodge") + base_theme +
        ggplot2::labs(title = "Comparable core scan time by release", subtitle = "Lower seconds means faster for the same measured scope", x = NULL, y = "Per-scope median seconds", fill = "FUSE release") +
        ggplot2::theme(axis.text.x = ggplot2::element_text(angle = 20, hjust = 1))
    )
    candidate_artifact <- payload$benchmark$release_artifact
    baseline_artifact <- payload$release_comparison$baseline_artifact
    if (!is.null(candidate_artifact) && !is.null(baseline_artifact)) {
      package_rows <- data.frame(
        release = c(baseline_artifact$version, candidate_artifact$version),
        wheel_mib = c(as.numeric(baseline_artifact$size_bytes), as.numeric(candidate_artifact$size_bytes)) / 1048576,
        stringsAsFactors = FALSE
      )
      charts[["release-package-size.svg"]] <- render_chart(
        "release-package-size.svg",
        ggplot2::ggplot(package_rows, ggplot2::aes(x = release, y = wheel_mib)) +
          ggplot2::geom_col(fill = "#69599a") + base_theme +
          ggplot2::labs(title = "Published wheel size by release", subtitle = "Size is package telemetry, not a quality score", x = "FUSE release", y = "Wheel size (MiB)")
      )
    }
  }
}
report_formats <- c("json", "txt", "sarif", "pdf")
report_size <- vapply(report_formats, function(name) as.numeric(payload$report_generation[[name]]$size_bytes %||% NA_real_), numeric(1))
report_time <- vapply(report_formats, function(name) as.numeric(payload$report_generation[[name]]$elapsed_seconds %||% NA_real_) * 1000, numeric(1))
report_table <- rbind(
  data.frame(format = report_formats, metric = "Output size (bytes)", value = report_size, stringsAsFactors = FALSE),
  data.frame(format = report_formats, metric = "Generation time (ms)", value = report_time, stringsAsFactors = FALSE)
)
report_table <- report_table[is.finite(report_table$value), , drop = FALSE]
charts[["report-generation.svg"]] <- render_chart(
  "report-generation.svg",
  ggplot2::ggplot(report_table, ggplot2::aes(x = format, y = value, fill = format)) +
    ggplot2::geom_col(show.legend = FALSE) + ggplot2::facet_wrap(~metric, scales = "free_y") + base_theme +
    ggplot2::labs(title = "Report generation telemetry", subtitle = "Size and time use separate scales", x = "Format", y = NULL)
)
platform_rows <- do.call(rbind, lapply(c("windows", "linux", "macos"), function(name) {
  row <- payload$cross_platform[[name]]
  data.frame(
    platform = name,
    check = names(row),
    status = unlist(row, use.names = FALSE),
    stringsAsFactors = FALSE
  )
}))
platform_rows$status <- factor(platform_rows$status, levels = c("PASS", "FAIL", "NOT_TESTED", "NOT_RUN", "NOT_APPLICABLE"))
charts[["platform-matrix.svg"]] <- render_chart(
  "platform-matrix.svg",
  ggplot2::ggplot(platform_rows, ggplot2::aes(x = check, y = platform, fill = status)) +
    ggplot2::geom_tile(color = "#263238") +
    ggplot2::geom_text(ggplot2::aes(label = status), size = 2.6) +
    ggplot2::scale_fill_manual(values = c(PASS = "#78a89a", FAIL = "#d89562", NOT_TESTED = "#b4bac1", NOT_RUN = "#d9dde1", NOT_APPLICABLE = "#d9dde1"), drop = FALSE) +
    base_theme + ggplot2::labs(title = "Platform validation matrix", x = NULL, y = NULL, fill = "Result") +
    ggplot2::theme(axis.text.x = ggplot2::element_text(angle = 20, hjust = 1))
)
if (identical(payload$formal$status, "MEASURED")) {
  formal_rows <- do.call(rbind, lapply(payload$formal$cases, function(case) {
    do.call(rbind, lapply(case$backend_results, function(result) {
      data.frame(
        fixture = basename(case$fixture),
        backend = result$backend,
        outcome = result$result,
        stringsAsFactors = FALSE
      )
    }))
  }))
  formal_rows$fixture <- factor(formal_rows$fixture, levels = rev(unique(formal_rows$fixture)))
  formal_rows$backend <- factor(formal_rows$backend, levels = unique(formal_rows$backend))
  formal_rows$short_outcome <- ifelse(
    formal_rows$outcome == "BOUNDED_NO_COUNTEREXAMPLE", "BOUNDED\nNO CEX",
    ifelse(formal_rows$outcome == "COUNTEREXAMPLE_FOUND", "COUNTEREXAMPLE",
      ifelse(formal_rows$outcome == "UNSUPPORTED", "UNSUPPORTED", formal_rows$outcome))
  )
  charts[["formal-outcomes.svg"]] <- render_chart(
    "formal-outcomes.svg",
    ggplot2::ggplot(formal_rows, ggplot2::aes(x = backend, y = fixture, fill = outcome)) +
      ggplot2::geom_tile(color = "#263238") +
      ggplot2::geom_text(ggplot2::aes(label = short_outcome), size = 2.7, lineheight = 0.9) +
      ggplot2::scale_fill_manual(values = c(
        UNSAT = "#78a89a", SAT = "#d89562", BOUNDED_NO_COUNTEREXAMPLE = "#78a89a",
        COUNTEREXAMPLE_FOUND = "#d89562", UNSUPPORTED = "#b4bac1", NOT_RUN = "#d9dde1"
      )) + base_theme +
      ggplot2::labs(title = "Bounded formal outcomes", x = "Backend", y = "Fixture", fill = "Outcome") +
      ggplot2::theme(axis.text.x = ggplot2::element_text(angle = 20, hjust = 1))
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
markdown_lines <- render_markdown()
while (length(markdown_lines) > 0L && !nzchar(markdown_lines[[length(markdown_lines)]])) {
  markdown_lines <- markdown_lines[-length(markdown_lines)]
}
writeLines(markdown_lines, markdown_path, useBytes = TRUE)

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
