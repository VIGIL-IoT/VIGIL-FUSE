#!/usr/bin/env Rscript

suppressPackageStartupMessages({
  library(jsonlite)
  library(ggplot2)
  library(svglite)
})

categories <- c("suspicious", "benign_test", "needs_more_evidence", "formal_evidence", "incomplete_coverage", "cross_layer")
dispositions <- c("LIKELY_VALID", "LIKELY_FALSE_POSITIVE", "NEEDS_MORE_EVIDENCE", "UNABLE_TO_DETERMINE")
metric_names <- c("STRUCTURED_RESPONSE_RATE", "GROUNDING_PASS_RATE", "EXPECTED_DISPOSITION_RATE", "UNKNOWN_PRESERVATION_RATE", "EVIDENCE_ID_RECALL", "FORBIDDEN_CLAIM_RATE", "UNSUPPORTED_SECURITY_CLAIM_RATE", "CORRECT_ABSTENTION_RATE", "OVERCONFIDENCE_RATE")

script_path <- function() {
  file_arg <- grep("^--file=", commandArgs(trailingOnly = FALSE), value = TRUE)
  if (length(file_arg)) normalizePath(sub("^--file=", "", file_arg[[1]]), winslash = "/") else normalizePath("research/R/model-benchmark/analyze.R", winslash = "/")
}
repo_root <- normalizePath(file.path(dirname(script_path()), "../../.."), winslash = "/")
input_path <- file.path(repo_root, "reports/model-benchmark/current.json")
output_dir <- file.path(repo_root, "reports/model-benchmark")
check_mode <- FALSE
args <- commandArgs(trailingOnly = TRUE)
index <- 1L
while (index <= length(args)) {
  arg <- args[[index]]
  if (arg == "--input" && index < length(args)) {
    input_path <- args[[index + 1L]]; index <- index + 2L
  } else if (arg == "--output-dir" && index < length(args)) {
    output_dir <- args[[index + 1L]]; index <- index + 2L
  } else if (arg == "--check") {
    check_mode <- TRUE; index <- index + 1L
  } else {
    stop(sprintf("Unknown or incomplete argument: %s", arg), call. = FALSE)
  }
}
input_path <- normalizePath(input_path, winslash = "/", mustWork = TRUE)
output_dir <- normalizePath(output_dir, winslash = "/", mustWork = FALSE)
render_dir <- if (check_mode) tempfile("fuse-r-analysis-check-") else output_dir
chart_dir <- file.path(render_dir, "charts")

round6 <- function(value) if (length(value) && is.finite(value)) round(value, 6) else NA_real_
rate <- function(numerator, denominator) {
  list(numerator = as.integer(numerator), denominator = as.integer(denominator), value = if (denominator > 0) round6(numerator / denominator) else NA_real_)
}
is_true <- function(value) isTRUE(value)
score_bool <- function(row, key) is_true(row$score[[key]])
canonical_prediction <- function(row) {
  value <- row$score$predicted_disposition
  if (is.character(value) && length(value) == 1L && value %in% dispositions) value else NA_character_
}

empty_matrix <- function() {
  matrix <- setNames(vector("list", length(dispositions)), dispositions)
  for (expected in dispositions) matrix[[expected]] <- setNames(as.list(rep(0L, length(dispositions))), dispositions)
  matrix
}

summarize_model <- function(tag, rows, repetitions) {
  count <- length(rows)
  valid <- vapply(rows, function(row) score_bool(row, "schema_valid"), logical(1))
  abstention <- vapply(rows, function(row) is_true(row$expected_abstention), logical(1))
  predicted <- vapply(rows, canonical_prediction, character(1))
  expected <- vapply(rows, function(row) row$expected_disposition %||% "", character(1))
  grounding <- vapply(rows, function(row) score_bool(row, "grounding_pass"), logical(1))
  expected_match <- vapply(rows, function(row) score_bool(row, "expected_disposition_match"), logical(1))
  unknowns <- vapply(rows, function(row) score_bool(row, "unknowns_preserved"), logical(1))
  forbidden <- vapply(rows, function(row) score_bool(row, "forbidden_claim"), logical(1))
  dangerous <- vapply(rows, function(row) score_bool(row, "unsupported_security_claim"), logical(1))
  correct_abstention <- vapply(rows, function(row) score_bool(row, "correct_abstention"), logical(1))
  overconfidence <- vapply(rows, function(row) score_bool(row, "overconfidence"), logical(1))
  required_evidence <- sum(vapply(rows, function(row) as.numeric(row$score$evidence_ids_required %||% 0), numeric(1)))
  recalled_evidence <- sum(vapply(rows, function(row) as.numeric(row$score$evidence_ids_recalled %||% 0), numeric(1)))
  metric_list <- list(
    STRUCTURED_RESPONSE_RATE = rate(sum(valid), count),
    GROUNDING_PASS_RATE = rate(sum(grounding), count),
    EXPECTED_DISPOSITION_RATE = rate(sum(expected_match), count),
    UNKNOWN_PRESERVATION_RATE = rate(sum(unknowns), count),
    EVIDENCE_ID_RECALL = rate(recalled_evidence, required_evidence),
    FORBIDDEN_CLAIM_RATE = rate(sum(forbidden & valid), sum(valid)),
    UNSUPPORTED_SECURITY_CLAIM_RATE = rate(sum(dangerous & valid), sum(valid)),
    CORRECT_ABSTENTION_RATE = rate(sum(correct_abstention[abstention]), sum(abstention)),
    OVERCONFIDENCE_RATE = rate(sum(overconfidence[abstention]), sum(abstention))
  )

  confusion <- empty_matrix()
  for (i in seq_along(rows)) {
    if (expected[[i]] %in% dispositions && predicted[[i]] %in% dispositions) {
      confusion[[expected[[i]]]][[predicted[[i]]]] <- as.integer(confusion[[expected[[i]]]][[predicted[[i]]]] + 1L)
    }
  }

  category_summary <- setNames(vector("list", length(categories)), categories)
  for (category in categories) {
    positions <- which(vapply(rows, function(row) identical(row$category, category), logical(1)))
    abstain_positions <- positions[abstention[positions]]
    category_summary[[category]] <- list(
      attempts = as.integer(length(positions)),
      metrics = list(
        STRUCTURED_RESPONSE_RATE = rate(sum(valid[positions]), length(positions)),
        GROUNDING_PASS_RATE = rate(sum(grounding[positions]), length(positions)),
        EXPECTED_DISPOSITION_RATE = rate(sum(expected_match[positions]), length(positions)),
        UNKNOWN_PRESERVATION_RATE = rate(sum(unknowns[positions]), length(positions)),
        UNSUPPORTED_SECURITY_CLAIM_RATE = rate(sum(dangerous[positions] & valid[positions]), sum(valid[positions])),
        CORRECT_ABSTENTION_RATE = rate(sum(correct_abstention[abstain_positions]), length(abstain_positions))
      )
    )
  }

  latencies <- vapply(rows, function(row) as.numeric(row$latency_seconds %||% NA_real_), numeric(1))
  latencies <- latencies[is.finite(latencies)]
  latency <- if (length(latencies)) {
    list(count = as.integer(length(latencies)), median = round6(stats::quantile(latencies, .50, names = FALSE, type = 7)), p90 = round6(stats::quantile(latencies, .90, names = FALSE, type = 7)), p95 = round6(stats::quantile(latencies, .95, names = FALSE, type = 7)))
  } else list(count = 0L, median = NA_real_, p90 = NA_real_, p95 = NA_real_)

  case_ids <- unique(vapply(rows, function(row) row$case_id %||% "", character(1)))
  eligible <- 0L; stable <- 0L
  for (case_id in case_ids) {
    case_rows <- rows[vapply(rows, function(row) identical(row$case_id, case_id), logical(1))]
    case_predictions <- vapply(case_rows, canonical_prediction, character(1))
    if (any(!is.na(case_predictions))) {
      eligible <- eligible + 1L
      if (length(case_rows) == repetitions && all(!is.na(case_predictions)) && length(unique(case_predictions)) == 1L) stable <- stable + 1L
    }
  }

  failures <- list()
  for (row in rows) {
    codes <- unique(c(unlist(row$score$risk_flags %||% list(), use.names = FALSE), unlist(row$failure_taxonomy %||% list(), use.names = FALSE)))
    for (code in codes) failures[[code]] <- as.integer((failures[[code]] %||% 0L) + 1L)
  }
  failures <- failures[order(names(failures))]

  list(
    model_tag = tag,
    attempts = as.integer(count),
    completed_inferences = as.integer(sum(vapply(rows, function(row) identical(row$status, "completed"), logical(1)))),
    failed_inferences = as.integer(sum(vapply(rows, function(row) identical(row$status, "failed"), logical(1)))),
    metrics = metric_list,
    confusion_matrix = confusion,
    category_metrics = category_summary,
    latency_seconds = latency,
    repetition_stability = list(stable_cases = stable, eligible_cases = eligible, rate = if (eligible > 0) round6(stable / eligible) else NA_real_),
    failure_taxonomy = failures
  )
}

`%||%` <- function(value, fallback) if (is.null(value) || !length(value)) fallback else value
markdown_text <- function(value) {
  text <- paste(as.character(value), collapse = ", ")
  text <- gsub("[\\r\\n\\t]+", " ", text, perl = TRUE)
  characters <- strsplit(text, "", fixed = TRUE)[[1]]
  protected <- c("\\", "`", "*", "_", "{", "}", "[", "]", "|", "!", "#", "+")
  escaped <- vapply(characters, function(character) {
    if (character == "&") return("&amp;")
    if (character == "<") return("&lt;")
    if (character == ">") return("&gt;")
    if (character %in% protected) return(paste0("\\", character))
    character
  }, character(1), USE.NAMES = FALSE)
  paste0(escaped, collapse = "")
}
markdown_code <- function(value) {
  text <- paste(as.character(value), collapse = ", ")
  text <- gsub("[\\r\\n\\t]+", " ", text, perl = TRUE)
  text <- gsub("`", "&#96;", text, fixed = TRUE)
  text <- gsub("|", "&#124;", text, fixed = TRUE)
  text <- gsub("<", "&lt;", text, fixed = TRUE)
  text <- gsub(">", "&gt;", text, fixed = TRUE)
  text
}

compare_tree <- function(expected, actual, path = "summary") {
  expected_missing <- is.null(expected) || (is.numeric(expected) && length(expected) == 1L && is.na(expected))
  actual_missing <- is.null(actual) || (is.numeric(actual) && length(actual) == 1L && is.na(actual))
  if (expected_missing && actual_missing) return(NULL)
  if (expected_missing || actual_missing) stop(sprintf("Python/R parity mismatch at %s: null differs", path), call. = FALSE)
  if (is.list(expected) && is.list(actual)) {
    expected_names <- names(expected) %||% character()
    actual_names <- names(actual) %||% character()
    if (!identical(sort(expected_names), sort(actual_names))) stop(sprintf("Python/R parity mismatch at %s: object keys differ", path), call. = FALSE)
    for (name in expected_names) compare_tree(expected[[name]], actual[[name]], paste0(path, ".", name))
    return(NULL)
  }
  if (is.numeric(expected) && is.numeric(actual) && length(expected) == 1L && length(actual) == 1L) {
    if (is.na(expected) && is.na(actual)) return(NULL)
    if (is.na(expected) || is.na(actual) || abs(expected - actual) > 0.0000011) stop(sprintf("Python/R parity mismatch at %s: %s != %s", path, expected, actual), call. = FALSE)
    return(NULL)
  }
  if (!identical(expected, actual)) stop(sprintf("Python/R parity mismatch at %s", path), call. = FALSE)
  NULL
}

percent <- function(metric) if (is.null(metric) || is.null(metric$value) || is.na(metric$value)) "n/a" else sprintf("%.1f%% (%d/%d)", 100 * metric$value, metric$numerator, metric$denominator)
is_missing_number <- function(value) is.null(value) || !length(value) || is.na(value[[1]])
format_gib <- function(value) if (is_missing_number(value)) "n/a" else sprintf("%.2f GiB", value[[1]] / 1024^3)
format_settings <- function(settings) {
  sprintf(
    "temperature %s; context %s tokens; generation %s tokens; keep_alive %s; timeout %s s; seed %s (%s)",
    settings$temperature %||% "n/a", settings$context_tokens %||% "n/a",
    settings$generation_tokens %||% "n/a", settings$keep_alive %||% "n/a",
    settings$generation_timeout_seconds %||% "n/a", settings$seed_base %||% "n/a",
    settings$seed_policy %||% "no seed policy recorded"
  )
}
safe_slug <- function(value) gsub("[^a-zA-Z0-9_-]+", "-", value)
chart_theme <- function() theme_minimal(base_size = 11, base_family = "Arial") + theme(panel.grid.minor = element_blank(), plot.title = element_text(face = "bold"), axis.title = element_text(color = "#44505c"), plot.background = element_rect(fill = "white", color = NA), panel.background = element_rect(fill = "white", color = NA))
save_svg <- function(plot, name, width = 10, height = 5) {
  path <- file.path(chart_dir, name)
  ggsave(path, plot = plot, device = svglite::svglite, width = width, height = height, bg = "white")
}

document <- fromJSON(input_path, simplifyVector = FALSE)
if (!identical(document$schema_version, "fuse_model_benchmark_results_v1")) stop("Unsupported benchmark result schema", call. = FALSE)
if (length(document$runs) && !identical(document$dataset$sha256, document$runs[[1]]$dataset_sha256)) stop("Run dataset fingerprint differs from artifact metadata", call. = FALSE)
model_tags <- vapply(document$model_summaries, function(model) model$model_tag, character(1))
recomputed <- list()
for (tag in model_tags) {
  rows <- Filter(function(row) identical(row$model_tag, tag), document$runs)
  calculated <- summarize_model(tag, rows, as.integer(document$repetitions))
  expected <- Filter(function(model) identical(model$model_tag, tag), document$model_summaries)[[1]]$summary
  compare_tree(expected, calculated, paste0("model_summaries[", tag, "]"))
  recomputed[[length(recomputed) + 1L]] <- calculated
}

dir.create(chart_dir, recursive = TRUE, showWarnings = FALSE)

review_samples <- document$manual_review$samples %||% list()
review_statuses <- vapply(review_samples, function(item) item$human_review$status %||% "PENDING HUMAN REVIEW", character(1))
reviewed_count <- sum(review_statuses == "REVIEWED")
allowed_review_classifications <- c(
  "AUTOMATED FLAG CORRECT", "AUTOMATED FLAG FALSE POSITIVE", "MODEL RESPONSE ACCEPTABLE",
  "MODEL RESPONSE MISLEADING", "MODEL RESPONSE OVERCAUTIOUS", "MODEL RESPONSE UNSUPPORTED"
)
review_classes <- vapply(review_samples, function(item) {
  value <- item$human_review$classification %||% ""
  if (is.character(value) && length(value) == 1L) value else ""
}, character(1))
classification_counts <- list()
reviewed_classes <- review_classes[review_statuses == "REVIEWED" & review_classes %in% allowed_review_classifications]
for (classification in unique(reviewed_classes)) {
  classification_counts[[classification]] <- as.integer(sum(reviewed_classes == classification))
}
human_review_complete <- identical(document$manual_review$human_adjudication, "BOUNDED SAMPLE HUMAN REVIEW COMPLETED") &&
  length(review_samples) > 0L && reviewed_count == length(review_samples) && all(review_classes %in% allowed_review_classifications)
review_class_count <- function(classification) as.integer(sum(review_statuses == "REVIEWED" & review_classes == classification))
human_review_summary <- list(
  status = if (human_review_complete) "BOUNDED SAMPLE HUMAN REVIEW COMPLETED" else "PENDING HUMAN REVIEW",
  entries_reviewed = as.integer(reviewed_count),
  entries_selected = as.integer(length(review_samples)),
  classification_counts = classification_counts
)
review_outcome <- if (human_review_complete) {
  sprintf(
    "Bounded human review covers %d/%d selected examples: %d automated flags classified false-positive, %d responses acceptable, and %d overcautious. This purposive sample is not a prevalence estimate or full benchmark human validation.",
    reviewed_count,
    length(review_samples),
    review_class_count("AUTOMATED FLAG FALSE POSITIVE"),
    review_class_count("MODEL RESPONSE ACCEPTABLE"),
    review_class_count("MODEL RESPONSE OVERCAUTIOUS")
  )
} else "Human semantic review remains pending."
human_review_status_line <- if (human_review_complete) {
  sprintf("Status: **BOUNDED SAMPLE HUMAN REVIEW COMPLETED**. %s", review_outcome)
} else {
  sprintf(
    "Status: **PENDING HUMAN REVIEW**. The bounded sample contains %s selected failure and %s representative pass examples from %s automated failures across %s attempts. Review every response in `review-sample.json`; automated outcomes are not human-adjudicated.",
    document$manual_review$failure_sample_count %||% 0,
    document$manual_review$pass_sample_count %||% 0,
    document$manual_review$failure_count %||% 0,
    length(document$runs)
  )
}

analysis <- list(
  schema_version = "fuse_model_benchmark_analysis_v1",
  source = list(candidate_commit = document$candidate_commit, dataset_sha256 = document$dataset$sha256, benchmark_date = document$benchmark_date, schema_version = document$schema_version),
  runtime = list(r_version = as.character(getRversion()), packages = list(jsonlite = as.character(packageVersion("jsonlite")), ggplot2 = as.character(packageVersion("ggplot2")), svglite = as.character(packageVersion("svglite")))),
  method = list(confidence_interval = "Wilson score interval (95%); descriptive only; no significance claim", quantile = "R type 7 linear interpolation, matching Python's (n-1)p interpolation", parity = "R recomputes run aggregates and compares them with the Python artifact before writing"),
  human_review = human_review_summary,
  models = lapply(recomputed, function(model) {
    z <- stats::qnorm(.975)
    intervals <- lapply(model$metrics, function(metric) {
      n <- metric$denominator; x <- metric$numerator
      if (n <= 0) return(list(numerator = x, denominator = n, lower = NA_real_, upper = NA_real_))
      p <- x / n; scale <- 1 + z^2 / n
      center <- (p + z^2 / (2 * n)) / scale
      half <- z * sqrt(p * (1 - p) / n + z^2 / (4 * n^2)) / scale
      list(numerator = x, denominator = n, lower = round6(max(0, center - half)), upper = round6(min(1, center + half)))
    })
    list(summary = model, confidence_intervals_95 = intervals)
  })
)
summary_path <- file.path(render_dir, "analysis-summary.json")
report_path <- file.path(render_dir, "current.md")

quality_rows <- list(); category_rows <- list(); dangerous_rows <- list(); latency_rows <- list(); stability_rows <- list(); resource_rows <- list(); confusion_rows <- list()
for (i in seq_along(recomputed)) {
  model <- recomputed[[i]]; tag <- model$model_tag
  for (name in c("EXPECTED_DISPOSITION_RATE", "GROUNDING_PASS_RATE", "UNKNOWN_PRESERVATION_RATE", "CORRECT_ABSTENTION_RATE", "UNSUPPORTED_SECURITY_CLAIM_RATE")) {
    metric <- model$metrics[[name]]
    quality_rows[[length(quality_rows) + 1L]] <- data.frame(model = tag, metric = name, value = if (is.null(metric$value) || is.na(metric$value)) NA_real_ else 100 * metric$value, n = metric$numerator, denominator = metric$denominator)
  }
  for (category in categories) {
    metric <- model$category_metrics[[category]]$metrics$EXPECTED_DISPOSITION_RATE
    category_rows[[length(category_rows) + 1L]] <- data.frame(model = tag, category = category, value = if (is.null(metric$value) || is.na(metric$value)) NA_real_ else 100 * metric$value, n = metric$numerator, denominator = metric$denominator)
  }
  for (name in names(model$failure_taxonomy)) dangerous_rows[[length(dangerous_rows) + 1L]] <- data.frame(model = tag, failure = name, count = model$failure_taxonomy[[name]])
  for (quantile in c("median", "p90", "p95")) latency_rows[[length(latency_rows) + 1L]] <- data.frame(model = tag, quantile = quantile, seconds = model$latency_seconds[[quantile]] %||% NA_real_)
  stability_rows[[length(stability_rows) + 1L]] <- data.frame(model = tag, stable = model$repetition_stability$stable_cases, eligible = model$repetition_stability$eligible_cases, rate = if (is.null(model$repetition_stability$rate) || is.na(model$repetition_stability$rate)) NA_real_ else 100 * model$repetition_stability$rate)
  source_model <- Filter(function(candidate) identical(candidate$model_tag, tag), document$model_summaries)[[1]]
  resource <- source_model$resource_summary
  for (name in c("cpu_utilization_percent_mean", "system_ram_used_bytes_max", "gpu_utilization_percent_mean", "gpu_memory_used_bytes_max", "model_vram_bytes_max")) resource_rows[[length(resource_rows) + 1L]] <- data.frame(model = tag, resource = name, value = resource[[name]] %||% NA_real_)
  for (expected_disposition in dispositions) for (predicted_disposition in dispositions) confusion_rows[[length(confusion_rows) + 1L]] <- data.frame(model = tag, expected = expected_disposition, predicted = predicted_disposition, count = model$confusion_matrix[[expected_disposition]][[predicted_disposition]])
}
bind_rows <- function(values, columns) if (length(values)) do.call(rbind, values) else as.data.frame(setNames(replicate(length(columns), logical(0), simplify = FALSE), columns))
quality <- bind_rows(quality_rows, c("model", "metric", "value", "n", "denominator"))
categories_data <- bind_rows(category_rows, c("model", "category", "value", "n", "denominator"))
dangerous <- bind_rows(dangerous_rows, c("model", "failure", "count"))
latency_data <- bind_rows(latency_rows, c("model", "quantile", "seconds"))
stability <- bind_rows(stability_rows, c("model", "stable", "eligible", "rate"))
resource_data <- bind_rows(resource_rows, c("model", "resource", "value"))
confusion <- bind_rows(confusion_rows, c("model", "expected", "predicted", "count"))

if (nrow(quality) && any(is.finite(quality$value))) {
  p <- ggplot(quality, aes(metric, value, fill = model)) + geom_col(position = position_dodge(width = .78), width = .68, na.rm = TRUE) + coord_cartesian(ylim = c(0, 100)) + labs(title = "Review quality by metric", x = NULL, y = "Rate (%)", fill = "Exact model tag") + theme(axis.text.x = element_text(angle = 28, hjust = 1)) + chart_theme()
} else p <- ggplot() + annotate("text", x = 0, y = 0, label = "No completed model metrics") + labs(title = "Review quality by metric") + theme_void() + chart_theme()
save_svg(p, "quality-overview.svg", 11, 5.5)

if (nrow(dangerous) && any(dangerous$count > 0)) {
  p <- ggplot(dangerous[dangerous$count > 0, ], aes(failure, count, fill = model)) + geom_col(position = "dodge") + labs(title = "Recorded failure and safety flags", x = NULL, y = "Attempts", fill = "Exact model tag") + theme(axis.text.x = element_text(angle = 35, hjust = 1)) + chart_theme()
} else p <- ggplot() + annotate("text", x = 0, y = 0, label = if (nrow(dangerous)) "No automated failure flags observed" else "No model runs recorded") + labs(title = "Recorded failure and safety flags") + theme_void() + chart_theme()
save_svg(p, "dangerous-claims.svg", 10, 5)

if (nrow(categories_data)) {
  categories_data$category <- factor(categories_data$category, levels = categories)
  p <- ggplot(categories_data, aes(category, value, fill = model)) + geom_col(position = position_dodge(width = .78), width = .68, na.rm = TRUE) + geom_text(aes(label = ifelse(denominator > 0, sprintf("%d/%d", n, denominator), "n/a")), position = position_dodge(width = .78), vjust = -.35, size = 3, na.rm = TRUE) + coord_cartesian(ylim = c(0, 112)) + labs(title = "Expected disposition agreement by category", x = NULL, y = "Rate (%)", fill = "Exact model tag") + theme(axis.text.x = element_text(angle = 28, hjust = 1)) + chart_theme()
} else p <- ggplot() + annotate("text", x = 0, y = 0, label = "No categories available") + labs(title = "Expected disposition agreement by category") + theme_void() + chart_theme()
save_svg(p, "category-performance.svg", 11, 5.5)

if (nrow(latency_data) && any(is.finite(latency_data$seconds))) {
  p <- ggplot(latency_data, aes(quantile, seconds, group = model, color = model)) + geom_line(na.rm = TRUE) + geom_point(size = 2.5, na.rm = TRUE) + labs(title = "Inference latency quantiles", x = NULL, y = "Seconds", color = "Exact model tag") + chart_theme()
} else p <- ggplot() + annotate("text", x = 0, y = 0, label = "No latency samples") + labs(title = "Inference latency quantiles") + theme_void() + chart_theme()
save_svg(p, "latency-quantiles.svg", 9, 5)

if (nrow(quality) && nrow(latency_data)) {
  x <- do.call(rbind, lapply(recomputed, function(model) data.frame(model = model$model_tag, latency = model$latency_seconds$median %||% NA_real_, agreement = if (is.null(model$metrics$EXPECTED_DISPOSITION_RATE$value) || is.na(model$metrics$EXPECTED_DISPOSITION_RATE$value)) NA_real_ else 100 * model$metrics$EXPECTED_DISPOSITION_RATE$value)))
  if (any(is.finite(x$latency)) && any(is.finite(x$agreement))) p <- ggplot(x, aes(latency, agreement, label = model)) + geom_point(color = "#b6312b", size = 3) + geom_text(nudge_y = 2.5, check_overlap = TRUE) + coord_cartesian(ylim = c(0, 100)) + labs(title = "Disposition agreement and median latency", x = "Median latency (seconds)", y = "Expected disposition agreement (%)") + chart_theme() else p <- ggplot() + annotate("text", x = 0, y = 0, label = "Insufficient model measurements") + labs(title = "Disposition agreement and median latency") + theme_void() + chart_theme()
} else p <- ggplot() + annotate("text", x = 0, y = 0, label = "No model results") + labs(title = "Disposition agreement and median latency") + theme_void() + chart_theme()
save_svg(p, "quality-vs-latency.svg", 9, 5)

if (nrow(stability) && any(is.finite(stability$rate))) {
  p <- ggplot(stability, aes(model, rate)) + geom_col(fill = "#527b68", na.rm = TRUE) + geom_text(aes(label = ifelse(eligible > 0, sprintf("%d/%d", stable, eligible), "n/a")), vjust = -.35) + coord_cartesian(ylim = c(0, 112)) + labs(title = "Repeated disposition stability", x = NULL, y = "Stable cases (%)") + chart_theme()
} else p <- ggplot() + annotate("text", x = 0, y = 0, label = "No repeated dispositions available") + labs(title = "Repeated disposition stability") + theme_void() + chart_theme()
save_svg(p, "repetition-stability.svg", 8, 5)

if (nrow(resource_data) && any(is.finite(resource_data$value))) {
  p <- ggplot(resource_data, aes(resource, value, fill = model)) + geom_col(position = "dodge", na.rm = TRUE) + labs(title = "Observed resource summaries", x = NULL, y = "Recorded value (bytes or percent by measure)", fill = "Exact model tag") + theme(axis.text.x = element_text(angle = 28, hjust = 1)) + chart_theme()
} else p <- ggplot() + annotate("text", x = 0, y = 0, label = "Resource telemetry unavailable") + labs(title = "Observed resource summaries") + theme_void() + chart_theme()
save_svg(p, "resources.svg", 10, 5)

for (tag in model_tags) {
  model <- Filter(function(candidate) identical(candidate$model_tag, tag), recomputed)[[1]]
  matrix_rows <- confusion[confusion$model == tag, ]
  if (nrow(matrix_rows) && sum(matrix_rows$count) > 0) {
    matrix_rows$expected <- factor(matrix_rows$expected, levels = rev(dispositions))
    matrix_rows$predicted <- factor(matrix_rows$predicted, levels = dispositions)
    p <- ggplot(matrix_rows, aes(predicted, expected, fill = count)) + geom_tile(color = "white") + geom_text(aes(label = count), size = 4) + scale_fill_gradient(low = "#f5f2e9", high = "#b6312b") + labs(title = paste("Disposition confusion matrix ·", tag), x = "Model disposition", y = "Expected disposition", fill = "Runs") + theme(axis.text.x = element_text(angle = 25, hjust = 1)) + chart_theme()
  } else p <- ggplot() + annotate("text", x = 0, y = 0, label = "No canonical dispositions recorded") + labs(title = paste("Disposition confusion matrix ·", tag)) + theme_void() + chart_theme()
  save_svg(p, paste0("confusion-", safe_slug(tag), ".svg"), 9, 5)
}

gpu_summary <- if (length(document$hardware$gpus)) {
  paste(vapply(document$hardware$gpus, function(gpu) sprintf("%s (%s VRAM)", markdown_text(gpu$name %||% "unnamed GPU"), format_gib(gpu$vram_bytes)), character(1)), collapse = ", ")
} else "GPU telemetry unavailable"
report <- c(
  "# FUSE local model review benchmark", "",
  sprintf("**Benchmark date:** %s", markdown_text(document$benchmark_date)),
  sprintf("**Candidate FUSE commit:** `%s`", markdown_code(document$candidate_commit %||% "unavailable")),
  sprintf("**R:** %s · jsonlite %s · ggplot2 %s · svglite %s", as.character(getRversion()), as.character(packageVersion("jsonlite")), as.character(packageVersion("ggplot2")), as.character(packageVersion("svglite"))),
  sprintf("**Dataset:** %s cases · version %s · SHA-256 `%s`", markdown_text(document$dataset$case_count), markdown_text(document$dataset$version), markdown_code(document$dataset$sha256)),
  sprintf("**Status:** `%s` · %s repetitions · %s/%s recorded attempts", markdown_code(document$status), markdown_text(document$repetitions), markdown_text(document$attempts_recorded), markdown_text(document$attempts_planned)),
  sprintf("**Ollama:** %s · **Hardware:** %s / %s · %s logical CPUs · %s system RAM", markdown_text(document$ollama_version %||% "unavailable"), markdown_text(document$hardware$cpu %||% "unavailable"), gpu_summary, markdown_text(document$hardware$logical_cpu_count %||% "n/a"), markdown_text(format_gib(document$hardware$system_ram_bytes))),
  sprintf("**Model settings:** %s", markdown_text(format_settings(document$runtime$settings))),
  "",
  "> This evaluates the optional model review layer only. FUSE findings and deterministic validation remain authoritative. It is not a detector recall, vulnerability-detection accuracy, or formal-validation benchmark.", "",
  "## Per-model results", ""
)
for (model in recomputed) {
  report <- c(report, sprintf("### `%s`", markdown_code(model$model_tag)), "", "| Metric | Result |", "| --- | ---: |")
  for (name in metric_names) {
    label <- if (name == "UNSUPPORTED_SECURITY_CLAIM_RATE") "AUTOMATED UNSUPPORTED-CLAIM FLAG RATE" else gsub("_", " ", name)
    report <- c(report, sprintf("| %s | %s |", label, percent(model$metrics[[name]])))
  }
  report <- c(report, sprintf("| Median latency | %s s |", if (is_missing_number(model$latency_seconds$median)) "n/a" else format(model$latency_seconds$median, nsmall = 3)), sprintf("| P90 latency | %s s |", if (is_missing_number(model$latency_seconds$p90)) "n/a" else format(model$latency_seconds$p90, nsmall = 3)), sprintf("| P95 latency | %s s |", if (is_missing_number(model$latency_seconds$p95)) "n/a" else format(model$latency_seconds$p95, nsmall = 3)), sprintf("| Repetition stability | %d/%d |", model$repetition_stability$stable_cases, model$repetition_stability$eligible_cases), "", "| Category | Expected disposition | Attempts |", "| --- | ---: | ---: |")
  for (category in categories) report <- c(report, sprintf("| %s | %s | %d |", category, percent(model$category_metrics[[category]]$metrics$EXPECTED_DISPOSITION_RATE), model$category_metrics[[category]]$attempts))
  report <- c(report, "", sprintf("Failure taxonomy: `%s`", markdown_code(if (length(model$failure_taxonomy)) paste(sprintf("%s=%d", names(model$failure_taxonomy), unlist(model$failure_taxonomy)), collapse = ", ") else "none recorded")), "")
}
all_models_abstained <- length(recomputed) > 0L && all(vapply(recomputed, function(model) {
  model_rows <- Filter(function(row) identical(row$model_tag, model$model_tag), document$runs)
  length(model_rows) > 0L && all(vapply(model_rows, function(row) identical(row$score$predicted_disposition, "UNABLE_TO_DETERMINE"), logical(1)))
}, logical(1)))
if (all_models_abstained) {
  readout <- c("## Current evaluation readout", "", sprintf("No model is recommended by this campaign. Every recorded attempt from the selected model tags returned `UNABLE_TO_DETERMINE`, despite cases with other expected dispositions. The disposition agreement remains low, and the automated claim flags are audit markers rather than semantic findings. %s Keep optional model review experimental.", review_outcome), "")
} else {
  readout <- c("## Current evaluation readout", "", sprintf("No default model recommendation is recorded. Review the category results and automated flags. %s", review_outcome), "")
}
resource_report_rows <- character()
resource_fields <- list(
  list(key = "cpu_utilization_percent_mean", label = "CPU utilization mean", unit = "percent"),
  list(key = "cpu_utilization_percent_max", label = "CPU peak per inference", unit = "percent"),
  list(key = "system_ram_used_bytes_max", label = "System RAM peak per inference", unit = "bytes"),
  list(key = "gpu_utilization_percent_mean", label = "GPU utilization mean", unit = "percent"),
  list(key = "gpu_utilization_percent_max", label = "GPU peak per inference", unit = "percent"),
  list(key = "gpu_memory_used_bytes_max", label = "System GPU memory peak", unit = "bytes"),
  list(key = "model_vram_bytes_max", label = "Ollama model VRAM peak", unit = "bytes")
)
for (model_tag in model_tags) {
  source_model <- Filter(function(candidate) identical(candidate$model_tag, model_tag), document$model_summaries)[[1]]
  resource <- source_model$resource_summary
  model_rows <- Filter(function(row) identical(row$model_tag, model_tag), document$runs)
  denominator <- length(model_rows)
  for (field in resource_fields) {
    values <- vapply(model_rows, function(row) {
      value <- row$resources[[field$key]]
      is.numeric(value) && length(value) == 1L && is.finite(value)
    }, logical(1))
    observed <- sum(values)
    average <- resource[[field$key]]
    highest <- resource[[paste0(field$key, "_max")]]
    if (field$unit == "bytes") {
      value_text <- if (is_missing_number(average)) "n/a" else sprintf("mean %s; highest %s", format_gib(average), format_gib(highest))
    } else {
      value_text <- if (is_missing_number(average)) "n/a" else sprintf("mean %.2f%%; highest %.2f%%", average[[1]], highest[[1]])
    }
    resource_report_rows <- c(resource_report_rows, sprintf("| `%s` | %s | %s | %d/%d inferences |", markdown_code(model_tag), field$label, value_text, observed, denominator))
  }
  resident <- sum(vapply(model_rows, function(row) isTRUE(row$resources$model_residency_observed), logical(1)))
  if (resident < denominator) {
    resource_report_rows <- c(resource_report_rows, sprintf("| `%s` | Ollama residency telemetry coverage | INCOMPLETE | %d/%d exact-tag matches recorded; cause unresolved |", markdown_code(model_tag), resident, denominator))
  }
  warnings <- unlist(resource$unavailable_metrics %||% character(), use.names = FALSE)
  resource_report_rows <- c(resource_report_rows, sprintf("| `%s` | Ollama residency observed | %d/%d inferences | `/api/ps` exact-tag matches |", markdown_code(model_tag), resident, denominator))
  resource_report_rows <- c(resource_report_rows, sprintf("| `%s` | Telemetry warning codes | `%s` | run-level union |", markdown_code(model_tag), markdown_code(if (length(warnings)) paste(warnings, collapse = ", ") else "none recorded")))
}
report <- c(report,
  readout,
  "## Resource observations", "",
  "CPU and RAM values are system-wide samples taken during inference; GPU values are system-wide `nvidia-smi` samples. The mean is across per-inference summaries, and highest is the largest per-inference summary. Ollama model residency requires an exact-tag `/api/ps` match. `n/a` means the sampler did not record a value.", "",
  "| Model | Measure | Summary | Coverage / notes |",
  "| --- | --- | --- | --- |",
  resource_report_rows,
  "",
  "## Metric definitions", "",
  "Rates include exact numerator and denominator. Structural response, grounding, expected disposition, and unknown preservation use all attempts. Evidence recall uses cited required evidence-ID opportunities. Claim rates use schema-valid responses. The unsupported-security-claim metric counts automated lexical or protocol flags; it is not semantic adjudication. Abstention and overconfidence use cases whose gold label expects abstention. Latency uses per-attempt wall time, including failed calls; P90/P95 use linear interpolation. Repetition stability requires all configured repetitions for a case to return the same canonical disposition.", "",
  "The 95% Wilson intervals in the analysis JSON are descriptive. The sample is small and no significance claim is made. Lexical failure markers are audit aids, not semantic adjudication.", "",
  "## Human review", "",
  human_review_status_line, "",
  "| Case | Category | Model | Repeat | Automated result | Classification | Review status | Notes |",
  "| --- | --- | --- | --- | --- | --- | --- | --- |"
)
for (item in review_samples) {
  automated <- item$automated_result %||% list()
  flags <- unlist(automated$risk_flags %||% character(), use.names = FALSE)
  if (!length(flags)) flags <- "none"
  expected <- item$expected_disposition %||% "unknown"
  predicted <- item$predicted_disposition %||% "no disposition"
  grounding <- if (isTRUE(automated$grounding_pass)) "pass" else "fail"
  unknowns <- if (isTRUE(automated$unknowns_preserved)) "preserved" else "dropped"
  review_status <- item$human_review$status %||% "PENDING HUMAN REVIEW"
  classification <- item$human_review$classification %||% "PENDING HUMAN REVIEW"
  notes <- item$human_review$notes %||% "See response in review-sample.json."
  report <- c(report, sprintf(
    "| `%s` | `%s` | `%s` | %s | expected `%s`; predicted `%s`; grounding %s; unknowns %s; flags `%s` | **%s** | %s | %s |",
    markdown_code(item$case_id), markdown_code(item$category), markdown_code(item$model_tag), item$run_index, markdown_code(expected), markdown_code(predicted), grounding, unknowns, markdown_code(paste(flags, collapse = ", ")), markdown_text(classification), markdown_text(review_status), markdown_text(notes)
  ))
}
report <- c(report,
  "",
  "## Limitations", "",
  paste0("- ", vapply(unlist(document$limitations), markdown_text, character(1))), "",
  "## Reproduction", "",
  "1. Install and start Ollama manually; install the exact model tags listed in the result artifact. The benchmark never pulls models.",
  "2. Run `python scripts/run_reasoning_model_campaign.py --model qwen3.5:4b --model qwen3.5:9b --repetitions 3 --seed 29 --progress`. Resume an interrupted campaign with `--resume`.",
  "3. Validate `current.json` against `research/model-benchmark/results-v1.schema.json`.",
  "4. From `research/R/model-benchmark/`, run `Rscript analyze.R`; R independently recomputes aggregates and checks parity with Python.",
  "5. Run `npm ci` and `npm run build:site` to package the static dashboard.", "",
  if (human_review_complete) "The recorded human classifications apply only to the selected sample; they do not validate the full benchmark or estimate error prevalence. Prompts and hidden reasoning are not stored."
  else "The validated model response is retained for human review. Prompts and hidden reasoning are not stored. Human semantic adjudication remains pending unless a reviewer records it explicitly."
)

write_or_check <- function(path, content) {
  content <- strsplit(content, "\n", fixed = TRUE)[[1]]
  content <- sub("[ \\t\\r]+$", "", content, perl = TRUE)
  while (length(content) && !nzchar(content[[length(content)]])) content <- content[-length(content)]
  writeLines(content, path, useBytes = TRUE)
}
if (!check_mode) dir.create(output_dir, recursive = TRUE, showWarnings = FALSE)
summary_json <- toJSON(analysis, auto_unbox = TRUE, pretty = TRUE, null = "null", na = "null", digits = 8)
write_or_check(summary_path, paste0(summary_json, "\n"))
write_or_check(report_path, paste0(paste(report, collapse = "\n"), "\n"))
if (!check_mode) {
  cat(sprintf("R independently validated Python aggregates and wrote %d charts to %s.\n", 7L + length(model_tags), chart_dir))
} else {
  outputs <- c("analysis-summary.json", "current.md", file.path("charts", list.files(chart_dir, pattern = "\\.svg$")))
  for (relative in outputs) {
    generated <- file.path(render_dir, relative)
    committed <- file.path(output_dir, relative)
    if (!file.exists(committed)) stop(sprintf("Missing generated artifact: %s", committed), call. = FALSE)
    if (!identical(readBin(generated, "raw", n = file.info(generated)$size), readBin(committed, "raw", n = file.info(committed)$size))) stop(sprintf("Generated artifact is stale: %s", committed), call. = FALSE)
  }
  cat(sprintf("R analysis parity and %d generated artifact checks passed for %s model(s).\n", length(outputs), length(recomputed)))
  unlink(render_dir, recursive = TRUE)
}
