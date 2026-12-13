# RC2 pre-correction artifact

This directory preserves the first RC2 harness output before source and
harness revisions were reported separately. Its scan measurements are kept
as iteration evidence. In its `current.json`, `benchmark.fuse_sha` records
the harness merge revision `78b521ac86d87ed33cb96817d57b393dd82e91d7`; it
does not identify the measured package source. Use
`reports/project-benchmark/current.json` for the corrected report, which
records FUSE source `fc7890eb297a7fa39d343c10c67659cbde544f97` and the harness
revision in separate fields.
