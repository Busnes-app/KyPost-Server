# rulesort

## Purpose

Deterministic, non-AI sorter into the four default labels (Primary, Updates, Promotions, Social). `processor.ruleLabel` uses it when AI sorting is off (`KYPOST_DISABLE_AI_SORTING`, or an image without Ollama) and the user left automatic labels on. When AI is on, the AI sorter is unchanged.

## Local Contracts

- Pure function of headers, sender, subject and the first 8 KiB of body. No storage, no logging, no network. Never called for PGP-encrypted mail (`ruleLabel` refuses it).
- The social site list is `social.go`; the phrase lists are `markers.go`. Keep both short.
- `TestCorpusAccuracyFloor` pins per-label hit rates on `cmd/modeleval/corpus.json`. Lower a floor only with a reason in the PR.
- Default labels are seeded through `config.SeedDefaultLabels` (once per account, `DefaultsSeeded`); a label the user deletes is not recreated.
