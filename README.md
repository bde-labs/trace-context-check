# trace-context-check

Check trace propagation headers and middleware hops offline before they cause observability gaps.

[![Checks](https://github.com/bde-labs/trace-context-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/trace-context-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

From a checkout, run any of these commands:

```sh
uvx --from git+https://github.com/bde-labs/trace-context-check trace-context-check headers samples/headers-valid-l1.json
pipx install git+https://github.com/bde-labs/trace-context-check
python3 -B -m trace_context_check headers samples/headers-valid-l1.json
```

## Examples

```text
$ python3 -B -m trace_context_check headers samples/headers-valid-l1.json
VERDICT: PASS (level=1, direction=receive, errors=0, warnings=0)
traceparent: valid version=00 trace_id=4bf92f3577b34da6a3ce929d0e0e4736 parent_id=00f067aa0ba902b7 flags=01 (sampled=true, random_trace_id=false, reserved=0x00)
normalized_emit.traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
tracestate: valid headers=2 entries=3 length=70
normalized_emit.tracestate: len=70/512 kept=3 dropped=0
```

```text
$ python3 -B -m trace_context_check headers samples/headers-level2-drift.json --level 1
VERDICT: FAIL (level=1, direction=receive, errors=2, warnings=0)
traceparent: valid version=00 trace_id=4bf92f3577b34da6a3ce929d0e0e4736 parent_id=00f067aa0ba902b7 flags=03 (sampled=true, random_trace_id=true, reserved=0x00)
normalized_emit.traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
tracestate: invalid headers=1 entries=1 length=0
[ERROR] tracestate_invalid_key_level1: tracestate key '1vendor' is invalid under Level 1 ABNF.
[ERROR] tracestate_invalid_key_level1: tracestate key 'foo@' is invalid under Level 1 ABNF.
```

```text
$ python3 -B -m trace_context_check headers samples/headers-level2-drift.json --level 2
VERDICT: PASS (level=2, direction=receive, errors=0, warnings=0)
traceparent: valid version=00 trace_id=4bf92f3577b34da6a3ce929d0e0e4736 parent_id=00f067aa0ba902b7 flags=03 (sampled=true, random_trace_id=true, reserved=0x00)
normalized_emit.traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03
tracestate: valid headers=1 entries=3 length=42
normalized_emit.tracestate: len=42/512 kept=3 dropped=0
```

```text
$ python3 -B -m trace_context_check headers samples/headers-truncation.json
VERDICT: PASS (level=1, direction=receive, errors=0, warnings=1)
traceparent: valid version=00 trace_id=4bf92f3577b34da6a3ce929d0e0e4736 parent_id=00f067aa0ba902b7 flags=01 (sampled=true, random_trace_id=false, reserved=0x00)
normalized_emit.traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
tracestate: valid headers=1 entries=6 length=685
normalized_emit.tracestate: len=463/512 kept=4 dropped=2
  dropped key=huge length=140 reason=over_128
  dropped key=epsilon length=80 reason=rightmost
[WARNING] tracestate_exceeds_max_length: Canonical tracestate length 685 exceeds limit 512.
```

```text
$ python3 -B -m trace_context_check hops samples/hops-broken-mutations.json --level 2
VERDICT: FAIL (mode=hops, level=2, hops=2, errors=5, warnings=0)
hop proxy-mutates-tracestate: FAIL (errors=1, warnings=0)
  [ERROR] hop_tracestate_mutated_with_unchanged_traceparent: tracestate was modified while traceparent remained unchanged.
hop sampled-flip-same-parent: FAIL (errors=4, warnings=0)
  [ERROR] hop_sampled_changed_without_parent_id_update: sampled flag changed without updating parent-id.
  [ERROR] hop_random_flag_changed_same_trace_id: Level 2 random-trace-id flag changed while trace-id remained the same.
  [ERROR] hop_tracestate_unmodified_reordered: Relative order of unmodified tracestate entries was not preserved.
  [ERROR] hop_tracestate_mutated_not_leftmost: Added or updated tracestate keys must be placed at the left-most position.
```

## What it checks

The `headers` command validates traceparent syntax, flags, tracestate keys and values, coupling, and deterministic truncation. Level 1 is the default; use `--level 2` for Level 2 key and flag rules. Use `--direction emit` to check emitted flags and version. Headers can also be supplied with repeatable `--traceparent` and `--tracestate` options. `--max-tracestate-len` changes the simulation limit, and `--json` returns structured findings.

The `hops` command audits each incoming and outgoing pair for propagation and mutation rules. Files contain either a `headers` list of name and value pairs or a nonempty `hops` list with `incoming`, `outgoing`, and optional `name` fields. Exit codes are 0 for pass, 1 for validation errors, and 2 for input or usage errors. Warnings do not fail a check.

The library exports `check_headers(headers, level=1, direction="receive", max_tracestate_len=512)` and `check_hops(hops, level=1, max_tracestate_len=512)`.

## Scope and non-goals

This tool checks supplied data only; it does not capture traffic, contact services, or prove end-to-end behavior. Level 2 is a working draft and may change. The truncation result is a deterministic simulation, not a mutation of supplied headers.

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
