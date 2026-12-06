from __future__ import annotations

import json

from .parser import Result

MESSAGES = {
'header_name_not_lowercase': "Header name '{header}' should be ASCII lowercase '{canonical}'.",
'traceparent_invalid_trace_id': 'trace-id must be 32 lowercase hex characters.',
'traceparent_invalid_parent_id': 'parent-id must be 16 lowercase hex characters.',
'traceparent_invalid_trace_flags': 'trace-flags must be 2 lowercase hex characters.',
'traceparent_trace_id_all_zero': 'trace-id must not be all zeros.',
'traceparent_parent_id_all_zero': 'parent-id must not be all zeros.',
'tracestate_suppressed_invalid_traceparent': 'tracestate header was suppressed because traceparent failed to parse.',
'tracestate_invalid_key_level1': "tracestate key '{key}' is invalid under Level 1 ABNF.",
'tracestate_invalid_key_level2': "tracestate key '{key}' is invalid under Level 2 ABNF.",
'tracestate_exceeds_max_length': 'Canonical tracestate length {length} exceeds limit {max_len}.',
'hop_traceparent_dropped': 'traceparent was dropped.',
'hop_tracestate_mutated_with_unchanged_traceparent': 'tracestate was modified while traceparent remained unchanged.',
'hop_sampled_changed_without_parent_id_update': 'sampled flag changed without updating parent-id.',
'hop_random_flag_changed_same_trace_id': 'Level 2 random-trace-id flag changed while trace-id remained the same.',
'hop_tracestate_unmodified_reordered': 'Relative order of unmodified tracestate entries was not preserved.',
'hop_tracestate_mutated_not_leftmost': 'Added or updated tracestate keys must be placed at the left-most position.',
'hop_tracestate_survived_trace_restart': 'tracestate entries survived a trace restart.',
'hop_tracestate_not_discarded_after_invalid_traceparent': 'tracestate was retained after an invalid or missing traceparent.',
}


def format_json(result: Result) -> str:
    return json.dumps(result, indent=2)


def format_finding(f: Result) -> str:
    message = MESSAGES.get(f['code'], f['code'].replace('_', ' ') + '.').format(**f['details'])
    return '[%s] %s: %s' % (f['severity'].upper(), f['code'], message)


def format_text(result: Result) -> str:
    # JSON strings can contain unpaired surrogates, which UTF-8 cannot encode.
    return _format_text(result).encode('utf-8', errors='backslashreplace').decode('utf-8')


def _format_text(result: Result) -> str:
    if result.get('mode') == 'hops':
        lines = ['VERDICT: %s (mode=hops, level=%s, hops=%s, errors=%s, warnings=%s)' % (result['verdict'].upper(), result['level'], len(result['hops']), result['errors'], result['warnings'])]
        for hop in result['hops']:
            lines.append('hop %s: %s (errors=%s, warnings=%s)' % (hop['name'], hop['verdict'].upper(), hop['errors'], hop['warnings']))
            lines.extend('  ' + format_finding(f) for f in hop['findings'])
        return '\n'.join(lines)
    lines = ['VERDICT: %s (level=%s, direction=%s, errors=%s, warnings=%s)' % (result['verdict'].upper(), result['level'], result['direction'], result['errors'], result['warnings'])]
    tp, ts = result['traceparent'], result['tracestate']
    p = tp['parsed']
    if p:
        lines.append('traceparent: %s version=%s trace_id=%s parent_id=%s flags=%s (sampled=%s, random_trace_id=%s, reserved=0x%s)' % (tp['status'], p['version'], p['trace_id'], p['parent_id'], p['trace_flags'], str(p['sampled']).lower(), str(p['random_trace_id']).lower(), p['reserved_bits']))
        lines.append('normalized_emit.traceparent: ' + p['normalized_emit'])
    else:
        lines.append('traceparent: ' + tp['status'])
    lines.append('tracestate: %s headers=%s entries=%s length=%s' % (ts['status'], ts['headers'], len(ts['entries']), ts['canonical_length']))
    t = ts['truncation']
    if t is not None:
        lines.append('normalized_emit.tracestate: len=%s/%s kept=%s dropped=%s' % (t['length'], t['max_len'], len(t['entries']), len(t['dropped'])))
        for d in t['dropped']:
            lines.append('  dropped key=%s length=%s reason=%s' % (d['key'], d['length'], d['reason']))
    lines.extend(format_finding(f) for f in result['findings'])
    return '\n'.join(lines)
