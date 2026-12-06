from __future__ import annotations

from typing import Sequence

from .parser import Result, check_headers, finding, make_result, members


def check_hops(hops: Sequence[Result], level: int = 1, max_tracestate_len: int = 512) -> Result:
    results = []
    for index, hop in enumerate(hops, 1):
        incoming = check_headers(hop['incoming'], level, 'receive', max_tracestate_len)
        outgoing = check_headers(hop['outgoing'], level, 'emit', max_tracestate_len)
        findings = outgoing['findings'][:]
        ip, op = incoming['traceparent']['parsed'], outgoing['traceparent']['parsed']
        its, ots = incoming['tracestate'], outgoing['tracestate']
        both = its['status'] in ('valid', 'absent') and ots['status'] in ('valid', 'absent')
        ie, oe = its['entries'], ots['entries']
        if ip:
            if outgoing['traceparent']['status'] == 'missing':
                findings.append(finding('hop_traceparent_dropped'))
            elif op:
                same = all(ip[k] == op[k] for k in ('version', 'trace_id', 'parent_id', 'trace_flags'))
                if same and both and ie != oe:
                    findings.append(finding('hop_tracestate_mutated_with_unchanged_traceparent'))
                elif ip['trace_id'] == op['trace_id']:
                    if ip['sampled'] != op['sampled'] and ip['parent_id'] == op['parent_id']:
                        findings.append(finding('hop_sampled_changed_without_parent_id_update'))
                    if level == 2 and ip['random_trace_id'] != op['random_trace_id']:
                        findings.append(finding('hop_random_flag_changed_same_trace_id'))
                    if both:
                        unchanged = [e for e in oe if e in ie]
                        if unchanged != [e for e in ie if e in oe]:
                            findings.append(finding('hop_tracestate_unmodified_reordered'))
                        seen_unchanged = False
                        for entry in oe:
                            if entry in ie:
                                seen_unchanged = True
                            elif seen_unchanged:
                                findings.append(finding('hop_tracestate_mutated_not_leftmost'))
                                break
                elif both and any(e in ie for e in oe):
                    findings.append(finding('hop_tracestate_survived_trace_restart', 'warning'))
        elif ots['status'] in ('valid', 'absent'):
            raw = [v for n, v in hop['incoming'] if n.isascii() and n.lower() == 'tracestate']
            # Parse each segment independently so one malformed member cannot hide another.
            pairs = []
            for segment in ','.join(raw).split(','):
                entries, _, _ = members([segment], level)
                pairs.extend(entries)
            if any(e in pairs for e in oe):
                findings.append(finding('hop_tracestate_not_discarded_after_invalid_traceparent'))
        results.append(make_result(findings, name=hop.get('name', 'hop-%d' % index), incoming_diagnostics=incoming, outgoing_diagnostics=outgoing))
    return make_result([f for h in results for f in h['findings']], mode='hops', level=level, hops=results)
