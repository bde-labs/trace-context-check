from __future__ import annotations

import re
from typing import Any, Dict, List, Sequence, Tuple

Entry = Tuple[str, str]
Result = Dict[str, Any]


def strip_http_ows(value: str) -> str:
    return value.strip(' \t')


def finding(code: str, severity: str = 'error', **details: Any) -> Result:
    return {'code': code, 'severity': severity, 'details': details}


def valid_key(key: str, level: int) -> bool:
    if level == 2:
        return re.fullmatch(r'[a-z0-9][a-z0-9_*/@-]{0,255}', key) is not None
    return (re.fullmatch(r'[a-z][a-z0-9_*/-]{0,255}', key) is not None or
            re.fullmatch(r'[a-z0-9][a-z0-9_*/-]{0,240}@[a-z][a-z0-9_*/-]{0,13}', key) is not None)


def valid_value(value: str) -> bool:
    return (1 <= len(value) <= 256 and all(32 <= ord(c) <= 126 and c not in ',=' for c in value[:-1])
            and 33 <= ord(value[-1]) <= 126 and value[-1] not in ',=')


def members(values: Sequence[str], level: int) -> Tuple[List[Entry], List[Result], int]:
    entries, findings, seen = [], [], set()
    segments = [strip_http_ows(s) for s in ','.join(values).split(',')]
    for index, segment in enumerate(segments):
        if not segment:
            continue
        if '=' not in segment:
            findings.append(finding('tracestate_member_missing_equals', index=index))
            continue
        key, value = segment.split('=', 1)
        key_ok, value_ok = valid_key(key, level), valid_value(value)
        if not key_ok:
            details = {'key': key, 'index': index}
            if level == 1:
                details['level2_drift'] = valid_key(key, 2)
            findings.append(finding('tracestate_invalid_key_level%s' % level, **details))
        if not value_ok:
            findings.append(finding('tracestate_invalid_value', key=key, index=index))
        if key_ok and key in seen:
            findings.append(finding('tracestate_duplicate_key', key=key, index=index))
        if key_ok:
            seen.add(key)
        if key_ok and value_ok:
            entries.append((key, value))
    return entries, findings, len(segments)


def canonical(entries: Sequence[Entry]) -> str:
    return ','.join(k + '=' + v for k, v in entries)


def check_headers(headers: Sequence[Sequence[str]], level: int = 1, direction: str = 'receive', max_tracestate_len: int = 512) -> Result:
    findings, parents, states = [], [], []
    for name, value in headers:
        if name.isascii() and name.lower() in ('traceparent', 'tracestate'):
            lower = name.lower()
            if name != lower:
                findings.append(finding('header_name_not_lowercase', 'warning', header=name, canonical=lower))
            (parents if lower == 'traceparent' else states).append(value)
    tp = {'status': 'missing', 'parsed': None}
    errors = []
    if len(parents) > 1:
        errors.append(finding('traceparent_duplicated', count=len(parents)))
    elif parents:
        s = strip_http_ows(parents[0])
        if any(not (ord(c) == 9 or 32 <= ord(c) <= 126) for c in s):
            errors.append(finding('traceparent_illegal_chars'))
        elif len(s) < 3 or s[2] != '-' or not re.fullmatch(r'[0-9a-f]{2}', s[:2]):
            errors.append(finding('traceparent_invalid_version'))
        elif s[:2] == 'ff':
            errors.append(finding('traceparent_version_forbidden'))
        elif (s[:2] == '00' and len(s) != 55) or (s[:2] != '00' and len(s) < 55):
            errors.append(finding('traceparent_invalid_length', version=s[:2], length=len(s)))
        elif s[35] != '-' or s[52] != '-' or (s[:2] != '00' and len(s) > 55 and s[55] != '-'):
            errors.append(finding('traceparent_invalid_format', version=s[:2]))
        else:
            version, trace_id, parent_id, flags = s[:2], s[3:35], s[36:52], s[53:55]
            for value, size, field in ((trace_id, 32, 'trace_id'), (parent_id, 16, 'parent_id'), (flags, 2, 'trace_flags')):
                if not re.fullmatch('[0-9a-f]{%d}' % size, value):
                    errors.append(finding('traceparent_invalid_' + field))
                elif field != 'trace_flags' and value == '0' * size:
                    errors.append(finding('traceparent_' + field + '_all_zero'))
            if not errors:
                flags_int = int(flags, 16)
                mask = 1 if level == 1 else 3
                parsed = {'version': version, 'trace_id': trace_id, 'parent_id': parent_id, 'trace_flags': flags,
                          'flags_int': flags_int, 'sampled': bool(flags_int & 1), 'random_trace_id': bool(flags_int & 2),
                          'reserved_bits': '%02x' % (flags_int & 252), 'disallowed_emit_bits': '%02x' % (flags_int & (~mask & 255)),
                          'future_version': version != '00', 'normalized_emit': '00-%s-%s-%02x' % (trace_id, parent_id, flags_int & mask)}
                tp['parsed'] = parsed
                if direction == 'emit':
                    if version != '00':
                        errors.append(finding('traceparent_emit_version_not_00', version=version))
                    if parsed['disallowed_emit_bits'] != '00':
                        errors.append(finding('traceparent_reserved_flags_on_emit', disallowed_emit_bits=parsed['disallowed_emit_bits'], level=level))
    if parents:
        tp['status'] = 'invalid' if errors else 'valid'
    findings.extend(errors)
    ts = {'status': 'absent', 'headers': len(states), 'entries': [], 'canonical_length': 0, 'truncation': None}
    if states:
        if tp['status'] == 'missing':
            ts['status'] = 'suppressed'
            findings.append(finding('tracestate_without_traceparent'))
        elif tp['parsed'] is None:
            ts['status'] = 'suppressed'
            findings.append(finding('tracestate_suppressed_invalid_traceparent', 'warning'))
        else:
            entries, state_errors, count = members(states, level)
            ts['entries'] = entries
            findings.extend(state_errors)
            if count > 32:
                findings.append(finding('tracestate_too_many_members', count=count, limit=32))
            if not entries and not state_errors and direction == 'emit':
                findings.append(finding('tracestate_empty_on_emit', 'warning'))
            ts['status'] = 'invalid' if state_errors or count > 32 else 'valid'
            if not state_errors:
                length = len(canonical(entries))
                ts['canonical_length'] = length
                if length > max_tracestate_len:
                    findings.append(finding('tracestate_exceeds_max_length', 'warning', length=length, max_len=max_tracestate_len))
                kept, dropped = entries[:], []
                def drop(index: int, reason: str) -> None:
                    key, value = kept.pop(index)
                    dropped.append({'key': key, 'value': value, 'length': len(key) + 1 + len(value), 'reason': reason})
                while len(kept) > 32:
                    drop(-1, 'member_cap')
                while len(canonical(kept)) > max_tracestate_len:
                    oversized = [i for i, (k, v) in enumerate(kept) if len(k) + 1 + len(v) > 128]
                    if not oversized:
                        break
                    drop(oversized[-1], 'over_128')
                while kept and len(canonical(kept)) > max_tracestate_len:
                    drop(-1, 'rightmost')
                ts['truncation'] = {'entries': kept, 'value': canonical(kept), 'length': len(canonical(kept)), 'max_len': max_tracestate_len, 'dropped': dropped}
    return make_result(findings, level=level, direction=direction, traceparent=tp, tracestate=ts)


def make_result(findings: List[Result], **fields: Any) -> Result:
    errors = sum(f['severity'] == 'error' for f in findings)
    warnings = sum(f['severity'] == 'warning' for f in findings)
    return dict(fields, findings=findings, errors=errors, warnings=warnings, verdict='fail' if errors else 'pass')
