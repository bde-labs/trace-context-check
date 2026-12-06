from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, List, Optional
from .parser import check_headers
from .hops import check_hops
from .report import format_json, format_text


def positive(value: str) -> int:
    try:
        number = int(value)
        if number >= 1:
            return number
    except ValueError:
        pass
    raise argparse.ArgumentTypeError('must be an integer >= 1')


def valid_headers(headers: Any) -> bool:
    return isinstance(headers, list) and all(isinstance(p, list) and len(p) == 2 and all(isinstance(x, str) for x in p) for p in headers)


MAX_JSON_DEPTH = 64


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == '\\':
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in '[{':
            depth += 1
            if depth > max_depth:
                raise ValueError('maximum JSON nesting depth exceeded')
        elif ch in ']}' and depth > 0:
            depth -= 1


def load(path: str, mode: str) -> Any:
    try:
        text = Path(path).read_text(encoding='utf-8')
        _check_json_depth(text)
        data = json.loads(text)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError('Cannot read JSON: %s' % exc)
    if mode == 'headers':
        if not isinstance(data, dict) or set(data) != {'headers'}:
            raise ValueError("Headers JSON must be an object with exact key 'headers'.")
        if not valid_headers(data['headers']):
            raise ValueError('Headers must be a list of [name, value] string pairs.')
    else:
        if not isinstance(data, dict) or set(data) != {'hops'} or not isinstance(data['hops'], list) or not data['hops']:
            raise ValueError('Hops JSON must contain a non-empty hops list.')
        for hop in data['hops']:
            if (not isinstance(hop, dict) or not {'incoming', 'outgoing'} <= set(hop) or set(hop) - {'incoming', 'outgoing', 'name'} or
                not valid_headers(hop['incoming']) or not valid_headers(hop['outgoing']) or
                ('name' in hop and (not isinstance(hop['name'], str) or not hop['name'].strip()))):
                raise ValueError('Invalid hop schema.')
    return data[mode]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog='trace-context-check', allow_abbrev=False)
    sub = parser.add_subparsers(dest='mode', required=True)
    headers = sub.add_parser('headers', allow_abbrev=False)
    headers.add_argument('path', nargs='?')
    headers.add_argument('--traceparent', action='append')
    headers.add_argument('--tracestate', action='append')
    headers.add_argument('--direction', choices=('receive', 'emit'), default='receive')
    hops = sub.add_parser('hops', allow_abbrev=False)
    hops.add_argument('path')
    for p in (headers, hops):
        p.add_argument('--level', type=int, choices=(1, 2), default=1)
        p.add_argument('--max-tracestate-len', type=positive, default=512)
        p.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    if args.mode == 'headers' and (args.path is not None) == (args.traceparent is not None or args.tracestate is not None):
        parser.error('provide either PATH or inline header flags')
    try:
        if args.mode == 'headers':
            data = load(args.path, 'headers') if args.path is not None else ([['traceparent', v] for v in args.traceparent or []] + [['tracestate', v] for v in args.tracestate or []])
            result = check_headers(data, args.level, args.direction, args.max_tracestate_len)
        else:
            result = check_hops(load(args.path, 'hops'), args.level, args.max_tracestate_len)
    except ValueError as exc:
        print('error: %s' % exc, file=sys.stderr)
        return 2
    print(format_json(result) if args.json else format_text(result))
    return 1 if result['verdict'] == 'fail' else 0


if __name__ == '__main__':
    sys.exit(main())
