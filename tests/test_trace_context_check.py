from __future__ import annotations

import contextlib
import io
import json
import unittest
from unittest.mock import patch
from pathlib import Path

from trace_context_check import check_headers, check_hops
from trace_context_check.cli import main
from trace_context_check.report import format_text

TP = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'

def headers(tp=TP, state=None):
    return ([['traceparent', tp]] if tp is not None else []) + ([['tracestate', state]] if state is not None else [])

def codes(result):
    return [f['code'] for f in result['findings']]

def hop(a, b, level=2):
    return check_hops([{'incoming': a, 'outgoing': b}], level)

class TraceContextTests(unittest.TestCase):
    def cli(self, args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                return main(args)
            except SystemExit as exc:
                return exc.code

    def test_cli_missing_subcommand_exits_2(self):
        self.assertEqual(self.cli([]), 2)
    def test_cli_headers_missing_input_source_exits_2(self):
        self.assertEqual(self.cli(['headers']), 2)
    def test_cli_headers_conflicting_path_and_inline_exits_2(self):
        self.assertEqual(self.cli(['headers', 'x', '--traceparent', TP]), 2)
    def test_cli_invalid_level_direction_and_max_len_exits_2(self):
        for opt, value in [('--level','3'),('--direction','bad'),('--max-tracestate-len','0'),('--max-tracestate-len','x')]:
            self.assertEqual(self.cli(['headers','x',opt,value]), 2)
        for args in [
            ['headers', 'samples/headers-valid-l1.json', '--lev', '2'],
            ['headers', 'samples/headers-valid-l1.json', '--dir', 'emit'],
            ['headers', 'samples/headers-valid-l1.json', '--unknown'],
            ['hops', 'samples/hops-valid-chain.json', '--lev', '2'],
        ]:
            self.assertEqual(self.cli(args), 2)
    def test_cli_missing_file_and_invalid_json_and_utf8_mock_exits_2(self):
        self.assertEqual(self.cli(['headers','missing-file']), 2)
        for val in ['{', UnicodeDecodeError('utf8', b'\xff', 0, 1, 'invalid')]:
            with patch.object(Path, 'read_text', side_effect=val if isinstance(val, Exception) else None, return_value=val):
                self.assertEqual(self.cli(['headers','x']), 2)
        with patch.object(Path, 'read_text', return_value='[' * 2000 + ']' * 2000):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(['headers', 'x']), 2)
            self.assertIn('error: Cannot read JSON:', stderr.getvalue())
            self.assertNotIn('Traceback', stderr.getvalue())
    def test_cli_bad_headers_and_hops_schemas_exits_2(self):
        for mode, obj in [('headers', {'headers':[], 'x':1}), ('headers', {'headers':{}}), ('headers', {'headers':[['x']]}), ('hops', {'hops':[]}), ('hops', {'hops':[{'incoming':[], 'outgoing':[], 'name':'  '}]})]:
            with patch.object(Path, 'read_text', return_value=json.dumps(obj)):
                self.assertEqual(self.cli([mode,'x']), 2)
        raw = io.BytesIO()
        output = io.TextIOWrapper(raw, encoding='utf-8', errors='strict')
        data = json.dumps({'headers': headers(TP, '\ud800=value')})
        with patch.object(Path, 'read_text', return_value=data), contextlib.redirect_stdout(output):
            self.assertEqual(main(['headers', 'x']), 1)
            output.flush()
            self.assertIn(b"tracestate key '\\ud800'", raw.getvalue())
    def test_headers_valid_l1_sample_text_and_json(self):
        data=json.loads(Path('samples/headers-valid-l1.json').read_text())
        r=check_headers(data['headers'])
        self.assertEqual((r['verdict'],r['tracestate']['canonical_length']), ('pass',70))
        expected_text = '''VERDICT: PASS (level=1, direction=receive, errors=0, warnings=0)
traceparent: valid version=00 trace_id=4bf92f3577b34da6a3ce929d0e0e4736 parent_id=00f067aa0ba902b7 flags=01 (sampled=true, random_trace_id=false, reserved=0x00)
normalized_emit.traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
tracestate: valid headers=2 entries=3 length=70
normalized_emit.tracestate: len=70/512 kept=3 dropped=0'''
        self.assertEqual(format_text(r), expected_text)
        text_out, text_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(text_out), contextlib.redirect_stderr(text_err):
            self.assertEqual(main(['headers', 'samples/headers-valid-l1.json']), 0)
        self.assertEqual(text_out.getvalue().rstrip('\n'), expected_text)
        self.assertEqual(text_err.getvalue(), '')
        json_out, json_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(json_out), contextlib.redirect_stderr(json_err):
            self.assertEqual(main(['headers', 'samples/headers-valid-l1.json', '--json']), 0)
        self.assertEqual(json_err.getvalue(), '')
        parsed = json.loads(json_out.getvalue())
        self.assertEqual(parsed['verdict'], 'pass')
        self.assertEqual((parsed['level'], parsed['direction'], parsed['errors'], parsed['warnings']), (1, 'receive', 0, 0))
        self.assertEqual(parsed['findings'], [])
        self.assertEqual(parsed['traceparent']['status'], 'valid')
        self.assertEqual(parsed['traceparent']['parsed']['normalized_emit'], TP)
        self.assertEqual(parsed['tracestate']['status'], 'valid')
        self.assertEqual(parsed['tracestate']['headers'], 2)
        self.assertEqual(parsed['tracestate']['canonical_length'], 70)
        self.assertEqual(parsed['tracestate']['entries'], [['rojo', '00f067aa0ba902b7'], ['congo', 't61rcWkgMzE'], ['acme@vendor', '  leading-space-ok']])
        self.assertEqual(parsed['tracestate']['truncation']['dropped'], [])
    def test_headers_inline_repeatable_traceparent_and_tracestate(self):
        self.assertEqual(self.cli(['headers','--traceparent',TP,'--tracestate','a=1','--tracestate','b=2']),0)
        self.assertEqual(self.cli(['headers','--traceparent',TP,'--traceparent',TP]),1)
    def test_headers_both_absent_exits_0(self):
        self.assertEqual(check_headers([])['verdict'],'pass')
    def test_traceparent_case_insensitive_header_name_warns(self):
        self.assertIn('header_name_not_lowercase',codes(check_headers([['TraceParent',TP]])))
    def test_traceparent_duplicated_rejects_and_suppresses_tracestate(self):
        r=check_headers(headers(TP,'a=1')+[['traceparent',TP]])
        self.assertEqual(r['tracestate']['status'],'suppressed')
        self.assertIn('traceparent_duplicated',codes(r))
    def test_traceparent_ows_sp_htab_allowed_ctl_and_newline_rejected(self):
        self.assertEqual(check_headers(headers(' \t'+TP+'\t '))['verdict'],'pass')
        for c in ('\n','\x01'):
            self.assertIn('traceparent_illegal_chars',codes(check_headers(headers(TP+c))))
    def test_traceparent_version_00_exact_length_and_version_ff_forbidden(self):
        self.assertIn('traceparent_invalid_length',codes(check_headers(headers(TP+'-x'))))
        self.assertIn('traceparent_version_forbidden',codes(check_headers(headers('ff'+TP[2:]))))
    def test_traceparent_higher_version_forward_compat_and_bad_delimiter_rejected(self):
        self.assertEqual(check_headers(headers('cc'+TP[2:]+'-future'))['verdict'],'pass')
        self.assertIn('traceparent_invalid_format',codes(check_headers(headers('cc'+TP[2:]+'x'))))
    def test_traceparent_uppercase_hex_and_all_zero_ids_rejected(self):
        r=check_headers(headers(TP[:3]+'A'*32+'-'+'0'*16+'-01'))
        self.assertIn('traceparent_invalid_trace_id',codes(r)); self.assertIn('traceparent_parent_id_all_zero',codes(r))
    def test_traceparent_bitmask_flags_receive_vs_emit_l1_and_l2(self):
        for level, flags, verdict in [(1,'02','fail'),(2,'02','pass'),(2,'04','fail')]:
            self.assertEqual(check_headers(headers(TP[:-2]+flags),level,'emit')['verdict'],verdict)
            self.assertEqual(check_headers(headers(TP[:-2]+flags),level)['verdict'],'pass')
    def test_traceparent_emit_rejects_higher_version(self):
        r=check_headers(headers('cc'+TP[2:],'a=1'),direction='emit')
        self.assertIn('traceparent_emit_version_not_00',codes(r)); self.assertEqual(r['tracestate']['status'],'valid')
    def test_tracestate_coupling_without_traceparent_and_invalid_tracestate_keeps_traceparent_valid(self):
        self.assertIn('tracestate_without_traceparent',codes(check_headers(headers(None,'a=1'))))
        self.assertEqual(check_headers(headers(TP,'bad'))['traceparent']['status'],'valid')
    def test_tracestate_multi_header_combine_empty_members_and_empty_emit_warning(self):
        r=check_headers(headers(TP,', a=1,,')+[['tracestate','b=2,']])
        self.assertEqual(r['tracestate']['entries'],[('a','1'),('b','2')])
        self.assertIn('tracestate_empty_on_emit',codes(check_headers(headers(TP,', '),direction='emit')))
    def test_tracestate_level1_vs_level2_key_abnf_and_drift_flag(self):
        for key in ('1vendor','foo@','x\n'):
            r=check_headers(headers(TP,key+'=v'))
            f=r['findings'][0]; self.assertEqual(f['code'],'tracestate_invalid_key_level1')
            self.assertEqual(f['details']['level2_drift'],key != 'x\n')
        self.assertEqual(check_headers(headers(TP,'a'*241+'@'+'b'*14+'=v'))['verdict'],'pass')
        self.assertEqual(check_headers(headers(TP,'simple-key=v'))['verdict'],'pass')
        self.assertEqual(check_headers(headers(TP,'1vendor=v,foo@=v'),2)['verdict'],'pass')
    def test_tracestate_value_allowlist_leading_space_trailing_ows_and_illegal_chars(self):
        self.assertEqual(check_headers(headers(TP,'a=  x \t'))['tracestate']['entries'],[('a','  x')])
        for v in ('','a=b','a\n'):
            self.assertIn('tracestate_invalid_value',codes(check_headers(headers(TP,'a='+v))))
    def test_tracestate_duplicate_keys_and_32_member_cap_with_member_cap_truncation(self):
        self.assertIn('tracestate_duplicate_key',codes(check_headers(headers(TP,'a=1,a=2'))))
        r=check_headers(headers(TP,','.join('a%d=x'%i for i in range(33))))
        self.assertIn('tracestate_too_many_members',codes(r)); self.assertEqual(r['tracestate']['truncation']['dropped'][0]['reason'],'member_cap')
        self.assertEqual(check_headers(headers(TP,','*31))['verdict'],'pass')
        r_empty=check_headers(headers(TP,','*32))
        self.assertEqual(r_empty['verdict'],'fail')
        self.assertIn('tracestate_too_many_members',codes(r_empty))
        r_mixed=check_headers(headers(TP,','.join('a%d=x'%i for i in range(32))+','))
        self.assertEqual(r_mixed['verdict'],'fail')
        self.assertIn('tracestate_too_many_members',codes(r_mixed))
    def test_tracestate_truncation_priority_over_128_boundary_and_rightmost(self):
        r=check_headers(headers(TP,'a='+'x'*126+',b='+'x'*127+',c=x'),max_tracestate_len=130)
        truncation = r['tracestate']['truncation']
        self.assertEqual([(d['key'], d['reason']) for d in truncation['dropped']], [('b', 'over_128'), ('c', 'rightmost')])
        self.assertEqual(truncation['entries'], [('a', 'x' * 126)])
        r=check_headers(headers(TP,'a='+'x'*126+',b='+'x'*127+',c=x'),max_tracestate_len=1)
        self.assertEqual([(d['key'], d['reason']) for d in r['tracestate']['truncation']['dropped']], [('b', 'over_128'), ('c', 'rightmost'), ('a', 'rightmost')])
        sample=json.loads(Path('samples/headers-truncation.json').read_text())
        self.assertEqual(format_text(check_headers(sample['headers'])), '''VERDICT: PASS (level=1, direction=receive, errors=0, warnings=1)
traceparent: valid version=00 trace_id=4bf92f3577b34da6a3ce929d0e0e4736 parent_id=00f067aa0ba902b7 flags=01 (sampled=true, random_trace_id=false, reserved=0x00)
normalized_emit.traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
tracestate: valid headers=1 entries=6 length=685
normalized_emit.tracestate: len=463/512 kept=4 dropped=2
  dropped key=huge length=140 reason=over_128
  dropped key=epsilon length=80 reason=rightmost
[WARNING] tracestate_exceeds_max_length: Canonical tracestate length 685 exceeds limit 512.''')
    def test_hops_valid_chain_sample_l2(self):
        self.assertEqual(self.cli(['hops','--level','2','samples/hops-valid-chain.json']),0)
    def test_hops_traceparent_dropped_fails(self):
        self.assertIn('hop_traceparent_dropped',codes(hop(headers(),[])))
    def test_hops_tracestate_mutated_with_unchanged_traceparent_fails(self):
        self.assertIn('hop_tracestate_mutated_with_unchanged_traceparent',codes(hop(headers(),headers(TP,'a=1'))))
        self.assertEqual(hop(headers(TP,'a=1, b=2'),headers(TP,'a=1,b=2'))['verdict'],'pass')
    def test_hops_sampled_changed_without_parent_id_update_fails(self):
        self.assertIn('hop_sampled_changed_without_parent_id_update',codes(hop(headers(),headers(TP[:-2]+'00'))))
    def test_hops_level2_random_flag_changed_same_trace_id_fails(self):
        self.assertIn('hop_random_flag_changed_same_trace_id',codes(hop(headers(),headers(TP[:-2]+'03'))))
    def test_hops_tracestate_unmodified_reordered_and_mutated_not_leftmost_fails(self):
        r=hop(headers(TP,'a=1,b=2'),headers(TP[:-2]+'00','b=2,a=1,c=3'))
        self.assertIn('hop_tracestate_unmodified_reordered',codes(r)); self.assertIn('hop_tracestate_mutated_not_leftmost',codes(r))
    def test_hops_tracestate_deletion_preserving_order_passes(self):
        outgoing=TP[:36]+'1111111111111111'+TP[52:]
        self.assertEqual(hop(headers(TP,'a=1,b=2'),headers(outgoing,'b=2'))['verdict'],'pass')
    def test_hops_trace_restart_warns_only_when_old_tracestate_survives(self):
        new=TP[:3]+'1'*32+TP[35:]
        self.assertIn('hop_tracestate_survived_trace_restart',codes(hop(headers(TP,'a=1'),headers(new,'a=1'))))
        self.assertEqual(hop(headers(TP,'a=1'),headers(new))['warnings'],0)
    def test_hops_invalid_or_missing_incoming_traceparent_discard_vs_leak(self):
        for tp in (None,'bad'):
            self.assertEqual(hop(headers(tp,'a=1'),headers())['verdict'],'pass')
            self.assertIn('hop_tracestate_not_discarded_after_invalid_traceparent',codes(hop(headers(tp,'a=1'),headers(TP,'a=1'))))
