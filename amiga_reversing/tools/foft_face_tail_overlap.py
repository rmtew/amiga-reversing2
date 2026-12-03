"""Check the targeted old stop tail against a later natural full-slot replay.

Container labels are one ahead of native PAL frame counters in pinned 1.0.0.
Check the native clock and first container before using that relationship;
never interpret the final pause as the end of the recorded slot files.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

from .copperline_bus_trace import SLOT, read_bus_profile

CRITICAL = [{'name': 'view', 'address': 0xE816, 'length': 768},
            {'name': 'backup', 'address': 0xEB16, 'length': 256},
            {'name': 'count', 'address': 0x4E726, 'length': 2}]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def native_clock(event):
    fields = [event.get(k) for k in ('frame', 'vpos', 'hpos', 'cck')]
    require(all(type(v) is int for v in fields), 'Native clock is incomplete')
    frame, row, col, cck = fields
    require(frame >= 0 and 0 <= row < 313 and 0 <= col < 227
            and cck == frame * 71051 + row * 227 + col, 'Native PAL clock differs')
    return cck


def checked_profile(trace):
    profile = read_bus_profile(trace['profile_request']['path'], CRITICAL, 4)
    require(profile['omitted_matching_records'] == 0
            and profile['profile_summary']['samples_dropped'] == 0,
            'Critical records are incomplete')
    # Authenticate every freshly read sidecar against the original retained capture.
    signature = lambda f: tuple(f.get(k) for k in ('frame', 'partial', 'rows', 'line_cck',
                                                  'slots_sha256', 'slots_bytes'))
    require([signature(f) for f in profile['frames']] ==
            [signature(f) for f in trace['profile']['frames']], 'Sidecars differ from capture')
    native_clock(trace['start_event']);native_clock(trace['stop_event'])
    first = trace['start_event']['frame']
    require(profile['profile_summary']['started']['frame'] == first
            and [f['frame'] for f in profile['frames']] == list(range(first+1, first+5))
            and all((f['rows'], f['line_cck']) == (313, 227) for f in profile['frames'])
            and profile['frames'][0]['partial'] is True
            and all(f['partial'] is False for f in profile['frames'][1:]),
            'Container/native clock or complete-frame relationship differs')
    return profile


def interval_counts(profile, start, end):
    require(type(start) is int and type(end) is int and start < end, 'Empty tail interval')
    complete = [f['frame']-1 for f in profile['frames'] if not f['partial']]
    require(complete and complete == list(range(min(complete), max(complete)+1))
            and min(complete)*71051 <= start < end <= (max(complete)+1)*71051,
            'Replay full frames do not cover the requested old tail')
    records = [r for r in profile['records'] if
               start <= (r['frame']-1)*71051 + r['row']*227+r['hpos'] < end]
    counts = Counter((name, r['engine'], r['access']) for r in records for name in r['ranges'])
    writes = [r for r in records if r['access'] == 'write']
    return {'cck_start_inclusive': start, 'cck_end_exclusive': end,
            'counts': [{'range': n, 'engine': e, 'access': a, 'transfers': c}
                       for (n, e, a), c in sorted(counts.items())],
            'first_write_cck': min(((r['frame']-1)*71051+r['row']*227+r['hpos']
                                    for r in writes), default=None),
            'write_transfers': len(writes), 'unknown_accesses': sum(
                r['access'] not in {'read', 'write'} for r in records),
            'replay_sample_only_not_original_run_tail_capture': True}


def suffix_agreement(left, right, container, start):
    """Compare actual slot bytes after both runs have armed, not partial zeros."""
    native_clock(start)
    require(start['frame']+1 == container, 'Suffix start is not in the selected container')
    offset = (start['vpos']*227+start['hpos'])*SLOT.size
    pieces = []
    for trace in (left, right):
        directory = Path(trace['profile_request']['path'])
        metadata = [json.loads(line) for line in (directory/'profile.jsonl').read_text().splitlines()]
        frames = [f for f in metadata if f['frame'] == container]
        require(len(frames) == 1, 'Suffix container is missing or ambiguous')
        raw = (directory/frames[0]['slots_file']).read_bytes()
        require(len(raw) == 71051*SLOT.size, 'Suffix geometry differs')
        pieces.append(raw[offset:])
    return {'container_frame': container, 'native_start_cck': start['cck'],
            'bytes_compared': len(pieces[0]),
            'sha256': [hashlib.sha256(p).hexdigest() for p in pieces],
            'equal': pieces[0] == pieces[1]}


def summarize(old, face, tail):
    original, later = checked_profile(old), checked_profile(tail)
    checked_profile(face)
    # End of four saved containers, not the debugger's later run-until stop.
    start = original['frames'][-1]['frame'] * 71051
    end = native_clock(old['stop_event'])
    require(start < end, 'Original profile has no unrecorded trailing interval')
    interval = interval_counts(later, start, end)
    return {'kind': 'foft_natural_replay_of_previous_profile_tail',
            'old_tail_replayed': interval,
            'old_vs_later_shared_suffix': suffix_agreement(old, tail,
                later['frames'][0]['frame'], tail['start_event']),
            'face_vs_later_shared_suffix': suffix_agreement(face, tail,
                later['frames'][0]['frame'], tail['start_event']),
            'later_own_stop_tail_also_recorded': False,
            'all_callback_or_future_execution_preservation_proved': False}
