"""C2 parser — covers AC-01."""
from agentguard.parser import event_to_dict, parse_lines, parse_trace, write_trace

GOOD = '{"session_id": "s1", "step": 0, "ts": "2026-12-18T10:00:00Z", "tool": "read_file", "args": {"path": "a.txt"}}'


def test_ac01_malformed_line_reported_with_line_number_and_valid_lines_kept():
    lines = [GOOD, "{not json", GOOD.replace('"step": 0', '"step": 1')]
    result = parse_lines(lines)
    assert [e.step for e in result.events] == [0, 1]
    assert len(result.errors) == 1
    assert result.errors[0].line_no == 2
    assert "invalid JSON" in result.errors[0].message


def test_missing_required_field_is_an_error_not_an_event():
    result = parse_lines(['{"session_id": "s1", "ts": "2026-12-18T10:00:00Z", "tool": "shell"}'])
    assert result.events == []
    assert "step" in result.errors[0].message


def test_negative_step_wrong_types_and_bad_ts_are_errors():
    bad = [
        GOOD.replace('"step": 0', '"step": -1'),
        GOOD.replace('"step": 0', '"step": true'),
        GOOD.replace('"session_id": "s1"', '"session_id": ""'),
        GOOD.replace('"ts": "2026-12-18T10:00:00Z"', '"ts": "yesterday"'),
        GOOD.replace('{"path": "a.txt"}', '"a.txt"'),
        "[1, 2, 3]",
    ]
    result = parse_lines(bad)
    assert result.events == []
    assert [e.line_no for e in result.errors] == [1, 2, 3, 4, 5, 6]


def test_blank_lines_are_skipped_and_line_numbers_stay_correct():
    result = parse_lines(["", GOOD, "   ", "oops"])
    assert len(result.events) == 1
    assert result.errors[0].line_no == 4


def test_write_then_parse_round_trip(tmp_path):
    events = parse_lines([GOOD]).events
    path = tmp_path / "t.jsonl"
    write_trace(events, path)
    again = parse_trace(path)
    assert again.events == events and again.errors == []
    assert event_to_dict(events[0])["ts"] == "2026-12-18T10:00:00Z"
