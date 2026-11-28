"""Κρυφά αρχεία στον φάκελο rules/ δεν πρέπει να ρίχνουν το backend (βρέθηκε σε πραγματικό PC με Windows)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import rules  # noqa: E402

APPLEDOUBLE = b"\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X        " + b"\x00\x02\x00\x00\x00\x09\xff\xfe\xb0" * 20
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _real_rules(tmp_path):
    with open(os.path.join(ROOT, "rules", "default.yaml"), "rb") as f:
        (tmp_path / "default.yaml").write_bytes(f.read())


def test_macos_dot_underscore_file_is_ignored(tmp_path):
    """Mac → USB → PC αφήνει «._default.yaml» (δυαδικά μεταδεδομένα). Πριν: UnicodeDecodeError, η εφαρμογή δεν άνοιγε."""
    _real_rules(tmp_path)
    (tmp_path / "._default.yaml").write_bytes(APPLEDOUBLE)
    (tmp_path / ".DS_Store").write_bytes(APPLEDOUBLE)
    loaded, errors = rules.load_dir(str(tmp_path))
    clean, _ = rules.load_dir(os.path.join(ROOT, "rules"))
    assert errors == [] and len(loaded) == len([r for r in clean if r.source == "default.yaml"]) > 0


def test_non_utf8_rule_file_is_reported_not_fatal(tmp_path):
    _real_rules(tmp_path)
    (tmp_path / "broken.yaml").write_bytes(APPLEDOUBLE)
    loaded, errors = rules.load_dir(str(tmp_path))
    assert loaded and len(errors) == 1 and errors[0].startswith("broken.yaml:")
