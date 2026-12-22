"""Phase 2 smoke tests: is the development environment usable?"""

import hashlib
import sys


def test_python_version_is_supported():
    # 3.12 introduced Path.is_junction(), needed to detect Windows junctions; 3.12.4
    # made mkdir(mode=0o700) private on Windows, which protects the key directory.
    assert sys.version_info >= (3, 12, 4)


def test_running_inside_virtual_environment():
    # In a virtual environment, prefix differs from the base installation.
    assert sys.prefix != sys.base_prefix


def test_sha256_matches_known_answer():
    # Known-answer test: compare with an independently published digest.
    expected = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    assert hashlib.sha256(b"hello").hexdigest() == expected


def test_project_package_is_importable():
    import src

    assert src.__doc__
