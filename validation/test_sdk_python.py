"""Include multilingual consumer regressions without installing an SDK or starting a VM."""
from pathlib import Path
import unittest


def load_tests(loader, tests, pattern):
    directory = Path(__file__).with_name("sdk-python")
    return unittest.TestLoader().discover(str(directory), pattern="test_*.py", top_level_dir=str(directory))
