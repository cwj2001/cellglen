import sys
from pathlib import Path

import run

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from _loopback import LoopbackCase, requires_sdk


class InterpreterExample(LoopbackCase):
    def test_stateful_mean(self):
        self.cell(run.SETUP)
        events = self.cell(run.MEAN)
        self.assertEqual([e["text"] for e in events if e.get("is_main_result")], ["21.0"])

    @requires_sdk()
    def test_offline_model_cli(self):
        self.run_sdk(run.__file__, "21.0")
