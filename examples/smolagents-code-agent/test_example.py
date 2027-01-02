import sys
from pathlib import Path

import run

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from _loopback import LoopbackCase, requires_sdk


class CodeAgentExample(LoopbackCase):
    def test_action_persists_total(self):
        events = self.cell(run.CALCULATION)
        self.assertEqual("".join(e["text"] for e in events if e["type"] == "stdout"), "385\n")
        self.assertEqual([e["text"] for e in self.cell("total") if e.get("is_main_result")], ["385"])

    @requires_sdk("smolagents")
    def test_offline_model_cli(self):
        self.run_sdk(run.__file__, "385")
