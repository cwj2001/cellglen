import sys
from pathlib import Path

import run

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from _loopback import LoopbackCase, requires_sdk


class GraphExample(LoopbackCase):
    def test_plan_and_verify(self):
        state = {"samples": [12, -2, 1, 12]}
        events = self.cell(run.plan(state)["code"])
        result, = (e["text"] for e in events if e.get("is_main_result"))
        self.assertEqual(result, "14")
        self.assertTrue(run.verify({**state, "result": result})["verified"])
        self.assertFalse(run.verify({**state, "result": "15"})["verified"])

    @requires_sdk("langgraph")
    def test_offline_model_cli(self):
        self.run_sdk(run.__file__, "42")
