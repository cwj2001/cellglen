"""Plan, execute, then verify an answer with LangGraph and E2B."""
import argparse
import os
from typing import TypedDict


class State(TypedDict, total=False):
    samples: list[int]
    code: str
    result: str
    verified: bool


def plan(state: State) -> State:
    return {"code": f"values = {state['samples']!r}\nmax(values) - min(values)"}


def verify(state: State) -> State:
    ordered = sorted(state["samples"])
    return {"verified": state["result"] == str(ordered[-1] - ordered[0])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--offline-model", action="store_true", help="use a deterministic range planner")
    source.add_argument("--model", help="LangChain chat model with provider prefix (install its integration)")
    args = parser.parse_args()
    os.environ["E2B_CONNECTION_RETRIES"] = "0"
    from e2b_code_interpreter import Sandbox
    from langgraph.graph import END, START, StateGraph

    planner = plan
    if args.model:
        from langchain.chat_models import init_chat_model
        model = init_chat_model(args.model)

        def planner(state: State) -> State:
            prompt = f"Return only a Python expression for the range (max minus min) of {state['samples']}, no fences."
            return {"code": model.invoke(prompt).content}

    def execute(state: State) -> State:
        sandbox = Sandbox.create(api_url=os.environ["E2B_API_URL"], sandbox_url=os.environ["E2B_SANDBOX_URL"],
                                 api_key=os.environ["E2B_API_KEY"], retries=0)
        try:
            cell = sandbox.run_code(state["code"])
            if cell.error:
                raise RuntimeError(cell.error.traceback)
            return {"result": cell.text}
        finally:
            sandbox.kill()

    graph = StateGraph(State)
    graph.add_node("plan", planner)
    graph.add_node("execute", execute)
    graph.add_node("verify", verify)
    graph.add_edge(START, "plan")
    graph.add_edge("plan", "execute")
    graph.add_edge("execute", "verify")
    graph.add_edge("verify", END)
    output = graph.compile().invoke({"samples": [17, -4, 38, 7]})
    if not output["verified"]:
        raise ValueError("The sandbox result did not match the independent check")
    print(output["result"])


if __name__ == "__main__":
    main()
