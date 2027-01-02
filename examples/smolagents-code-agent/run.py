"""Run a Hugging Face CodeAgent with E2B as its only Python executor."""
import argparse
import os

TASK = "What is the sum of the squares of integers from 1 to 10 inclusive?"
CALCULATION = "total = sum(n * n for n in range(1, 11))\nprint(total)"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    model = parser.add_mutually_exclusive_group(required=True)
    model.add_argument("--offline-model", action="store_true", help="use two deterministic actions")
    model.add_argument("--model", help="Hugging Face Inference model ID (requires provider access)")
    args = parser.parse_args()
    os.environ["E2B_CONNECTION_RETRIES"] = "0"
    from smolagents import CodeAgent, InferenceClientModel, Model
    from smolagents.models import ChatMessage, MessageRole

    class OfflineModel(Model):
        def __init__(self):
            super().__init__(model_id="sum-of-squares")
            self.actions = iter([CALCULATION, "final_answer(total)"])

        def generate(self, messages, **kwargs):
            return ChatMessage(role=MessageRole.ASSISTANT, content=f"<code>\n{next(self.actions)}\n</code>")

    planner = OfflineModel() if args.offline_model else InferenceClientModel(model_id=args.model)
    with CodeAgent(
        tools=[], model=planner, max_steps=3, verbosity_level=0, executor_type="e2b",
        executor_kwargs={"api_url": os.environ["E2B_API_URL"], "sandbox_url": os.environ["E2B_SANDBOX_URL"],
                         "api_key": os.environ["E2B_API_KEY"], "retries": 0},
    ) as agent:
        # The preset ships the final_answer serializer's dependencies. Tell
        # smolagents so it doesn't issue an IPython !pip command on a deny-by-default guest.
        agent.python_executor.installed_packages.extend(["numpy", "PIL", "pillow"])
        print(agent.run(TASK))


if __name__ == "__main__":
    main()
