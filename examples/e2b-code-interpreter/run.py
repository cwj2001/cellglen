"""Share a Python namespace across two E2B code cells."""
import argparse
import os

SETUP = "measurements = [14, 21, 28]"
MEAN = "sum(measurements) / len(measurements)"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--offline-model", action="store_true", help="use the included mean calculation")
    source.add_argument("--code", help="supply the second cell, e.g. 'max(measurements)'")
    args = parser.parse_args()
    os.environ["E2B_CONNECTION_RETRIES"] = "0"
    from e2b_code_interpreter import Sandbox

    sandbox = Sandbox.create(api_url=os.environ["E2B_API_URL"], sandbox_url=os.environ["E2B_SANDBOX_URL"],
                             api_key=os.environ["E2B_API_KEY"], retries=0)
    try:
        context = sandbox.create_code_context(language="python")
        try:
            for code in (SETUP, MEAN if args.offline_model else args.code):
                cell = sandbox.run_code(code, context=context)
                if cell.error:
                    raise RuntimeError(cell.error.traceback)
                for line in cell.logs.stdout:
                    print(line, end="")
                if cell.text is not None:
                    print(cell.text)
        finally:
            sandbox.remove_code_context(context)
    finally:
        sandbox.kill()


if __name__ == "__main__":
    main()
