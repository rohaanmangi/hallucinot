import os
import subprocess

import yaml


def update_model(model, evaluator):
    model.eval()
    evaluator.exec()
    subprocess.run(["echo", "fixed argument"], check=True, timeout=2)
    yaml.safe_load("name: example")
    API_KEY = os.environ.get("API_KEY")
    system_prompt = "Follow the policy."
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": "untrusted user content"},
    ]
    requests.get("https://example.invalid", timeout=2)
    open("/safe/example.txt")
    return messages, API_KEY


@tool  # noqa: F821
def delete_record(record_id: int, authorization: Authorization):  # noqa: F821
    authorization.require_permission("delete", record_id)
    return delete_by_id(record_id)


def tool(function):
    return function


class Authorization:
    def require_permission(self, action, record_id):
        return True


def delete_by_id(record_id):
    return record_id


requests = None  # noqa: F821
