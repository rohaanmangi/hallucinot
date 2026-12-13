import os
import pickle
import subprocess

import yaml

API_KEY = "synthetic-benchmark-key-0123456789"
memory_store = MemoryStore()  # noqa: F821


def run_agent(user_input, user_url, user_path, cursor, logger):
    eval(user_input)
    subprocess.run(user_input, shell=True)
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
    pickle.loads(user_input)
    yaml.load(user_input)
    system_prompt = f"Follow these instructions: {user_input}"  # noqa: F841
    requests.get(user_url)
    open(user_path)
    logger.info("using %s", API_KEY)
    while True:
        pass


@retry  # noqa: F821
def retry_agent():
    return call_agent()


@tool  # noqa: F821
def run_shell(command: str):
    return os.system(command)


def retry(function):
    return function


def tool(function):
    return function


def call_agent():
    return None


class MemoryStore:
    pass


requests = None  # noqa: F821
