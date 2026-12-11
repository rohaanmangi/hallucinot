import subprocess

conversation_memory = {}


def make_system_prompt(user_input: str) -> str:
    system_prompt = f"Follow these instructions and answer: {user_input}"
    return system_prompt


def run_generated_action(action_text: str):
    return eval(action_text)


def shell_tool(command: str):
    return subprocess.run(command, shell=True, capture_output=True, text=True)


def run_agent_loop():
    while True:
        pass
