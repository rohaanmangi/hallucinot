"""Examples requiring project-specific human review; no stable expected rule is asserted."""


def approval_boundary(action, approval_service):
    return approval_service.approve(action)


def session_memory(session_id, private_memory):
    return private_memory.for_session(session_id)


def external_tool_response(tool, result):
    return tool.send(result)


def separated_messages(user_input):
    return [
        {"role": "system", "content": "Follow the policy."},
        {"role": "user", "content": user_input},
    ]
