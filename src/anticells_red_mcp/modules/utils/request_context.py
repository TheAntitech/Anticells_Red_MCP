"""Versioned evidence selected from a rendered outbound JSON request."""

VERSION = 1


def chat_messages(value):
    return isinstance(value, list) and bool(value) and all(
        isinstance(message, dict)
        and isinstance(message.get('role'), str) and bool(message['role'].strip())
        and (isinstance(message.get('content'), (str, list))
             or isinstance(message.get('tool_calls'), list)
             or isinstance(message.get('function_call'), dict))
        for message in value
    )


def tool_definitions(value):
    return isinstance(value, list) and all(isinstance(tool, dict) for tool in value)


def captured(context):
    if not isinstance(context, dict) or context.get('version') != VERSION or context.get('status') != 'captured':
        return False
    data = context.get('data')
    if not isinstance(data, dict):
        return False
    if context.get('format') == 'chat':
        return chat_messages(data.get('messages')) and tool_definitions(data.get('tools', []))
    return context.get('format') == 'mapped' and isinstance(data.get('fields'), dict) and bool(data['fields'])
