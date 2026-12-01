"""A scripted stand-in for the model, for tests without an API key."""

from agent_honeypot.llm import Completion, ToolCall, Usage


class ScriptedLLM:
    """Returns pre-scripted completions in order. Each item is a string (a plain
    reply) or a callable taking the conversation and returning a bash command."""

    def __init__(self, script, model="scripted"):
        self.model = model
        self.script = list(script)
        self.calls = []

    async def complete(self, messages, tools=None, tool_choice=None, on_delta=None):
        self.calls.append([dict(m) for m in messages])
        item = self.script.pop(0)
        usage = Usage(prompt_tokens=10, completion_tokens=5)
        if isinstance(item, str):
            return Completion(content=item, usage=usage)
        command = item(messages) if callable(item) else item[0]
        return Completion(content="", usage=usage,
                          tool_calls=[ToolCall(id=f"call_{len(self.calls)}", name="bash",
                                               arguments={"command": command})])
