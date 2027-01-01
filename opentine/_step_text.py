"""The words that describe a recorded step, wherever its capture put them.

Runs recorded live keep a step's text in ``inputs.text``; captured and imported
sessions keep a prompt in ``inputs.prompt`` and a reply in the outputs, and name
the model on each step instead of on the run.
"""

from __future__ import annotations

from typing import Any

MAX_MODELS = 3
#: Longest value of one tool argument shown in a run tree.
MAX_SHOWN_ARGUMENT = 300


def step_text(step: Any) -> Any:
    """What a step that is not a tool call said: its prompt, else its reply."""
    fields = ((step.inputs, ("text", "prompt")), (step.outputs, ("text", "message")))
    for mapping, keys in fields:
        for key in keys if isinstance(mapping, dict) else ():
            if mapping.get(key):
                return mapping[key]
    return ""


def step_words(step: Any) -> Any:
    """A step in a few words for a plain-text listing: what it said, or the tool it called."""
    inputs = step.inputs
    return inputs.get("text") or inputs.get("name") or step_text(step) or inputs


def models_of(run: Any) -> str:
    """The run's model, else the models its steps name."""
    if run.model_info:
        return run.model_info
    names = list(dict.fromkeys(step.model_info for step in run.steps if step.model_info))
    more = f" +{len(names) - MAX_MODELS} more" if len(names) > MAX_MODELS else ""
    return ", ".join(names[:MAX_MODELS]) + more


__all__ = ["MAX_SHOWN_ARGUMENT", "models_of", "step_text", "step_words"]
