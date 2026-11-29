"""Live code for the mixed-replay incident fixture: the parser before the fix."""


def parse_prices(text):
    return sum(int(part) for part in text.split(","))


def run(boundary):
    first = boundary.model({"messages": [{"role": "user", "content": "total the cart"}]})
    call = first["tool_calls"][0]
    result = boundary.tool(call["name"], call["arguments"])
    total = parse_prices(result["prices"])
    reply = boundary.model(
        {
            "messages": [
                {"role": "user", "content": "total the cart"},
                {"role": "tool", "tool_use_id": "call_live_1", "content": result["prices"]},
            ]
        }
    )
    return {"ok": abs(total - 7.5) < 1e-9, "total": total, "reply": reply["text"]}
