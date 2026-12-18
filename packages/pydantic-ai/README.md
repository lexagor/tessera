# tessera-verify-pydantic-ai

PydanticAI tool wrapper that brokers every tool invocation through Tessera: authorizes the exact
call, injects the scoped credential (or proxies a broker-held grant), and records the signed
outcome.

The distribution is named `tessera-verify-pydantic-ai` (import `tessera_pydantic_ai`) to avoid a
collision with an unrelated package on PyPI.

## Install

```bash
pip install tessera-verify-pydantic-ai
```

From a source checkout:

```bash
pip install -e packages/pydantic-ai
```

## Usage

```python
from tessera_verify import TesseraConfig, create_client
from tessera_pydantic_ai import wrap_tool

client = create_client(
    TesseraConfig(
        endpoint="http://localhost:8787",
        api_key="tsk_demo_local",
        agent_id="pydantic-ai-agent",
        user_id="user_42",
    )
)


def refund_provider(args, credential):
    # Use the scoped credential for this one provider call, or call tessera.proxy(...)
    # for a broker-held grant.
    return {"refunded": True, "charge": args["charge"], "amount": args["amount"]}


brokered_refund = wrap_tool(
    client,
    "stripe.refunds.create",
    "refund a duplicate customer charge",
    refund_provider,
)

result = brokered_refund({"charge": "ch_123", "amount": 4200})
```

`create_wrapped_tool(config, tool, intent, run, **kwargs)` creates the client from a
`TesseraConfig` in one step.

The wrapper covers direct bearer credentials and broker-held grants. For broker-held grants the
broker records the observed outcome; direct bearer credentials report their own outcome through
the SDK. A signed record proves what was authorized and recorded; see
[`docs/security-guarantees.md`](../../docs/security-guarantees.md) for per-path limits.

## Example

A complete PydanticAI agent is in
[`examples/pydantic-ai-agent`](../../examples/pydantic-ai-agent).
