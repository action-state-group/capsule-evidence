# agentgateway capsule demo

A tool call through the agentgateway ExtMcp gRPC service is sealed, verified, then tampered with and caught.

Needs Python 3.10 or later. From the repository root:

```bash
pip install "capsule-evidence[agentgateway,dev]"
python examples/agentgateway-capsule/demo.py
```

The summary ends with `Same call sequence agentgateway uses for every tools/call.`, then a rule of `=`.
