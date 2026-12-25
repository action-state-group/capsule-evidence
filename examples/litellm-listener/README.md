# LiteLLM listener quickstart

The listener, loaded the way the LiteLLM proxy loads it, seals completions without an LLM key.

Needs Python 3.11 or later. From the repository root:

```bash
pip install "capsule-evidence[litellm]"
python examples/litellm-listener/demo.py
```

Expected last line: `all capsules verify offline; no prompt text left the process. done.`
