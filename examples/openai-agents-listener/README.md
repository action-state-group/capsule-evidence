# OpenAI Agents SDK listener quickstart

Tool calls of a scripted agent are sealed by the trace processor and, in separate runs, by the run hooks, which see failures differently.

Needs Python 3.10 or later. From the repository root:

```bash
pip install "capsule-evidence[openai-agents]"
python examples/openai-agents-listener/demo.py
```

Expected last line: `all capsules verify offline; evidence renders clean. done.`
