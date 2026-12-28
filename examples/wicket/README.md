# Wicket gate demo

Checks are recorded with the action: one that passed, one stopped before it ran
(`ran=False`), and MCP tools that a failed check stopped before they were called.

From the repository root:

```bash
pip install "capsule-evidence"
python examples/wicket/demo.py
```

The output ends with `All demo cases passed.`, then a rule of `=`.
