# Wicket gate demo

Checks are recorded with the action: one that passed, one stopped before it ran
(`ran=False`), and tools whose check failed after they had run. The MCP decorator
checks after the call: it does not prevent it, and a limit set there does not stop
a payment.

From the repository root:

```bash
pip install "capsule-evidence"
python examples/wicket/demo.py
```

The output ends with `All demo cases passed.`, then a rule of `=`.
