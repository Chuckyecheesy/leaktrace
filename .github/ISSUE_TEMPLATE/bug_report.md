---
name: Bug report
about: Report a problem with leaktrace (not a security vulnerability — see SECURITY.md)
title: ""
labels: bug
assignees: ""
---

**Describe the bug**
A clear description of what went wrong.

**Command run**

```sh
leaktrace ...
```

**Expected behavior**
What you expected to happen.

**Actual behavior**
What actually happened. Include the exit code if relevant (`0` clean,
`1` findings, `2` usage/config/runtime error).

**Environment**

- leaktrace version (`uv run leaktrace --version` or commit hash):
- Python version:
- OS:

**Additional context**
Anything else — config (`.leaktrace.toml` contents, with secrets removed),
log excerpts, etc.

**Secrets**
Do not paste real secret values, `.env` contents, or raw tool output that
might contain one. Use synthetic/placeholder values in any example.
