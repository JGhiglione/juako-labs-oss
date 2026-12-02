# Juako Labs Open Source Edition

An early-stage Python toolkit for persistent AI agent memory and security policy checks, extracted from Juako Labs. This initial release includes SQLite project memory and Guardian policy helpers, not the full orchestration platform. Guardian is a policy library, not a standalone sandbox.

## Quick start
Requires Python 3.10+; no third-party dependencies.

```python
from juako.memory.universal import JuakoUniversalMemory
from juako.guardian.policy import sensitive_file
memory = JuakoUniversalMemory()
memory.set_project('demo', 'notes', 'goal', 'Build an agent')
print(memory.get_project_state('demo'))
assert sensitive_file('.env')
memory.close()
```

Run `python -m unittest discover -s tests` to test the initial release. Contributions and issue reports are welcome.
