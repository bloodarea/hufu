# Hufu Agent Skill

This directory contains the distributable Agent Skill package for Hufu.

AI agents can install this skill to understand how to correctly use the Hufu CLI — including commands, parameters, usage scenarios, and security considerations.

## Structure (Planned)

```
agent-skill/
├── SKILL.md          # Main skill instructions for agents
├── commands/         # Per-command usage guides
└── examples/         # Example workflows
```

## Design Principles

- The skill must be independently distributable (no dependency on the Hufu source repo).
- Command documentation must stay in sync with the CLI version.
- The skill should guide agents to call the right commands, not guess them.
