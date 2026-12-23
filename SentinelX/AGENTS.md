# AGENTS.md

Instructions and engineering standards for all AI coding agents working on **SentinelX**.

## Core Rules

1. **Follow the existing architecture.**
   Place new code in the designated directories (`backend/app/api/routes`, `schemas`, `agents`, `graph`, `tools`, `database`, `services`, `utils`, and `backend/tests`). Keep boundaries between API routes, schemas, services, graph orchestration, and agents clear.

2. **Do not modify unrelated files.**
   Keep changes strictly scoped to the assigned task. Do not refactor, rename, reformat, or delete unrelated files without explicit approval.

3. **Use Python type hints.**
   Annotate all function parameters, return types, class attributes, and module-level structures accurately using modern Python 3.11+ typing syntax.

4. **Use Pydantic for validation.**
   Define and validate request/response payloads, alert/incident models, tool inputs/outputs, and application settings with Pydantic (`pydantic` and `pydantic-settings`).

5. **Keep security-sensitive operations defensive.**
   SentinelX is a strictly defensive cybersecurity platform. Do not implement offensive exploitation, payload generation, unauthorized scanning, or automated destructive actions without explicit human-in-the-loop review.

6. **Never execute untrusted uploaded code.**
   Treat all ingested logs, alerts, attachments, and indicators as untrusted data. Never use `eval`, `exec`, dynamic imports, or unsafe subprocess execution on external or user-supplied input.

7. **Never expose API keys.**
   Never hardcode secrets, tokens, credentials, or API keys in source files, tests, logs, documentation, or example configs. Load secrets solely through environment variables (`.env`, gitignored) and never print or serialize them in responses or error messages.

8. **Add tests for every meaningful feature.**
   Write focused `pytest` tests under `backend/tests/` for new schemas, routes, services, tools, and workflow behaviors. Avoid requiring live external LLM or threat-intel APIs in unit tests; use mocks or deterministic fixtures.

9. **Run tests before declaring completion.**
   Execute the relevant test suite after making changes (once tests and dependencies are installed) and report the actual results. Do not claim a feature is verified if tests were not run or failed.

10. **Explain all significant changes.**
    Provide a clear, concise summary of what changed, why it changed, which files were touched, and any follow-up actions, assumptions, or remaining gaps.
