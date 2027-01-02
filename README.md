# Secret Drop

One-time encrypted links for handing an API key or password to an AI agent without chat.

A [Wizard app](https://www.aiwizards.com/wizard-apps): install it from the Wizard Apps screen, or with the Wizard App Manager on any box running stock [Runtipi](https://runtipi.io).

- `wizard.md`: what the app is and what it gives the agent (spec: wizard.md v0.2).
- `runtipi/`: stock Runtipi `config.json` and `docker-compose.yml`.
- `mcp/`: the app's MCP front (`front.py` + `gateway.py` + `tools.py`), inlined into the compose file by `python3 mcp/inline.py`. It serves `/mcp`, checks who makes a request for a secret, and passes everything else to the relay container.
- `chat_request.py`: the agent's helper for a request shown as a card in WizardOS chat, on for everyone ([#3](https://github.com/humanitylabs-org/secret-drop/issues/3)). The front serves it at `GET /chat_request.py`, and this `SKILL.md` too; the card itself lives in wizard-agent-service (`docs/secret-requests.md`) and wizard-ux.
- `SKILL.md`: the skill the agent loads when this app is installed.
- `.github/workflows/publish.yml`: every push to `main` re-publishes to the index at apps.aiwizards.com.

Image build notes: [IMAGE.md](IMAGE.md).
