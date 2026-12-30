# Enshrouded server control

A small control API for an Enshrouded dedicated server, so a Discord bot can show its status, start, stop and update it, and change settings safely. I build it with Claude.

- Uses only Python's standard library.
- Every call needs a token, and it only listens on a private address.
- Backs up settings before changing them (`control.py`) and checks its own health (`health.py`).

Addresses here are placeholders. The bot that uses it is [discord-gamer-bot](https://github.com/stoberdl/discord-gamer-bot).
