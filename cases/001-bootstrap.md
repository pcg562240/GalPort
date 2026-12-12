# 001 · A portable bootstrap

Run `python3 -B examples/smoke.py --bootstrap` after [host setup](../docs/SETUP.md).
The fixture is a plain text marker, intentionally not a program. The harness
expects a portable checklist, a matching baseline, exit code 3 from the
inner check and no release claim. Its temporary directory is discarded.

An invalid text file named as the entry executable is a different test:
module preflight should reject it. Never use a renamed file as a positive
test of translation or a replacement for the game.
