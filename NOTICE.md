# Notice

Based on Prometheus by Elias Oelschner, https://github.com/prometheus-lua/Prometheus

This repository is an unofficial fork of Prometheus. It is not affiliated
with or endorsed by the Prometheus project or its author.

Fork of Prometheus, extended with a custom IronBrew-inspired polymorphic
register VM (ForkVM) and VonVM-based binary stream armor (VonArmor).
"IronBrew-inspired" describes the design inspiration only; this fork does
not claim to include IronBrew source code.

The original Prometheus License is retained unchanged in `LICENSE` and
governs the Prometheus code in this repository. Fork modifications were
made with AI assistance; no additional copyright or license claim is made
for them.

Third-party test material under `tests/upstream/lua51/` remains under its
own license, included at `tests/upstream/lua51/LICENSE`.

The following upstream files are not included in the initial push because
they are not UTF-8 text: `assets/readme/obfuscation-preview.gif` and six
Lua 5.1 upstream test files under `tests/upstream/lua51/vendor/`
(`db.lua`, `files.lua`, `literals.lua`, `pm.lua`, `sort.lua`,
`strings.lua`). They can be added later from the upstream repository.
