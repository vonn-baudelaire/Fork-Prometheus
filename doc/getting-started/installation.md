# Installation

> Based on Prometheus by Elias Oelschner, https://github.com/prometheus-lua/Prometheus

This is an unofficial fork. It does not publish packaged releases yet, and
the official Prometheus installer must not be used for it (that installs the
upstream version without ForkVM/VonArmor).

## From source

```bash
git clone https://github.com/vonn-baudelaire/Fork-Prometheus.git
cd Fork-Prometheus
lua ./cli.lua --version
```

Then run obfuscation:

```bash
lua ./cli.lua --preset ForkHardened ./your_file.lua
```

For source usage, a Lua runtime is required (LuaJIT, `lua5.1`, or `lua`).
