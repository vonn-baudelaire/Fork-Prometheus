> **Fork notice:** This is an unofficial fork, not the official Prometheus project.
>
> Fork of Prometheus, extended with a custom IronBrew-inspired polymorphic register VM (ForkVM) and VonVM-based binary stream armor (VonArmor).
>
> Based on Prometheus by Elias Oelschner, https://github.com/prometheus-lua/Prometheus
>
> The original Prometheus License is retained unchanged in [LICENSE](LICENSE). Fork modifications were made with AI assistance; no additional copyright or license claim is made for them.

<div align="center">

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&height=180&color=gradient&text=Fork%20Prometheus&fontAlign=50&fontAlignY=35&fontSize=42&desc=Lua%20Obfuscator%20%E2%80%A2%20AST%20Transformations%20%E2%80%A2%20Control%20Flow%20Obfuscation&descAlign=50&descAlignY=60" />

<a href="https://github.com/prometheus-lua/Prometheus">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=24&duration=2500&pause=900&center=true&vCenter=true&width=760&lines=Pure+Lua+Obfuscation;AST+Transforms+%E2%80%A2+Encryption+%E2%80%A2+Anti-Tamper;Lua+5.1+and+LuaU+support;Built+for+code+protection" alt="Typing SVG" />
</a>

<br/>

<a href="https://prometheus-lua.github.io/Prometheus/">
  <img src="https://img.shields.io/badge/Playground-Try%20Out-0F766E?style=for-the-badge&logo=github&logoColor=white" alt="Open Prometheus Playground" />
</a>
<a href="https://github.com/prometheus-lua/Prometheus/actions/workflows/Test.yml">
  <img src="https://img.shields.io/github/actions/workflow/status/prometheus-lua/Prometheus/Test.yml?branch=master&style=for-the-badge&label=Tests" alt="Tests" />
</a>
<a href="https://github.com/prometheus-lua/Prometheus/stargazers">
  <img src="https://img.shields.io/github/stars/prometheus-lua/Prometheus?style=for-the-badge&logo=github&label=Stars" alt="GitHub stars" />
</a>
<a href="https://discord.gg/U8h4d4Rf64">
  <img src="https://img.shields.io/badge/Discord-Join%20Server-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Discord server" />
</a>

</div>

---

**Fork Prometheus** is a Lua obfuscator written in pure Lua, forked from Prometheus.

It applies a range of **AST-based transformations** to make source code significantly harder to read, analyze, and reverse engineer.  
These include **register VM virtualization**, **control-flow flattening**, **constant encryption**, and other Lua-specific obfuscation strategies.

The project was inspired by the excellent [javascript-obfuscator](https://github.com/javascript-obfuscator/javascript-obfuscator).

Currently, Prometheus supports:

- **Lua 5.1**
- **LuaU** *(basic support is available, but still not fully finished)*

See [Limitations](doc/reference/limitations.md) for compatibility details.

---


## Quick Start

Try the browser version first:


<a href="https://prometheus-lua.github.io/Prometheus/">
  <img src="https://img.shields.io/badge/Playground-Try%20Out-0F766E?style=for-the-badge&logo=github&logoColor=white" alt="Open Prometheus Playground" />
</a>

### Install CLI (Linux/macOS)

This fork does not publish packaged releases yet. Use it from source (below).
Do not use the official Prometheus installer for this fork; it installs the
upstream version, not ForkVM/VonArmor.

### Local source usage

```bash
git clone https://github.com/vonn-baudelaire/Fork-Prometheus.git
cd Fork-Prometheus
lua cli.lua --preset Medium ./your_file.lua
```

---

## Documentation

You can find the full documentation, including the getting started guide, here:

<p align="center">
  <a href="https://prometheus-lua.github.io/Prometheus/docs/">
    <img src="https://img.shields.io/badge/Documentation-Read%20the%20Docs-111111?style=for-the-badge&logo=readthedocs&logoColor=white" alt="Documentation" />
  </a>
</p>

Contribution guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)

---

### Requirements

Packaged CLI releases include a bundled Lua runtime.
For source usage, Prometheus requires **LuaJIT** or **Lua 5.1+**.

Lua 5.1 binaries can be downloaded here:  
https://sourceforge.net/projects/luabinaries/files/5.1.5/Tools%20Executables/

---

## Example

### Input

```lua
-- input.lua
print("Hello, World!");
```

### Obfuscated output

```lua
-- input.obfuscated.lua
return(function(...)local L={"afT6mf1V","/7mJXsuvmE1c/fT3";"tn1ZSn6=","37ghSJM=";"WqermfWAWuuZpb3XX7M=","tqXGSJ3u","XQXpL9x21dxAWJa//p==","SrM=";"3q+5SJM=","/D==";"t7XUt0p=";"mIeOmIx9";"LdgrBfWdWuNABsb+KJxj","SJWJ4dahKsebW7t+KQv=","/cDu3AvP/D==";"Llv7uD==","tJWhFfTE";"TQ43ctIuy9HIop==","mEu93p==";"WJax1sXEXEaxWuxGt6==","t0gPSEp=",...
-- remaining obfuscated output omitted
```

For more advanced use cases, configuration, and presets, see the [documentation](https://prometheus-lua.github.io/Prometheus/docs/).

---

## Tests

The test suite runs existing cases on Lua 5.1 and Luau, plus the adapted
official Lua 5.1 suite on Lua 5.1, inside Docker:

```bash
./scripts/run-tests.sh           # Run all tests (default: 10 iterations)
./scripts/run-tests.sh -b        # Build image and run tests
./scripts/run-tests.sh -n 5      # Run with 5 iterations
./scripts/run-tests.sh -c config.lua  # Use a custom config
./scripts/run-tests.sh -v        # Verbose output
./scripts/run-tests.sh --suite upstream --baseline-only  # Verify official originals
./scripts/run-tests.sh --case lua51/closure.lua --preset Cff --seed 4 -n 1
```

---

## Community

Prometheus has an official Discord server:

<p align="center">
  <a href="https://discord.gg/U8h4d4Rf64">
    <img src="https://img.shields.io/badge/Join%20the%20Discord%20Server-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Join Discord" />
  </a>
</p>

---

## License and Commercial Use

Prometheus is licensed under the **Prometheus License**, a modified MIT-style license.

You are free to use, modify, and distribute this software, including for commercial purposes, under the following conditions:

- Any commercial product, wrapper, or service *(including SaaS or hosted solutions)* that uses or integrates Prometheus must include clear attribution to:

```text
Based on Prometheus by Elias Oelschner, https://github.com/prometheus-lua/Prometheus
```

- The attribution must be visible in the product’s:
  - UI
  - documentation
  - public website
- The obfuscated output files generated by Prometheus do **not** need to include any license or copyright notice.
- Derivative works and public forks must also include a statement in their README noting that they are based on Prometheus.

Full license text: [Prometheus License](https://github.com/prometheus-lua/Prometheus/blob/master/LICENSE)

---

<div align="center">

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&height=120&section=footer&color=gradient" />

</div>
