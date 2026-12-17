-- @skip
-- Verification gate, not a semantic case: run standalone from the repo
-- root (lua5.1 tests/test_stage1.lua; requires luajit and lua5.1).
-- The docker test runner copies cases into isolation, where
-- src.prometheus is unavailable, so it must not pick this file up.
-- Stage 1 verification gate: universal bitwise engine, rolling string cipher,
-- and silent key-poisoning anti-tamper.

local script_path = debug.getinfo(1, "S").source:sub(2)
local script_dir = script_path:match("^(.*)[/\\]") or "."
local root = script_dir:gsub("[/\\]tests$", "")
if root == script_dir then
  root = script_dir .. "/.."
end
local pwd = io.popen("cd '" .. root .. "' && pwd")
root = pwd:read("*l")
pwd:close()

package.path = root .. "/?.lua;" .. package.path
local Prometheus = require("src.prometheus")
Prometheus.Logger.logLevel = Prometheus.Logger.LogLevel.Error

local tmp = "/tmp/opencode/fork-prometheus-stage1-" .. tostring(os.time()) .. "-" ..
  tostring(math.random(100000, 999999))
assert(os.execute("mkdir -p '" .. tmp .. "'") == 0, "could not create temp directory")

local function read_file(path)
  local handle = assert(io.open(path, "rb"))
  local content = handle:read("*a")
  handle:close()
  return content
end

local function write_file(path, content)
  local handle = assert(io.open(path, "wb"))
  handle:write(content)
  handle:close()
end

local command_id = 0
local function run_command(command, workdir)
  command_id = command_id + 1
  local log_path = tmp .. "/command-" .. command_id .. ".log"
  local prefix = workdir and ("cd '" .. workdir .. "' && ") or ""
  local status = os.execute(prefix .. command .. " > '" .. log_path .. "' 2>&1")
  return status == 0, read_file(log_path)
end

local function obfuscate_cli(preset, input_path, output_path)
  local command = "luajit '" .. root .. "/cli.lua' --preset " .. preset ..
    " --nocolors --out '" .. output_path .. "' '" .. input_path .. "'"
  local ok, log = run_command(command, root)
  assert(ok, "CLI obfuscation failed for " .. preset .. ":\n" .. log)
end

local function run_lua(runtime, script_path_arg, extra_env)
  local prefix = extra_env and (extra_env .. " ") or ""
  return run_command(prefix .. runtime .. " '" .. script_path_arg .. "'", root)
end

local function assert_equal(actual, expected, label)
  if actual ~= expected then
    error(label .. " mismatch\nexpected:\n" .. tostring(expected) ..
      "\nactual:\n" .. tostring(actual), 2)
  end
end

local function mask_quoted_strings(code)
  local parts, i, len = {}, 1, #code
  while i <= len do
    local quote = code:sub(i, i)
    if quote == '"' then
      i = i + 1
      while i <= len do
        local ch = code:sub(i, i)
        if ch == "\\" then
          i = i + 2
        elseif ch == '"' then
          i = i + 1
          break
        else
          i = i + 1
        end
      end
      parts[#parts + 1] = '""'
    else
      local next_quote = code:find('"', i, true)
      if not next_quote then
        parts[#parts + 1] = code:sub(i)
        break
      end
      parts[#parts + 1] = code:sub(i, next_quote - 1)
      i = next_quote
    end
  end
  return table.concat(parts)
end

local function short_quoted_set(code)
  local set, list = {}, {}
  local i, len = 1, #code
  while i <= len do
    if code:sub(i, i) == '"' then
      local start = i
      i = i + 1
      while i <= len do
        local ch = code:sub(i, i)
        if ch == "\\" then
          i = i + 2
        elseif ch == '"' then
          i = i + 1
          break
        else
          i = i + 1
        end
      end
      local literal = code:sub(start, i - 1)
      if #literal <= 320 and not set[literal] then
        set[literal] = true
        list[#list + 1] = literal
      end
    else
      i = i + 1
    end
  end
  return set, list
end

local function build_with_seed(source, seed, steps)
  local base = assert(Prometheus.Presets.ForkHardened)
  local config = {
    LuaVersion = base.LuaVersion,
    VarNamePrefix = base.VarNamePrefix,
    NameGenerator = base.NameGenerator,
    PrettyPrint = base.PrettyPrint,
    Seed = seed,
    ForkHardened = true,
    Steps = steps or base.Steps,
  }
  local pipeline = Prometheus.Pipeline:fromConfig(config)
  return (pipeline:apply(source, "@stage1-seed-" .. tostring(seed)))
end

local function test_branding_and_help()
  local ok, help = run_command("luajit '" .. root .. "/cli.lua' --help", root)
  assert(ok, help)
  assert(help:find("Fork Prometheus", 1, true), "CLI help lacks Fork Prometheus branding")
  for _, flag in ipairs({"--preset", "--out", "--Lua51", "--LuaU", "ForkHardened"}) do
    assert(help:find(flag, 1, true), "CLI help lacks " .. flag)
  end
  assert(Prometheus.Presets.ForkHardened, "ForkHardened preset missing")
  assert(Prometheus.Config.Name == "Fork Prometheus", "config brand is not Fork Prometheus")
  assert(Prometheus.Pipeline.Name == "Fork Prometheus", "pipeline brand is not Fork Prometheus")
  print("ok 1 - branding, CLI flags, ForkHardened preset")
end

local function test_functional_equivalence()
  local fixture = root .. "/tests/stage1_fixture.lua"
  local baseline_luajit_ok, baseline_luajit = run_lua("luajit", fixture)
  assert(baseline_luajit_ok, "fixture failed under LuaJIT baseline:\n" .. baseline_luajit)
  local baseline_lua51_ok, baseline_lua51 = run_lua("lua5.1", fixture)
  assert(baseline_lua51_ok, "fixture failed under Lua 5.1 baseline:\n" .. baseline_lua51)

  local output = tmp .. "/stage1_fixture.obf.lua"
  obfuscate_cli("ForkHardened", fixture, output)

  local luajit_ok, luajit_out = run_lua("luajit", output)
  assert(luajit_ok, "obfuscated fixture failed under LuaJIT:\n" .. luajit_out)
  assert_equal(luajit_out, baseline_luajit, "LuaJIT output")

  local lua51_ok, lua51_out = run_lua("lua5.1", output)
  assert(lua51_ok, "obfuscated fixture failed under Lua 5.1:\n" .. lua51_out)
  assert_equal(lua51_out, baseline_lua51, "Lua 5.1 output")

  -- Force the pure Lua fallback even under LuaJIT by hiding the native bit table.
  local fallback_command = "luajit -e \"_G.bit=nil; assert(loadfile('" .. output .. "'))()\""
  local forced_ok, forced_out = run_command(fallback_command, root)
  assert(forced_ok, "pure-table fallback failed under LuaJIT:\n" .. forced_out)
  assert_equal(forced_out, baseline_luajit, "LuaJIT fallback output")

  print("ok 2 - functional equivalence (LuaJIT, Lua 5.1, forced fallback)")
  return read_file(output), baseline_luajit
end

local function test_anti_fingerprint(obfuscated)
  assert(not obfuscated:find("Tamper Detected", 1, true), "explicit tamper message leaked")
  assert(not obfuscated:find("error%("), "protected output calls error() directly")

  -- No classic Prometheus bitwise modulo-loop helper. Scan code only:
  -- random armored data chunks live inside string literals.
  local code_only = mask_quoted_strings(obfuscated)
  assert(not obfuscated:find("while a > 0 and b > 0", 1, true),
    "classic modulo-loop bitwise helper present")
  assert(not code_only:find("%%%s*2[^0-9]"),
    "classic modulo-loop bitwise pattern present")
  assert(not obfuscated:find("(a - ra) / 2", 1, true),
    "classic modulo-loop bitwise shift present")

  -- No three-reverse array rotation.
  for _, needle in ipairs({"v[1] < v[2]", "v[1]<v[2]", "ARR[v[1]]", "SHIFT + 1"}) do
    assert(not code_only:find(needle, 1, true),
      "three-reverse rotation pattern present: " .. needle)
  end

  local seed_source = 'local sentinel = "stage1-seed-randomization-sentinel-long-payload-0123456789"\nreturn sentinel\n'
  local cipher_only = {
    { Name = "EncryptStrings", Settings = {} },
    { Name = "AntiTamper", Settings = { UseDebug = false } },
  }
  local build_a = build_with_seed(seed_source, 111111, cipher_only)
  local build_b = build_with_seed(seed_source, 987654, cipher_only)
  local full_a = build_with_seed(seed_source, 111111)
  local full_b = build_with_seed(seed_source, 987654)

  for _, code in ipairs({build_a, build_b, full_a, full_b}) do
    assert(not code:find("stage1-seed-randomization-sentinel-long-payload-0123456789", 1, true),
      "plaintext sentinel leaked into output")
  end
  assert(build_a ~= build_b, "cipher-only builds are identical")
  assert(full_a ~= full_b, "full builds are identical")
  assert(mask_quoted_strings(build_a) ~= mask_quoted_strings(build_b),
    "cipher code/constants identical across seeds")
  assert(mask_quoted_strings(full_a) ~= mask_quoted_strings(full_b),
    "full code/constants identical across seeds")

  local _, literals_a = short_quoted_set(build_a)
  local _, literals_b = short_quoted_set(build_b)
  local diff = 0
  for _, literal in ipairs(literals_a) do
    if not build_b:find(literal, 1, true) then diff = diff + 1 end
  end
  assert(diff > 0, "encrypted payloads did not change across seeds")

  print("ok 3 - anti-fingerprint checks and seed-dependent cipher randomization")
end

local function test_silent_key_poisoning()
  local poison_source_path = tmp .. "/poison_source.lua"
  local sentinel = "stage1-poison-sentinel-0123456789"
  write_file(poison_source_path,
    'local secret = "' .. sentinel .. '"\nreturn secret\n')

  local poison_obf = tmp .. "/poison.obf.lua"
  obfuscate_cli("ForkHardened", poison_source_path, poison_obf)
  local poison_code = read_file(poison_obf)
  assert(not poison_code:find(sentinel, 1, true), "plaintext sentinel leaked")
  assert(not poison_code:find("Tamper Detected", 1, true), "explicit tamper message present")
  assert(not poison_code:find("error%("), "anti-tamper calls error()")

  local function run_poison_case(name, tamper_code)
    local runner_path = tmp .. "/poison_runner_" .. name .. ".lua"
    local runner = [[
local keep_tostring = tostring
local keep_find = string.find
local keep_write = io.write
]] .. (tamper_code or "") .. [[
local chunk = assert(loadfile("]] .. poison_obf .. [["))
local ok, result = pcall(chunk)
if not ok then
  keep_write("RUNERR\n", keep_tostring(result), "\n")
  os.exit(1)
end
local text = keep_tostring(result)
keep_write("OK ", keep_find(text, "]] .. sentinel .. [[", 1, true) and "LEAKED" or "POISONED", "\n")
]]
    write_file(runner_path, runner)
    local ok, output = run_lua("luajit", runner_path)
    return ok, output
  end

  local clean_ok, clean_out = run_poison_case("clean", nil)
  assert(clean_ok, "clean protected script errored:\n" .. clean_out)
  assert_equal(clean_out, "OK LEAKED\n", "clean protected script output")

  local cases = {
    byte_hook = "local original_byte = string.byte\nstring.byte = function(...) return original_byte(...) end\n",
    tostring_spoof = 'tostring = function() return "constant" end\n',
    dump_disabled = 'string.dump = function() error("disabled") end\n',
  }
  for name, tamper in pairs(cases) do
    local ok, output = run_poison_case(name, tamper)
    assert(ok, name .. " runner failed:\n" .. output)
    assert(output:find("OK POISONED", 1, true),
      name .. " did not silently poison decryption:\n" .. output)
    assert(not output:find("LEAKED", 1, true),
      name .. " still decrypted plaintext:\n" .. output)
    local lower = output:lower()
    assert(not lower:find("tamper", 1, true), name .. " produced tamper message:\n" .. output)
    assert(not lower:find("runerr", 1, true), name .. " threw an error:\n" .. output)
  end

  print("ok 4 - silent key poisoning for string.byte, tostring, string.dump")
end

local function test_regression_presets()
  local source = [[
local function pack(...)
  return select("#", ...), ...
end
local n, a, b = pack("x", nil, "y")
local t = {}
setmetatable(t, {__index = function(_, k) return k .. "!" end})
print(n, tostring(a), tostring(b), t.missing, ("ok"):upper())
]]
  local input = tmp .. "/regression.lua"
  write_file(input, source)
  local baseline_ok, baseline = run_lua("luajit", input)
  assert(baseline_ok, "regression baseline failed:\n" .. baseline)

  for _, preset in ipairs({"Minify", "Weak", "Medium", "Strong"}) do
    local output = tmp .. "/regression_" .. preset .. ".obf.lua"
    local command = "luajit '" .. root .. "/cli.lua' --preset " .. preset ..
      " --Lua51 --nocolors --out '" .. output .. "' '" .. input .. "'"
    local ok, log = run_command(command, root)
    assert(ok, preset .. " obfuscation failed:\n" .. log)
    local ran, out = run_lua("luajit", output)
    assert(ran, preset .. " output failed to run:\n" .. out)
    assert_equal(out, baseline, preset .. " output")
  end
  print("ok 5 - existing presets Minify, Weak, Medium, Strong regressions")
end

local success, failure = xpcall(function()
  test_branding_and_help()
  local obfuscated = test_functional_equivalence()
  test_anti_fingerprint(obfuscated)
  test_silent_key_poisoning()
  test_regression_presets()
end, debug.traceback)

os.execute("rm -rf '" .. tmp .. "'")
if not success then
  io.stderr:write(failure, "\n")
  os.exit(1)
end
print("Stage 1 verification passed")
