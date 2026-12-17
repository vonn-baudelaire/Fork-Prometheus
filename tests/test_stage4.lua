-- @skip
-- Verification gate, not a semantic case: run standalone from the repo
-- root (lua5.1 tests/test_stage4.lua; requires luajit and lua5.1).
-- The docker test runner copies cases into isolation, where
-- src.prometheus is unavailable, so it must not pick this file up.
-- Stage 4 verification gate: profiling recovery, anti-beautify line probes,
-- C-function probes, stripped-bytecode execution, zero-warning CLI, and
-- full Stage 1-3 regression without relaxing security properties.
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
local Step = require("prometheus.step")
local Ast = require("prometheus.ast")
local Source = require("prometheus.source")
local Parser = require("prometheus.parser")
local Enums = require("prometheus.enums")
local armorRuntime = require("prometheus.von_armor.runtime")
local codec = require("prometheus.von_armor.codec")
local AstKind = Ast.AstKind
local U32 = 4294967296
local tmp = "/tmp/opencode/fork-prometheus-stage4-" .. tostring(os.time()) .. "-" ..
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
local function run_lua(runtime, path)
  return run_command(runtime .. " '" .. path .. "'", root)
end
local function assert_equal(actual, expected, label)
  if actual ~= expected then
    error(label .. " mismatch\nexpected:\n" .. tostring(expected) ..
      "\nactual:\n" .. tostring(actual), 2)
  end
end
local function build_with_seed(source, seed)
  local base = assert(Prometheus.Presets.ForkHardened)
  local config = {
    LuaVersion = base.LuaVersion,
    VarNamePrefix = base.VarNamePrefix,
    NameGenerator = base.NameGenerator,
    PrettyPrint = base.PrettyPrint,
    AntiBeautify = base.AntiBeautify,
    Seed = seed,
    ForkHardened = true,
    Steps = base.Steps,
  }
  local pipeline = Prometheus.Pipeline:fromConfig(config)
  local code = pipeline:apply(source, "@stage4-seed-" .. tostring(seed))
  return code, pipeline
end
local function build_capture_plan(source, seed)
  local original = armorRuntime.render
  local plan, rendered
  armorRuntime.render = function(p)
    plan = p
    rendered = original(p)
    return rendered
  end
  local ok, code, pipeline = pcall(build_with_seed, source, seed)
  armorRuntime.render = original
  assert(ok, code)
  assert(plan and rendered, "armor render was not captured")
  return code, pipeline._forkVmMeta, plan, rendered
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
local function safe_semicolons(code)
  local positions, quote, escaped = {}, nil, false
  for i = 1, #code do
    local ch = code:sub(i, i)
    if quote then
      if escaped then
        escaped = false
      elseif ch == "\\" then
        escaped = true
      elseif ch == quote then
        quote = nil
      end
    elseif ch == '"' or ch == "'" then
      quote = ch
    elseif ch == ";" then
      positions[#positions + 1] = i
    end
  end
  return positions
end
local function insert_at(code, pos, insertion)
  return code:sub(1, pos) .. insertion .. code:sub(pos + 1)
end
local function make_attack_runner(path)
  write_file(path, [[
local chunk, err = loadfile(arg[1])
if not chunk then
  io.write("LOADERR\n")
  os.exit(0)
end
local ok, result = pcall(chunk)
if not ok then
  io.write("RUNERR\n")
  os.exit(0)
elseif result == nil then
  io.write("POISONED\n")
else
  io.write("RESULT ", tostring(result), "\n")
end
]])
end
local function verify_attack(label, path, runner)
  local ok, out = run_command(
    "luajit '" .. runner .. "' '" .. path .. "'", root)
  assert(ok, "attack runner failed for " .. label .. ":\n" .. out)
  assert_equal(out, "POISONED\n", "anti-beautify attack " .. label)
end
local function output_audit(label, code)
  assert(not code:find("[\r\n]"), label .. " is not single-line")
  local code_only = mask_quoted_strings(code)
  assert(not code:find("loadstring", 1, true), label .. " contains loadstring")
  assert(not code_only:find("%f[%w_]load%s*%("), label .. " calls load")
  assert(not code_only:find("%f[%w_]loadfile%s*%("), label .. " calls loadfile")
  assert(not code_only:find("%f[%w_]string%.dump%s*%("), label .. " calls string.dump")
  assert(not code:find("__FP_BIT__", 1, true), label .. " leaks __FP_BIT__")
  assert(not code:find("__fp_", 1, true), label .. " leaks __fp_ internals")
  assert(not code:find("VK2", 1, true), label .. " leaks VK2")
  for _, keyword in ipairs({
    "tostring", "select", "error", "debug", "dump", "getinfo", "gethook",
    "match", "tonumber", ":(%d+):",
  }) do
    assert(not code:find(keyword, 1, true), label .. " leaks keyword: " .. keyword)
  end
  for _, marker in ipairs({
    "base64", "Base64", "b64", "data:", "atob", "Tamper Detected",
    "Fork Prometheus", "Prometheus", "claude", "Claude", "anthropic",
    "OpenAI", "ChatGPT", "TODO", "FIXME",
  }) do
    assert(not code:find(marker, 1, true), label .. " leaks marker: " .. marker)
  end
  assert(not code_only:find("error%s*%("), label .. " calls error()")
  assert(not code_only:find("print%s*%("), label .. " contains debug print")
  assert(not code_only:find("io%.write%s*%("), label .. " contains io.write")
  assert(not code_only:find("os%.exit%s*%("), label .. " contains os.exit")
  assert(not code_only:find("debug%s*%."), label .. " references debug")
  assert(not code_only:find("%-%-%-%-"), label .. " contains ASCII banner")
  assert(not code:find("while a > 0 and b > 0", 1, true),
    label .. " contains classic modulo-loop bitwise helper")
  assert(not code_only:find("%%%s*2[^0-9]"),
    label .. " contains classic modulo-loop parity pattern")
  assert(not code:find("(a - ra) / 2", 1, true),
    label .. " contains classic modulo-loop shift helper")
  for _, needle in ipairs({ "v[1] < v[2]", "v[1]<v[2]", "ARR[v[1]]", "SHIFT + 1" }) do
    assert(not code_only:find(needle, 1, true),
      label .. " contains three-reverse rotation: " .. needle)
  end
end
local bench_source = [[
local s = 0
for i = 1, 100000 do
  s = s + (i % 7) * 3
end
print(s)
]]
local sentinel = "stage4-anti-beautify-sentinel-0123456789"
local sentinel_source = 'return "' .. sentinel .. '"\n'
local benchmark_input = tmp .. "/bench.lua"
write_file(benchmark_input, bench_source)
local bench_code, bench_meta, bench_plan, bench_rendered = build_capture_plan(bench_source, 424242)
local bench_obf = tmp .. "/bench.obf.lua"
write_file(bench_obf, bench_code)
local sentinel_code, sentinel_meta, sentinel_plan, sentinel_rendered =
  build_capture_plan(sentinel_source, 404404)
local sentinel_obf = tmp .. "/sentinel.obf.lua"
write_file(sentinel_obf, sentinel_code)
local mode_runner = tmp .. "/mode_runner.lua"
write_file(mode_runner, [[
local mode = arg[1]
if mode == "jitoff" then
  if jit then jit.off() end
elseif mode == "nobit" then
  _G.bit = nil
elseif mode == "nobit32" then
  _G.bit = nil
  _G.bit32 = nil
elseif mode == "noload" then
  _G.loadstring = nil
  _G.load = nil
end
local ok, result = pcall(function() return assert(loadfile(arg[2]))() end)
io.write(tostring(ok), " ", tostring(result), "\n")
]])
local passed_sections = 0
local function section_done(name)
  passed_sections = passed_sections + 1
  print(string.format("ok %d - %s", passed_sections, name))
end

-- 1. Security-lock audit: Stage 1-3 locks remain, Stage 4 probes/key folds exist.
local function test_security_lock_audit()
  local preset = assert(Prometheus.Presets.ForkHardened)
  assert(preset.ForkHardened == true, "ForkHardened flag relaxed")
  assert(preset.AntiBeautify == true, "AntiBeautify not enabled in preset")
  assert(preset.PrettyPrint == false, "PrettyPrint enabled in preset")
  local expected_steps = {
    "SplitStrings", "ForkVmify", "VonArmor",
    "NumbersToExpressions", "ProxifyLocals", "WrapInFunction",
  }
  assert_equal(#preset.Steps, #expected_steps, "ForkHardened step count")
  for i = 1, #expected_steps do
    assert_equal(preset.Steps[i].Name, expected_steps[i], "preset step " .. i)
  end

  assert_equal(#bench_plan.stub.chunks, 10, "stub count")
  assert_equal(#bench_plan.pmul, 30, "probe count")
  assert_equal(bench_meta.stubCount, 10, "meta stub count")
  assert_equal(bench_meta.probeCount, 30, "meta probe count")
  assert_equal(#bench_plan.pmul, 30, "probe multiplier count")
  assert_equal(#bench_plan.padd, 30, "probe adder count")
  local _, probe_patterns = bench_plan.probeSource:gsub("if q and v then v=", "")
  assert_equal(probe_patterns, 30, "probe source branch count")
  for _, marker in ipairs({
    'T(MA) == "function" and not P(DU, MA)',
    'T(TN) == "function" and not P(DU, TN)',
  }) do
    assert(bench_plan.probeSource:find(marker, 1, true),
      "C-function probe missing: " .. marker)
  end
  local expected_stub = {
    "tostring", "select", "error", "debug", "dump", "getinfo", "gethook",
    "match", "tonumber", ":(%d+):",
  }
  assert_equal(#bench_plan.stub.chunks, #expected_stub, "encrypted stub count")
  for i = 1, #expected_stub do
    assert_equal(codec.stubDecode(bench_plan.stub, i), expected_stub[i],
      "encrypted stub plaintext " .. i)
  end

  local coeffs = bench_plan.lineCoeffs
  assert_equal(#coeffs, 5, "line coefficient count")
  for i = 1, 4 do
    assert(coeffs[i] % 2 == 1 and coeffs[i] >= 3 and coeffs[i] <= 65535,
      "line coefficient " .. i .. " outside odd 16-bit range")
  end
  assert(coeffs[5] >= 0 and coeffs[5] < U32 and coeffs[5] == math.floor(coeffs[5]),
    "line offset outside u32 range")
  local recomputed = codec.u32(coeffs[1] + coeffs[2] + coeffs[3] + coeffs[4] + coeffs[5])
  if recomputed == 0 then recomputed = 1 end
  assert_equal(bench_plan.lineKey, recomputed, "line key formula")
  assert_equal(bench_meta.lineKey, bench_plan.lineKey, "meta line key")
  assert(bench_plan.lineKey >= 1 and bench_plan.lineKey < U32, "line key outside u32")
  assert(bench_meta.km >= 1 and bench_meta.km < U32, "km outside u32")
  assert(bench_meta.km2 >= 1 and bench_meta.km2 < U32, "km2 outside u32")

  assert(bench_plan.program and #bench_plan.program.chunks >= 2
    and #bench_plan.program.chunks <= 3, "mini-VM chunk plan weakened")
  assert(bench_meta.realChunks >= 6 and bench_meta.realChunks <= 12,
    "real chunk count weakened")
  assert(bench_meta.decoyChunks > 0, "decoy chunks removed")
  assert_equal(#bench_plan.chunks, bench_meta.realChunks + bench_meta.decoyChunks,
    "armor chunk total")

  local rendered = bench_rendered
  assert(rendered:find("local MA = string[DS(8)]", 1, true), "MA stub alias missing")
  assert(rendered:find("local TN = G[DS(9)]", 1, true), "TN stub alias missing")
  assert(rendered:find("local LR = DS(10)", 1, true), "LR stub alias missing")
  assert(rendered:find("local tonum = TN", 1, true), "tonum alias missing")
  local _, probe_errors = rendered:gsub('P%(ER, "", 2%)', "")
  assert_equal(probe_errors, 3, "line probe count")
  for i = 1, 3 do
    assert(rendered:find("local __fp_lp" .. i .. "v, __fp_lp" .. i .. "m", 1, true),
      "line probe " .. i .. " missing")
  end
  assert(rendered:find("local __fp_kline = u(", 1, true), "line key fold missing")
  assert(rendered:find("km = u(km + __fp_kline)", 1, true), "km line fold missing")
  assert(rendered:find("km2 = u(km2 + __fp_kline)", 1, true), "km2 line fold missing")
  assert(not rendered:find("if __fp_lp3a > 1", 1, true),
    "removable ln > 1 guard present")
  assert(not rendered:find("if ln > 1", 1, true), "removable ln > 1 guard present")

  output_audit("benchmark output", bench_code)
  output_audit("sentinel output", sentinel_code)

  -- Sentinel output must run identically in all required runtime modes.
  local function run_mode(mode, path)
    local ok, out = run_command(
      "luajit '" .. mode_runner .. "' " .. mode .. " '" .. path .. "'", root)
    assert(ok, mode .. " runner failed:\n" .. out)
    return out
  end
  assert_equal(run_mode("plain", sentinel_obf), "true " .. sentinel .. "\n",
    "LuaJIT quoted sentinel run")
  for _, mode in ipairs({ "jitoff", "nobit", "nobit32", "noload" }) do
    assert_equal(run_mode(mode, sentinel_obf), "true " .. sentinel .. "\n",
      mode .. " mode")
  end
  local lua51_ok, lua51_out = run_command(
    "lua5.1 '" .. mode_runner .. "' plain '" .. sentinel_obf .. "'", root)
  assert(lua51_ok, "Lua 5.1 runner failed:\n" .. lua51_out)
  assert_equal(lua51_out, "true " .. sentinel .. "\n", "Lua 5.1 mode")

  section_done("security-lock audit (stubs=10 probes=30 lineProbes=3 backends=6)")
end

-- 2. Tight numeric loop benchmark with 5-run medians and <=75x target.
local function test_benchmark_median()
  local runner = tmp .. "/bench_runner.lua"
  write_file(runner, [[
local printed = {}
local real_print = print
print = function(...)
  local parts = {}
  for i = 1, select("#", ...) do parts[i] = tostring(select(i, ...)) end
  printed[#printed + 1] = table.concat(parts, "\t")
end
local start = os.clock()
local chunk = assert(loadfile(arg[1]))
local result = chunk()
local elapsed = os.clock() - start
print = real_print
if result == nil then result = printed[1] end
io.write(string.format("RESULT %s\nTIME %.6f\n", tostring(result), elapsed))
]])
  local function measure(path)
    local samples, result = {}, nil
    for i = 1, 5 do
      local ok, out = run_command(
        "luajit '" .. runner .. "' '" .. path .. "'", root)
      assert(ok, "benchmark run " .. i .. " failed for " .. path .. ":\n" .. out)
      local elapsed = tonumber(out:match("TIME ([%d%.]+)"))
      local value = out:match("RESULT ([^\n]+)")
      assert(elapsed and value, "malformed benchmark output:\n" .. out)
      if result then
        assert_equal(value, result, "benchmark result changed")
      else
        result = value
      end
      samples[#samples + 1] = elapsed
    end
    table.sort(samples)
    return result, samples[3], samples
  end
  local base_result, base_median = measure(benchmark_input)
  local obf_result, obf_median = measure(bench_obf)
  assert_equal(base_result, "900000", "baseline benchmark result")
  assert_equal(obf_result, base_result, "obfuscated benchmark result")
  local ratio = obf_median / math.max(base_median, 0.000001)
  assert(obf_median < 20, "obfuscated tight loop too slow: " .. tostring(obf_median))
  assert(ratio <= 75, string.format(
    "benchmark ratio exceeds 75x: %.2fx (baseline %.6fs obf %.6fs)",
    ratio, base_median, obf_median))
  section_done(string.format(
    "5-run median benchmark (baseline=%.6fs obf=%.6fs ratio=%.2fx <=75x)",
    base_median, obf_median, ratio))
end

-- 3. Anti-beautify line-injection attacks 1-4 must compile and silently poison.
local function test_anti_beautify_attacks()
  local semis = safe_semicolons(sentinel_code)
  assert(#semis >= 16, "too few safe semicolon boundaries in loader")
  local wrapper = "return(function(...)"
  local wrapper_pos = sentinel_code:find(wrapper, 1, true)
  assert(wrapper_pos, "loader wrapper opening not found")
  local variants = {}
  variants[1] = { label = "leading-LF", code = "\n" .. sentinel_code }
  local after_wrapper = wrapper_pos + #wrapper - 1
  variants[2] = {
    label = "entry-LF",
    code = insert_at(sentinel_code, after_wrapper, "\n"),
  }
  variants[3] = {
    label = "early-CRLF",
    code = insert_at(sentinel_code, semis[1], "\r\n"),
  }
  local multi = sentinel_code
  local picks = {
    semis[math.floor(#semis * 3 / 4)],
    semis[math.floor(#semis / 2)],
    semis[math.floor(#semis / 4)],
    semis[#semis],
  }
  table.sort(picks, function(a, b) return a > b end)
  for _, pos in ipairs(picks) do
    multi = insert_at(multi, pos, "\n")
  end
  variants[4] = { label = "beautified-multi-LF", code = multi }

  local runner = tmp .. "/attack_runner.lua"
  make_attack_runner(runner)
  local clean_ok, clean_out = run_command(
    "luajit '" .. runner .. "' '" .. sentinel_obf .. "'", root)
  assert(clean_ok and clean_out == "RESULT " .. sentinel .. "\n",
    "clean attack baseline failed:\n" .. clean_out)
  for i = 1, #variants do
    local variant = variants[i]
    assert(variant.code ~= sentinel_code, "attack " .. i .. " was a no-op")
    local path = tmp .. "/attack_" .. i .. ".lua"
    write_file(path, variant.code)
    verify_attack(i .. " (" .. variant.label .. ")", path, runner)
  end
  section_done("anti-beautify attacks 1-4 compile and silently poison")
end

-- 4. luajit -b -s stripped bytecode executes with normalized line probes.
local function test_stripped_bytecode()
  local bytecode_path = tmp .. "/stage4_sentinel_stripped.luac"
  local ok, log = run_command(
    "luajit -b -s '" .. sentinel_obf .. "' '" .. bytecode_path .. "'", root)
  assert(ok, "stripped bytecode compile failed:\n" .. log)
  local bytecode = read_file(bytecode_path)
  assert(#bytecode > 0 and bytecode:byte(1) == 27,
    "stripped bytecode output is empty or not LuaJIT bytecode")
  local run_ok, out = run_command(
    "luajit '" .. mode_runner .. "' plain '" .. bytecode_path .. "'", root)
  assert(run_ok, "stripped bytecode execution failed:\n" .. out)
  assert_equal(out, "true " .. sentinel .. "\n", "stripped bytecode result")
  section_done("stripped luajit -b -s bytecode executes correctly (" ..
    #bytecode .. " bytes)")
end

-- 5. CLI build emits zero parser/CLI warnings and single-line output.
local function test_cli_zero_warnings()
  local input = tmp .. "/cli_bench.lua"
  write_file(input, bench_source)
  local output = tmp .. "/cli_bench.obf.lua"
  local command = "luajit '" .. root .. "/cli.lua' --preset ForkHardened" ..
    " --nocolors --out '" .. output .. "' '" .. input .. "'"
  local ok, log = run_command(command, root)
  assert(ok, "CLI zero-warning build failed:\n" .. log)
  assert(not log:lower():find("warn", 1, true),
    "CLI emitted a warning:\n" .. log)
  assert(not log:find("VK2", 1, true), "CLI log mentions VK2:\n" .. log)
  local code = read_file(output)
  assert(not code:find("[\r\n]"), "CLI output contains raw newline")
  output_audit("CLI output", code)
  local run_ok, out = run_lua("luajit", output)
  assert(run_ok, "CLI output execution failed:\n" .. out)
  assert_equal(out, "900000\n", "CLI output result")
  section_done("CLI zero-warning build and single-line output")
end

-- 6. Full Stage 1-3 regression suite remains green.
local function test_full_regression()
  local stages = {
    { name = "Stage 1", path = root .. "/tests/test_stage1.lua" },
    { name = "Stage 2", path = root .. "/tests/test_stage2.lua" },
    { name = "Stage 3", path = root .. "/tests/test_stage3.lua" },
  }
  for _, stage in ipairs(stages) do
    local ok, out = run_command(
      "timeout 300 luajit '" .. stage.path .. "'", root)
    assert(ok, stage.name .. " regression failed:\n" .. out)
    assert(out:find("passed", 1, true),
      stage.name .. " regression summary missing:\n" .. out)
  end
  section_done("full regression suite (Stage 1, Stage 2, Stage 3)")
end

local success, failure = xpcall(function()
  test_security_lock_audit()
  test_benchmark_median()
  test_anti_beautify_attacks()
  test_stripped_bytecode()
  test_cli_zero_warnings()
  test_full_regression()
end, function(err)
  if type(err) ~= "string" then
    local parts = {}
    for k, v in pairs(err) do parts[#parts + 1] = tostring(k) .. "=" .. tostring(v) end
    return "non-string error: " .. table.concat(parts, ",") .. "\n" .. debug.traceback()
  end
  return debug.traceback(err)
end)
os.execute("rm -rf '" .. tmp .. "'")
if not success then
  io.stderr:write(failure, "\n")
  os.exit(1)
end
print(string.format("Stage 4 verification passed (%d sections)", passed_sections))
