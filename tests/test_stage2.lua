-- @skip
-- Verification gate, not a semantic case: run standalone from the repo
-- root (lua5.1 tests/test_stage2.lua; requires luajit and lua5.1).
-- The docker test runner copies cases into isolation, where
-- src.prometheus is unavailable, so it must not pick this file up.
-- Stage 2 verification gate: ForkVM semantics, fallback, poisoning,
-- polymorphism, structural invariants, anti-fingerprint and benchmark.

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
local Parser = require("prometheus.parser")
local Enums = require("prometheus.enums")
local Source = require("prometheus.source")
local Compiler = require("prometheus.vm.compiler")
local Opcodes = require("prometheus.vm.opcodes")
local Build = require("prometheus.fork_vm.build")
local Runtime = require("prometheus.fork_vm.runtime")
local BitProvider = require("prometheus.bit_provider")

local tmp = "/tmp/opencode/fork-prometheus-stage2-" .. tostring(os.time()) .. "-" ..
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

local function obfuscate_cli(preset, input_path, output_path)
  local command = "luajit '" .. root .. "/cli.lua' --preset " .. preset ..
    " --nocolors --out '" .. output_path .. "' '" .. input_path .. "'"
  local ok, log = run_command(command, root)
  assert(ok, "CLI obfuscation failed for " .. preset .. ":\n" .. log)
end

local function fixture_path()
  return root .. "/tests/stage2_fixture.lua"
end

local function test_semantic_equivalence()
  local fixture = fixture_path()
  local luajit_ok, luajit_base = run_lua("luajit", fixture)
  assert(luajit_ok, "LuaJIT baseline failed:\n" .. luajit_base)
  local lua51_ok, lua51_base = run_lua("lua5.1", fixture)
  assert(lua51_ok, "Lua 5.1 baseline failed:\n" .. lua51_base)

  local output = tmp .. "/stage2_fixture.obf.lua"
  obfuscate_cli("ForkHardened", fixture, output)
  local code = read_file(output)
  assert(#code > 0, "empty obfuscated output")

  local ok, out = run_lua("luajit", output)
  assert(ok, "obfuscated fixture failed under LuaJIT:\n" .. out)
  assert_equal(out, luajit_base, "obfuscated fixture (LuaJIT)")

  local ok51, out51 = run_lua("lua5.1", output)
  assert(ok51, "obfuscated fixture failed under Lua 5.1:\n" .. out51)
  assert_equal(out51, lua51_base, "obfuscated fixture (Lua 5.1)")

  local fallback_command = "luajit -e \"_G.bit=nil; assert(loadfile('" ..
    output .. "'))()\""
  local okf, outf = run_command(fallback_command, root)
  assert(okf, "forced fallback failed:\n" .. outf)
  assert_equal(outf, luajit_base, "obfuscated fixture (forced fallback)")
  print("ok 1 - semantic equivalence (LuaJIT, Lua 5.1, forced fallback)")
  return code
end

local function compile_fixture()
  local code = read_file(fixture_path())
  local ast = Parser:new({ LuaVersion = Enums.LuaVersion.Lua51 })
    :parse(code, Source.internal("stage2_fixture.lua", code))
  return Compiler:compile(ast)
end

local function build_for_seed(proto, seed, withSource)
  math.randomseed(seed)
  local vmSeed = math.random(1, 1000000000)
  local spec = Build.newSpec(vmSeed)
  local opts = {
    vmSeed = vmSeed,
    ckMul = math.random(0, 524287) * 2 + 1,
    countKey = -math.random(1024, 16777215),
    kmul = 655393,
    kadd = 17,
    kmod = 2097152,
    bias = 16777216,
  }
  local encoded = Build.encode(proto, spec, opts)
  local source
  if withSource then
    source = Runtime.source(spec, encoded, opts)
  end
  return spec, encoded, opts, source
end

local function isTerminator(op)
  return op == Opcodes.JMP or op == Opcodes.JFALSE or op == Opcodes.JTRUE
    or op == Opcodes.RETURN or op == Opcodes.RETURN0 or op == Opcodes.RETURN1
    or op == Opcodes.RETURN2 or op == Opcodes.RETURN3
    or op == Opcodes.TAILCALL or op == Opcodes.TAILCALL0
    or op == Opcodes.TAILCALL1 or op == Opcodes.TAILCALL2
    or op == Opcodes.TAILCALL3
end

local function countBlocks(code)
  local leaders = { [1] = true, [#code + 1] = true }
  for pc, ins in ipairs(code) do
    local op = ins[1]
    if op == Opcodes.JMP then
      leaders[pc + 1] = true
      leaders[ins[2]] = true
    elseif op == Opcodes.JFALSE or op == Opcodes.JTRUE then
      leaders[pc + 1] = true
      leaders[ins[3]] = true
    elseif isTerminator(op) then
      leaders[pc + 1] = true
    end
  end
  local count = 0
  for _ in pairs(leaders) do count = count + 1 end
  return count
end

local function parse_stream(encoded, vmSeed)
  local bitops = BitProvider.ops
  local S = encoded.S
  assert(S[1] > 0, "prototype count missing")
  local pos = 3
  local records = {}
  local function take()
    local value = S[pos]
    assert(value ~= nil, "truncated stream at " .. tostring(pos))
    pos = pos + 1
    return value
  end
  for i = 1, S[1] do
    local rec = {}
    rec.id = take()
    rec.entryStateStored = take()
    rec.entryKeyStored = take()
    rec.constKeyStored = take()
    rec.constStart = take()
    rec.constCount = take()
    local paramCount = take()
    for _ = 1, paramCount do take(); take() end
    rec.vararg = take()
    local captureCount = take()
    for _ = 1, captureCount do take(); take() end
    local childCount = take()
    rec.children = {}
    for j = 1, childCount do rec.children[j] = take() end
    local listCount = take()
    rec.lists = {}
    for j = 1, listCount do
      local len = take()
      local list = {}
      for k = 1, len do list[k] = take() end
      rec.lists[j] = list
    end
    rec.blockCount = take()
    rec.blockRawLengths = {}
    rec.states = {}
    local seenStates = {}
    for j = 1, rec.blockCount do
      local storedState = take()
      local rawLen = take()
      rec.blockRawLengths[j] = rawLen
      for _ = 1, rawLen do take() end
      local state = bitops.bxor(storedState, vmSeed)
      assert(state >= 1 and state <= 65535,
        "block state outside 16-bit range: " .. tostring(state))
      assert(not seenStates[state], "duplicate block state in prototype")
      seenStates[state] = true
      rec.states[j] = state
    end
    rec.entryState = bitops.bxor(rec.entryStateStored, vmSeed)
    assert(seenStates[rec.entryState], "entry state not among block states")
    records[i] = rec
  end
  assert(pos == #S + 1, "stream not fully consumed: " .. tostring(pos) .. " vs " .. tostring(#S + 1))
  return records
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

local function test_polymorphism_and_structure()
  local proto = compile_fixture()
  local realProtos = {}
  local function walk(p)
    realProtos[#realProtos + 1] = p
    for _, child in ipairs(p.children or {}) do walk(child) end
  end
  walk(proto)

  local specA, encodedA, optsA = build_for_seed(proto, 111111, false)
  local specB, encodedB, optsB = build_for_seed(proto, 987654, false)
  local _, _, _, sourceA = build_for_seed(proto, 135791, true)

  -- Wire opcode budget, unique IDs, unique permutations and masks.
  assert(#specA.wires <= 255, "wire opcode budget exceeded")
  local ids, perms = {}, {}
  for _, wire in ipairs(specA.wires) do
    assert(wire.id >= 1 and wire.id <= 255, "wire id outside 1..255")
    assert(not ids[wire.id], "duplicate wire id")
    ids[wire.id] = true
    local perm = specA.perm[wire.id]
    assert(#perm == 8, "wire permutation must have 8 slots")
    local sorted = { unpack(perm) }
    table.sort(sorted)
    for i = 1, 8 do
      assert(sorted[i] == i, "wire permutation is not a permutation of 1..8")
    end
    local key = table.concat(perm, ",")
    assert(not perms[key], "wire operand permutation is not unique")
    perms[key] = true
    local masks = specA.mask[wire.id]
    assert(#masks == 8, "wire mask slots missing")
    for i = 1, 8 do
      assert(masks[i] > 0 and masks[i] < 1048576,
        "wire slot mask outside 20-bit range")
    end
  end

  -- Frequent op aliases 4..6, rare ops single alias.
  for _, name in ipairs({ "MOVE", "LOAD", "GLOBAL", "GETTABLE", "ADD", "CALL" }) do
    local count = #(specA.byName[name] or {})
    assert(count >= 4 and count <= 6,
      "frequent opcode alias count out of range for " .. name .. ": " .. tostring(count))
  end
  assert(#(specA.byName.NIL or {}) == 1, "rare op NIL should not be aliased")

  -- Fusions: 4..7 selected from the 12 candidates, with shadow arithmetic.
  local fusionCount = 0
  for _ in pairs(specA.fusion) do fusionCount = fusionCount + 1 end
  assert(fusionCount >= 4 and fusionCount <= 7,
    "fusion count outside 4..7: " .. tostring(fusionCount))
  assert(specA.shadow >= 1000 and specA.shadow <= 90000,
    "shadow register outside expected range")
  local fusedWires = {}
  for _, wire in ipairs(specA.wires) do
    if wire.name:sub(1, 2) == "F_" then fusedWires[wire.name] = true end
  end
  for _, name in pairs(specA.fusion) do
    assert(fusedWires[name], "fused handler wire missing: " .. tostring(name))
  end

  -- Serialized specialization table shape.
  assert(#encodedA.WD == #specA.wires * 17,
    "serialized specialization table size mismatch")
  for _, list in ipairs({ encodedA.WD, encodedA.S, encodedA.C }) do
    for i = 1, #list do
      assert(type(list[i]) == "number",
        "wire/stream/constant stream contains non-number value")
    end
  end

  -- 20-bit odd multiplier and per-prototype keys.
  assert(optsA.ckMul >= 1 and optsA.ckMul <= 1048575,
    "constant multiplier outside 20-bit range")
  assert(optsA.ckMul % 2 == 1, "constant multiplier is not odd")
  local recordsA = parse_stream(encodedA, optsA.vmSeed)
  local constKeys = {}
  for i, rec in ipairs(recordsA) do
    assert(not constKeys[rec.constKeyStored], "prototype constant key reused")
    constKeys[rec.constKeyStored] = true
  end

  -- Prototype IDs are masked, records shuffled, decoys added.
  local rootPos, foundRoot = nil, false
  for i, rec in ipairs(recordsA) do
    if rec.id == encodedA.rootId then
      rootPos = i
      foundRoot = true
    end
  end
  assert(foundRoot, "root prototype record not found")
  assert(recordsA[1].id == recordsA[1].id, "record parsing sanity")
  local decoyProtos = encodedA.S[1] - #realProtos
  assert(decoyProtos >= 1, "no decoy prototypes generated")
  assert(decoyProtos <= math.ceil(#realProtos * 0.20) + 1,
    "too many decoy prototypes: " .. tostring(decoyProtos))

  -- Decoy CFF blocks: 20..30% of executable real blocks.
  local realExecutableBlocks = 0
  for _, p in ipairs(realProtos) do
    realExecutableBlocks = realExecutableBlocks + countBlocks(p.code) - 1
  end
  realExecutableBlocks = realExecutableBlocks + decoyProtos * (2 - 1)
  local totalBlocks = 0
  for _, rec in ipairs(recordsA) do totalBlocks = totalBlocks + rec.blockCount end
  local expectedWithTerminals = 0
  for _, p in ipairs(realProtos) do expectedWithTerminals = expectedWithTerminals + countBlocks(p.code) end
  expectedWithTerminals = expectedWithTerminals + decoyProtos * 2
  local decoyBlocks = totalBlocks - expectedWithTerminals
  assert(decoyBlocks >= 1, "no decoy CFF blocks generated")
  local blockRatio = decoyBlocks / realExecutableBlocks
  assert(blockRatio >= 0.18 and blockRatio <= 0.32,
    string.format("decoy block ratio out of 20..30%% range: %.3f", blockRatio))

  -- Build comparison: wire layout, stream, constants and source change.
  assert(table.concat(encodedA.WD, ",") ~= table.concat(encodedB.WD, ","),
    "specialization table did not change across builds")
  assert(table.concat(encodedA.S, ",") ~= table.concat(encodedB.S, ","),
    "prototype stream did not change across builds")
  assert(table.concat(encodedA.C, ",") ~= table.concat(encodedB.C, ","),
    "constant stream did not change across builds")
  local _, _, _, sourceB = build_for_seed(proto, 246802, true)
  assert(sourceA ~= sourceB, "runtime source did not change across builds")

  -- Shuffled records and randomized root chunk index across seeds.
  local rootPositions = {}
  for _, seed in ipairs({ 101, 202, 303, 404 }) do
    local _, encoded = build_for_seed(proto, seed, false)
    local pos = 3
    local S = encoded.S
    local root
    for _ = 1, S[1] do
      local id = S[pos]
      if id == encoded.rootId then root = pos end
      pos = pos + 4
      pos = pos + 2
      local pc = S[pos]; pos = pos + 1 + pc * 2 + 1
      local cc = S[pos]; pos = pos + 1 + cc * 2
      local ch = S[pos]; pos = pos + 1 + ch
      local lc = S[pos]; pos = pos + 1
      for _ = 1, lc do
        local n = S[pos]; pos = pos + 1 + n
      end
      local bc = S[pos]; pos = pos + 1
      for _ = 1, bc do
        local rl = S[pos + 1]; pos = pos + 2 + rl
      end
    end
    assert(root, "root record missing")
    rootPositions[#rootPositions + 1] = root
  end
  local hasNonFirst = false
  for _, p in ipairs(rootPositions) do
    if p ~= 3 then hasNonFirst = true end
  end
  assert(hasNonFirst, "root record never left the first position")
  local allSame = true
  for i = 2, #rootPositions do
    if rootPositions[i] ~= rootPositions[1] then allSame = false end
  end
  assert(not allSame, "root record position never changed across seeds")

  -- Plaintext constants are not present in the runtime source.
  for _, needle in ipairs({ "idx:", "small", "stage2_fixture", "many(3, 4)" }) do
    assert(not sourceA:find(needle, 1, true),
      "plaintext fixture content leaked into runtime source: " .. needle)
  end

  print("ok 2 - polymorphism, masks, fusions, decoys, CFF stream structure")
end

local function test_anti_fingerprint_and_limits()
  local proto = compile_fixture()
  local spec, _, opts, source = build_for_seed(proto, 555001, true)

  assert(not source:find("pc = pc + 1", 1, true), "pc = pc + 1 present")
  assert(not source:find("pc=pc+1", 1, true), "pc=pc+1 present")
  assert(not source:find("while a > 0 and b > 0", 1, true),
    "classic modulo-loop bitwise helper present")
  assert(not source:find("%%%s*2[^0-9]"), "classic modulo loop / parity pattern present")
  assert(not source:find("(a - ra) / 2", 1, true), "classic shift helper present")
  assert(not source:find("v[1] < v[2]", 1, true), "three-reverse rotation present")
  assert(not source:find("ARR[v[1]]", 1, true), "three-reverse rotation present")
  assert(not source:find("SHIFT + 1", 1, true), "three-reverse rotation present")
  assert(not source:find("Tamper Detected", 1, true), "explicit tamper message present")
  assert(not source:find("pcall", 1, true), "runtime wraps handlers in pcall")
  assert(not source:find("HANDLERS", 1, true), "handler lookup table present")

  -- Balanced binary-search dispatch with < and a leaf per wire opcode.
  local ltCount, leCount = 0, 0
  for _ in source:gmatch("if opcode < ") do ltCount = ltCount + 1 end
  for _ in source:gmatch("if opcode <= ") do leCount = leCount + 1 end
  assert(leCount == 0, "dispatcher uses <= instead of < binary search")
  assert(ltCount == #spec.wires - 1,
    "binary-search dispatch tree is not a full tree over wire opcodes")
  local leafCount = 0
  for _ in source:gmatch("if opcode == ") do leafCount = leafCount + 1 end
  assert(leafCount == #spec.wires, "dispatcher leaves do not match wire count")

  -- Load the raw runtime under LuaJIT and inspect interpreter limits.
  local marker = "return make(PROTOS[rootId], {}, entryEnv)(...)"
  local markerPos = source:find(marker, 1, true)
  assert(markerPos, "runtime entry marker not found")
  local probeSource = source:sub(1, markerPos - 1) .. "return loop" ..
    source:sub(markerPos + #marker)
  local chunk, err = loadstring(probeSource, "stage2_limit_probe")
  assert(chunk, "runtime exceeds LuaJIT local/upvalue limits: " .. tostring(err))
  _G.__FP_BIT__ = BitProvider.ops
  local loopFn = chunk()
  local info = debug.getinfo(loopFn, "u")
  assert(info.nups <= 60, "interpreter upvalue limit exceeded: " .. tostring(info.nups))
  local jitUtil = pcall(require, "jit.util")
  if jitUtil then
    local util = require("jit.util")
    local finfo = util.funcinfo(loopFn)
    assert(finfo.upvalues <= 60, "interpreter upvalue count exceeds 60")
    assert(finfo.stackslots <= 200,
      "interpreter stack slots exceed 200: " .. tostring(finfo.stackslots))
    print(string.format("ok 3 - anti-fingerprint, binary-search dispatch, locals=%d upvalues=%d",
      finfo.stackslots, finfo.upvalues))
  else
    print("ok 3 - anti-fingerprint, binary-search dispatch, upvalues=" .. tostring(info.nups))
  end
end

local function test_silent_key_poisoning()
  local sentinel = "stage2-poison-sentinel-0123456789"
  local source_path = tmp .. "/poison_source.lua"
  write_file(source_path, 'return "' .. sentinel .. '"\n')
  local poison_obf = tmp .. "/poison.obf.lua"
  obfuscate_cli("ForkHardened", source_path, poison_obf)
  local poison_code = read_file(poison_obf)
  assert(not poison_code:find(sentinel, 1, true), "plaintext sentinel leaked")
  assert(not poison_code:find("Tamper Detected", 1, true), "explicit tamper message leaked")
  assert(not poison_code:find("error%("), "anti-tamper calls error()")

  local function run_case(name, target_path, tamper_code)
    local runner_path = tmp .. "/poison_runner_" .. name .. ".lua"
    local runner = [[
local keep_tostring = tostring
local keep_find = string.find
local keep_write = io.write
]] .. (tamper_code or "") .. [[
local chunk = assert(loadfile("]] .. target_path .. [["))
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

  local clean_ok, clean_out = run_case("clean", poison_obf, nil)
  assert(clean_ok, "clean protected script errored:\n" .. clean_out)
  assert_equal(clean_out, "OK LEAKED\n", "clean protected script output")

  local cases = {
    byte_hook = "local original_byte = string.byte\nstring.byte = function(...) return original_byte(...) end\n",
    tostring_spoof = 'tostring = function() return "constant" end\n',
    dump_disabled = 'string.dump = function() error("disabled") end\n',
  }
  for name, tamper in pairs(cases) do
    local ok, output = run_case(name, poison_obf, tamper)
    assert(ok, name .. " runner failed:\n" .. output)
    assert(output:find("OK POISONED", 1, true),
      name .. " did not silently poison decryption:\n" .. output)
    assert(not output:find("LEAKED", 1, true),
      name .. " still decrypted plaintext:\n" .. output)
    local lower = output:lower()
    assert(not lower:find("tamper", 1, true), name .. " produced tamper message:\n" .. output)
    assert(not lower:find("runerr", 1, true), name .. " threw an error:\n" .. output)
  end

  -- Flip a probe's clean baseline to zero: the nonzero per-build clean_base
  -- must still poison the key in an untampered environment.
  local anchor = '=="string"'
  local anchor_pos = poison_code:find(anchor, 1, true)
  assert(anchor_pos, "probe anchor not found in protected output")
  local before = poison_code:sub(1, anchor_pos - 1)
  local after = poison_code:sub(anchor_pos)
  local replaced, count = after:gsub(
    "(if [%w_]+ and [%w_]+ then [%w_]+=)([%w_]+)( else)",
    function(prefix, value, suffix) return prefix .. "0" .. suffix end, 1)
  assert(count == 1, "probe baseline branch not found")
  local flipped_path = tmp .. "/poison_flipped.obf.lua"
  write_file(flipped_path, before .. replaced)
  local flip_ok, flip_out = run_case("flipped", flipped_path, nil)
  assert(flip_ok, "baseline-flipped protected script errored:\n" .. flip_out)
  assert(flip_out:find("OK POISONED", 1, true),
    "zeroed clean baseline still decrypted plaintext:\n" .. flip_out)
  assert(not flip_out:find("LEAKED", 1, true),
    "zeroed clean baseline leaked plaintext:\n" .. flip_out)
  print("ok 4 - silent poisoning (probe tamper and zeroed clean baseline)")
end

local function test_benchmark()
  local source = [[
local s = 0
for i = 1, 100000 do
  s = s + (i % 7) * 3
end
print(s)
]]
  local input = tmp .. "/bench.lua"
  write_file(input, source)
  local output = tmp .. "/bench.obf.lua"
  obfuscate_cli("ForkHardened", input, output)
  local runner = tmp .. "/bench_runner.lua"
  write_file(runner, [[
local start = os.clock()
local chunk = assert(loadfile(arg[1]))
chunk()
local elapsed = os.clock() - start
io.write(string.format("TIME %.6f\n", elapsed))
]])
  local function measure(path)
    local ok, out = run_command("luajit '" .. runner .. "' '" .. path .. "'", root)
    assert(ok, "benchmark failed for " .. path .. ":\n" .. out)
    local result = out:match("^(%-?%d+)")
    local elapsed = tonumber(out:match("TIME ([%d%.]+)"))
    assert(result, "benchmark output missing result:\n" .. out)
    assert(elapsed, "benchmark output missing time:\n" .. out)
    return result, elapsed
  end
  local base_result, base_time = measure(input)
  local obf_result, obf_time = measure(output)
  assert_equal(obf_result, base_result, "benchmark numeric result")
  assert(obf_time < 20, "obfuscated tight loop too slow: " .. tostring(obf_time))
  local ratio = obf_time / math.max(base_time, 0.000001)
  print(string.format(
    "ok 5 - benchmark tight numeric loop (baseline=%.4fs obf=%.4fs ratio=%.1fx)",
    base_time, obf_time, ratio))
end

local success, failure = xpcall(function()
  test_semantic_equivalence()
  test_polymorphism_and_structure()
  test_anti_fingerprint_and_limits()
  test_silent_key_poisoning()
  test_benchmark()
end, debug.traceback)
os.execute("rm -rf '" .. tmp .. "'")
if not success then
  io.stderr:write(failure, "\n")
  os.exit(1)
end
print("Stage 2 verification passed")
