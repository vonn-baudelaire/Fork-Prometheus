-- @skip
-- Verification gate, not a semantic case: run standalone from the repo
-- root (lua5.1 tests/test_stage3.lua; requires luajit and lua5.1).
-- The docker test runner copies cases into isolation, where
-- src.prometheus is unavailable, so it must not pick this file up.
-- Stage 3 verification gate: VonArmor binary container, keyed mini-VM,
-- anti-LLM dispatcher/probe hardening, selective post-VM AST hardening,
-- cross-runtime seed matrix, tamper avalanche, and real-script CLI checks.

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
local BitProvider = require("prometheus.bit_provider")
local Build = require("prometheus.fork_vm.build")
local Runtime = require("prometheus.fork_vm.runtime")
local handlers = require("prometheus.fork_vm.handlers")
local codec = require("prometheus.von_armor.codec")
local minivm = require("prometheus.von_armor.minivm")
local probesModule = require("prometheus.von_armor.probes")
local armorRuntime = require("prometheus.von_armor.runtime")

local AstKind = Ast.AstKind
local U32 = 4294967296

local tmp = "/tmp/opencode/fork-prometheus-stage3-" .. tostring(os.time()) .. "-" ..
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

local function file_exists(path)
  local handle = io.open(path, "rb")
  if not handle then return false end
  handle:close()
  return true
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
  local code = pipeline:apply(source, "@stage3-seed-" .. tostring(seed))
  return code, pipeline
end

local function build_capture_plan(source, seed)
  local original = armorRuntime.render
  local plan
  armorRuntime.render = function(p)
    plan = p
    return original(p)
  end
  local ok, code, pipeline = pcall(build_with_seed, source, seed)
  armorRuntime.render = original
  assert(ok, code)
  assert(plan, "armor render was not invoked")
  return code, pipeline._forkVmMeta, plan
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

local function scan_quoted_literals(code)
  local list = {}
  local i, len = 1, #code
  while i <= len do
    local q = code:sub(i, i)
    if q == '"' or q == "'" then
      local start = i
      i = i + 1
      while i <= len do
        local c = code:sub(i, i)
        if c == "\\" then
          i = i + 2
        elseif c == q then
          i = i + 1
          break
        else
          i = i + 1
        end
      end
      list[#list + 1] = {
        start = start,
        finish = i - 1,
        quote = q,
        raw = code:sub(start + 1, i - 2),
      }
    else
      i = i + 1
    end
  end
  return list
end

local function unescape_lua(raw)
  local out = {}
  local i, len = 1, #raw
  local simple = {
    a = "\a", b = "\b", f = "\f", n = "\n", r = "\r", t = "\t",
    v = "\v", ["\\"] = "\\", ['"'] = '"', ["'"] = "'",
  }
  while i <= len do
    local c = raw:sub(i, i)
    if c ~= "\\" then
      out[#out + 1] = c
      i = i + 1
    else
      local n = raw:sub(i + 1, i + 1)
      if n:match("%d") then
        local digits, j = "", i + 1
        while j <= len and #digits < 3 and raw:sub(j, j):match("%d") do
          digits = digits .. raw:sub(j, j)
          j = j + 1
        end
        out[#out + 1] = string.char(tonumber(digits))
        i = j
      elseif n == "x" then
        out[#out + 1] = string.char(tonumber(raw:sub(i + 2, i + 3), 16))
        i = i + 4
      elseif n == "\n" then
        out[#out + 1] = "\n"
        i = i + 2
      elseif simple[n] then
        out[#out + 1] = simple[n]
        i = i + 2
      else
        out[#out + 1] = n
        i = i + 2
      end
    end
  end
  return table.concat(out)
end

local function make_generated_decoder()
  local harness = [[
local __FP_BIT__ = ...
local U = 4294967296
local BX = __FP_BIT__.bxor
local BA = __FP_BIT__.band
local BO = __FP_BIT__.bor
local LS = __FP_BIT__.lshift
local RS = __FP_BIT__.rshift
local RL = __FP_BIT__.rol
local byte = string.byte
local char = string.char
local sub = string.sub
local concat = table.concat
local floor = math.floor
local tonum = tonumber
local function u(v)
    if v < 0 then return v + U end
    if v >= U then return v % U end
    return v
end
]] .. codec.decoderSource .. [[
return {
  b85dec = b85dec, lzdec = lzdec, rldec = rldec, outdec = outdec,
  deser = deser, readu32 = readu32, decnum = decnum, decarr = decarr,
  rle = function(s, esc) return rldec(s, esc) end,
}
]]
  local loader = assert(loadstring(harness, "stage3_decoder_harness"))
  return loader(BitProvider.ops)
end

local decoder = make_generated_decoder()

local function pattern_bytes(len, mode)
  local out = {}
  if mode == "zero" then
    for i = 1, len do out[i] = "\0" end
  elseif mode == "ff" then
    for i = 1, len do out[i] = "\255" end
  else
    local state = 123456789
    for i = 1, len do
      state = (state * 1664525 + 1013904223) % U32
      out[i] = string.char(math.floor(state / 16777216) % 256)
    end
  end
  return table.concat(out)
end

local fixture_source = [==[
local function packn(...)
  return select("#", ...), ...
end
local out = {}
local function emit(...)
  local parts = {}
  for i = 1, select("#", ...) do
    parts[#parts + 1] = tostring(select(i, ...))
  end
  out[#out + 1] = table.concat(parts, "|")
end
local function fib(n)
  if n < 2 then return n end
  return fib(n - 1) + fib(n - 2)
end
emit("fib", fib(8))
emit("str", ("ab"):upper(), ("xyz"):sub(2, 3), tostring(("a,b"):find(",")))
local fs = {}
for i = 1, 4 do
  if i ~= 3 then fs[#fs + 1] = function() return i * i end end
  if i == 4 then break end
end
for _, fn in ipairs(fs) do emit("cl", fn()) end
local mt = { __index = function(_, k) return "miss:" .. k end }
local obj = setmetatable({ value = 7 }, mt)
emit("mt", obj.foo, obj.value)
local packed = { packn("a", nil, "c", nil) }
emit("pack", #packed, packed[1], packed[2], packed[3], packed[4])
emit("root", select("#", ...), ...)
print(table.concat(out, "\n"))
return packn(...)
]==]

local sentinel = "stage3-tamper-sentinel-0123456789"
local sentinel_source = 'return "' .. sentinel .. '"\n'
local sentinel_code, sentinel_meta, sentinel_plan = build_capture_plan(sentinel_source, 9001)
local sentinel_path = tmp .. "/sentinel.obf.lua"
write_file(sentinel_path, sentinel_code)

local passed_sections = 0
local function section_done(name)
  passed_sections = passed_sections + 1
  print(string.format("ok %d - %s", passed_sections, name))
end

-- 1. Codec primitives, u32 normalization, exhaustive Base85 tails.
local function test_codec_base85()
  local u = codec.u32
  assert_equal(u(-1), U32 - 1, "u32(-1)")
  assert_equal(u(0), 0, "u32(0)")
  assert_equal(u(U32), 0, "u32(2^32)")
  assert_equal(u(U32 + 7), 7, "u32(2^32+7)")
  assert_equal(u(12345), 12345, "u32(12345)")

  local alphabet = codec.alphabet()
  assert_equal(#alphabet, 85, "Base85 alphabet length")
  local seen = {}
  for i = 1, #alphabet do
    local ch = alphabet:sub(i, i)
    assert(not seen[ch], "duplicate Base85 alphabet character")
    seen[ch] = true
    local byte = string.byte(ch)
    assert(byte >= 33 and byte <= 126, "non-printable Base85 alphabet character")
    assert(ch ~= '"' and ch ~= "\\", "unsafe Base85 alphabet character")
  end
  local map = codec.alphabetMap(alphabet)
  local cases = 0
  local function check(s)
    local encoded = codec.base85Encode(s, alphabet, map)
    assert(codec.base85Decode(encoded, alphabet, map) == s, "host Base85 roundtrip failed")
    assert(decoder.b85dec(encoded, alphabet, map) == s,
      "generated Base85 roundtrip failed")
    cases = cases + 1
  end
  for n = 0, 17 do
    check(pattern_bytes(n, "zero"))
    check(pattern_bytes(n, "ff"))
    check(pattern_bytes(n, "random"))
  end
  for n = 63, 65 do
    check(pattern_bytes(n, "zero"))
    check(pattern_bytes(n, "ff"))
    check(pattern_bytes(n, "random"))
  end
  -- The last retained group tail must round up to the byte boundary exactly.
  check("")
  assert(codec.base85Decode("!", alphabet, map) == nil, "single Base85 char decoded")
  assert(decoder.b85dec("!", alphabet, map) == nil, "generated single char decoded")
  assert(codec.base85Decode('"\0', alphabet, map) == nil, "invalid Base85 char decoded")
  section_done(string.format("codec u32 and Base85 exhaustive tails (%d payloads)", cases))
end

-- 2. Compression modes, outer stream 6x3x2 matrix, LCG stub and bounds.
local function test_compression_outer_stub()
  local raw = pattern_bytes(500, "random")
  local lz = string.rep("abcd", 200)
  local runs = {}
  for i = 1, 100 do runs[#runs + 1] = string.rep(string.char(i), 10) end
  local rle = table.concat(runs)

  local modeSeen = {}
  local cases = {
    { data = raw, expected = 1, label = "raw" },
    { data = lz, expected = 2, label = "LZ77" },
    { data = rle, expected = 3, label = "RLE+LZ77" },
  }
  for _, case in ipairs(cases) do
    local c = codec.compress(case.data, 254)
    assert_equal(c.mode, case.expected, case.label .. " compression mode")
    modeSeen[c.mode] = true
    assert(codec.decompress(c.data, c.mode, c.esc) == case.data,
      case.label .. " host decompression failed")
    local out
    if c.mode == 1 then
      out = c.data
    elseif c.mode == 2 then
      out = decoder.lzdec(c.data)
    else
      out = decoder.rldec(decoder.lzdec(c.data), c.esc)
    end
    assert(out == case.data, case.label .. " generated decompression failed")
  end
  assert(modeSeen[1] and modeSeen[2] and modeSeen[3], "not all compression modes seen")

  for _, esc in ipairs({ 0, 1, 254, 255 }) do
    local payload = string.char(esc, esc, esc) .. string.rep(string.char(esc), 5) ..
      "abc" .. string.rep("\0", 256) .. string.char(esc)
    local encoded = codec.rleEncode(payload, esc)
    assert(codec.rleDecode(encoded, esc) == payload, "host RLE edge failed")
    assert(decoder.rldec(encoded, esc) == payload, "generated RLE edge failed")
    local lzEncoded = codec.lzEncode(encoded)
    assert(codec.lzDecode(lzEncoded) == encoded, "host LZ edge failed")
    assert(decoder.lzdec(lzEncoded) == encoded, "generated LZ edge failed")
  end

  local matrix = 0
  local allowed = {
    "13,17,5", "7,9,8", "7,9,13", "5,17,13", "15,17,13", "3,13,7",
  }
  local allowedSet = {}
  for _, t in ipairs(allowed) do allowedSet[t] = true end
  for _ = 1, 200 do
    local p = codec.outerParams(math.random(0, 4294967295))
    local key = p.a .. "," .. p.b .. "," .. p.c
    assert(allowedSet[key], "outerParams produced unknown triple: " .. key)
    assert(p.op >= 1 and p.op <= 3, "outer op out of range")
    assert(p.cbc == 0 or p.cbc == 1, "outer cbc out of range")
    assert(p.seed >= 0 and p.seed < U32, "outer seed not normalized")
  end
  local stream = pattern_bytes(96, "random")
  local seeds = { 0, 0xDEADBEEF, 0xFFFFFFFF }
  for ti, triple in ipairs(codec.TRIPLES) do
    for op = 1, 3 do
      for cbc = 0, 1 do
        for _, seed in ipairs(seeds) do
          local params = {
            a = triple[1], b = triple[2], c = triple[3],
            op = op, cbc = cbc, seed = seed,
          }
          local enc = codec.outerEncode(stream, params)
          assert(#enc == #stream, "outer stream length changed")
          assert(codec.outerDecode(enc, params) == stream,
            string.format("outer host matrix failed triple=%d op=%d cbc=%d", ti, op, cbc))
          assert(decoder.outdec(enc, seed, triple[1], triple[2], triple[3], op, cbc) == stream,
            string.format("outer generated matrix failed triple=%d op=%d cbc=%d", ti, op, cbc))
          matrix = matrix + 1
        end
      end
    end
  end

  local strings = {
    "tostring", "select", "error", "debug", "dump", "getinfo", "gethook",
    "match", "tonumber", ":(%d+):",
  }
  for _, mul in ipairs({ 65537, 524289, 1048575 }) do
    assert(mul % 2 == 1 and mul >= 65537 and mul <= 1048575, "invalid stub multiplier")
    local stub = codec.stubEncode(strings, 123456, mul, 654321)
    assert(stub.mod == 2097152 and stub.step == 7919, "stub LCG constants changed")
    assert((stub.mod - 1) * mul + stub.add < 2 ^ 53, "stub LCG product exceeds 2^53")
    for i = 1, #strings do
      assert_equal(codec.stubDecode(stub, i), strings[i], "stub decode")
      assert(not stub.chunks[i]:find(strings[i], 1, true),
        "stub ciphertext leaks plaintext keyword")
    end
  end

  -- Probe/VM multipliers are odd 20-bit values, and products stay under 2^53.
  math.randomseed(777001)
  local probes = probesModule.new()
  assert_equal(#probes, 30, "probe count")
  for i, p in ipairs(probes) do
    assert(p.mul % 2 == 1 and p.mul >= 65537 and p.mul <= 1048575,
      "probe multiplier outside odd 20-bit range at " .. i)
    assert(p.base >= 1 and p.base <= 1048575, "probe base out of range")
    assert(p.alt > p.base, "probe alt not distinct")
    assert((2 ^ 32) * p.mul < 2 ^ 53, "probe fold product exceeds 2^53")
  end

  -- Mini-VM kind-3 multiplier clamps to odd 20-bit; state remains u32.
  local program = { init = {}, ops = {} }
  for i = 1, 8 do program.init[i] = 0xFFFFFFFF end
  program.ops[1] = { 3, 0, 1, 0xFFFFFFFF }
  local regs = {}
  for i = 0, 7 do regs[i] = 0xFFFFFFFF end
  minivm.execute(program, regs)
  assert(regs[0] >= 0 and regs[0] < U32, "mini-VM kind-3 output not u32")

  section_done(string.format(
    "compression modes, outer 6x3x2 matrix (%d runs), stub/probe/mini-VM bounds", matrix))
end

-- 3. PART A: shadow mutations, alias shapes, decoy arms, dispatch/CFF.
local function test_part_a()
  local frequent = {
    MOVE = true, LOAD = true, GLOBAL = true, SETGLOBAL = true, GETTABLE = true,
    SETTABLE = true, CALL = true, RETURN = true, RETURN1 = true, ADD = true,
    SUB = true, MUL = true, EQ = true, LT = true, CONCAT = true, CLOSURE = true,
  }
  local shadowKinds = {}
  local decoyMin, decoyMax = 1000, -1
  local distinctSpecs = {}
  for seed = 1, 40 do
    math.randomseed(500000 + seed * 7919)
    local vmSeed = math.random(1, 1000000000)
    local spec = Build.newSpec(vmSeed)
    distinctSpecs[table.concat({ spec.shadow, spec.shadowKind, #spec.wires }, ":")] = true
    assert(spec.shadow >= 1000 and spec.shadow <= 90000, "shadow register out of range")
    assert(spec.shadowKind >= 1 and spec.shadowKind <= 5, "shadow kind out of range")
    shadowKinds[spec.shadowKind] = true
    for name in pairs(frequent) do
      local ids = assert(spec.byName[name], "frequent opcode missing: " .. name)
      assert(#ids >= 4 and #ids <= 6,
        "frequent opcode alias count outside 4..6: " .. name .. "=" .. #ids)
      local bodies = {}
      for _, id in ipairs(ids) do
        local body = spec.body[id]
        assert(not bodies[body], "alias wire shapes are not distinct for " .. name)
        bodies[body] = true
      end
    end
    local fusionCount = 0
    for _ in pairs(spec.fusion) do fusionCount = fusionCount + 1 end
    assert(fusionCount >= 4 and fusionCount <= 7, "fusion count outside 4..7")
    local decoyCount = 0
    local decoyFormsSeen = {}
    for _, wire in ipairs(spec.wires) do
      if wire.name:match("^D%d+$") then
        decoyCount = decoyCount + 1
        assert(wire.body:find("R[", 1, true), "decoy arm does not use registers")
        assert(wire.body:find("BX%(") or wire.body:find("BA%(") or wire.body:find("%+"),
          "decoy arm lacks realistic arithmetic")
        decoyFormsSeen[wire.body] = true
      end
    end
    assert(decoyCount >= 35 and decoyCount <= 50,
      "decoy arm count outside 35..50: " .. decoyCount)
    assert(decoyCount > 6, "expected multiple decoy forms")
    if decoyCount < decoyMin then decoyMin = decoyCount end
    if decoyCount > decoyMax then decoyMax = decoyCount end

    local opts = {
      vmSeed = vmSeed, ckMul = 655393, countKey = -1234567,
      kmul = 655393, kadd = 17, kmod = 2097152, bias = 16777216,
    }
    local dispatch = Runtime.dispatch(spec, opts.countKey)
    local lt, le, leaf = 0, 0, 0
    for _ in dispatch:gmatch("if opcode < ") do lt = lt + 1 end
    for _ in dispatch:gmatch("if opcode <= ") do le = le + 1 end
    for _ in dispatch:gmatch("if opcode == ") do leaf = leaf + 1 end
    assert(le == 0, "dispatch uses <= instead of <")
    assert(lt == #spec.wires - 1, "dispatch is not a full binary-search tree")
    assert(leaf == #spec.wires, "dispatch leaves do not match wire count")
  end
  for kind = 1, 5 do
    assert(shadowKinds[kind], "shadow mutation kind not covered: " .. kind)
  end
  assert(decoyMin >= 35 and decoyMax <= 50, "decoy range violated across seeds")
  local specCount = 0
  for _ in pairs(distinctSpecs) do specCount = specCount + 1 end
  assert(specCount > 1, "specialization did not vary across seeds")

  local expected = {
    [1] = { "%+", "1" },
    [2] = { "BX%(", "b" },
    [3] = { "BA%(", "65535" },
    [4] = { "BA%(", "b", "1048575" },
    [5] = { "BX%(", "b", "c" },
  }
  for kind = 1, 5 do
    local body = handlers.compose("ADD", "MOVE", 12345, kind)
    assert(body:find("R[12345]", 1, true), "shadow mutation ignores shadow register")
    for _, needle in ipairs(expected[kind]) do
      assert(body:find(needle), "shadow mutation kind " .. kind .. " missing " .. needle)
    end
  end

  math.randomseed(424242)
  local vmSeed = math.random(1, 1000000000)
  local spec = Build.newSpec(vmSeed)
  local opts = {
    vmSeed = vmSeed, ckMul = 655393, countKey = -7654321,
    kmul = 655393, kadd = 17, kmod = 2097152, bias = 16777216,
  }
  local embedded = Runtime.embedded(spec, opts)
  assert(embedded:find("R[" .. tostring(spec.shadow) .. "]", 1, true),
    "shadow register not mutated in embedded dispatcher")
  assert(embedded:find("if BX(x, x) == 0 then", 1, true),
    "live opaque predicate on shadow absent")
  local dstate = embedded:match("local dstate = { ([%d,]+) }")
  assert(dstate, "CFF decoy state table missing")
  local stateCount = 0
  for _ in dstate:gmatch("%d+") do stateCount = stateCount + 1 end
  assert(stateCount >= 3 and stateCount <= 5,
    "CFF decoy state count outside 3..5: " .. stateCount)

  section_done(string.format(
    "PART A shadow kinds=5 aliases=4..6 decoys=%d..%d CFF states=%d (3..5)",
    decoyMin, decoyMax, stateCount))
end

-- 4. PART B: plan structure, mini-VM/key schedule, probes, container checksum.
local function test_part_b()
  local plan, meta = sentinel_plan, sentinel_meta
  assert(meta and plan, "captured armor plan missing")
  assert(meta.armored == true, "armor metadata missing")
  assert(#plan.alphabet == 85, "shuffled alphabet size changed")
  local map = codec.alphabetMap(plan.alphabet)
  local alphabetSeen = {}
  for i = 1, #plan.alphabet do
    local ch = plan.alphabet:sub(i, i)
    assert(not alphabetSeen[ch], "duplicate shuffled alphabet char")
    alphabetSeen[ch] = true
  end

  local totalChunks = #plan.chunks
  assert(meta.realChunks >= 6 and meta.realChunks <= 12,
    "real chunk count outside 6..12")
  assert(meta.realChunks + meta.decoyChunks == totalChunks,
    "real+decoy chunk count mismatch")
  local decoyShare = meta.decoyChunks / totalChunks
  assert(decoyShare >= 0.25 - 1e-9 and decoyShare <= 0.40 + 1e-9,
    string.format("decoy chunk share outside 25..40%%: %.4f", decoyShare))
  assert(meta.decoyChunks >= math.ceil(meta.realChunks / 3),
    "decoy chunk lower bound violated")
  assert(meta.decoyChunks <= math.floor(meta.realChunks * 2 / 3),
    "decoy chunk upper bound violated")

  assert(#plan.program.chunks >= 2 and #plan.program.chunks <= 3,
    "mini-VM program chunk count outside 2..3")
  assert(#plan.program.keys == #plan.program.chunks, "mini-VM key count mismatch")
  assert(#plan.program.steps == #plan.program.chunks, "mini-VM step count mismatch")
  for i = 1, #plan.program.chunks do
    assert(plan.program.keys[i] >= 0 and plan.program.keys[i] <= 84,
      "mini-VM key out of alphabet range")
    assert(plan.program.steps[i] >= 1 and plan.program.steps[i] <= 84,
      "mini-VM step out of range")
    for j = 1, #plan.program.chunks[i] do
      assert(map[plan.program.chunks[i]:sub(j, j)] ~= nil,
        "mini-VM chunk contains non-alphabet character")
    end
  end
  local program = minivm.decode(
    plan.program.chunks, plan.program.keys, plan.program.steps,
    plan.alphabet, map)
  assert(program, "host mini-VM decode failed")
  assert_equal(program.total, totalChunks, "mini-VM total chunk count")
  assert_equal(program.rc, meta.realChunks, "mini-VM real chunk count")
  assert_equal(#program.order, meta.realChunks, "mini-VM order length")
  assert_equal(#program.init, 8, "mini-VM register count")
  for i = 1, 8 do
    assert(program.init[i] >= 0 and program.init[i] < U32, "mini-VM init not u32")
  end
  assert(#program.ops >= 17 and #program.ops <= 25,
    "mini-VM op count outside expected range")
  for i, op in ipairs(program.ops) do
    assert(op[1] >= 1 and op[1] <= 8, "mini-VM op kind invalid")
    assert(op[2] >= 0 and op[2] <= 7 and op[3] >= 0 and op[3] <= 7,
      "mini-VM register index invalid")
    assert(op[4] >= 0 and op[4] < U32, "mini-VM immediate not u32")
    local _ = i
  end
  local last = #program.ops
  assert(program.ops[last - 2][1] == 6 and program.ops[last - 2][2] == 4
    and program.ops[last - 2][3] == 0, "final XOR swap (4,0) missing")
  assert(program.ops[last - 1][1] == 1 and program.ops[last - 1][2] == 0
    and program.ops[last - 1][3] == 4 and program.ops[last - 1][4] >= 1,
    "reg-0 perturbation between final swaps missing")
  assert(program.ops[last][1] == 6 and program.ops[last][2] == 4
    and program.ops[last][3] == 1, "final XOR swap (4,1) missing")

  local realSet, orderSeen = {}, {}
  for i = 1, #program.order do
    local at = program.order[i]
    assert(at >= 1 and at <= totalChunks, "mini-VM order index out of range")
    assert(not orderSeen[at], "mini-VM order index duplicated")
    orderSeen[at] = true
    realSet[at] = true
    local chunk = plan.chunks[at]
    assert(chunk and #chunk > 0, "real chunk missing")
    for j = 1, #chunk do
      assert(map[chunk:sub(j, j)] ~= nil, "real chunk has non-alphabet character")
    end
    if i < #program.order then
      assert(#chunk % 5 == 0, "non-final real chunk not aligned to Base85 groups")
    end
    assert(codec.base85Decode(chunk, plan.alphabet, map), "real chunk does not Base85 decode")
  end
  local decoyCount = 0
  for i = 1, totalChunks do
    if not realSet[i] then
      decoyCount = decoyCount + 1
      local chunk = plan.chunks[i]
      assert(chunk and #chunk >= 24 and #chunk <= 96,
        "decoy chunk length outside 24..96: " .. tostring(chunk and #chunk))
      for j = 1, #chunk do
        assert(map[chunk:sub(j, j)] ~= nil, "decoy chunk has non-alphabet character")
      end
    end
  end
  assert_equal(decoyCount, meta.decoyChunks, "decoy chunk count")

  -- Decoy hash is zero-circularity: ignores real chunks, includes decoys.
  local hd = codec.decoyHash(plan.chunks, realSet)
  local altChunks = {}
  for i = 1, totalChunks do altChunks[i] = plan.chunks[i] end
  local realIndex = program.order[1]
  local realChunk = altChunks[realIndex]
  local replacement = (realChunk:sub(1, 1) == "A" and "B" or "A")
  altChunks[realIndex] = replacement .. realChunk:sub(2)
  assert(codec.decoyHash(altChunks, realSet) == hd,
    "decoy hash depends on real chunks")
  altChunks[realIndex] = realChunk
  local decoyIndex
  for i = 1, totalChunks do if not realSet[i] then decoyIndex = i; break end end
  local decoyChunk = altChunks[decoyIndex]
  altChunks[decoyIndex] = (decoyChunk:sub(1, 1) == "A" and "B" or "A") .. decoyChunk:sub(2)
  assert(codec.decoyHash(altChunks, realSet) ~= hd,
    "decoy hash ignores decoy chunk mutation")

  -- Tags, outer stream params, checksum prefix and prototype stream decode.
  local tagSeen = {}
  for i = 1, 3 do
    assert(plan.tags[i] >= 1 and plan.tags[i] <= 255, "mode tag out of range")
    assert(not tagSeen[plan.tags[i]], "mode tags not distinct")
    tagSeen[plan.tags[i]] = true
  end
  assert(plan.rleEsc >= 1 and plan.rleEsc <= 255, "rle escape out of range")
  local tripleKey = plan.outer.a .. "," .. plan.outer.b .. "," .. plan.outer.c
  local allowedTriples = {
    ["13,17,5"] = true, ["7,9,8"] = true, ["7,9,13"] = true,
    ["5,17,13"] = true, ["15,17,13"] = true, ["3,13,7"] = true,
  }
  assert(allowedTriples[tripleKey], "unexpected outer triple: " .. tripleKey)
  assert(plan.outer.op >= 1 and plan.outer.op <= 3, "outer op invalid")
  assert(plan.outer.cbc == 0 or plan.outer.cbc == 1, "outer cbc invalid")
  assert_equal(plan.outer.seed, meta.skey, "outer seed does not use skey")

  local parts = {}
  for i = 1, #program.order do
    parts[i] = codec.base85Decode(
      plan.chunks[program.order[i]], plan.alphabet, map)
    assert(parts[i], "real chunk decode failed during reconstruction")
  end
  local enc = table.concat(parts)
  local z = codec.outerDecode(enc, plan.outer)
  assert(z and #z > 1, "outer stream decode failed")
  local tag = string.byte(z, 1)
  local mode
  if tag == plan.tags[1] then mode = 1
  elseif tag == plan.tags[2] then mode = 2
  elseif tag == plan.tags[3] then mode = 3
  else error("unknown compression mode tag in armored stream") end
  local payload = codec.decompress(z:sub(2), mode, plan.rleEsc)
  assert(payload and #payload >= 5, "compressed payload decode failed")
  local stored = string.byte(payload, 1) + string.byte(payload, 2) * 256 +
    string.byte(payload, 3) * 65536 + string.byte(payload, 4) * 16777216
  local vmBinary = payload:sub(5)
  assert_equal(stored, codec.checksum(vmBinary, meta.km),
    "4-byte checksum prefix mismatch")
  local wd, sd, cd = decoder.deser(vmBinary)
  assert(wd and sd and cd, "generated prototype deserializer failed")
  assert_equal(#wd, meta.wireCount * 17, "deserialized wire table length")
  assert_equal(sd[1], meta.protoCount, "deserialized prototype count")
  assert(#sd > 1 and #cd > 0, "deserialized prototype/constant stream empty")

  -- Probe coverage categories and properties.
  assert_equal(#plan.pmul, 30, "plan probe multiplier count")
  assert_equal(#plan.padd, 30, "plan probe adder count")
  local probePatterns = 0
  for _ in plan.probeSource:gmatch("if q and v then v=") do probePatterns = probePatterns + 1 end
  assert_equal(probePatterns, 30, "probe source branch count")
  local categoryMarkers = {
    "TS({})", 'SL("#"', "ER", "DU(function", "not P(DU, BY)", "DB[GI]",
    "DB[GH]", "MT(G)", "RSW", "SMF", "BY(CH", "CC(", "IP(", "NX(",
    "P(function", "0 / 0", "1 / 0",
    "local f = function() return c end", "BT.bxor", "JIT.version",
    "JIT.status", "GF(1)", "TS(123)", '.what == "C"',
  }
  for _, marker in ipairs(categoryMarkers) do
    assert(plan.probeSource:find(marker, 1, true),
      "probe category missing: " .. marker)
  end

  -- Per-build LCG stub strings and round-trip.
  local stub = plan.stub
  assert(stub.mul % 2 == 1 and stub.mul >= 65537 and stub.mul <= 1048575,
    "build stub multiplier outside odd 20-bit range")
  assert(stub.seed >= 0 and stub.seed <= 2097151, "build stub seed out of range")
  assert(stub.add >= 0 and stub.add <= 2097151, "build stub add out of range")
  assert(stub.mod == 2097152 and stub.step == 7919, "build stub LCG constants")
  assert_equal(#stub.chunks, 10, "build stub string count")
  local keywords = {
    "tostring", "select", "error", "debug", "dump", "getinfo", "gethook",
    "match", "tonumber", ":(%d+):",
  }
  for i = 1, #keywords do
    assert_equal(codec.stubDecode(stub, i), keywords[i], "build stub plaintext")
  end

  -- Every probe slot affects the checksum key through the live mini-VM.
  local fresh = probesModule.new()
  local function derive(probes, chunks)
    local regs = {}
    for i = 1, 8 do regs[i - 1] = program.init[i] end
    probesModule.fold(probes, regs)
    regs[0] = codec.u32(regs[0] + hd)
    regs[1] = codec.u32(regs[1] + hd)
    minivm.execute(program, regs)
    return regs[0], codec.u32(regs[1] + 3 * regs[2] + 5 * regs[3] +
      7 * regs[4] + 11 * regs[5] + 13 * regs[6] + 17 * regs[7]),
      codec.u32(regs[0] + 3 * regs[2] + 5 * regs[4] + 7 * regs[6])
  end
  local cleanSkey, cleanKm, cleanKm2 = derive(fresh, plan.chunks)
  for i = 1, #fresh do
    local changed = {}
    for j = 1, #fresh do changed[j] = fresh[j] end
    changed[i] = {}
    for k, v in pairs(fresh[i]) do changed[i][k] = v end
    changed[i].base = fresh[i].alt
    local skey, km, km2 = derive(changed, plan.chunks)
    assert(km ~= cleanKm or km2 ~= cleanKm2 or skey ~= cleanSkey,
      "probe " .. i .. " does not affect derived keys")
  end

  section_done(string.format(
    "PART B plan chunks=%d/%d probes=30 miniVM chunks=%d ops=%d checksum=ok",
    meta.realChunks, totalChunks, #plan.program.chunks, #program.ops))
end

-- 5. PART C: selective Numbers, scoped Proxify, unified rename, Wrap varargs.
local function test_part_c()
  local arithmeticKinds = {
    [AstKind.AddExpression] = true,
    [AstKind.SubExpression] = true,
    [AstKind.MulExpression] = true,
    [AstKind.DivExpression] = true,
    [AstKind.ModExpression] = true,
    [AstKind.PowExpression] = true,
  }
  local function stats(node)
    local s = { count = 0, kinds = {}, numbers = {}, arithmetic = 0 }
    Source.walk(node, function(n)
      s.count = s.count + 1
      s.kinds[n.kind] = (s.kinds[n.kind] or 0) + 1
      if n.kind == AstKind.NumberExpression then
        s.numbers[n] = true
        s.numCount = (s.numCount or 0) + 1
      end
      if arithmeticKinds[n.kind] then s.arithmetic = s.arithmetic + 1 end
    end)
    return s
  end
  local function same_stats(a, b)
    if a.count ~= b.count or a.arithmetic ~= b.arithmetic then return false end
    for kind, count in pairs(a.kinds) do
      if b.kinds[kind] ~= count then return false end
    end
    for kind, count in pairs(b.kinds) do
      if a.kinds[kind] ~= count then return false end
    end
    return true
  end
  local function find_local_fn(loader, name)
    for _, statement in ipairs(loader.body.statements) do
      if statement.kind == AstKind.LocalFunctionDeclaration
        and statement.symbol and statement.symbol.name == name then
        return statement
      end
    end
  end
  local function find_loader(ast)
    for _, statement in ipairs(ast.body.statements) do
      if statement.kind == AstKind.ReturnStatement then
        local call = statement.args and statement.args[1]
        if call and call.kind == AstKind.FunctionCallExpression and call.base then
          return call.base, statement
        end
      end
    end
    return nil
  end

  local state = {}
  local Observer = Step:extend()
  Observer.Name = "Stage3 Observer"
  Observer.SettingsDescriptor = {
    Fn = { type = "function" },
  }
  function Observer:init() end
  function Observer:apply(ast, pipeline)
    self.Fn(ast, pipeline)
    return ast
  end

  local function observe(phase)
    return Observer:new({
      Fn = function(ast, pipeline)
        if phase == "armor" then
          local loader = find_loader(ast)
          assert(loader, "loader function not found")
          assert(loader.kind == AstKind.FunctionLiteralExpression, "loader not function literal")
          local probeFn = assert(find_local_fn(loader, "__fp_probe"), "__fp_probe missing")
          local interpFn = assert(find_local_fn(loader, "__fp_interp"), "__fp_interp missing")
          assert(probeFn.__forkKeepNative, "__fp_probe not marked keep-native")
          assert(interpFn.__forkKeepFast, "__fp_interp not marked keep-fast")
          local decoderNames = {
            "u", "readu32", "b85dec", "lzdec", "rldec", "outdec",
            "decnum", "decarr", "deser",
          }
          local decoderFns = {}
          for _, name in ipairs(decoderNames) do
            local fn = assert(find_local_fn(loader, name), "decoder helper missing: " .. name)
            assert(fn.__forkKeepFast, "decoder helper not marked keep-fast: " .. name)
            decoderFns[name] = fn
          end
          local aliasNames = {
            G = true, U = true, BX = true, BA = true, BO = true, LS = true,
            RS = true, RL = true, byte = true, char = true, sub = true,
            concat = true, floor = true, tonum = true, typeOf = true,
            TS = true, SL = true, ER = true, DB = true, DU = true,
            GI = true, GH = true, MA = true, TN = true, LR = true,
            P = true, T = true, BY = true, CH = true,
            CC = true, NX = true, IP = true, MT = true, SMF = true,
            RG = true, RSW = true, GF = true, SF = true, BT = true,
            JIT = true, NS = true, NE = true,
          }
          local aliasDecls = {}
          for _, statement in ipairs(loader.body.statements) do
            if statement.kind == AstKind.LocalVariableDeclaration and statement.symbols then
              for _, symbol in ipairs(statement.symbols) do
                if aliasNames[symbol.name] then
                  assert(statement.__forkKeepProxOnly,
                    "alias declaration not marked keep-prox-only: " .. tostring(symbol.name))
                  aliasDecls[symbol.name] = statement
                end
              end
            end
          end
          for name in pairs(aliasNames) do
            assert(aliasDecls[name], "alias declaration missing: " .. name)
          end
          state.armor = {
            ast = ast,
            loader = loader,
            probeFn = probeFn,
            interpFn = interpFn,
            decoderFns = decoderFns,
            aliasDecls = aliasDecls,
            topCount = #ast.body.statements,
            loaderStats = stats(loader),
            probeStats = stats(probeFn),
            interpStats = stats(interpFn),
            decoderStats = {},
            probeNumbers = stats(probeFn).numbers,
          }
          for name, fn in pairs(decoderFns) do
            state.armor.decoderStats[name] = stats(fn)
          end
        elseif phase == "numbers" then
          local armor = state.armor
          local loader = find_loader(ast)
          assert(loader, "loader function not found")
          assert(loader == armor.loader, "loader node replaced after Numbers")
          local probeFn = assert(find_local_fn(loader, "__fp_probe"))
          local interpFn = assert(find_local_fn(loader, "__fp_interp"))
          local probeNow = stats(probeFn)
          assert(same_stats(probeNow, armor.probeStats),
            "NumbersToExpressions mutated native probe baselines")
          for node in pairs(armor.probeNumbers) do
            assert(probeNow.numbers[node], "probe literal node replaced")
          end
          local interpNow = stats(interpFn)
          assert(interpNow.count > armor.interpStats.count,
            "NumbersToExpressions skipped embedded interpreter constants")
          local missing = 0
          for node in pairs(armor.interpStats.numbers) do
            if not interpNow.numbers[node] then missing = missing + 1 end
          end
          assert(missing > 0, "interpreter literal nodes were not transformed")
          for name, fn in pairs(armor.decoderFns) do
            local now = stats(fn)
            assert(now.count > armor.decoderStats[name].count,
              "NumbersToExpressions skipped decoder constants: " .. name)
          end
          local loaderNow = stats(loader)
          assert(loaderNow.count > armor.loaderStats.count,
            "NumbersToExpressions skipped loader/CFF/mini-VM constants")
          state.numbers = {
            probeFn = probeFn,
            interpFn = interpFn,
            decoderFns = armor.decoderFns,
            loaderStats = loaderNow,
            probeStats = probeNow,
            interpStats = interpNow,
            decoderStats = {},
          }
          for name, fn in pairs(armor.decoderFns) do
            state.numbers.decoderStats[name] = stats(fn)
          end
        elseif phase == "proxify" then
          local armor, numbers = state.armor, state.numbers
          local loader = find_loader(ast)
          assert(loader, "loader function not found")
          local probeFn = assert(find_local_fn(loader, "__fp_probe"))
          local interpFn = assert(find_local_fn(loader, "__fp_interp"))
          assert(probeFn == numbers.probeFn, "probe function replaced by Proxify")
          assert(interpFn == numbers.interpFn, "interpreter replaced by Proxify")
          assert(same_stats(stats(probeFn), numbers.probeStats),
            "Proxify wrapped native probe subtree")
          assert(same_stats(stats(interpFn), numbers.interpStats),
            "Proxify wrapped embedded interpreter / R")
          for name, fn in pairs(numbers.decoderFns) do
            local now = assert(find_local_fn(loader, name))
            assert(now == fn, "decoder helper replaced by Proxify: " .. name)
            assert(same_stats(stats(now), numbers.decoderStats[name]),
              "Proxify wrapped decoder helper: " .. name)
          end
          for name, declaration in pairs(armor.aliasDecls) do
            local still
            for _, statement in ipairs(loader.body.statements) do
              if statement == declaration then still = statement; break end
            end
            assert(still, "keep-prox-only alias declaration replaced: " .. name)
          end
          assert(#ast.body.statements >= armor.topCount + 2,
            "ProxifyLocals did not inject proxy helper declarations")
          assert(ast.body.statements[1].kind == AstKind.LocalVariableDeclaration,
            "proxy setmetatable declaration missing")
          assert(stats(loader).count > numbers.loaderStats.count,
            "ProxifyLocals did not transform loader/bootstrap/mini-VM locals")
          state.proxify = { loader = loader }
        elseif phase == "wrap" then
          local ret = ast.body.statements[1]
          assert(ret and ret.kind == AstKind.ReturnStatement,
            "WrapInFunction root return missing")
          local call = ret.args[1]
          assert(call and call.kind == AstKind.FunctionCallExpression,
            "WrapInFunction call missing")
          local literal = call.base
          assert(literal and literal.kind == AstKind.FunctionLiteralExpression,
            "WrapInFunction literal missing")
          assert(#literal.args == 1 and literal.args[1].kind == AstKind.VarargExpression,
            "WrapInFunction does not preserve varargs parameter")
          assert(#call.args == 1 and call.args[1].kind == AstKind.VarargExpression,
            "WrapInFunction does not forward varargs")
          local oldLoader = state.proxify.loader
          local found = false
          Source.walk(literal.body, function(n)
            if n == oldLoader then found = true end
          end)
          assert(found, "WrapInFunction dropped the loader body")
          state.wrapped = true
        end
      end,
    })
  end

  local base = Prometheus.Presets.ForkHardened
  local pipeline = Prometheus.Pipeline:new({
    LuaVersion = base.LuaVersion,
    VarNamePrefix = base.VarNamePrefix,
    PrettyPrint = base.PrettyPrint,
    Seed = 31337,
    ForkHardened = true,
  })
  pipeline:setNameGenerator(base.NameGenerator)
  for _, stepConfig in ipairs(base.Steps) do
    local constructor = assert(pipeline.Steps[stepConfig.Name])
    pipeline:addStep(constructor:new(stepConfig.Settings or {}))
    local phases = {
      VonArmor = { "armor" },
      NumbersToExpressions = { "numbers" },
      ProxifyLocals = { "proxify" },
      WrapInFunction = { "wrap" },
    }
    local list = phases[stepConfig.Name]
    if list then
      for _, phase in ipairs(list) do
        pipeline:addStep(observe(phase))
      end
    end
  end
  math.randomseed(31337)
  local code = pipeline:apply(fixture_source, "@stage3-part-c")
  assert(state.armor and state.numbers and state.proxify and state.wrapped,
    "PART C observers did not all run")
  assert(not code:find("__fp_", 1, true), "internal __fp_ identifiers leaked after rename")
  assert(not code:find("__forkKeep", 1, true), "marker names leaked after rename")
  assert(not code:find("__FP_BIT__", 1, true), "bit provider binding leaked after rename")
  assert(not code:find("stage3_part_c_sentinel", 1, true), "fixture leaked")
  section_done("PART C selective Numbers, scoped Proxify, rename and Wrap varargs")
end

-- 6. 24-seed cross-runtime matrix (LuaJIT, jit.off, no bit, no load, Lua 5.1).
local function test_seed_matrix()
  local seeds = {}
  for i = 1, 24 do seeds[i] = 7000 + i end
  local files = {}
  local seen = {}
  for i, seed in ipairs(seeds) do
    local code = build_with_seed(fixture_source, seed)
    assert(not seen[code], "duplicate build output for seed " .. seed)
    seen[code] = true
    local path = tmp .. "/seed_" .. tostring(seed) .. ".lua"
    write_file(path, code)
    files[i] = path
  end
  local fixture_path = tmp .. "/stage3_fixture.lua"
  write_file(fixture_path, fixture_source)

  local runner = tmp .. "/matrix_runner.lua"
  write_file(runner, [[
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
local function pack(...)
  return { n = select("#", ...), ... }
end
local function run(path)
  local captured = {}
  local old_print = print
  print = function(...)
    local parts = {}
    for i = 1, select("#", ...) do
      parts[i] = tostring(select(i, ...))
    end
    captured[#captured + 1] = table.concat(parts, "\t")
  end
  local chunk, err = loadfile(path)
  if not chunk then
    print = old_print
    return nil, "loaderr " .. tostring(err)
  end
  local res = pack(pcall(chunk, "arg1", nil, 7))
  print = old_print
  if not res[1] then
    return nil, "runerr " .. tostring(res[2])
  end
  local rets = {}
  for i = 2, res.n do
    rets[#rets + 1] = tostring(res[i])
  end
  return table.concat(captured, "\n") .. "\nRET:" .. tostring(res.n - 1) ..
    ":" .. table.concat(rets, "|")
end
local baseline, base_err = run(arg[2])
if not baseline then
  io.write("BASEFAIL ", base_err, "\n")
  os.exit(1)
end
local passed = 0
for i = 3, #arg do
  local out, err = run(arg[i])
  if out == baseline then
    passed = passed + 1
  else
    io.write("FAIL ", arg[i], " ", tostring(err or "output mismatch"), "\n")
  end
end
io.write("MATRIX ", mode, " ", passed, "/", tostring(#arg - 2), "\n")
]])

  local modes = {
    { label = "luajit", runtime = "luajit", mode = "luajit" },
    { label = "jitoff", runtime = "luajit", mode = "jitoff" },
    { label = "nobit", runtime = "luajit", mode = "nobit" },
    { label = "nobit32", runtime = "luajit", mode = "nobit32" },
    { label = "noload", runtime = "luajit", mode = "noload" },
  }
  local has_lua51 = run_command("command -v lua5.1 >/dev/null 2>&1", root)
  if has_lua51 then
    modes[#modes + 1] = { label = "lua5.1", runtime = "lua5.1", mode = "lua51" }
  end
  local totalRuns = 0
  for _, m in ipairs(modes) do
    local args = {}
    args[#args + 1] = m.runtime
    args[#args + 1] = "'" .. runner .. "'"
    args[#args + 1] = "'" .. m.mode .. "'"
    args[#args + 1] = "'" .. fixture_path .. "'"
    for _, path in ipairs(files) do args[#args + 1] = "'" .. path .. "'" end
    local ok, out = run_command(table.concat(args, " "), root)
    assert(ok, m.label .. " matrix runner failed:\n" .. out)
    local passed, count = out:match("MATRIX %S+ (%d+)/(%d+)")
    assert(passed, "matrix summary missing for " .. m.label .. ":\n" .. out)
    assert_equal(tonumber(passed), tonumber(count), m.label .. " matrix failures")
    assert_equal(tonumber(count), #files, m.label .. " matrix file count")
    totalRuns = totalRuns + tonumber(count)
  end
  section_done(string.format(
    "cross-runtime seed matrix: %d seeds x %d modes = %d runs", #files, #modes, totalRuns))
end

-- 7. Probe tamper cases and baseline flip.
local function test_probe_tamper()
  local runner_path = tmp .. "/tamper_template.lua"
  local template = [[
local real_pcall = pcall
local keep_tostring = tostring
local keep_find = string.find
local keep_write = io.write
]] .. "\n__TAMPER__\n" .. [[
local chunk, lerr = loadfile("]] .. sentinel_path .. [[")
if not chunk then
  keep_write("LOADERR\n", keep_tostring(lerr), "\n")
  os.exit(1)
end
local ok, result = real_pcall(chunk)
if not ok then
  keep_write("RUNERR\n", keep_tostring(result), "\n")
  os.exit(1)
end
if result == "]] .. sentinel .. [[" then
  keep_write("CLEAN\n")
elseif result == nil then
  keep_write("POISONED\n")
else
  keep_write("OTHER ", keep_tostring(result), "\n")
end
]]
  write_file(runner_path, template)
  local function run_case(name, tamper)
    local path = tmp .. "/tamper_" .. name .. ".lua"
    write_file(path, (template:gsub("__TAMPER__", function() return tamper or "" end)))
    local ok, out = run_lua("luajit", path)
    return ok, out
  end
  local clean_ok, clean_out = run_case("clean", nil)
  assert(clean_ok, "clean tamper runner failed:\n" .. clean_out)
  assert_equal(clean_out, "CLEAN\n", "clean sentinel output")

  local cases = {
    byte_hook = "local ob = string.byte\nstring.byte = function(...) return ob(...) end\n",
    tostring_spoof = 'tostring = function() return "constant" end\n',
    dump_disabled = 'string.dump = function() error("disabled") end\n',
    dump_nil = "string.dump = nil\n",
    error_spoof = "error = function(v) return v end\n",
    pcall_spoof = 'pcall = function() return false, "spoof" end\n',
    select_spoof = "select = function() return 0 end\n",
    debug_getinfo_spoof = 'debug.getinfo = function() return { what = "L" } end\n',
    debug_gethook_present = "debug.gethook = function() return function() end end\n",
    debug_getinfo_nil = "debug.getinfo = nil\n",
    debug_gethook_nil = "debug.gethook = nil\n",
    metatable_leak = "local ogm = getmetatable\n" ..
      "getmetatable = function(t) if t == _G then return {} end return ogm(t) end\n",
    rawget_spoof = "local org = rawget\n" ..
      'rawget = function(t, k) if k == "k" then return 99 end return org(t, k) end\n',
    rawset_spoof = "local ors = rawset\n" ..
      "rawset = function(t, k, v) return ors(t, k, 0) end\n",
    bit_tamper = "bit = { bxor = function() return 0 end, band = function() return 0 end," ..
      " bor = function() return 0 end, lshift = function() return 0 end," ..
      " rshift = function() return 0 end, rol = function() return 0 end }\n",
    jit_status = 'if type(jit) == "table" then jit.status = function() return "bad" end end\n',
    getfenv_spoof = "getfenv = function() return nil end\n",
  }
  local passed = 0
  for name, tamper in pairs(cases) do
    local ok, out = run_case(name, tamper)
    assert(ok, name .. " runner failed:\n" .. out)
    assert(out:find("POISONED", 1, true),
      name .. " did not silently poison decryption:\n" .. out)
    assert(not out:find("CLEAN", 1, true), name .. " still returned plaintext:\n" .. out)
    assert(not out:find("OTHER", 1, true), name .. " returned unexpected value:\n" .. out)
    local lower = out:lower()
    assert(not lower:find("runerr", 1, true), name .. " threw an error:\n" .. out)
    assert(not lower:find("tamper", 1, true), name .. " printed tamper banner:\n" .. out)
    passed = passed + 1
  end

  -- Flip the first probe baseline to zero: clean environment must poison.
  local anchor = '=="string"'
  local anchor_pos = sentinel_code:find(anchor, 1, true)
  assert(anchor_pos, "probe anchor not found in sentinel output")
  local before = sentinel_code:sub(1, anchor_pos - 1)
  local after = sentinel_code:sub(anchor_pos)
  local replaced, count = after:gsub(
    "(if [%w_]+ and [%w_]+ then [%w_]+=)([%w_]+)( else)",
    function(prefix, value, suffix) return prefix .. "0" .. suffix end, 1)
  assert(count == 1, "probe baseline branch not found")
  local flipped_path = tmp .. "/sentinel_flipped.obf.lua"
  write_file(flipped_path, before .. replaced)
  local path_pos = template:find(sentinel_path, 1, true)
  assert(path_pos, "sentinel path missing from tamper template")
  local flipped_template = template:sub(1, path_pos - 1) .. flipped_path ..
    template:sub(path_pos + #sentinel_path)
  local flipped_runner = tmp .. "/tamper_flipped.lua"
  write_file(flipped_runner, (flipped_template:gsub("__TAMPER__", function() return "" end)))
  local flip_ok, flip_out = run_lua("luajit", flipped_runner)
  assert(flip_ok, "flipped-baseline runner failed:\n" .. flip_out)
  assert(flip_out:find("POISONED", 1, true),
    "zeroed probe baseline still returned plaintext:\n" .. flip_out)
  passed = passed + 1
  section_done(string.format("probe tamper matrix (%d cases + baseline flip) silent poisoning", passed))
end

-- 8. Tamper avalanche over long protected literals.
local function test_tamper_avalanche()
  local protected = {}
  local function add_protected(s)
    if s and #s >= 24 then protected[s] = true end
  end
  add_protected(sentinel_plan.alphabet)
  for _, chunk in ipairs(sentinel_plan.chunks) do add_protected(chunk) end
  for _, chunk in ipairs(sentinel_plan.program.chunks) do add_protected(chunk) end

  local function escape_lua(content)
    local out = {}
    for i = 1, #content do
      out[i] = string.format("\\%03d", string.byte(content, i))
    end
    return table.concat(out)
  end

  local function mutate_content(content)
    assert(#content > 0, "literal has no mutable position")
    local pos = math.floor(#content / 2) + 1
    local old = string.byte(content, pos)
    local new = old ~= 65 and 65 or 66
    return content:sub(1, pos - 1) .. string.char(new) .. content:sub(pos + 1)
  end

  local mutations = {}
  for _, literal in ipairs(scan_quoted_literals(sentinel_code)) do
    local content = unescape_lua(literal.raw)
    if protected[content] then
      local mutated_content = mutate_content(content)
      assert(mutated_content ~= content, "literal mutation was a no-op")
      local escaped = escape_lua(mutated_content)
      local mutated = sentinel_code:sub(1, literal.start - 1) .. literal.quote ..
        escaped .. literal.quote .. sentinel_code:sub(literal.finish + 1)
      local path = tmp .. "/avalanche_" .. tostring(#mutations + 1) .. ".lua"
      write_file(path, mutated)
      mutations[#mutations + 1] = path
    end
  end
  assert(#mutations >= 8,
    "too few long protected literals found for avalanche: " .. #mutations)

  local runner = tmp .. "/avalanche_runner.lua"
  write_file(runner, [[
local real_pcall = pcall
local keep_tostring = tostring
local keep_write = io.write
local sentinel = "]] .. sentinel .. [["
local passed = 0
local total = #arg
for i = 1, total do
  local path = arg[i]
  local chunk, lerr = loadfile(path)
  if not chunk then
    keep_write("LOADERR ", path, " ", keep_tostring(lerr), "\n")
  else
    local ok, result = real_pcall(chunk)
    if not ok then
      keep_write("RUNERR ", path, " ", keep_tostring(result), "\n")
    elseif result ~= nil then
      keep_write("LEAKED ", path, " ", keep_tostring(result), "\n")
      if keep_tostring(result):find(sentinel, 1, true) then
        keep_write("SENTINEL ", path, "\n")
      end
    else
      passed = passed + 1
    end
  end
end
keep_write("AVALANCHE ", passed, "/", total, "\n")
]])
  local args = { "luajit", "'" .. runner .. "'" }
  for _, path in ipairs(mutations) do args[#args + 1] = "'" .. path .. "'" end
  local ok, out = run_command("timeout 180 " .. table.concat(args, " "), root)
  assert(ok, "avalanche runner failed:\n" .. out)
  local passed, total = out:match("AVALANCHE (%d+)/(%d+)")
  assert(passed, "avalanche summary missing:\n" .. out)
  assert(tonumber(passed) == tonumber(total),
    "tamper avalanche leaks/errors mismatch:\n" .. out)
  assert_equal(tonumber(total), #mutations, "avalanche mutation count")
  section_done(string.format("tamper avalanche: %d long protected literals -> silent nil", total))
end

-- 9. Anti-fingerprint audit, bytecode compile, locals/upvalues, collectgarbage.
local function test_audit_and_limits()
  local function audit(label, code)
    local code_only = mask_quoted_strings(code)
    assert(not code:find("loadstring", 1, true), label .. " contains loadstring")
    assert(not code_only:find("%f[%w_]load%s*%("), label .. " calls load")
    assert(not code_only:find("%f[%w_]loadfile%s*%("), label .. " calls loadfile")
    assert(not code_only:find("%f[%w_]string%.dump%s*%("), label .. " calls string.dump")
    assert(not code:find("__FP_BIT__", 1, true), label .. " leaks __FP_BIT__")
    assert(not code:find("__fp_", 1, true), label .. " leaks __fp_ internals")
    for _, keyword in ipairs({ "tostring", "select", "error", "debug", "dump" }) do
      assert(not code:find(keyword, 1, true), label .. " leaks probe keyword: " .. keyword)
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
    assert(not code_only:find("io%.write%s*%("), label .. " contains io.write debug")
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
    -- No standard Base64 blob signature: long literal made only of Base64
    -- characters and ending with padding, or explicit data URL marker.
    for _, literal in ipairs(scan_quoted_literals(code)) do
      local content = unescape_lua(literal.raw)
      if #content >= 64 and content:match("^[A-Za-z0-9+/]+=*$") and content:find("=", 1, true) then
        error(label .. " contains a Base64-style padded literal")
      end
    end
  end

  audit("sentinel", sentinel_code)

  local sentinel_ast = Parser:new({ LuaVersion = Enums.LuaVersion.Lua51 }):parse(
    sentinel_code, Source.internal("sentinel.obf.lua", sentinel_code))
  local sentinel_top = sentinel_ast.body.statements[1]
  assert(sentinel_top and sentinel_top.kind == AstKind.ReturnStatement,
    "wrapped output does not return a function call")

  local bc_out = tmp .. "/sentinel.ljbc"
  local bc_ok, bc_log = run_command(
    "luajit -b -s '" .. sentinel_path .. "' '" .. bc_out .. "'", root)
  assert(bc_ok, "luajit -b -s compile failed:\n" .. bc_log)
  assert(#read_file(bc_out) > 0, "empty bytecode output")

  -- Interpreter locals/upvalues (compiler enforces limits for all functions).
  local limit_harness = [[
return function(bit, selectFn, errorFn)
  local __FP_BIT__ = bit
  local NS = selectFn
  local NE = errorFn
]] .. sentinel_plan.interpreter .. [[
  return __fp_interp
end
]]
  local factory = assert(loadstring(limit_harness, "stage3_limit_probe"))()
  local interp_fn = factory(BitProvider.ops, select, error)
  local info = debug.getinfo(interp_fn, "u")
  assert(info.nups <= 60, "embedded interpreter upvalue limit exceeded")
  local stackslots, upvalues
  local jitUtilOk, jitUtil = pcall(require, "jit.util")
  if jitUtilOk then
    local finfo = jitUtil.funcinfo(interp_fn)
    stackslots, upvalues = finfo.stackslots, finfo.upvalues
    assert(stackslots <= 200, "embedded interpreter locals exceed 200: " .. stackslots)
    assert(upvalues <= 60, "embedded interpreter upvalues exceed 60: " .. upvalues)
  else
    upvalues = info.nups
  end
  local root_fn = assert(loadfile(sentinel_path))
  local maxStack, maxUp, protoCount = 0, 0, 0
  if jitUtilOk then
    local rootProto = jitUtil.funck(root_fn, -1)
    local function walkProto(proto)
      protoCount = protoCount + 1
      local info = jitUtil.funcinfo(proto)
      if info.stackslots > maxStack then maxStack = info.stackslots end
      if info.upvalues > maxUp then maxUp = info.upvalues end
      assert(info.stackslots <= 200,
        "prototype locals exceed 200: " .. tostring(info.stackslots))
      assert(info.upvalues <= 60,
        "prototype upvalues exceed 60: " .. tostring(info.upvalues))
      for i = 0, info.gcconsts - 1 do
        local constant = jitUtil.funck(proto, -i - 1)
        if type(constant) == "proto" then walkProto(constant) end
      end
    end
    walkProto(rootProto)
  end

  -- collectgarbage("collect") runs after decoding.
  local gc_runner = tmp .. "/gc_runner.lua"
  write_file(gc_runner, [[
local real_gc = collectgarbage
local gc_calls = 0
collectgarbage = function(opt, ...)
  if opt == "collect" then gc_calls = gc_calls + 1 end
  return real_gc(opt, ...)
end
local result = assert(loadfile("]] .. sentinel_path .. [["))()
io.write(tostring(result == "]] .. sentinel .. [["), " ", tostring(gc_calls), "\n")
]])
  local gc_ok, gc_out = run_lua("luajit", gc_runner)
  assert(gc_ok, "collectgarbage probe runner failed:\n" .. gc_out)
  local clean, calls = gc_out:match("^(%a+) (%d+)")
  assert_equal(clean, "true", "collectgarbage probe clean result")
  assert(tonumber(calls) >= 1, "collectgarbage(\"collect\") was not called")

  -- Zero-load sandbox direct check of sentinel.
  local sandbox_runner = tmp .. "/sandbox_runner.lua"
  write_file(sandbox_runner, [[
_G.loadstring = nil
_G.load = nil
local result = assert(loadfile("]] .. sentinel_path .. [["))()
io.write(tostring(result == "]] .. sentinel .. [["), "\n")
]])
  local sb_ok, sb_out = run_lua("luajit", sandbox_runner)
  assert(sb_ok, "zero-load sandbox runner failed:\n" .. sb_out)
  assert_equal(sb_out, "true\n", "zero-load sandbox result")

  if stackslots then
    section_done(string.format(
      "anti-fingerprint audit, bytecode compile, protos=%d maxlocals=%d maxupvalues=%d entry=%d/%d, collectgarbage, no-load sandbox",
      protoCount, maxStack, maxUp, stackslots, upvalues))
  else
    section_done(string.format(
      "anti-fingerprint audit, bytecode compile, upvalues=%d, collectgarbage, no-load sandbox",
      upvalues))
  end
end

-- 10. CLI on real script and /root/vcd_compass.lua with MonetLoader stubs.
local function test_cli_real_scripts()
  local fixture = root .. "/tests/stage2_fixture.lua"
  local lj_ok, lj_base = run_lua("luajit", fixture)
  assert(lj_ok, "stage2_fixture LuaJIT baseline failed:\n" .. lj_base)
  local l51_ok, l51_base = run_lua("lua5.1", fixture)
  assert(l51_ok, "stage2_fixture Lua 5.1 baseline failed:\n" .. l51_base)
  local out_path = tmp .. "/stage2_fixture.obf.lua"
  obfuscate_cli("ForkHardened", fixture, out_path)
  local code = read_file(out_path)
  assert(not code:find("loadstring", 1, true), "CLI fixture output contains loadstring")
  local at_ok, at_out = run_lua("luajit", out_path)
  assert(at_ok, "CLI fixture failed under LuaJIT:\n" .. at_out)
  assert_equal(at_out, lj_base, "CLI fixture LuaJIT output")
  local ok51, out51 = run_lua("lua5.1", out_path)
  assert(ok51, "CLI fixture failed under Lua 5.1:\n" .. out51)
  assert_equal(out51, l51_base, "CLI fixture Lua 5.1 output")
  local fallback_ok, fallback_out = run_command(
    "luajit -e \"_G.bit=nil; _G.bit32=nil; assert(loadfile('" .. out_path .. "'))()\"", root)
  assert(fallback_ok, "CLI fixture no-bit fallback failed:\n" .. fallback_out)
  assert_equal(fallback_out, lj_base, "CLI fixture no-bit output")
  local noload_ok, noload_out = run_command(
    "luajit -e \"_G.loadstring=nil; _G.load=nil; assert(loadfile('" .. out_path .. "'))()\"", root)
  assert(noload_ok, "CLI fixture no-load sandbox failed:\n" .. noload_out)
  assert_equal(noload_out, lj_base, "CLI fixture no-load output")
  local bc_ok, bc_log = run_command(
    "luajit -b -s '" .. out_path .. "' '" .. tmp .. "/stage2_fixture.ljbc'", root)
  assert(bc_ok, "CLI fixture bytecode compile failed:\n" .. bc_log)

  local vcd_input = "/root/vcd_compass.lua"
  local vcd_checked = false
  if file_exists(vcd_input) then
    local stub = tmp .. "/vcd_stub.lua"
    write_file(stub, [[
local log = {}
local function rec(k, v) log[#log + 1] = k .. ":" .. tostring(v) end
function script_name(v) rec("name", v) end
function script_author(v) rec("author", v) end
function script_version(v) rec("version", v) end
function script_version_number(v) rec("version_number", v) end
function script_description(v) rec("description", v) end
function addEventHandler(name, fn) rec("handler", name .. "=" .. type(fn)) end
local ok, err = pcall(function() return assert(loadfile(arg[1]))() end)
if not ok then io.stderr:write(tostring(err), "\n"); os.exit(1) end
io.write(table.concat(log, "|"), "\n")
]])
    local base_ok, base_out = run_command(
      "timeout 180 luajit '" .. stub .. "' '" .. vcd_input .. "'", root)
    assert(base_ok, "VCD baseline stub run failed:\n" .. base_out)
    local vcd_out = tmp .. "/vcd_compass.obf.lua"
    obfuscate_cli("ForkHardened", vcd_input, vcd_out)
    local vcd_code = read_file(vcd_out)
    assert(not vcd_code:find("loadstring", 1, true), "VCD output contains loadstring")
    assert(not vcd_code:find("__FP_BIT__", 1, true), "VCD output leaks __FP_BIT__")
    local vcd_bc_ok, vcd_bc_log = run_command(
      "luajit -b -s '" .. vcd_out .. "' '" .. tmp .. "/vcd_compass.ljbc'", root)
    assert(vcd_bc_ok, "VCD bytecode compile failed:\n" .. vcd_bc_log)
    local obf_ok, obf_out = run_command(
      "timeout 180 luajit '" .. stub .. "' '" .. vcd_out .. "'", root)
    assert(obf_ok, "VCD obfuscated stub run failed:\n" .. obf_out)
    assert_equal(obf_out, base_out, "VCD event registration output")
    vcd_checked = true
  end

  section_done(vcd_checked
    and "CLI real scripts: stage2_fixture (3 runtimes + compile) and vcd_compass (stubs + compile)"
    or "CLI real scripts: stage2_fixture (vcd_compass absent)")
end

-- 11. Stock presets remain functional.
local function test_stock_presets()
  local source = [[
local function pack(...)
  return select("#", ...), ...
end
local n, a, b = pack("x", nil, "y")
local t = {}
setmetatable(t, { __index = function(_, k) return k .. "!" end })
print(n, tostring(a), tostring(b), t.missing, ("ok"):upper())
]]
  local input = tmp .. "/stock_regression.lua"
  write_file(input, source)
  local base_ok, base_out = run_lua("luajit", input)
  assert(base_ok, "stock baseline failed:\n" .. base_out)
  local count = 0
  for _, preset in ipairs({ "Minify", "Weak", "Medium", "Strong" }) do
    local output = tmp .. "/stock_" .. preset .. ".obf.lua"
    local command = "luajit '" .. root .. "/cli.lua' --preset " .. preset ..
      " --Lua51 --nocolors --out '" .. output .. "' '" .. input .. "'"
    local ok, log = run_command(command, root)
    assert(ok, preset .. " obfuscation failed:\n" .. log)
    local ran, out = run_lua("luajit", output)
    assert(ran, preset .. " output failed:\n" .. out)
    assert_equal(out, base_out, preset .. " output")
    count = count + 1
  end
  section_done("stock presets Minify, Weak, Medium, Strong (" .. count .. "/4)")
end

local success, failure = xpcall(function()
  test_codec_base85()
  test_compression_outer_stub()
  test_part_a()
  test_part_b()
  test_part_c()
  test_seed_matrix()
  test_probe_tamper()
  test_tamper_avalanche()
  test_audit_and_limits()
  test_cli_real_scripts()
  test_stock_presets()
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
print(string.format("Stage 3 verification passed (%d sections)", passed_sections))
