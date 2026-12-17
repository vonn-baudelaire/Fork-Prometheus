-- VonArmor: wraps the serialized ForkVM stream in a binary container guarded
-- by environment probes, a mini-VM key schedule, decoy chunks, compression,
-- an outer xorshift stream and a shuffled Base85 alphabet.

local Step = require("prometheus.step")
local Parser = require("prometheus.parser")
local Enums = require("prometheus.enums")
local Source = require("prometheus.source")
local Ast = require("prometheus.ast")
local BitProvider = require("prometheus.bit_provider")
local util = require("prometheus.util")
local Build = require("prometheus.fork_vm.build")
local Interp = require("prometheus.fork_vm.runtime")
local codec = require("prometheus.von_armor.codec")
local minivm = require("prometheus.von_armor.minivm")
local probesModule = require("prometheus.von_armor.probes")
local armorRuntime = require("prometheus.von_armor.runtime")

local AstKind = Ast.AstKind

local VonArmor = Step:extend()
VonArmor.Name = "Von Armor"
VonArmor.Description = "Wraps the VM stream in a probed binary container with a keyed mini-VM."
VonArmor.SettingsDescriptor = {}

function VonArmor:init() end

local function rand32()
    return math.random(0, 65535) * 65536 + math.random(0, 65535)
end

local function odd20()
    return math.random(32768, 524287) * 2 + 1
end

local function oddCoeff()
    return math.random(1, 32767) * 2 + 1
end

local function lineKeyAt(v1, v2, v3, span, c)
    local key = codec.u32(v1 * c[1] + v2 * c[2] + v3 * c[3] + span * c[4] + c[5])
    if key == 0 then key = 1 end
    return key
end

local function distinctTags()
    local pool = {}
    for i = 1, 255 do pool[i] = i end
    util.shuffle(pool)
    return { pool[1], pool[2], pool[3] }
end

local function randomDecoy(alphabet)
    local length = math.random(24, 96)
    local out = {}
    for i = 1, length do
        local at = math.random(1, #alphabet)
        out[i] = alphabet:sub(at, at)
    end
    return table.concat(out)
end

-- Split a Base85 string at 5-char group boundaries. Only the final chunk keeps
-- the tailless remainder, so every earlier chunk decodes independently.
local function splitBase85(encoded, count)
    local groups = math.floor(#encoded / 5)
    local tail = #encoded - groups * 5
    assert(groups >= count, "VonArmor: encoded stream too short for chunk plan")
    local cuts, used = {}, {}
    while #cuts < count - 1 do
        local cut = math.random(1, groups - 1)
        if not used[cut] then
            used[cut] = true
            cuts[#cuts + 1] = cut
        end
    end
    table.sort(cuts)
    local chunks = {}
    local start = 1
    for _, cut in ipairs(cuts) do
        chunks[#chunks + 1] = encoded:sub(start, cut * 5)
        start = cut * 5 + 1
    end
    chunks[#chunks + 1] = encoded:sub(start, groups * 5) .. encoded:sub(groups * 5 + 1)
    return chunks
end

local function bytes32(value)
    value = codec.u32(value)
    return string.char(value % 256, math.floor(value / 256) % 256,
        math.floor(value / 65536) % 256, math.floor(value / 16777216) % 256)
end

function VonArmor:apply(ast, pipeline)
    local raw = pipeline and pipeline._forkVmRaw
    assert(raw, "VonArmor requires ForkVmify earlier in the pipeline")
    pipeline._forkVmRaw = nil
    local proto, spec, opts = raw.proto, raw.spec, raw.opts

    local alphabet = codec.alphabet()
    local map = codec.alphabetMap(alphabet)

    local realCount = math.random(6, 12)
    local decoyCount = math.random(math.ceil(realCount / 3), math.floor(realCount * 2 / 3))
    local total = realCount + decoyCount
    local positions = {}
    for i = 1, total do positions[i] = i end
    util.shuffle(positions)
    local order, realSet = {}, {}
    for i = 1, realCount do
        order[i] = positions[i]
        realSet[order[i]] = true
    end
    local chunks = {}
    for i = 1, total do
        if not realSet[i] then
            chunks[i] = randomDecoy(alphabet)
        end
    end
    local hd = codec.decoyHash(chunks, realSet)

    local probes = probesModule.new()
    local program = minivm.newProgram(total, realCount, order)

    local regs = {}
    for i = 1, 8 do regs[i - 1] = program.init[i] end
    probesModule.fold(probes, regs)
    local programBytes = minivm.bytes(program)
    local phd = 0
    for j = 1, #programBytes do
        phd = codec.u32(phd + string.byte(programBytes, j) * j)
    end
    regs[0] = codec.u32(regs[0] + hd + phd)
    regs[1] = codec.u32(regs[1] + hd + phd)
    minivm.execute(program, regs)
    local skey, km, km2 = regs[0], codec.u32(regs[1] + 3 * regs[2] + 5 * regs[3] + 7 * regs[4] + 11 * regs[5] + 13 * regs[6] + 17 * regs[7]), codec.u32(regs[0] + 3 * regs[2] + 5 * regs[4] + 7 * regs[6])
    if skey == 0 then skey = 1 end
    if km == 0 then km = 1 end
    if km2 == 0 then km2 = 1 end

    local lineCoeffs = { oddCoeff(), oddCoeff(), oddCoeff(), oddCoeff(), rand32() }
    local expectedLineKey = lineKeyAt(1, 1, 1, 1, lineCoeffs)
    km = codec.u32(km + expectedLineKey)
    km2 = codec.u32(km2 + expectedLineKey)
    if km == 0 then km = 1 end
    if km2 == 0 then km2 = 1 end

    opts.vmSeed = km
    opts.km2 = km2
    local encoded = Build.encode(proto, spec, opts)
    local bin = codec.serialize(encoded)
    local stored = codec.checksum(bin, km)
    local payload = bytes32(stored) .. bin

    local rleEsc = math.random(1, 255)
    local compressed = codec.compress(payload, rleEsc)
    local tags = distinctTags()
    local stream = string.char(tags[compressed.mode]) .. compressed.data
    local outer = codec.outerParams(skey)
    outer.seed = skey
    local enc = codec.outerEncode(stream, outer)
    local b85 = codec.base85Encode(enc, alphabet, map)
    local realChunks = splitBase85(b85, realCount)
    for i = 1, realCount do
        chunks[order[i]] = realChunks[i]
    end

    local progEncoded = minivm.encode(program, alphabet, map)
    local stub = codec.stubEncode({
        "tostring", "select", "error", "debug", "dump", "getinfo", "gethook",
        "match", "tonumber", ":(%d+):",
    }, math.random(0, 2097151), odd20(), math.random(0, 2097151))

    local plan = {
        stub = stub,
        probeSource = probesModule.source(probes),
        pmul = probesModule.muls(probes),
        padd = probesModule.adds(probes),
        lineCoeffs = lineCoeffs,
        lineKey = expectedLineKey,
        alphabet = alphabet,
        chunks = chunks,
        program = progEncoded,
        outer = outer,
        tags = tags,
        rleEsc = rleEsc,
        interpreter = Interp.embedded(spec, opts),
    }
    local bootstrap = "do\nlocal __bt = 1\nlocal __bm = __bt + 1\n__bm = __bm - 1\nend\n"
    local source = bootstrap .. armorRuntime.render(plan)

    local parsed = Parser:new({ LuaVersion = Enums.LuaVersion.Lua51 }):parse(
        source, Source.internal("VonArmor", source))

    -- Probe baselines stay literal; interpreter constants transform but its
    -- hot loop is not proxified. Loader/probe aliases stay raw so the native
    -- probe can read its upvalues while the loader and mini-VM are proxified.
    local rootStatements = parsed.body.statements
    local ret = rootStatements[2]
    local call = ret and ret.args and ret.args[1]
    local fn = call and call.base
    assert(fn and fn.body, "VonArmor: loader function missing")
    local probeAliases = {
        G = true, U = true, BX = true, BA = true, BO = true, LS = true,
        RS = true, RL = true, byte = true, char = true, sub = true,
        concat = true, floor = true, tonum = true, typeOf = true,
        TS = true, SL = true, ER = true, DB = true, DU = true,
        GI = true, GH = true, MA = true, TN = true, LR = true,
        P = true, T = true, BY = true, CH = true,
        CC = true, NX = true, IP = true, MT = true, SMF = true, RG = true,
        RSW = true, GF = true, SF = true, BT = true, JIT = true,
        NS = true, NE = true,
    }
    -- Decoder helpers rely on multi-return declarations ProxifyLocals does not
    -- rewrite; keep them native to proxying while NumbersToExpressions still
    -- transforms their constants.
    local decoderKeepFast = {
        u = true, readu32 = true, b85dec = true, lzdec = true, rldec = true,
        outdec = true, decnum = true, decarr = true, deser = true,
    }
    for _, statement in ipairs(fn.body.statements) do
        if statement.kind == AstKind.LocalFunctionDeclaration
            and statement.symbol and statement.symbol.name == "__fp_probe" then
            Source.walk(statement, function(node)
                node.__forkKeepNative = true
            end)
        elseif statement.kind == AstKind.LocalFunctionDeclaration
            and statement.symbol and statement.symbol.name == "__fp_interp" then
            Source.walk(statement, function(node)
                node.__forkKeepFast = true
            end)
        elseif statement.kind == AstKind.LocalFunctionDeclaration
            and statement.symbol and decoderKeepFast[statement.symbol.name] then
            Source.walk(statement, function(node)
                node.__forkKeepFast = true
            end)
        elseif statement.kind == AstKind.LocalVariableDeclaration and statement.symbols then
            for _, symbol in ipairs(statement.symbols) do
                if probeAliases[symbol.name] then
                    statement.__forkKeepProxOnly = true
                    break
                end
            end
        end
        -- Line probes bake in exact line/span values; keep their declarations
        -- and assignments out of post-VM proxy/constant mutation.
        local hit = false
        Source.walk(statement, function(node)
            if node.kind == AstKind.LocalVariableDeclaration and node.symbols then
                for _, s in ipairs(node.symbols) do
                    if s.name and s.name:sub(1, 7) == "__fp_lp" then
                        hit = true
                        break
                    end
                end
            elseif node.kind == AstKind.AssignmentVariable and node.symbol
                and node.symbol.name and node.symbol.name:sub(1, 7) == "__fp_lp" then
                hit = true
            end
        end)
        if hit then
            Source.walk(statement, function(n)
                n.__forkKeepNative = true
            end)
        end
    end

    if pipeline then
        pipeline._forkBitSymbol = nil
        pipeline._forkVmKeySymbol = nil
        pipeline._forkRootKeySymbol = nil
    end
    local bitSymbol = BitProvider.ensure(parsed, pipeline)
    BitProvider.bindSymbol(parsed, bitSymbol, "__FP_BIT__")

    local span = Source.generated("VonArmor")
    for _, statement in ipairs(parsed.body.statements) do
        Source.fill(statement, span)
    end

    if pipeline then
        pipeline._forkVmMeta = {
            seed = opts.vmSeed,
            wireCount = #spec.wires,
            protoCount = encoded.S[1],
            armored = true,
            realChunks = realCount,
            decoyChunks = decoyCount,
            km = km,
            km2 = km2,
            skey = skey,
            lineKey = expectedLineKey,
            lineCoeffs = lineCoeffs,
            stubCount = #stub.chunks,
            probeCount = #probes,
        }
    end
    return parsed
end

return VonArmor
