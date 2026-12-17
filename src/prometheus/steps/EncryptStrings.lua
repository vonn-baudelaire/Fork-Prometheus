-- This Script is Part of the Prometheus Obfuscator by levno-710
--
-- EncryptStrings.lua
--
-- Stateful rolling string cipher with lazy fragment reassembly.

local Step = require("prometheus.step")
local Ast = require("prometheus.ast")
local Parser = require("prometheus.parser")
local Enums = require("prometheus.enums")
local visitast = require("prometheus.visitast")
local util = require("prometheus.util")
local Source = require("prometheus.source")
local hoistVmStrings = require("prometheus.vm.strings")
local BitProvider = require("prometheus.bit_provider")
local AstKind = Ast.AstKind

local EncryptStrings = Step:extend()
EncryptStrings.Description = "Encrypts strings with a stateful rolling multi-stage cipher."
EncryptStrings.Name = "Encrypt Strings"

EncryptStrings.SettingsDescriptor = {
    HoistVmStrings = {type = "boolean", default = false},
    CbcFeedback = {type = "boolean", default = true},
}

local U32 = 4294967296

local function rand32()
    return math.random(0, 65535) * 65536 + math.random(0, 65535)
end

local function randOdd20()
    return math.random(0, 524287) * 2 + 1
end

local function quote(str)
    return '"' .. util.escape(str) .. '"'
end

local function swapNibble(value)
    return math.floor(value / 16) + (value % 16) * 16
end

local function rol8(value, amount)
    local power = 2 ^ amount
    return ((value * power) % 256) + math.floor(value / (256 / power))
end

function EncryptStrings:init(_) end

function EncryptStrings:CreateEncryptionService()
    local ops = BitProvider.ops
    local useCbc = self.CbcFeedback ~= false
    local initialKey = rand32()
    local mul1 = randOdd20()
    local add1 = rand32()
    local mul2 = randOdd20()
    local add2 = rand32()

    local stageKinds = {1, 2, 3, 4, 5}
    util.shuffle(stageKinds)
    for _ = 1, math.random(0, 3) do
        stageKinds[#stageKinds + 1] = math.random(1, 5)
    end
    local stages = {}
    for index, op in ipairs(stageKinds) do
        stages[index] = {
            op = op,
            param = math.random(0, 255),
            shift = math.random(0, 24),
        }
    end

    local state = initialKey

    local function keyByte(mix, stage)
        return ops.band(ops.rshift(mix, stage.shift), 255)
    end

    local function encryptByte(value, mix)
        for _, stage in ipairs(stages) do
            local key = keyByte(mix, stage)
            if stage.op == 1 then
                value = ops.bxor(value, ops.bxor(key, stage.param))
            elseif stage.op == 2 then
                value = (value + key + stage.param) % 256
            elseif stage.op == 3 then
                value = (value - key - stage.param) % 256
            elseif stage.op == 4 then
                value = swapNibble(value)
                value = ops.bxor(value, ops.band(key, 15))
            else
                value = rol8(value, key % 7 + 1)
            end
        end
        return value
    end

    local function encryptPiece(str)
        local output = {}
        local previous = 0
        for index = 1, #str do
            local plain = string.byte(str, index)
            state = (state * mul1 + add1) % U32
            local mix = ops.bxor(state, ops.rshift(state, 16))
            if useCbc then
                mix = ops.bxor(mix, previous)
            end
            local cipher = encryptByte(plain, mix)
            output[index] = string.char(cipher)
            previous = cipher
            state = state + plain + 1
            if state >= U32 then
                state = state - U32
            end
        end
        return table.concat(output)
    end

    local function splitPieces(str)
        local len = #str
        if len <= 12 then
            return {str}
        end
        local count = math.random(2, 4)
        local cuts, seen = {}, {}
        while #cuts < count - 1 do
            local cut = math.random(1, len - 1)
            if not seen[cut] then
                seen[cut] = true
                cuts[#cuts + 1] = cut
            end
        end
        table.sort(cuts)
        local pieces = {}
        local start = 1
        for _, cut in ipairs(cuts) do
            pieces[#pieces + 1] = string.sub(str, start, cut)
            start = cut + 1
        end
        pieces[#pieces + 1] = string.sub(str, start)
        return pieces
    end

    local function encrypt(str)
        local pieces = splitPieces(str)
        local positions = {}
        for index = 1, #pieces do
            positions[index] = index
        end
        util.shuffle(positions)
        local encryptedPieces = {}
        for index = 1, #positions do
            encryptedPieces[index] = encryptPiece(pieces[positions[index]])
        end
        state = (state * mul2 + add2 + #str) % U32
        return {
            pieces = encryptedPieces,
            positions = positions,
        }
    end

    local function inverseStageCode(stage)
        local key = "__fp_band(__fp_rshift(__fp_mix, " .. tostring(stage.shift) .. "), 255)"
        if stage.op == 1 then
            return "__fp_v = __fp_bxor(__fp_v, __fp_bxor(" .. key .. ", " .. tostring(stage.param) .. "))"
        elseif stage.op == 2 then
            return "__fp_v = (__fp_v - " .. key .. " - " .. tostring(stage.param) .. ") % 256"
        elseif stage.op == 3 then
            return "__fp_v = (__fp_v + " .. key .. " + " .. tostring(stage.param) .. ") % 256"
        elseif stage.op == 4 then
            return "__fp_v = __fp_bxor(__fp_v, __fp_band(" .. key .. ", 15)); "
                .. "__fp_v = __fp_floor(__fp_v / 16) + (__fp_v % 16) * 16"
        end
        return "do local __fp_r = " .. key .. " % 7 + 1; local __fp_pw = 2 ^ __fp_r; "
            .. "__fp_v = __fp_floor(__fp_v / __fp_pw) + (__fp_v % __fp_pw) * (256 / __fp_pw) end"
    end

    local function genCode(entries)
        local cbcLine = useCbc and "        __fp_mix = __fp_bxor(__fp_mix, __fp_prev)" or ""
        local entryLiterals = {}
        for index, entry in ipairs(entries) do
            local pieces, positions = {}, {}
            for i, piece in ipairs(entry.pieces) do
                pieces[i] = quote(piece)
            end
            for i, position in ipairs(entry.positions) do
                positions[i] = tostring(position)
            end
            entryLiterals[index] = "{{" .. table.concat(pieces, ",") .. "},{"
                .. table.concat(positions, ",") .. "}}"
        end

        local decryptLines = {}
        for index = #stages, 1, -1 do
            decryptLines[#decryptLines + 1] = "          " .. inverseStageCode(stages[index])
        end

        local code = [==[
local __fp_key = ]==] .. tostring(initialKey) .. [==[
local __fp_state = __fp_key
local __fp_head = 0
local __fp_cache = {}
local __fp_entries = {
]==] .. table.concat(entryLiterals, ",\n") .. [==[

}
local __fp_byte = string.byte
local __fp_char = string.char
local __fp_concat = table.concat
local __fp_floor = math.floor
local __fp_bxor = __FP_BIT__.bxor
local __fp_band = __FP_BIT__.band
local __fp_rshift = __FP_BIT__.rshift
local function __fp_get(__fp_i)
  local __fp_cached = __fp_cache[__fp_i]
  if __fp_cached ~= nil then
    return __fp_cached
  end
  while __fp_head < __fp_i do
    __fp_head = __fp_head + 1
    local __fp_entry = __fp_entries[__fp_head]
    local __fp_pieces = __fp_entry[1]
    local __fp_order = __fp_entry[2]
    local __fp_parts = {}
    for __fp_j = 1, #__fp_pieces do
      local __fp_s = __fp_pieces[__fp_j]
      local __fp_out = {}
      local __fp_prev = 0
      for __fp_q = 1, #__fp_s do
        local __fp_c = __fp_byte(__fp_s, __fp_q)
        __fp_state = (__fp_state * ]==] .. tostring(mul1) .. [==[ + ]==] .. tostring(add1) .. [==[) % 4294967296
        local __fp_mix = __fp_bxor(__fp_state, __fp_rshift(__fp_state, 16))
]==] .. cbcLine .. [==[
        local __fp_v = __fp_c
]==] .. table.concat(decryptLines, "\n") .. [==[

        __fp_out[__fp_q] = __fp_char(__fp_v)
        __fp_prev = __fp_c
        __fp_state = __fp_state + __fp_v + 1
        if __fp_state >= 4294967296 then
          __fp_state = __fp_state - 4294967296
        end
      end
      __fp_parts[__fp_order[__fp_j]] = __fp_concat(__fp_out)
    end
    __fp_cached = __fp_concat(__fp_parts)
    __fp_cache[__fp_head] = __fp_cached
    __fp_state = (__fp_state * ]==] .. tostring(mul2) .. [==[ + ]==] .. tostring(add2) .. [==[ + #__fp_cached) % 4294967296
  end
  return __fp_cache[__fp_i]
end
]==]
        return code
    end

    return {
        encrypt = encrypt,
        genCode = genCode,
    }
end

local function findSymbols(newAst)
    local keySymbol, getSymbol
    Source.walk(newAst, function(node)
        if node.kind == AstKind.LocalVariableDeclaration then
            for _, symbol in ipairs(node.symbols) do
                if symbol.name == "__fp_key" then
                    keySymbol = symbol
                end
            end
        elseif node.kind == AstKind.LocalFunctionDeclaration and node.symbol.name == "__fp_get" then
            getSymbol = node.symbol
        end
    end)
    assert(keySymbol and getSymbol, "EncryptStrings generated symbols were not found")
    return keySymbol, getSymbol
end

function EncryptStrings:apply(ast, pipeline)
    if self.HoistVmStrings then
        hoistVmStrings(ast)
    end

    local ordered, valueToIndex = {}, {}
    visitast(ast, nil, function(node)
        if node.kind == AstKind.StringExpression and not node.__forkKeepNative then
            local value = node.value
            if not valueToIndex[value] then
                ordered[#ordered + 1] = value
                valueToIndex[value] = #ordered
            end
        end
    end)

    local Encryptor = self:CreateEncryptionService()
    local entries = {}
    for index, value in ipairs(ordered) do
        entries[index] = Encryptor.encrypt(value)
    end

    local source = Encryptor.genCode(entries)
    local newAst = Parser:new({ LuaVersion = Enums.LuaVersion.Lua51 }):parse(
        source, Source.internal("EncryptStrings.Decryptor", source))
    local keySymbol, getSymbol = findSymbols(newAst)

    visitast(ast, nil, function(node)
        if node.kind == AstKind.StringExpression and not node.__forkKeepNative then
            return Source.inherit(Ast.FunctionCallExpression(
                Ast.VariableExpression(getSymbol), {
                    Ast.NumberExpression(valueToIndex[node.value]),
                }), node)
        end
    end)

    local bitSymbol = BitProvider.ensure(ast, pipeline)
    BitProvider.bindSymbol(newAst, bitSymbol, "__FP_BIT__")

    local generatedSpan = Source.generated("EncryptStrings")
    local insertAt = 2
    for index, statement in ipairs(newAst.body.statements) do
        Source.fill(statement, generatedSpan)
        table.insert(ast.body.statements, insertAt + index - 1, statement)
    end
    if pipeline then
        pipeline._forkRootKeySymbol = keySymbol
    end
    return ast
end

return EncryptStrings
