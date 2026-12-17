-- Eight-register key-derivation mini-VM. The program is serialized to bytes,
-- Base85-encoded with the shuffled alphabet, split into 2-3 chunks and each
-- chunk is Caesar-keyed in alphabet space.

local codec = require("prometheus.von_armor.codec")
local bitops = require("prometheus.bit_provider").ops

local M = {}

local U32 = 4294967296
local MUL_MASK = 1048575

local function u32(v)
    if v < 0 then
        return v + U32
    elseif v >= U32 then
        return v % U32
    end
    return v
end

local function bxor(a, b) return bitops.bxor(a, b) end
local function band(a, b) return bitops.band(a, b) end
local function bor(a, b) return bitops.bor(a, b) end
local function rol(a, b) return bitops.rol(a, b) end

function M.execute(program, regs)
    for i = 1, #program.ops do
        local op = program.ops[i]
        local kind, d, s, imm = op[1], op[2], op[3], op[4]
        if kind == 1 then
            regs[d] = u32(regs[d] + regs[s] + imm)
        elseif kind == 2 then
            regs[d] = u32(bxor(bxor(regs[d], regs[s]), imm))
        elseif kind == 3 then
            local mul = bor(bor(band(imm, MUL_MASK), 1), 65537)
            regs[d] = u32(regs[d] * mul + regs[s])
        elseif kind == 4 then
            regs[d] = u32(rol(regs[d], imm % 32))
        elseif kind == 5 then
            regs[d] = u32(regs[d] - regs[s] + imm)
        elseif kind == 6 then
            local x = bxor(regs[d], regs[s])
            regs[s] = bxor(x, regs[s])
            regs[d] = bxor(x, regs[s])
        elseif kind == 7 then
            regs[d] = u32(regs[d] + regs[s])
        else
            regs[d] = u32(bxor(regs[d], regs[s]))
        end
    end
    return regs
end

function M.newProgram(total, rc, order)
    local init = {}
    for i = 1, 8 do
        init[i] = math.random(0, 4294967295)
    end
    local ops = {}
    local count = math.random(14, 22)
    for i = 1, count do
        local kind = math.random(1, 8)
        local d = math.random(0, 7)
        local s = math.random(0, 6)
        if s >= d then s = s + 1 end
        ops[i] = { kind, d, s, math.random(0, 4294967295) }
    end
    -- Final (4,0,1) swap, additive reg-0 perturbation, (4,1,0) swap.
    ops[#ops + 1] = { 6, 4, 0, 0 }
    ops[#ops + 1] = { 1, 0, 4, math.random(1, 4294967295) }
    ops[#ops + 1] = { 6, 4, 1, 0 }
    return { total = total, rc = rc, order = order, init = init, ops = ops }
end

local function push32(out, value)
    value = u32(value)
    out[#out + 1] = value % 256
    out[#out + 1] = math.floor(value / 256) % 256
    out[#out + 1] = math.floor(value / 65536) % 256
    out[#out + 1] = math.floor(value / 16777216) % 256
end

function M.bytes(program)
    local out = { program.total, program.rc }
    for i = 1, program.rc do
        out[#out + 1] = program.order[i]
    end
    for i = 1, 8 do
        push32(out, program.init[i])
    end
    out[#out + 1] = #program.ops
    for i = 1, #program.ops do
        local op = program.ops[i]
        out[#out + 1] = op[1]
        out[#out + 1] = op[2]
        out[#out + 1] = op[3]
        push32(out, op[4])
    end
    return codec.bytesToString(out)
end

function M.parse(bytes)
    if not bytes then
        return nil
    end
    local pos = 1
    local function take()
        local value = string.byte(bytes, pos)
        pos = pos + 1
        return value
    end
    local function take32()
        local t = { string.byte(bytes, pos, pos + 3) }
        if #t < 4 then
            return nil
        end
        pos = pos + 4
        return t[1] + t[2] * 256 + t[3] * 65536 + t[4] * 16777216
    end
    local total = take()
    local rc = take()
    if not total or not rc or rc < 1 or rc > total then
        return nil
    end
    local order, seen = {}, {}
    for i = 1, rc do
        local value = take()
        if not value or value < 1 or value > total or seen[value] then
            return nil
        end
        seen[value] = true
        order[i] = value
    end
    local init = {}
    for i = 1, 8 do
        local value = take32()
        if not value then
            return nil
        end
        init[i] = value
    end
    local count = take()
    if not count or count < 1 or count > 64 then
        return nil
    end
    local ops = {}
    for i = 1, count do
        local kind = take()
        local d = take()
        local s = take()
        local imm = take32()
        if not kind or not d or not s or not imm then
            return nil
        end
        if kind < 1 or kind > 8 or d > 7 or s > 7 then
            return nil
        end
        ops[i] = { kind, d, s, imm }
    end
    return { total = total, rc = rc, order = order, init = init, ops = ops }
end

-- Split a Base85 string at group boundaries. Only the last chunk may carry a
-- 1..4 char tail, so every chunk decodes independently.
local function splitGroups(encoded, count)
    local groups = math.floor(#encoded / 5)
    local tail = #encoded - groups * 5
    if groups < count then
        count = math.max(1, groups)
    end
    local cuts = {}
    local used = {}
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
    chunks[#chunks + 1] = encoded:sub(start)
    return chunks
end

function M.encode(program, alphabet, map)
    local encoded = codec.base85Encode(M.bytes(program), alphabet, map)
    local count = math.random(2, 3)
    local chunks = splitGroups(encoded, count)
    local keys, steps = {}, {}
    local keyed = {}
    for i = 1, #chunks do
        local key = math.random(0, 84)
        local step = math.random(1, 84)
        keys[i] = key
        steps[i] = step
        local out = {}
        local chunk = chunks[i]
        for j = 1, #chunk do
            local digit = map[chunk:sub(j, j)]
            local shifted = (digit + key + j * step) % 85
            out[j] = alphabet:sub(shifted + 1, shifted + 1)
        end
        keyed[i] = table.concat(out)
    end
    return { chunks = keyed, keys = keys, steps = steps }
end

function M.decode(chunks, keys, steps, alphabet, map)
    local parts = {}
    for i = 1, #chunks do
        local chunk = chunks[i]
        local key, step = keys[i], steps[i]
        local out = {}
        for j = 1, #chunk do
            local digit = map[chunk:sub(j, j)]
            if not digit then
                return nil
            end
            local shifted = (digit - key - j * step) % 85
            out[j] = alphabet:sub(shifted + 1, shifted + 1)
        end
        parts[i] = table.concat(out)
    end
    local bytes = codec.base85Decode(table.concat(parts), alphabet, map)
    return M.parse(bytes)
end

return M
