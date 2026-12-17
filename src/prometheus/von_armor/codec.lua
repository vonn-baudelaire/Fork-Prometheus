-- Binary container for the armored ForkVM stream: tagged-number serialization,
-- shuffled Base85, LZ77/RLE compression, xorshift outer stream and an LCG
-- string stub. Host-side encoders mirror the generated runtime decoders.

local bitops = require("prometheus.bit_provider").ops
local util = require("prometheus.util")

local M = {}

local U32 = 4294967296
local BIAS = 1048576

local function u32(v)
    if v < 0 then
        return v + U32
    elseif v >= U32 then
        return v % U32
    end
    return v
end

M.u32 = u32

local function bxor(a, b) return bitops.bxor(a, b) end
local function band(a, b) return bitops.band(a, b) end
local function bor(a, b) return bitops.bor(a, b) end
local function lshift(a, b) return bitops.lshift(a, b) end
local function rshift(a, b) return bitops.rshift(a, b) end

M.bxor, M.band, M.bor = bxor, band, bor

local function bytesToString(bytes, count)
    local parts = {}
    local n = count or #bytes
    for i = 1, n, 2000 do
        parts[#parts + 1] = string.char(unpack(bytes, i, math.min(i + 1999, n)))
    end
    return table.concat(parts)
end

M.bytesToString = bytesToString

local function stringToBytes(str)
    local bytes = {}
    for i = 1, #str do
        bytes[i] = string.byte(str, i)
    end
    return bytes
end

-- Tagged numbers: 0 u32, 1 i32, 2 decimal, 3 NaN, 4 +Inf, 5 -Inf.
local function encodeNumber(value)
    if value ~= value then
        return string.char(3)
    end
    if value == math.huge then
        return string.char(4)
    end
    if value == -math.huge then
        return string.char(5)
    end
    if value == math.floor(value) then
        if value >= 0 and value <= 4294967295 then
            return string.char(0, value % 256, math.floor(value / 256) % 256,
                math.floor(value / 65536) % 256, math.floor(value / 16777216) % 256)
        elseif value >= -2147483648 and value < 0 then
            local x = value + U32
            return string.char(1, x % 256, math.floor(x / 256) % 256,
                math.floor(x / 65536) % 256, math.floor(x / 16777216) % 256)
        end
    end
    local text = string.format("%.17g", value)
    return string.char(2, #text) .. text
end

local function encodeArray(values)
    local count = #values
    local parts = {
        string.char(count % 256, math.floor(count / 256) % 256,
            math.floor(count / 65536) % 256, math.floor(count / 16777216) % 256),
    }
    for i = 1, count do
        parts[#parts + 1] = encodeNumber(values[i])
    end
    return table.concat(parts)
end

function M.serialize(encoded)
    return encodeArray(encoded.WD) .. encodeArray(encoded.S) .. encodeArray(encoded.C)
end

-- Base85 over a shuffled printable alphabet. Groups of 4 bytes become 5 chars;
-- the tail keeps len-1 chars.
local SAFE = "!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~"

function M.alphabet()
    local chars = {}
    for i = 1, #SAFE do
        chars[i] = SAFE:sub(i, i)
    end
    util.shuffle(chars)
    local out = {}
    for i = 1, 85 do
        out[i] = chars[i]
    end
    return table.concat(out)
end

function M.alphabetMap(alphabet)
    local map = {}
    for i = 1, #alphabet do
        map[alphabet:sub(i, i)] = i - 1
    end
    return map
end

function M.base85Encode(str, alphabet, map)
    map = map or M.alphabetMap(alphabet)
    local out = {}
    local i = 1
    while i <= #str do
        local take = math.min(4, #str - i + 1)
        local b1 = string.byte(str, i)
        local b2 = string.byte(str, i + 1) or 0
        local b3 = string.byte(str, i + 2) or 0
        local b4 = string.byte(str, i + 3) or 0
        local value = b1 * 16777216 + b2 * 65536 + b3 * 256 + b4
        local digits = {}
        for j = 1, 5 do
            digits[j] = value % 85
            value = math.floor(value / 85)
        end
        for j = 1, take + 1 do
            local d = digits[6 - j]
            out[#out + 1] = alphabet:sub(d + 1, d + 1)
        end
        i = i + 4
    end
    return table.concat(out)
end

function M.base85Decode(str, alphabet, map)
    map = map or M.alphabetMap(alphabet)
    local out = {}
    local i = 1
    while i <= #str do
        local take = math.min(5, #str - i + 1)
        if take < 2 then
            return nil
        end
        local value = 0
        for j = 0, take - 1 do
            local digit = map[str:sub(i + j, i + j)]
            if not digit then
                return nil
            end
            value = value * 85 + digit
        end
        for _ = 1, 5 - take do
            value = value * 85
        end
        -- Tail groups drop low base85 digits; round up to the zero-padded
        -- byte boundary so the retained bytes match the encoder exactly.
        local unit = 1
        for _ = 1, 5 - take do
            unit = unit * 256
        end
        if unit > 1 then
            value = math.floor((value + unit - 1) / unit) * unit
        end
        local b1 = math.floor(value / 16777216) % 256
        local b2 = math.floor(value / 65536) % 256
        local b3 = math.floor(value / 256) % 256
        local b4 = value % 256
        out[#out + 1] = string.char(b1)
        if take >= 3 then out[#out + 1] = string.char(b2) end
        if take >= 4 then out[#out + 1] = string.char(b3) end
        if take >= 5 then out[#out + 1] = string.char(b4) end
        i = i + take
    end
    return table.concat(out)
end

-- LZ77: 0,len,bytes literal run; 1,offHi,offLo,lenHi,lenLo match.
function M.lzEncode(str)
    local n = #str
    local b = stringToBytes(str)
    local out = {}
    local literal = {}

    local function flush()
        if #literal == 0 then
            return
        end
        out[#out + 1] = string.char(0, #literal)
        out[#out + 1] = string.char(unpack(literal))
        literal = {}
    end

    local head, prev = {}, {}
    local function keyAt(i)
        return b[i] * 65536 + b[i + 1] * 256 + b[i + 2]
    end
    local function insert(i)
        if i + 2 <= n then
            local key = keyAt(i)
            prev[i] = head[key]
            head[key] = i
        end
    end

    local i = 1
    while i <= n do
        local bestLen, bestOff = 0, 0
        if i + 2 <= n then
            local candidate = head[keyAt(i)]
            local chain = 0
            while candidate and i - candidate <= 65535 and chain < 32 do
                local length = 0
                while length < 65535 and i + length <= n
                    and b[candidate + length] == b[i + length] do
                    length = length + 1
                end
                if length > bestLen then
                    bestLen, bestOff = length, i - candidate
                end
                candidate = prev[candidate]
                chain = chain + 1
            end
        end
        if bestLen >= 4 then
            flush()
            out[#out + 1] = string.char(1, math.floor(bestOff / 256), bestOff % 256,
                math.floor(bestLen / 256), bestLen % 256)
            for k = i, i + bestLen - 1 do
                insert(k)
            end
            i = i + bestLen
        else
            literal[#literal + 1] = b[i]
            if #literal == 255 then
                flush()
            end
            insert(i)
            i = i + 1
        end
    end
    flush()
    return table.concat(out)
end

function M.lzDecode(str)
    local out, n = {}, 0
    local i = 1
    while i <= #str do
        local token = string.byte(str, i)
        i = i + 1
        if token == 0 then
            local length = string.byte(str, i)
            i = i + 1
            if not length then return nil end
            for _ = 1, length do
                local value = string.byte(str, i)
                i = i + 1
                if not value then return nil end
                n = n + 1
                out[n] = string.char(value)
            end
        elseif token == 1 then
            local hi, lo = string.byte(str, i), string.byte(str, i + 1)
            local lh, ll = string.byte(str, i + 2), string.byte(str, i + 3)
            if not ll then return nil end
            i = i + 4
            local offset = hi * 256 + lo
            local length = lh * 256 + ll
            local start = n - offset + 1
            if start < 1 then return nil end
            for k = 0, length - 1 do
                local value = out[start + k]
                if value == nil then return nil end
                n = n + 1
                out[n] = value
            end
        else
            return nil
        end
    end
    return table.concat(out)
end

function M.rleEncode(str, esc)
    local b = stringToBytes(str)
    local out = {}
    local i = 1
    local n = #b
    while i <= n do
        local value = b[i]
        local j = i + 1
        while j <= n and b[j] == value and j - i < 255 do
            j = j + 1
        end
        local count = j - i
        if count >= 3 or value == esc then
            out[#out + 1] = string.char(esc, count, value)
        else
            for _ = 1, count do
                out[#out + 1] = string.char(value)
            end
        end
        i = j
    end
    return table.concat(out)
end

function M.rleDecode(str, esc)
    local out, n = {}, 0
    local i = 1
    while i <= #str do
        local value = string.byte(str, i)
        i = i + 1
        if value == esc then
            local count = string.byte(str, i)
            local byte = str:sub(i + 1, i + 1)
            if not count or byte == "" then return nil end
            i = i + 2
            for _ = 1, count do
                n = n + 1
                out[n] = byte
            end
        else
            n = n + 1
            out[n] = string.char(value)
        end
    end
    return table.concat(out)
end

-- Compression: choose the smallest of raw / LZ77 / RLE+LZ77. The three mode
-- tags are random bytes; esc is the RLE escape byte.
function M.compress(str, esc)
    local lz = M.lzEncode(str)
    local rle = M.rleEncode(str, esc)
    local rlelz = M.lzEncode(rle)
    local mode, data = 1, str
    if #lz < #data then
        mode, data = 2, lz
    end
    if #rlelz < #data then
        mode, data = 3, rlelz
    end
    return { mode = mode, data = data, esc = esc }
end

function M.decompress(payload, mode, esc)
    if mode == 1 then
        return payload
    elseif mode == 2 then
        return M.lzDecode(payload)
    elseif mode == 3 then
        return M.rleDecode(M.lzDecode(payload), esc)
    end
    return nil
end

local TRIPLES = {
    { 13, 17, 5 }, { 7, 9, 8 }, { 7, 9, 13 },
    { 5, 17, 13 }, { 15, 17, 13 }, { 3, 13, 7 },
}

function M.outerParams(seed)
    local triple = TRIPLES[math.random(1, #TRIPLES)]
    return {
        a = triple[1],
        b = triple[2],
        c = triple[3],
        op = math.random(1, 3),
        cbc = math.random(0, 1),
        seed = u32(seed),
    }
end

local function xorshift(state, params)
    state = u32(bxor(state, lshift(state, params.a)))
    state = u32(bxor(state, rshift(state, params.b)))
    state = u32(bxor(state, lshift(state, params.c)))
    return state
end

function M.outerEncode(str, params)
    local out = {}
    local state = u32(params.seed)
    local previous = 0
    for i = 1, #str do
        state = xorshift(state, params)
        local key = state % 256
        if params.cbc == 1 then
            key = bxor(key, previous)
        end
        local plain = string.byte(str, i)
        local cipher
        if params.op == 1 then
            cipher = bxor(plain, key)
        elseif params.op == 2 then
            cipher = (plain + key) % 256
        else
            cipher = (plain - key) % 256
        end
        out[i] = string.char(cipher)
        previous = plain
    end
    return table.concat(out)
end

function M.outerDecode(str, params)
    local out = {}
    local state = u32(params.seed)
    local previous = 0
    for i = 1, #str do
        state = xorshift(state, params)
        local key = state % 256
        if params.cbc == 1 then
            key = bxor(key, previous)
        end
        local cipher = string.byte(str, i)
        local plain
        if params.op == 1 then
            plain = bxor(cipher, key)
        elseif params.op == 2 then
            plain = (cipher - key) % 256
        else
            plain = (cipher + key) % 256
        end
        out[i] = string.char(plain)
        previous = plain
    end
    return table.concat(out)
end

function M.checksum(str, key)
    local sum = 0
    for i = 1, #str do
        sum = (sum + string.byte(str, i)) % U32
    end
    return bxor(sum, key)
end

function M.decoyHash(chunks, realSet)
    local hash = 0
    for i, chunk in pairs(chunks) do
        if not realSet[i] and chunk then
            for j = 1, #chunk do
                hash = (hash + string.byte(chunk, j) * (i * 7 + j)) % U32
            end
        end
    end
    return hash
end

-- LCG string stub. Every byte is emitted as a decimal escape so ciphertext
-- cannot accidentally spell a probe keyword.
local STUB_MOD = 2097152
local STUB_STEP = 7919

function M.stubEncode(strings, seed, mul, add)
    local chunks = {}
    for i = 1, #strings do
        local state = (seed + i * STUB_STEP) % STUB_MOD
        local out = {}
        local plain = strings[i]
        for j = 1, #plain do
            state = (state * mul + add) % STUB_MOD
            out[j] = string.char(bxor(string.byte(plain, j), state % 256))
        end
        chunks[i] = table.concat(out)
    end
    return { chunks = chunks, seed = seed, mul = mul, add = add,
        mod = STUB_MOD, step = STUB_STEP }
end

function M.stubDecode(stub, index)
    local chunk = stub.chunks[index]
    local state = (stub.seed + index * stub.step) % stub.mod
    local out = {}
    for j = 1, #chunk do
        state = (state * stub.mul + stub.add) % stub.mod
        out[j] = string.char(bxor(string.byte(chunk, j), state % 256))
    end
    return table.concat(out)
end

function M.escapeAll(str)
    local out = {}
    for i = 1, #str do
        out[i] = string.format("\\%03d", string.byte(str, i))
    end
    return table.concat(out)
end

M.BIAS = BIAS
M.TRIPLES = TRIPLES

-- Generated decoder source. The loader defines u/BX/BA/BO/LS/RS/RL/byte/char/
-- sub/concat/floor/tonum before this block is inserted.
M.decoderSource = [==[
local function readu32(s, p)
    local b1, b2, b3, b4 = byte(s, p, p + 3)
    if not b4 then return nil end
    return b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
end
local function b85dec(s, al, am)
    local out, n = {}, 0
    local i, len = 1, #s
    while i <= len do
        local take = len - i + 1
        if take > 5 then take = 5 end
        if take < 2 then return nil end
        local value = 0
        for j = 0, take - 1 do
            local digit = am[string.sub(s, i + j, i + j)]
            if not digit then return nil end
            value = value * 85 + digit
        end
        for j = 1, 5 - take do value = value * 85 end
        local unit = 1
        for j = 1, 5 - take do unit = unit * 256 end
        if unit > 1 then value = floor((value + unit - 1) / unit) * unit end
        local b1 = floor(value / 16777216) % 256
        local b2 = floor(value / 65536) % 256
        local b3 = floor(value / 256) % 256
        local b4 = value % 256
        n = n + 1; out[n] = char(b1)
        if take >= 3 then n = n + 1; out[n] = char(b2) end
        if take >= 4 then n = n + 1; out[n] = char(b3) end
        if take >= 5 then n = n + 1; out[n] = char(b4) end
        i = i + take
    end
    return concat(out)
end
local function lzdec(s)
    local out, n = {}, 0
    local i, len = 1, #s
    while i <= len do
        local token = byte(s, i); i = i + 1
        if token == 0 then
            local length = byte(s, i); i = i + 1
            if not length then return nil end
            for k = 1, length do
                local value = byte(s, i); i = i + 1
                if not value then return nil end
                n = n + 1; out[n] = char(value)
            end
        elseif token == 1 then
            local hi, lo = byte(s, i), byte(s, i + 1)
            local lh, ll = byte(s, i + 2), byte(s, i + 3)
            if not ll then return nil end
            i = i + 4
            local offset = hi * 256 + lo
            local length = lh * 256 + ll
            local start = n - offset + 1
            if start < 1 then return nil end
            for k = 0, length - 1 do
                local value = out[start + k]
                if value == nil then return nil end
                n = n + 1; out[n] = value
            end
        else
            return nil
        end
    end
    return concat(out)
end
local function rldec(s, esc)
    local out, n = {}, 0
    local i, len = 1, #s
    while i <= len do
        local value = byte(s, i); i = i + 1
        if value == esc then
            local count = byte(s, i)
            local one = sub(s, i + 1, i + 1)
            if not count or one == "" then return nil end
            i = i + 2
            for k = 1, count do n = n + 1; out[n] = one end
        else
            n = n + 1; out[n] = char(value)
        end
    end
    return concat(out)
end
local function outdec(s, key, a, b, c, op, cbc)
    local out, n = {}, 0
    local state = u(key)
    local previous = 0
    for i = 1, #s do
        state = u(BX(state, LS(state, a)))
        state = u(BX(state, RS(state, b)))
        state = u(BX(state, LS(state, c)))
        local k = state % 256
        if cbc == 1 then k = BX(k, previous) end
        local cipher = byte(s, i)
        local plain
        if op == 1 then plain = BX(cipher, k)
        elseif op == 2 then plain = (cipher - k) % 256
        else plain = (cipher + k) % 256 end
        n = n + 1; out[n] = char(plain)
        previous = plain
    end
    return concat(out)
end
local function decnum(s, p)
    local tag = byte(s, p)
    if not tag then return nil, p end
    p = p + 1
    if tag == 0 then
        local value = readu32(s, p)
        if not value then return nil, p end
        return value, p + 4
    elseif tag == 1 then
        local value = readu32(s, p)
        if not value then return nil, p end
        if value >= 2147483648 then value = value - 4294967296 end
        return value, p + 4
    elseif tag == 2 then
        local length = byte(s, p)
        if not length or p + length > #s then return nil, p end
        return tonum(sub(s, p + 1, p + length)), p + 1 + length
    elseif tag == 3 then
        return 0 / 0, p
    elseif tag == 4 then
        return math.huge, p
    elseif tag == 5 then
        return -math.huge, p
    end
    return nil, p
end
local function decarr(s, p)
    local count = readu32(s, p)
    if not count then return nil, p end
    p = p + 4
    if count > #s then return nil, p end
    local arr = {}
    for i = 1, count do
        local value
        value, p = decnum(s, p)
        if value == nil then return nil, p end
        arr[i] = value
    end
    return arr, p
end
local function deser(s)
    local wd, p = decarr(s, 1)
    if not wd then return nil end
    local sd
    sd, p = decarr(s, p)
    if not sd then return nil end
    local cd
    cd, p = decarr(s, p)
    if not cd then return nil end
    if p ~= #s + 1 then return nil end
    return wd, sd, cd
end
]==]

return M
