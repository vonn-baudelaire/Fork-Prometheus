-- Generates the ForkVM runtime source. The runtime decodes prototypes from a
-- flat integer stream, lazily decrypts basic blocks into flat arrays, and
-- dispatches wire opcodes through a balanced binary search tree.
--
-- The same interpreter body is emitted two ways: as a self-contained legacy
-- script (M.source) and as an embedded function declaration consumed by the
-- armored loader (M.embedded).

local M = {}

local header = [==[
return (function(WD0, SD0, CD0, VK, VK2, ...)
]==]

local body = [==[
local nativeGetfenv, nativeSetfenv = getfenv, setfenv
local nativeUnpack = unpack or table.unpack
local nativeTonumber = __TONUMBER__
local nativePick = __SELECT__
local nativeIpairs = ipairs
local nativeNext = next
local nativeFail = __ERROR__
local BX = __FP_BIT__.bxor
local BA = __FP_BIT__.band
local VK2N = VK2 or VK

local function pack(...)
    return { [__COUNT__] = nativePick("#", ...), ... }
end

local function flat(shards)
    local t, n = {}, 0
    for i = 1, #shards do
        local s = shards[i]
        for j = 1, #s do
            n = n + 1
            t[n] = s[j]
        end
    end
    return t
end

local WD = flat(WD0)
local S = flat(SD0)
local C = flat(CD0)

local SPEC = {}
for i = 1, #WD, 17 do
    local t = {}
    for j = 1, 16 do
        t[j] = WD[i + j]
    end
    SPEC[WD[i]] = t
end

local PROTOS = {}
local pos = 1
local protoCount = S[pos]
pos = pos + 1
local rootId = S[pos]
pos = pos + 1
for i = 1, protoCount do
    local rec = {}
    rec.id = S[pos]
    rec.s = S[pos + 1]
    rec.k0 = S[pos + 2]
    local constKeyStored = S[pos + 3]
    pos = pos + 4
    local constOffset = S[pos]
    local constCount = S[pos + 1]
    pos = pos + 2
    local paramCount = S[pos]
    pos = pos + 1
    rec.p = {}
    for j = 1, paramCount do
        rec.p[j] = { S[pos], S[pos + 1] }
        pos = pos + 2
    end
    rec.v = S[pos] == 1
    pos = pos + 1
    local captureCount = S[pos]
    pos = pos + 1
    rec.cap = {}
    for j = 1, captureCount do
        rec.cap[j] = { S[pos], S[pos + 1] }
        pos = pos + 2
    end
    local childCount = S[pos]
    pos = pos + 1
    rec.ci = {}
    for j = 1, childCount do
        rec.ci[j] = S[pos]
        pos = pos + 1
    end
    local listCount = S[pos]
    pos = pos + 1
    rec.L = {}
    for j = 1, listCount do
        local len = S[pos]
        pos = pos + 1
        local list = {}
        for k = 1, len do
            list[k] = S[pos]
            pos = pos + 1
        end
        rec.L[j] = list
    end
    local blockCount = S[pos]
    pos = pos + 1
    rec.b = {}
    rec.d = {}
    for j = 1, blockCount do
        local storedState = S[pos]
        local rawLen = S[pos + 1]
        pos = pos + 2
        local raw = {}
        for k = 1, rawLen do
            raw[k] = S[pos]
            pos = pos + 1
        end
        rec.b[BX(storedState, VK)] = raw
    end
    rec.ck = BX(constKeyStored, VK)
    rec.co = constOffset
    rec.cn = constCount
    rec.c = nil
    PROTOS[rec.id] = rec
end
for _, rec in pairs(PROTOS) do
    local ch = {}
    for j = 1, #rec.ci do
        ch[j] = PROTOS[rec.ci[j]]
    end
    rec.ch = ch
    rec.ci = nil
end

local function constants(P)
    local c = P.c
    if c ~= nil then
        return c
    end
    local ck = P.ck
    local cp = P.co
    c = {}
    local scaleExp = (ck % 16) + 1
    local invScale = 2 ^ (-scaleExp)
    local negScale = ck - math.floor(ck / 2) * 2 == 1
    for j = 1, P.cn do
        local tag = C[cp]
        cp = cp + 1
        if tag == 1 then
            local code = C[cp]
            local val = C[cp + 1]
            cp = cp + 2
            if code == 1 then
                if negScale then
                    val = -val * invScale
                else
                    val = val * invScale
                end
            end
            c[j] = val
        elseif tag == 2 then
            local len = C[cp]
            cp = cp + 1
            local chars = {}
            local ks = BX(ck, j)
            local kk = VK
            if j - math.floor(j / 2) * 2 == 0 then
                kk = VK2N
            end
            for k = 1, len do
                ks = (ks * __KMUL__ + __KADD__) % __KMOD__
                chars[k] = string.char(BX(BX(C[cp], ks % 256), kk % 256))
                cp = cp + 1
            end
            c[j] = table.concat(chars)
        else
            c[j] = C[cp] == 1
            cp = cp + 1
        end
    end
    P.c = c
    return c
end

local make

local function loop(P, U, Env, R, V)
    local B, D, L = P.b, P.d, P.L
    local K = constants(P)
    local dstate = { __DECOY_STATES__ }
    local dt = 0
    for i = 1, #dstate do
        dt = BX(dt + dstate[i], VK)
    end
    local state = BX(BX(P.s, VK), BX(dt, dt))
    local bkey = BX(P.k0, VK)
    local I, opcode, a, b, c, d, e, f, g, h, x, y, z
    local blk, raw, tn, idx, ks, m, p, o, w, sp, et, k, n
    while true do
        blk = D[state]
        if blk == nil then
            raw = B[state]
            if raw == nil then
                return
            end
            m = #raw
            blk = {}
            ks = BX(bkey, VK)
            for k = 1, 6 do
                ks = (ks * __KMUL__ + __KADD__) % __KMOD__
                blk[k] = BX(raw[k], ks)
            end
            et = {}
            p = 7
            o = 6
            while p <= m do
                ks = (ks * __KMUL__ + __KADD__) % __KMOD__
                w = BX(raw[p], ks)
                p = p + 1
                for idx = 1, 8 do
                    ks = (ks * __KMUL__ + __KADD__) % __KMOD__
                    et[idx] = BX(raw[p], ks)
                    p = p + 1
                end
                sp = SPEC[w]
                if sp == nil then
                    return
                end
                o = o + 1
                blk[o] = w
                o = o + 1
                blk[o] = BX(et[sp[1]], sp[2]) - __BIAS__
                o = o + 1
                blk[o] = BX(et[sp[3]], sp[4]) - __BIAS__
                o = o + 1
                blk[o] = BX(et[sp[5]], sp[6]) - __BIAS__
                o = o + 1
                blk[o] = BX(et[sp[7]], sp[8]) - __BIAS__
                o = o + 1
                blk[o] = BX(et[sp[9]], sp[10]) - __BIAS__
                o = o + 1
                blk[o] = BX(et[sp[11]], sp[12]) - __BIAS__
                o = o + 1
                blk[o] = BX(et[sp[13]], sp[14]) - __BIAS__
                o = o + 1
                blk[o] = BX(et[sp[15]], sp[16]) - __BIAS__
            end
            D[state] = blk
            B[state] = nil
        end
        idx = 7
        n = #blk
        while idx <= n do
            opcode = blk[idx]
            a = blk[idx + 1]
            b = blk[idx + 2]
            c = blk[idx + 3]
            d = blk[idx + 4]
            e = blk[idx + 5]
            f = blk[idx + 6]
            g = blk[idx + 7]
            h = blk[idx + 8]
            idx = idx + 9
__DISPATCH__
            -- Interpreter temporaries must not retain user values across
            -- instructions: a strong reference here defeats weak tables
            -- and GC (e.g. a `while weak[1] do` collection loop would
            -- never terminate). Stock Vmify clears its temps likewise.
            x, y, z, w = nil, nil, nil, nil
        end
        x = R[__SHADOW__] or 0
        if BX(x, x) == 0 then
            R[__SHADOW__] = BX(x + 1, VK % 4096) + 1
        else
            return
        end
        tn = blk[1]
        if tn == 1 then
            state = BX(state, blk[3])
            bkey = BX(bkey, blk[4])
        elseif tn == 2 then
            x = R[blk[2]]
            R[blk[2]] = nil
            if not x then
                state = BX(state, blk[3])
                bkey = BX(bkey, blk[4])
            else
                state = BX(state, blk[5])
                bkey = BX(bkey, blk[6])
            end
        elseif tn == 3 then
            x = R[blk[2]]
            R[blk[2]] = nil
            if x then
                state = BX(state, blk[3])
                bkey = BX(bkey, blk[4])
            else
                state = BX(state, blk[5])
                bkey = BX(bkey, blk[6])
            end
        elseif tn == 4 then
            state = BX(state, blk[5])
            bkey = BX(bkey, blk[6])
        else
            return
        end
        -- The terminator condition value must not be retained into the
        -- next block (weak-table/GC semantics, see dispatch clear above).
        x = nil
    end
end

local function start(P, U, Env, ...)
    local R
    local params = P.p
    local V
    if not P.v and #params <= 3 then
        R = {}
        local argc = nativePick("#", ...)
        for i = 1, #params do
            local param = params[i]
            local value
            if i <= argc then
                value = nativePick(i, ...)
            end
            if param[2] == 1 then
                R[param[1]] = { value }
            else
                R[param[1]] = value
            end
        end
    else
        local incoming = pack(...)
        R = {}
        for i = 1, #params do
            local param = params[i]
            local value = incoming[i]
            if param[2] == 1 then
                R[param[1]] = { value }
            else
                R[param[1]] = value
            end
        end
        V = { [__COUNT__] = 0 }
        if P.v then
            local first = #params + 1
            if incoming[__COUNT__] > #params then
                V[__COUNT__] = incoming[__COUNT__] - #params
            end
            for i = 1, V[__COUNT__] do
                V[i] = incoming[first + i - 1]
            end
        end
        incoming = nil
    end
    return loop(P, U, Env, R, V)
end

make = function(P, U, inheritedEnv)
    local wrapper
    if nativeGetfenv and nativeSetfenv then
        wrapper = function(...)
            local Env = nativeGetfenv(1)
            return start(P, U, Env, ...)
        end
        nativeSetfenv(wrapper, inheritedEnv)
    else
        wrapper = function(...)
            return start(P, U, inheritedEnv, ...)
        end
    end
    return wrapper
end

local entryEnv = nativeGetfenv and nativeGetfenv(1) or _ENV or _G
return make(PROTOS[rootId], {}, entryEnv)(...)
]==]

local footer = [==[
end)(__WDSHARDS__, __SDSHARDS__, __CDSHARDS__, __fp_vm_key, __VK2__, ...)
]==]

function M.dispatch(spec, countKey)
    local entries = {}
    for _, wire in ipairs(spec.wires) do
        local ok, rendered = pcall(function()
            return (wire.body:gsub("__COUNT_KEY__", tostring(countKey)):gsub("__COUNT__", tostring(countKey)))
        end)
        assert(ok, "ForkVM: failed to render handler for " .. tostring(wire.name))
        entries[#entries + 1] = { id = wire.id, body = rendered }
    end
    table.sort(entries, function(left, right)
        return left.id < right.id
    end)
    local function indent(source, prefix)
        return prefix .. source:gsub("\n", "\n" .. prefix)
    end
    local function emit(first, last, depth)
        local prefix = string.rep("    ", depth)
        if first == last then
            local entry = entries[first]
            return prefix .. "if opcode == " .. tostring(entry.id) .. " then\n"
                .. indent(entry.body, prefix .. "    ") .. "\n"
                .. prefix .. "else\n"
                .. prefix .. "    return\n"
                .. prefix .. "end"
        end
        local middle = math.floor((first + last) / 2)
        local split = entries[middle + 1].id
        return prefix .. "if opcode < " .. tostring(split) .. " then\n"
            .. emit(first, middle, depth + 1) .. "\n"
            .. prefix .. "else\n"
            .. emit(middle + 1, last, depth + 1) .. "\n"
            .. prefix .. "end"
    end
    assert(#entries > 0, "ForkVM: no wire handlers")
    return emit(1, #entries, 0)
end

function M.num(value)
    if value == math.floor(value) and value > -1e15 and value < 1e15 then
        return string.format("%.0f", value)
    end
    return string.format("%.17g", value)
end

function M.shards(values)
    local count = math.min(5, math.max(1, math.ceil(#values / 3000)))
    local parts = {}
    for i = 1, count do
        local first = math.floor((i - 1) * #values / count) + 1
        local last = math.floor(i * #values / count)
        local chunk = {}
        for j = first, last do
            chunk[#chunk + 1] = M.num(values[j])
        end
        parts[i] = "{" .. table.concat(chunk, ",") .. "}"
    end
    return "{" .. table.concat(parts, ",") .. "}"
end

local function decoyStates()
    local count = math.random(3, 5)
    local parts = {}
    for i = 1, count do
        parts[i] = tostring(math.random(1, 65535))
    end
    return table.concat(parts, ",")
end

local function render(template, spec, opts, mode)
    local select = mode == "embedded" and "NS" or "select"
    local fail = mode == "embedded" and "NE" or "error"
    local shadow = tostring(spec.shadow)
    local states = decoyStates()
    local rendered = template:gsub("__DISPATCH__", function()
        return M.dispatch(spec, opts.countKey)
    end)
    rendered = rendered:gsub("__KMUL__", function() return M.num(opts.kmul) end)
    rendered = rendered:gsub("__KADD__", function() return M.num(opts.kadd) end)
    rendered = rendered:gsub("__KMOD__", function() return M.num(opts.kmod) end)
    rendered = rendered:gsub("__BIAS__", function() return M.num(opts.bias) end)
    rendered = rendered:gsub("__COUNT__", function() return M.num(opts.countKey) end)
    rendered = rendered:gsub("__SELECT__", function() return select end)
    rendered = rendered:gsub("__ERROR__", function() return fail end)
    rendered = rendered:gsub("__SHADOW__", function() return shadow end)
    rendered = rendered:gsub("__DECOY_STATES__", function() return states end)
    local tonumberExpr = mode == "embedded" and "TN"
        or "(getfenv and getfenv(0) or _G)[string.char(116,111,110,117,109,98,101,114)]"
    rendered = rendered:gsub("__TONUMBER__", function() return tonumberExpr end)
    return rendered
end

function M.source(spec, encoded, opts)
    local rendered = render(header .. body .. footer, spec, opts, "legacy")
    rendered = rendered:gsub("__VK2__", function() return "__fp_vm_key" end)
    rendered = rendered:gsub("__WDSHARDS__", function() return M.shards(encoded.WD) end)
    rendered = rendered:gsub("__SDSHARDS__", function() return M.shards(encoded.S) end)
    rendered = rendered:gsub("__CDSHARDS__", function() return M.shards(encoded.C) end)
    return "local __fp_vm_key = " .. M.num(opts.vmSeed) .. "\n" .. rendered
end

function M.embedded(spec, opts)
    local rendered = render(body, spec, opts, "embedded")
    return "local function __fp_interp(WD0, SD0, CD0, VK, VK2, ...)\n"
        .. rendered .. "\nend\n"
end

return M
