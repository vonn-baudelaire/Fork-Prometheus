-- Emits the armored loader: STUB-decrypted globals, probe fold, mini-VM key
-- derivation, decoy-hash fold, Base85 gather, outer-stream decode, compression
-- decode, checksum verification and the embedded ForkVM interpreter.

local codec = require("prometheus.von_armor.codec")
local util = require("prometheus.util")

local M = {}

local function quote(str)
    return '"' .. util.escape(str) .. '"'
end

local function list(values, fmt)
    local parts = {}
    for i = 1, #values do
        parts[i] = fmt(values[i])
    end
    return table.concat(parts, ",")
end

local function number(value)
    return string.format("%.17g", value)
end

local template = [==[
return (function(...)
local G = getfenv and getfenv(0) or _G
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
local typeOf = type
local function u(v)
    if v < 0 then return v + U end
    if v >= U then return v % U end
    return v
end
local SK = { __STUB__ }
local SM = __STUB_MUL__
local SA = __STUB_ADD__
local SD = __STUB_SEED__
local SMD = __STUB_MOD__
local SST = __STUB_STEP__
local function DS(i)
    local c = SK[i]
    local st = (SD + i * SST) % SMD
    local o = {}
    for j = 1, #c do
        st = (st * SM + SA) % SMD
        o[j] = char(BX(byte(c, j), st % 256))
    end
    return concat(o)
end
local TS = G[DS(1)]
local SL = G[DS(2)]
local ER = G[DS(3)]
local DB = G[DS(4)]
local DU = string[DS(5)]
local GI = DS(6)
local GH = DS(7)
local MA = string[DS(8)]
local TN = G[DS(9)]
local LR = DS(10)
local tonum = TN
local P = pcall
local T = typeOf
local BY = string.byte
local CH = string.char
local CC = table.concat
local NX = next
local IP = ipairs
local MT = getmetatable
local SMF = setmetatable
local RG = rawget
local RSW = rawset
local GF = getfenv
local SF = setfenv
local BT = G["bit"]
local JIT = G["jit"]
local NS = SL
local NE = ER
local __fp_lp1v, __fp_lp1m = P(ER, "", 2)
local __fp_lp1q, __fp_lp1x = P(function() return TN(MA(__fp_lp1m or "", LR)) end)
__fp_lp1v = (__fp_lp1q and __fp_lp1x ~= nil and __fp_lp1x ~= 0) and __fp_lp1x or 1
__PROBE__
__DECODER__
local PMUL = { __PMUL__ }
local PADD = { __PADD__ }
local function parseProg(bytes)
    local p = 1
    local total = byte(bytes, p); p = p + 1
    local rc = byte(bytes, p); p = p + 1
    if not total or not rc or rc < 1 or rc > total then return nil end
    local order, seen = {}, {}
    for i = 1, rc do
        local v = byte(bytes, p); p = p + 1
        if not v or v < 1 or v > total or seen[v] then return nil end
        seen[v] = true
        order[i] = v
    end
    local init = {}
    for i = 1, 8 do
        local v = readu32(bytes, p)
        if not v then return nil end
        p = p + 4
        init[i] = v
    end
    local count = byte(bytes, p); p = p + 1
    if not count or count < 1 or count > 64 then return nil end
    local ops = {}
    for i = 1, count do
        local kind = byte(bytes, p)
        local d = byte(bytes, p + 1)
        local s = byte(bytes, p + 2)
        if not s then return nil end
        local imm = readu32(bytes, p + 3)
        if not imm then return nil end
        if kind < 1 or kind > 8 or d > 7 or s > 7 then return nil end
        ops[i] = { kind, d, s, imm }
        p = p + 7
    end
    return { total = total, rc = rc, order = order, init = init, ops = ops }
end
local function runProg(r, ops)
    for i = 1, #ops do
        local o = ops[i]
        local kind, d, s, imm = o[1], o[2], o[3], o[4]
        if kind == 1 then r[d] = u(r[d] + r[s] + imm)
        elseif kind == 2 then r[d] = u(BX(BX(r[d], r[s]), imm))
        elseif kind == 3 then r[d] = u(r[d] * BO(BO(BA(imm, 1048575), 1), 65537) + r[s])
        elseif kind == 4 then r[d] = u(RL(r[d], imm % 32))
        elseif kind == 5 then r[d] = u(r[d] - r[s] + imm)
        elseif kind == 6 then
            local x = BX(r[d], r[s])
            r[s] = BX(x, r[s])
            r[d] = BX(x, r[s])
        elseif kind == 7 then r[d] = u(r[d] + r[s])
        else r[d] = u(BX(r[d], r[s])) end
    end
    return r
end
local AL = __ALPHABET__
local AM = {}
for i = 1, #AL do AM[sub(AL, i, i)] = i - 1 end
local CHN = { __CHUNKS__ }
local PC = { __PCHUNKS__ }
local PK = { __PKEYS__ }
local PS = { __PSTEPS__ }
local pp = {}
for i = 1, #PC do
    local s = PC[i]
    local key = PK[i]
    local step = PS[i]
    local o = {}
    for j = 1, #s do
        local d = AM[sub(s, j, j)]
        if not d then return end
        local shifted = (d - key - j * step) % 85
        o[j] = sub(AL, shifted + 1, shifted + 1)
    end
    pp[i] = concat(o)
end
local prog = b85dec(concat(pp), AL, AM)
if not prog then return end
local PGM = parseProg(prog)
if not PGM or PGM.total ~= #CHN then return end
local phd = 0
for j = 1, #prog do phd = u(phd + byte(prog, j) * j) end
local order, init, ops = PGM.order, PGM.init, PGM.ops
local realSet = {}
for i = 1, #order do realSet[order[i]] = true end
local hd = 0
for i = 1, #CHN do
    if not realSet[i] then
        local s = CHN[i]
        for j = 1, #s do
            hd = u(hd + byte(s, j) * (i * 7 + j))
        end
    end
end
local PR = __fp_probe()
local R = {}
for i = 0, 7 do R[i] = init[i + 1] end
for i = 1, #PR do
    local slot = (i - 1) % 3
    R[slot] = u(R[slot] + PR[i] * PMUL[i] + PADD[i])
end
R[0] = u(R[0] + hd + phd)
R[1] = u(R[1] + hd + phd)
R = runProg(R, ops)
local skey, km, km2 = R[0], u(R[1] + 3 * R[2] + 5 * R[3] + 7 * R[4] + 11 * R[5] + 13 * R[6] + 17 * R[7]), u(R[0] + 3 * R[2] + 5 * R[4] + 7 * R[6])
if skey == 0 then skey = 1 end
if km == 0 then km = 1 end
if km2 == 0 then km2 = 1 end
local __fp_lp2v, __fp_lp2m = P(ER, "", 2)
local __fp_lp2q, __fp_lp2x = P(function() return TN(MA(__fp_lp2m or "", LR)) end)
__fp_lp2v = (__fp_lp2q and __fp_lp2x ~= nil and __fp_lp2x ~= 0) and __fp_lp2x or 1
local parts = {}
for i = 1, #order do
    local s = CHN[order[i]]
    if not s then return end
    local d = b85dec(s, AL, AM)
    if not d then return end
    parts[i] = d
end
local enc = concat(parts)
local Z = outdec(enc, skey, __OA__, __OB__, __OC__, __OOP__, __OCBC__)
if not Z then return end
local tag = byte(Z, 1)
local body = sub(Z, 2)
local payload
if tag == __T1__ then
    payload = body
elseif tag == __T2__ then
    payload = lzdec(body)
elseif tag == __T3__ then
    local mid = lzdec(body)
    if mid then payload = rldec(mid, __RESC__) end
else
    return
end
if not payload then return end
local stored = readu32(payload, 1)
if not stored then return end
local bin = sub(payload, 5)
local __fp_lp3v, __fp_lp3m = P(ER, "", 2)
local __fp_lp3q, __fp_lp3x = P(function() return TN(MA(__fp_lp3m or "", LR)) end)
__fp_lp3v = (__fp_lp3q and __fp_lp3x ~= nil and __fp_lp3x ~= 0) and __fp_lp3x or 1
local __fp_lp3sq, __fp_lp3si = P(DB and DB[GI] or typeOf, 2, "S")
local __fp_lps = 1
if __fp_lp3sq and __fp_lp3si then
    local __fp_lp3a = __fp_lp3si.linedefined or 0
    local __fp_lp3b = __fp_lp3si.lastlinedefined or 0
    if __fp_lp3a > 0 and __fp_lp3b >= __fp_lp3a then
        __fp_lps = __fp_lp3b - __fp_lp3a + 1
    end
end
local __fp_kline = u(__fp_lp1v * __LC1__ + __fp_lp2v * __LC2__ + __fp_lp3v * __LC3__ + __fp_lps * __LC4__ + __LC5__)
if __fp_kline == 0 then __fp_kline = 1 end
km = u(km + __fp_kline)
km2 = u(km2 + __fp_kline)
if km == 0 then km = 1 end
if km2 == 0 then km2 = 1 end
local sum = 0
for i = 1, #bin do sum = u(sum + byte(bin, i)) end
local clean = u(BX(sum, km)) == stored
if not clean then
    km = BX(km, 1)
    km2 = BX(km2, 1)
end
local D = { deser(bin) }
local wd, sd, cd = D[1], D[2], D[3]
if not clean or not wd then return end
__INTERP__
CHN = nil
PC = nil
PK = nil
PS = nil
pp = nil
prog = nil
PGM = nil
order = nil
init = nil
ops = nil
PR = nil
R = nil
Z = nil
payload = nil
bin = nil
parts = nil
enc = nil
AM = nil
AL = nil
SK = nil
PMUL = nil
PADD = nil
collectgarbage("collect")
return __fp_interp({ wd }, { sd }, { cd }, km, km2, ...)
end)(...)
]==]

function M.render(plan)
    local replacements = {
        ["__DECODER__"] = function() return codec.decoderSource end,
        ["__STUB__"] = function()
            local parts = {}
            for i = 1, #plan.stub.chunks do
                parts[i] = '"' .. codec.escapeAll(plan.stub.chunks[i]) .. '"'
            end
            return table.concat(parts, ",")
        end,
        ["__STUB_MUL__"] = function() return number(plan.stub.mul) end,
        ["__STUB_ADD__"] = function() return number(plan.stub.add) end,
        ["__STUB_SEED__"] = function() return number(plan.stub.seed) end,
        ["__STUB_MOD__"] = function() return number(plan.stub.mod) end,
        ["__STUB_STEP__"] = function() return number(plan.stub.step) end,
        ["__PROBE__"] = function() return plan.probeSource end,
        ["__PMUL__"] = function() return list(plan.pmul, number) end,
        ["__PADD__"] = function() return list(plan.padd, number) end,
        ["__ALPHABET__"] = function() return quote(plan.alphabet) end,
        ["__CHUNKS__"] = function() return list(plan.chunks, quote) end,
        ["__PCHUNKS__"] = function() return list(plan.program.chunks, quote) end,
        ["__PKEYS__"] = function() return list(plan.program.keys, number) end,
        ["__PSTEPS__"] = function() return list(plan.program.steps, number) end,
        ["__OA__"] = function() return number(plan.outer.a) end,
        ["__OB__"] = function() return number(plan.outer.b) end,
        ["__OC__"] = function() return number(plan.outer.c) end,
        ["__OOP__"] = function() return number(plan.outer.op) end,
        ["__OCBC__"] = function() return number(plan.outer.cbc) end,
        ["__T1__"] = function() return number(plan.tags[1]) end,
        ["__T2__"] = function() return number(plan.tags[2]) end,
        ["__T3__"] = function() return number(plan.tags[3]) end,
        ["__RESC__"] = function() return number(plan.rleEsc) end,
        ["__LC1__"] = function() return number(plan.lineCoeffs[1]) end,
        ["__LC2__"] = function() return number(plan.lineCoeffs[2]) end,
        ["__LC3__"] = function() return number(plan.lineCoeffs[3]) end,
        ["__LC4__"] = function() return number(plan.lineCoeffs[4]) end,
        ["__LC5__"] = function() return number(plan.lineCoeffs[5]) end,
        ["__INTERP__"] = function() return plan.interpreter end,
    }
    local source = template
    for token, value in pairs(replacements) do
        source = source:gsub(token, value)
    end
    return source
end

return M
