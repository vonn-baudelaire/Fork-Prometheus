-- Integrity probes. Every probe yields a per-build nonzero clean baseline; a
-- tampered environment yields a different value, so the derived keys stop
-- matching and the stream fails silently. Probe bodies are emitted as a local
-- function and excluded from number/proxy mutation so baselines stay literal.
--
-- A clean Luau environment differs from Lua 5.1/LuaJIT: string.dump is
-- absent, debug only provides info/traceback (no getinfo/gethook), and the
-- getfenv(0) environment table carries a metatable. Those absences are only
-- accepted alongside debug.info (sub(GI, 4) == "info", GI == "getinfo"), so
-- deleting string.dump/debug.getinfo/debug.gethook or metatable-ing _G on
-- Lua 5.1 still poisons the keys instead of passing as Luau.

local M = {}

local CONDITIONS = {
    [[T(TS({})) == "string" and TS({}) ~= TS({})]],
    [[SL("#", nil, 1, nil) == 3]],
    [[(function() local r = { P(ER, tag) }; return r[1] == false and r[2] == tag end)()]],
    [[(DU ~= nil and (function() local d = DU(function() return 1 end); return BY(d, 1) == 27 end)()) or (DU == nil and DB ~= nil and T(DB[sub(GI, 4)]) == "function")]],
    [[not P(DU, BY)]],
    [[DB == nil or T(DB[GI]) == "function" or T(DB[sub(GI, 4)]) == "function"]],
    [[DB == nil or (DB[GH] ~= nil and DB[GH]() == nil) or (DB[GH] == nil and T(DB[sub(GI, 4)]) == "function")]],
    [[DB == nil or not P(DU, DB[GI])]],
    [[MT(G) == nil or (DB ~= nil and T(DB[sub(GI, 4)]) == "function")]],
    [[(function() local t = {}; RSW(t, "k", 7); return RG(t, "k") == 7 end)()]],
    [[(function() local mt = {}; local t = {}; return MT(SMF(t, mt)) == mt end)()]],
    [[BY(CH(65, 66, 67), 2) == 66]],
    [[CC({"a", "b", "c"}) == "abc"]],
    [[(function() local s = 0; for _, x in IP({1, 2, 3}) do s = s + x end; return s == 6 end)()]],
    [[NX({}) == nil and NX({7}) == 1]],
    [[(function() local r = { P(function() return 5 end) }; return r[1] == true and r[2] == 5 end)()]],
    [[T(nil) == "nil" and T(1) == "number" and T("") == "string"]],
    [[0 / 0 ~= 0 / 0]],
    [[1 / 0 > 1e308 and -1 / 0 < -1e308]],
    [[(function() local c = 1; local f = function() return c end; c = 2; return f() == 2 end)()]],
    [[(DU ~= nil and (function() local d = DU(function() return 1 end); return T(d) == "string" and #d > 0 end)()) or (DU == nil and DB ~= nil and T(DB[sub(GI, 4)]) == "function")]],
    [[BT == nil or BT.bxor(0xffffffff, 0) == -1 or BT.bxor(0xffffffff, 0) == 4294967295]],
    [[JIT == nil or (T(JIT.version) == "string" and T(JIT.arch) == "string" and T(JIT.os) == "string")]],
    [[JIT == nil or T(JIT.status()) == "boolean"]],
    [[GF == nil or (T(GF) == "function" and T(SF) == "function" and GF(1) ~= nil)]],
    [[TS(123) == "123"]],
    [[DB == nil or (T(DB[GI]) == "function" and DB[GI](BY, "S").what == "C") or (DB[GI] == nil and T(DB[sub(GI, 4)]) == "function")]],
    [[DB == nil or (T(DB[GI]) == "function" and DB[GI](TS, "S").what == "C") or (DB[GI] == nil and T(DB[sub(GI, 4)]) == "function")]],
    [[T(MA) == "function" and not P(DU, MA)]],
    [[T(TN) == "function" and not P(DU, TN)]],
}

function M.new()
    local probes = {}
    for i, condition in ipairs(CONDITIONS) do
        local base = math.random(1, 1048575)
        local alt = base + math.random(1, 1048575)
        probes[i] = {
            condition = condition,
            base = base,
            alt = alt,
            mul = math.random(32768, 524287) * 2 + 1,
            add = math.random(0, 4294967295),
        }
    end
    return probes
end

function M.source(probes)
    local lines = {
        "local function __fp_probe()",
        "local PR = {}",
        "local v",
        "local q",
        "local tag = {}",
    }
    for i, probe in ipairs(probes) do
        lines[#lines + 1] = "q, v = P(function() return " .. probe.condition .. " end)"
        lines[#lines + 1] = "if q and v then v=" .. tostring(probe.base) .. " else v="
            .. tostring(probe.alt) .. " end"
        lines[#lines + 1] = "PR[" .. i .. "] = v"
    end
    lines[#lines + 1] = "return PR"
    lines[#lines + 1] = "end"
    return table.concat(lines, "\n")
end

function M.fold(probes, regs)
    local U32 = 4294967296
    local function u32(v)
        if v < 0 then
            return v + U32
        elseif v >= U32 then
            return v % U32
        end
        return v
    end
    for i, probe in ipairs(probes) do
        local slot = (i - 1) % 3
        regs[slot] = u32(regs[slot] + probe.base * probe.mul + probe.add)
    end
end

function M.muls(probes)
    local values = {}
    for i, probe in ipairs(probes) do
        values[i] = probe.mul
    end
    return values
end

function M.adds(probes)
    local values = {}
    for i, probe in ipairs(probes) do
        values[i] = probe.add
    end
    return values
end

return M
