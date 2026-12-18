-- Handler bodies for the ForkVM runtime. Reuses the stock instruction bodies
-- where they do not reference table-valued operands, and replaces the rest so
-- operands stay plain integers (list operands become indices into a list pool).

local stock = require("prometheus.vm.runtime_dispatch").bodies

local M = {}
local bodies = {}
for name, body in pairs(stock) do
    bodies[name] = (body:gsub("nativeError", "nativeFail"))
end

bodies.EXPAND = [==[
        x = R[c]
        if b == 1 then
            y = { nativeUnpack(x, 1, x[__COUNT__]) }
            if nativeNext(R[a]) ~= nil then
                for z, w in nativeNext, R[a] do
                    y[z] = w
                end
            end
            R[a] = y
        else
            for y = 1, x[__COUNT__] do
                R[a][b + y - 1] = x[y]
            end
        end
    ]==]

bodies.ARGS = [==[
        x = { [__COUNT__] = 0 }
        for _, y in nativeIpairs(L[b]) do
            x[__COUNT__] = x[__COUNT__] + 1
            x[x[__COUNT__]] = R[y]
        end
        if c ~= 0 then
            y = R[c]
            for d = 1, y[__COUNT__] do
                x[__COUNT__] = x[__COUNT__] + 1
                x[x[__COUNT__]] = y[d]
            end
        end
        R[a] = x
    ]==]

bodies.CLEARS = [==[
        y = L[a]
        for x = 1, #y do
            R[y[x]] = nil
        end
    ]==]

bodies.CLOSURE = [==[
        x = P.ch[b]
        y = {}
        for d = 1, #x.cap do
            local capture = x.cap[d]
            if capture[1] == 0 then
                y[d] = R[capture[2]]
            else
                y[d] = U[capture[2]]
            end
        end
        R[a] = make(x, y, Env)
    ]==]

local function callBody(arity)
    local args = {}
    for i = 1, arity do
        args[i] = "R[y[" .. tostring(i) .. "]]"
    end
    local invocation = "x(" .. table.concat(args, ", ") .. ")"
    local guard = arity == 0 and ""
        or " and (R[y[1]] == nil or R[y[1]] == 1)"
    return "x = R[b]\n"
        .. "y = L[c]\n"
        .. "if nativeGetfenv and x == nativeGetfenv" .. guard .. " then\n"
        .. "    if d == -1 then\n"
        .. "        R[a] = { [__COUNT__] = 1, Env }\n"
        .. "    elseif d == 1 then\n"
        .. "        R[a] = Env\n"
        .. "    end\n"
        .. "elseif d == -1 then\n"
        .. "    R[a] = pack(" .. invocation .. ")\n"
        .. "elseif d == 1 then\n"
        .. "    R[a] = " .. invocation .. "\n"
        .. "else\n"
        .. "    " .. invocation .. "\n"
        .. "end"
end

local function tailCallBody(arity)
    local args = {}
    for i = 1, arity do
        args[i] = "R[y[" .. tostring(i) .. "]]"
    end
    local invocation = "x(" .. table.concat(args, ", ") .. ")"
    local guard = arity == 0 and ""
        or " and (R[y[1]] == nil or R[y[1]] == 1)"
    return "x = R[a]\n"
        .. "y = L[b]\n"
        .. "if nativeGetfenv and x == nativeGetfenv" .. guard .. " then\n"
        .. "    return Env\n"
        .. "end\n"
        .. "return " .. invocation
end

for arity = 0, 3 do
    bodies["CALL" .. tostring(arity)] = callBody(arity)
    bodies["TAILCALL" .. tostring(arity)] = tailCallBody(arity)
end

-- Operand slots that hold a list of registers rather than a scalar.
local listOperands = { ARGS = { 2 }, CLEARS = { 1 } }
for arity = 0, 3 do
    listOperands["CALL" .. tostring(arity)] = { 3 }
    listOperands["TAILCALL" .. tostring(arity)] = { 2 }
end

-- Terminators are encoded as block transitions, never as dispatcher branches.
local terminators = { JMP = true, JFALSE = true, JTRUE = true }

local function rebind(body, map)
    return (body:gsub("%f[%w_][abcd]%f[%W_]", function(ch) return map[ch] end))
end

-- Alternate shapes must preserve operand order: arithmetic and equality
-- metamethods observe which operand came first, so swapping R[b] and R[c]
-- is observable (e.g. __add returning its first argument).
local commuted = {
    ADD = "local __t = R[c]; R[a] = R[b] + __t",
    MUL = "local __t = R[c]; R[a] = R[b] * __t",
    EQ = "local __t = R[c]; R[a] = R[b] == __t",
    NE = "local __t = R[c]; R[a] = R[b] ~= __t",
}

-- Equivalent handler shapes for frequent opcodes. Each alias gets a different
-- body shape, not just a different wire encoding.
local variants = {
    MOVE = {
        "R[a] = R[b]",
        "local __t = R[b]; R[a] = __t",
    },
    LOAD = {
        "R[a] = K[b]",
        "local __t = K[b]; R[a] = __t",
    },
    GLOBAL = {
        "R[a] = Env[K[b]]",
        "local __t = Env[K[b]]; R[a] = __t",
    },
    GETTABLE = {
        "R[a] = R[b][R[c]]",
        "local __t = R[b]; R[a] = __t[R[c]]",
        "local __t = R[b][R[c]]; R[a] = __t",
    },
    SETTABLE = {
        "R[a][R[b]] = R[c]",
        "local __t = R[a]; __t[R[b]] = R[c]",
    },
    ADD = {
        "R[a] = R[b] + R[c]",
        "local __t = R[b]; R[a] = __t + R[c]",
    },
    SUB = {
        "R[a] = R[b] - R[c]",
        "local __t = R[b]; R[a] = __t - R[c]",
    },
    MUL = {
        "R[a] = R[b] * R[c]",
        "local __t = R[b]; R[a] = __t * R[c]",
    },
    EQ = {
        "R[a] = R[b] == R[c]",
        "local __t = R[b]; R[a] = __t == R[c]",
    },
    LT = {
        "R[a] = R[b] < R[c]",
        "local __t = R[b]; R[a] = __t < R[c]",
    },
    CONCAT = {
        "R[a] = R[b] .. R[c]",
        "local __t = R[b]; R[a] = __t .. R[c]",
    },
    RETURN1 = {
        "return R[a]",
        "local __t = R[a]; return __t",
    },
}

local shadowMutations = {
    function(s) return "R[" .. s .. "] = (R[" .. s .. "] or 0) + 1" end,
    function(s) return "R[" .. s .. "] = BX(R[" .. s .. "] or 0, b) + 1" end,
    function(s) return "R[" .. s .. "] = BA(R[" .. s .. "] or 0, 65535) + 1" end,
    function(s) return "R[" .. s .. "] = BA((R[" .. s .. "] or 0) + b + 1, 1048575)" end,
    function(s) return "R[" .. s .. "] = BX((R[" .. s .. "] or 0) + b, c) + 1" end,
}

local decoyForms = {
    "x = R[b]\nR[a] = BX(x or 0, d)",
    "x = R[c]\nR[a] = (x or 0) + e",
    "x = R[a]\nR[b] = BA(x or 0, 65535)",
    "R[a] = (R[b] or 0) + (R[c] or 0)",
    "x = R[d]\nR[a] = BX(x or 0, VK % 4096)",
    "x = R[e]\nR[a] = BA((x or 0) + 1, 1048575)",
}

M.bodies = bodies
M.listOperands = listOperands
M.terminators = terminators
M.rebind = rebind
M.commuted = commuted
M.variants = variants

function M.compose(op1, op2, shadow, kind)
    local first = bodies[op1]
    local second = rebind(bodies[op2], { a = "e", b = "f", c = "g", d = "h" })
    assert(first and second, "Unknown fusion handlers: " .. tostring(op1) .. "+" .. tostring(op2))
    local mutation = shadowMutations[kind or 1](tostring(shadow))
    -- Shadow update runs before the second body so a trailing `return` stays last.
    return first .. "\n" .. mutation .. "\n" .. second
end

function M.hasListOperand(name)
    return listOperands[name] ~= nil
end

function M.decoyBody(index)
    return decoyForms[(index - 1) % #decoyForms + 1]
end

return M
