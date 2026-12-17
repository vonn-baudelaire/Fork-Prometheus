-- Compile ForkVM wire data: opcode aliasing, operand permutations/masks,
-- fusion selection, CFF block splitting with decoy blocks, and a flat
-- integer serialization of every prototype.

local bitops = require("prometheus.bit_provider").ops
local handlers = require("prometheus.fork_vm.handlers")
local opcodes = require("prometheus.vm.opcodes")
local shuffle = require("prometheus.util").shuffle

local M = {}

local names = {}
for name, id in pairs(opcodes) do
    names[id] = name
end

local KMUL = 655393
local KADD = 17
local KMOD = 2097152
local BIAS = 16777216
local MASK_BITS = 1048576

local function bxor(a, b)
    return bitops.bxor(a, b)
end

local function push(list, value)
    list[#list + 1] = value
end

function M.newSpec(vmSeed)
    local spec = {
        wires = {},
        byName = {},
        body = {},
        perm = {},
        mask = {},
        fusion = {},
        shadow = math.random(1000, 90000),
        shadowKind = math.random(1, 5),
        pool = {},
    }
    for i = 1, 255 do
        spec.pool[i] = i
    end
    shuffle(spec.pool)
    local used = 0
    local usedPerm = {}
    local function nextId()
        used = used + 1
        assert(used <= 255, "ForkVM wire opcode budget exceeded")
        return spec.pool[used]
    end
    local function addWire(name, body)
        local id = nextId()
        spec.wires[#spec.wires + 1] = { id = id, name = name, body = body }
        local list = spec.byName[name]
        if not list then
            list = {}
            spec.byName[name] = list
        end
        list[#list + 1] = id
        local perm, permKey
        repeat
            perm = shuffle({ 1, 2, 3, 4, 5, 6, 7, 8 })
            permKey = table.concat(perm, ",")
        until not usedPerm[permKey]
        usedPerm[permKey] = true
        spec.perm[id] = perm
        local masks = {}
        for i = 1, 8 do
            masks[i] = math.random(1, MASK_BITS - 1)
        end
        spec.mask[id] = masks
        spec.body[id] = body
        return id
    end

    local candidates = {
        { "MOVE", "GETTABLE" }, { "MOVE", "CALL" }, { "LOAD", "GETTABLE" },
        { "GETUP", "GETTABLE" }, { "GLOBAL", "GETTABLE" }, { "ADD", "MOVE" },
        { "SUB", "MOVE" }, { "MUL", "MOVE" }, { "MOVE", "SETTABLE" },
        { "GETTABLE", "ADD" }, { "LOAD", "RETURN1" }, { "MOVE", "RETURN1" },
    }
    local chosen = {}
    for i = 1, #candidates do
        chosen[i] = i
    end
    shuffle(chosen)
    local fusionCount = math.random(4, 7)
    local fusedBodies = {}
    for i = 1, math.min(fusionCount, #candidates) do
        local pair = candidates[chosen[i]]
        local name = "F_" .. pair[1] .. "_" .. pair[2]
        spec.fusion[pair[1] .. "+" .. pair[2]] = name
        fusedBodies[name] = handlers.compose(pair[1], pair[2], spec.shadow, spec.shadowKind)
    end

    local frequent = {
        MOVE = true, LOAD = true, GLOBAL = true, SETGLOBAL = true, GETTABLE = true,
        SETTABLE = true, CALL = true, RETURN = true, RETURN1 = true, ADD = true,
        SUB = true, MUL = true, EQ = true, LT = true, CONCAT = true, CLOSURE = true,
    }
    local logical = {}
    for name in pairs(handlers.bodies) do
        if not handlers.terminators[name] then
            logical[#logical + 1] = name
        end
    end
    table.sort(logical)
    for _, name in ipairs(logical) do
        local aliases = frequent[name] and math.random(4, 6) or 1
        local base = handlers.bodies[name]
        -- Distinct shapes per alias: the plain body, hand-written variants,
        -- the commuted form, then equivalent guarded/block wrappers.
        local shapes, seen = {}, {}
        local function addShape(body)
            if body and not seen[body] then
                seen[body] = true
                shapes[#shapes + 1] = body
            end
        end
        addShape(base)
        if handlers.variants[name] then
            for _, variant in ipairs(handlers.variants[name]) do
                addShape(variant)
            end
        end
        addShape(handlers.commuted[name])
        addShape("do\n" .. base .. "\nend")
        addShape("if BX(VK, VK) == 0 then\n" .. base .. "\nend")
        addShape("if BA(VK, 1) >= 0 then\n" .. base .. "\nend")
        addShape("if BX(VK, VK) ~= 1 then\n" .. base .. "\nend")
        addShape("for __z = 1, 1 do\n" .. base .. "\nend")
        for k = 1, math.min(aliases, #shapes) do
            addWire(name, shapes[k])
        end
    end
    local fusedNames = {}
    for name in pairs(fusedBodies) do
        fusedNames[#fusedNames + 1] = name
    end
    table.sort(fusedNames)
    for _, name in ipairs(fusedNames) do
        addWire(name, fusedBodies[name])
    end
    local decoyWires = math.random(35, 50)
    for i = 1, decoyWires do
        addWire("D" .. tostring(i), handlers.decoyBody(i))
    end

    table.sort(spec.wires, function(left, right)
        return left.id < right.id
    end)
    return spec
end

function M.specData(spec)
    local wd = {}
    for _, wire in ipairs(spec.wires) do
        push(wd, wire.id)
        local perm, masks = spec.perm[wire.id], spec.mask[wire.id]
        for i = 1, 8 do
            push(wd, perm[i])
            push(wd, masks[i])
        end
    end
    return wd
end

local function terminatorOpcode(op)
    return op == opcodes.JMP or op == opcodes.JFALSE or op == opcodes.JTRUE
        or op == opcodes.RETURN or op == opcodes.RETURN0 or op == opcodes.RETURN1
        or op == opcodes.RETURN2 or op == opcodes.RETURN3
        or op == opcodes.TAILCALL or op == opcodes.TAILCALL0 or op == opcodes.TAILCALL1
        or op == opcodes.TAILCALL2 or op == opcodes.TAILCALL3
end

local function splitBlocks(code)
    local n = #code
    local leaders = { [1] = true, [n + 1] = true }
    for pc, ins in ipairs(code) do
        local op = ins[1]
        if op == opcodes.JMP then
            leaders[pc + 1] = true
            leaders[ins[2]] = true
        elseif op == opcodes.JFALSE or op == opcodes.JTRUE then
            leaders[pc + 1] = true
            leaders[ins[3]] = true
        elseif terminatorOpcode(op) then
            leaders[pc + 1] = true
        end
    end
    local starts = {}
    for pc = 1, n + 1 do
        if leaders[pc] then
            starts[#starts + 1] = pc
        end
    end
    local blocks, startToBlock = {}, {}
    for b = 1, #starts - 1 do
        local first, last = starts[b], starts[b + 1] - 1
        local ins = {}
        for pc = first, last do
            ins[#ins + 1] = code[pc]
        end
        blocks[b] = { first = first, ins = ins }
        startToBlock[first] = b
    end
    local terminal = #blocks + 1
    blocks[terminal] = { first = n + 1, ins = {} }
    startToBlock[n + 1] = terminal

    for b, block in ipairs(blocks) do
        local list = block.ins
        local last = list[#list]
        if last and last[1] == opcodes.JMP then
            list[#list] = nil
            block.kind = 1
            block.target = startToBlock[last[2]]
        elseif last and (last[1] == opcodes.JFALSE or last[1] == opcodes.JTRUE) then
            list[#list] = nil
            block.kind = last[1] == opcodes.JFALSE and 2 or 3
            block.cond = last[2]
            block.target = startToBlock[last[3]]
        else
            block.kind = 4
        end
        assert(block.kind ~= 1 or block.target, "JMP target is not a block leader")
    end
    blocks[#blocks].kind = 0
    return blocks, startToBlock
end

local function fuseBlock(ins, spec)
    local out = {}
    local i = 1
    while i <= #ins do
        local cur = ins[i]
        local nxt = ins[i + 1]
        local fusedName
        if nxt then
            local n1, n2 = names[cur[1]], names[nxt[1]]
            if n1 and n2 and spec.fusion[n1 .. "+" .. n2]
                and not handlers.hasListOperand(n1) and not handlers.hasListOperand(n2) then
                fusedName = spec.fusion[n1 .. "+" .. n2]
                out[#out + 1] = {
                    fusedName,
                    cur[2] or 0, cur[3] or 0, cur[4] or 0, cur[5] or 0,
                    nxt[2] or 0, nxt[3] or 0, nxt[4] or 0, nxt[5] or 0,
                }
            end
        end
        if fusedName then
            i = i + 2
        else
            out[#out + 1] = cur
            i = i + 1
        end
    end
    return out
end

local function makeDecoy()
    return {
        code = {
            { opcodes.LOAD, 1, math.random(1, 4) },
            { opcodes.ADD, 2, 1, 1 },
            { opcodes.MOVE, 3, 2 },
            { opcodes.RETURN1, 3 },
        },
        constants = { 0, 1, "d", true },
        children = {}, captures = {}, params = {}, vararg = false, maxRegister = 6,
    }
end

local function encodeProto(p, blocks, spec, opts, storedIds, protoIndex, C, decoys)
    local terminal = #blocks
    local scratch = (p.maxRegister or 0) + 1
    for _ = 1, decoys or 0 do
        blocks[#blocks + 1] = {
            kind = 2,
            cond = scratch,
            target = terminal,
            next = terminal,
            ins = { { opcodes.NIL, scratch } },
        }
    end
    local usedStates, usedKeys = {}, {}
    for _, block in ipairs(blocks) do
        local s
        repeat s = math.random(1, 65535) until not usedStates[s]
        usedStates[s] = true
        block.state = s
        repeat s = math.random(1, 65535) until not usedKeys[s]
        usedKeys[s] = true
        block.key = s
    end

    local function delta(from, to)
        return bxor(blocks[from].state, blocks[to].state),
            bxor(blocks[from].key, blocks[to].key)
    end

    local vmSeed = opts.vmSeed
    local storedId = storedIds[p]
    local realId = bxor(storedId, opts.idMask)
    local entryState = blocks[1].state
    local entryKey = blocks[1].key
    local ckGen = ((realId % 65536) * opts.ckMul + (vmSeed % 65536) * 65537
        + entryState * 3 + #blocks * 7 + protoIndex) % 2147483648

    -- Constants: strings use the per-proto key stream, numbers a key-derived scale.
    local constStart = #C + 1
    local scaleExp = (ckGen % 16) + 1
    local scaleF = 2 ^ scaleExp
    if ckGen % 2 == 1 then
        scaleF = -scaleF
    end
    local invF = 1 / scaleF
    for j, value in ipairs(p.constants) do
        if type(value) == "number" then
            local enc, code = value, 0
            if value ~= 0 and value == value then
                local scaled = value * scaleF
                if scaled == scaled and scaled ~= math.huge and scaled ~= -math.huge
                    and scaled * invF == value then
                    enc, code = scaled, 1
                end
            end
            push(C, 1)
            push(C, code)
            push(C, enc)
        elseif type(value) == "string" then
            push(C, 2)
            push(C, #value)
            local ks = bxor(ckGen, j)
            local kk = (j % 2 == 0) and (opts.km2 or vmSeed) or vmSeed
            for i = 1, #value do
                ks = (ks * KMUL + KADD) % KMOD
                push(C, bxor(bxor(string.byte(value, i), ks % 256), kk % 256))
            end
        elseif type(value) == "boolean" then
            push(C, 3)
            push(C, value and 1 or 0)
        else
            error("ForkVM: unsupported constant type " .. type(value))
        end
    end

    local lists, listIndex = {}, {}
    local function internList(list)
        local key = table.concat(list, ",")
        local index = listIndex[key]
        if not index then
            index = #lists + 1
            listIndex[key] = index
            lists[index] = list
        end
        return index
    end

    local encodedBlocks = {}
    for b, block in ipairs(blocks) do
        local dt, kt, dn, kn = 0, 0, 0, 0
        if block.kind == 1 then
            dt, kt = delta(b, block.target)
        elseif block.kind == 2 or block.kind == 3 then
            dt, kt = delta(b, block.target)
            dn, kn = delta(b, block.next or (b + 1))
        elseif block.kind == 4 then
            dn, kn = delta(b, block.next or (b + 1))
        end
        local raw = { block.kind, block.cond or 0, dt, kt, dn, kn }
        for _, ins in ipairs(block.ins) do
            local lname = type(ins[1]) == "string" and ins[1] or names[ins[1]]
            local ids = spec.byName[lname]
            assert(ids, "ForkVM: no wire opcode for " .. tostring(lname))
            local wid = ids[math.random(1, #ids)]
            local perm, masks = spec.perm[wid], spec.mask[wid]
            local listSlots = handlers.listOperands[lname]
            local operands = {}
            for i = 1, 8 do
                local value = ins[i + 1] or 0
                if listSlots then
                    for _, slot in ipairs(listSlots) do
                        if slot == i then
                            value = internList(value)
                        end
                    end
                end
                operands[i] = value
            end
            local slots = {}
            for i = 1, 8 do
                slots[perm[i]] = bxor(operands[i] + BIAS, masks[i])
            end
            push(raw, wid)
            for i = 1, 8 do
                push(raw, slots[i])
            end
        end
        local ks = bxor(block.key, vmSeed)
        for k = 1, #raw do
            ks = (ks * KMUL + KADD) % KMOD
            raw[k] = bxor(raw[k], ks)
        end
        encodedBlocks[b] = raw
    end

    local rec = {}
    push(rec, storedId)
    push(rec, bxor(entryState, vmSeed))
    push(rec, bxor(entryKey, vmSeed))
    push(rec, bxor(ckGen, vmSeed))
    push(rec, constStart)
    push(rec, #p.constants)
    push(rec, #p.params)
    for _, param in ipairs(p.params) do
        push(rec, param[1])
        push(rec, param[2] and 1 or 0)
    end
    push(rec, p.vararg and 1 or 0)
    push(rec, #p.captures)
    for _, capture in ipairs(p.captures) do
        push(rec, capture[1])
        push(rec, capture[2])
    end
    push(rec, #p.children)
    for _, child in ipairs(p.children) do
        push(rec, storedIds[child])
    end
    push(rec, #lists)
    for _, list in ipairs(lists) do
        push(rec, #list)
        for _, value in ipairs(list) do
            push(rec, value)
        end
    end
    push(rec, #encodedBlocks)
    for b, raw in ipairs(encodedBlocks) do
        push(rec, bxor(blocks[b].state, vmSeed))
        push(rec, #raw)
        for _, value in ipairs(raw) do
            push(rec, value)
        end
    end
    return rec
end

function M.encode(rootProto, spec, opts)
    local protos = {}
    local function collect(p)
        protos[#protos + 1] = p
        for _, child in ipairs(p.children or {}) do
            collect(child)
        end
    end
    collect(rootProto)

    local decoyCount = math.max(1, math.floor(#protos * (0.10 + math.random() * 0.05)))
    for _ = 1, decoyCount do
        protos[#protos + 1] = makeDecoy()
    end

    local storedIds, usedStored = {}, {}
    opts.idMask = opts.idMask or math.random(1, 16777215)
    for _, p in ipairs(protos) do
        local stored
        repeat
            stored = bxor(math.random(1, 16777215), opts.idMask)
        until not usedStored[stored]
        usedStored[stored] = true
        storedIds[p] = stored
    end

    local order = {}
    for i = 1, #protos do
        order[i] = i
    end
    shuffle(order)

    local totalRealBlocks = 0
    local blockCounts, decoyPlan = {}, {}
    for _, p in ipairs(protos) do
        local count = #splitBlocks(p.code) - 1
        blockCounts[p] = count
        totalRealBlocks = totalRealBlocks + count
        decoyPlan[p] = 0
    end
    local blockRatio = 0.20 + math.random() * 0.10
    local totalDecoyBlocks = math.max(1, math.floor(totalRealBlocks * blockRatio + 0.5))
    local assigned = 0
    for _, p in ipairs(protos) do
        local n = math.floor(blockCounts[p] * blockRatio)
        decoyPlan[p] = n
        assigned = assigned + n
    end
    local remaining = totalDecoyBlocks - assigned
    local ranked = {}
    for i, p in ipairs(protos) do ranked[i] = p end
    table.sort(ranked, function(left, right)
        return blockCounts[left] > blockCounts[right]
    end)
    local cursor = 1
    while remaining > 0 do
        local p = ranked[(cursor - 1) % #ranked + 1]
        decoyPlan[p] = decoyPlan[p] + 1
        remaining = remaining - 1
        cursor = cursor + 1
    end
    local C = {}
    local S = { #protos, storedIds[rootProto] }
    for _, index in ipairs(order) do
        local p = protos[index]
        local blocks = splitBlocks(p.code)
        for _, block in ipairs(blocks) do
            block.ins = fuseBlock(block.ins, spec)
        end
        local rec = encodeProto(p, blocks, spec, opts, storedIds, index, C, decoyPlan[p])
        for _, value in ipairs(rec) do
            push(S, value)
        end
    end

    return {
        S = S,
        C = C,
        WD = M.specData(spec),
        rootId = storedIds[rootProto],
    }
end

return M
