-- Universal bitwise provider injected into protected scripts.
-- Uses LuaJIT's native bit library, then bit32, then a precomputed 256x256
-- byte lookup table for O(1) pure Lua 5.1 execution without bit loops.

local Ast = require("prometheus.ast")
local Parser = require("prometheus.parser")
local Enums = require("prometheus.enums")
local Source = require("prometheus.source")
local util = require("prometheus.util")
local visitAst = require("prometheus.visitast")

local BitProvider = {}
local U32 = 4294967296
local XOR = nil

local function buildXorTable()
  if XOR then
    return XOR
  end
  local nibble = {}
  for a = 0, 15 do
    for b = 0, 15 do
      local x, y, result, place = a, b, 0, 1
      while x > 0 or y > 0 do
        local xb, yb = x % 2, y % 2
        if xb ~= yb then
          result = result + place
        end
        x = (x - xb) / 2
        y = (y - yb) / 2
        place = place * 2
      end
      nibble[a * 16 + b + 1] = result
    end
  end
  local table256 = {}
  for a = 0, 255 do
    local ahi, alo = math.floor(a / 16), a % 16
    local base = a * 256
    for b = 0, 255 do
      local bhi, blo = math.floor(b / 16), b % 16
      table256[base + b + 1] = nibble[ahi * 16 + bhi + 1] * 16
        + nibble[alo * 16 + blo + 1]
    end
  end
  XOR = table256
  return XOR
end

local function bytes4(x)
  x = x % U32
  local b0 = x % 256
  x = (x - b0) / 256
  local b1 = x % 256
  x = (x - b1) / 256
  local b2 = x % 256
  local b3 = (x - b2) / 256
  return b0, b1, b2, b3
end

local function bxor32(a, b)
  local table256 = buildXorTable()
  a, b = a % U32, b % U32
  local a0, a1, a2, a3 = bytes4(a)
  local b0, b1, b2, b3 = bytes4(b)
  return table256[a0 * 256 + b0 + 1]
    + table256[a1 * 256 + b1 + 1] * 256
    + table256[a2 * 256 + b2 + 1] * 65536
    + table256[a3 * 256 + b3 + 1] * 16777216
end

local function band32(a, b)
  local table256 = buildXorTable()
  a, b = a % U32, b % U32
  local a0, a1, a2, a3 = bytes4(a)
  local b0, b1, b2, b3 = bytes4(b)
  local r0 = (a0 + b0 - table256[a0 * 256 + b0 + 1]) / 2
  local r1 = (a1 + b1 - table256[a1 * 256 + b1 + 1]) / 2
  local r2 = (a2 + b2 - table256[a2 * 256 + b2 + 1]) / 2
  local r3 = (a3 + b3 - table256[a3 * 256 + b3 + 1]) / 2
  return r0 + r1 * 256 + r2 * 65536 + r3 * 16777216
end

local function bor32(a, b)
  local table256 = buildXorTable()
  a, b = a % U32, b % U32
  local a0, a1, a2, a3 = bytes4(a)
  local b0, b1, b2, b3 = bytes4(b)
  local r0 = (a0 + b0 + table256[a0 * 256 + b0 + 1]) / 2
  local r1 = (a1 + b1 + table256[a1 * 256 + b1 + 1]) / 2
  local r2 = (a2 + b2 + table256[a2 * 256 + b2 + 1]) / 2
  local r3 = (a3 + b3 + table256[a3 * 256 + b3 + 1]) / 2
  return r0 + r1 * 256 + r2 * 65536 + r3 * 16777216
end

local function lshift32(a, n)
  a = a % U32
  n = n % 32
  if n == 0 then
    return a
  end
  local s = n % 8
  local w = (n - s) / 8
  local p = 2 ^ s
  local a0, a1, a2, a3 = bytes4(a)
  local t0 = a0 * p; local l0 = t0 % 256; local k0 = (t0 - l0) / 256
  local t1 = a1 * p; local l1 = t1 % 256; local k1 = (t1 - l1) / 256
  local t2 = a2 * p; local l2 = t2 % 256; local k2 = (t2 - l2) / 256
  local t3 = a3 * p; local l3 = t3 % 256
  local c0, c1, c2, c3 = l0, l1 + k0, l2 + k1, l3 + k2
  if w == 0 then
    return c0 + c1 * 256 + c2 * 65536 + c3 * 16777216
  elseif w == 1 then
    return c0 * 256 + c1 * 65536 + c2 * 16777216
  elseif w == 2 then
    return c0 * 65536 + c1 * 16777216
  end
  return c0 * 16777216
end

local function rshift32(a, n)
  a = a % U32
  n = n % 32
  if n == 0 then
    return a
  end
  local s = n % 8
  local w = (n - s) / 8
  local p = 2 ^ s
  local q = 256 / p
  local a0, a1, a2, a3 = bytes4(a)
  local l0 = math.floor(a0 / p); local r0 = a0 - l0 * p
  local l1 = math.floor(a1 / p); local r1 = a1 - l1 * p
  local l2 = math.floor(a2 / p); local r2 = a2 - l2 * p
  local l3 = math.floor(a3 / p); local r3 = a3 - l3 * p
  local c0, c1, c2, c3 = l0 + r1 * q, l1 + r2 * q, l2 + r3 * q, l3
  if w == 0 then
    return c0 + c1 * 256 + c2 * 65536 + c3 * 16777216
  elseif w == 1 then
    return c1 + c2 * 256 + c3 * 65536
  elseif w == 2 then
    return c2 + c3 * 256
  end
  return c3
end

local function rol32(a, n)
  n = n % 32
  if n == 0 then
    return a % U32
  end
  return bor32(lshift32(a, n), rshift32(a, 32 - n))
end

BitProvider.ops = {
  bxor = bxor32,
  band = band32,
  bor = bor32,
  lshift = lshift32,
  rshift = rshift32,
  rol = rol32,
}

local rows_source = nil
local function rowsSource()
  if rows_source then
    return rows_source
  end
  local table256 = buildXorTable()
  local rows = {}
  for a = 0, 255 do
    local chars = {}
    local base = a * 256
    for b = 0, 255 do
      chars[b + 1] = string.char(table256[base + b + 1])
    end
    rows[a + 1] = '"' .. util.escape(table.concat(chars)) .. '"'
  end
  rows_source = table.concat(rows, ",\n")
  return rows_source
end

local provider_source = nil
local function providerExpressionSource()
  if provider_source then
    return provider_source
  end
  local template = [=[
(function()
  local G = _G
  local U = 4294967296
  local function unsigned(v)
    if v < 0 then
      return v + U
    end
    return v
  end
  local native = G.bit
  if native and native.bxor and native.band and native.bor and native.lshift and native.rshift and native.rol then
    local bxor, band, bor = native.bxor, native.band, native.bor
    local lshift, rshift, rol = native.lshift, native.rshift, native.rol
    return {
      bxor = function(a, b) return unsigned(bxor(a, b)) end,
      band = function(a, b) return unsigned(band(a, b)) end,
      bor = function(a, b) return unsigned(bor(a, b)) end,
      lshift = function(a, b) return unsigned(lshift(a, b)) end,
      rshift = function(a, b) return unsigned(rshift(a, b)) end,
      rol = function(a, b) return unsigned(rol(a, b)) end,
    }
  end
  local b32 = G.bit32
  if b32 and b32.bxor and b32.band and b32.bor and b32.lshift and b32.rshift then
    local bxor, band, bor = b32.bxor, b32.band, b32.bor
    local lshift, rshift = b32.lshift, b32.rshift
    local lrotate = b32.lrotate
    local function rol(a, n)
      if lrotate then
        return unsigned(lrotate(a, n))
      end
      n = n % 32
      if n == 0 then
        return unsigned(a)
      end
      return unsigned(bor(lshift(a, n), rshift(a, 32 - n)))
    end
    return {
      bxor = function(a, b) return unsigned(bxor(a, b)) end,
      band = function(a, b) return unsigned(band(a, b)) end,
      bor = function(a, b) return unsigned(bor(a, b)) end,
      lshift = function(a, b) return unsigned(lshift(a, b)) end,
      rshift = function(a, b) return unsigned(rshift(a, b)) end,
      rol = rol,
    }
  end
  local byte = string.byte
  local floor = math.floor
  local X = {
ROWS
  }
  local function bxor(a, b)
    a = a % U
    b = b % U
    local a0 = a % 256; a = (a - a0) / 256
    local a1 = a % 256; a = (a - a1) / 256
    local a2 = a % 256; local a3 = (a - a2) / 256
    local b0 = b % 256; b = (b - b0) / 256
    local b1 = b % 256; b = (b - b1) / 256
    local b2 = b % 256; local b3 = (b - b2) / 256
    return byte(X[a0 + 1], b0 + 1) + byte(X[a1 + 1], b1 + 1) * 256
      + byte(X[a2 + 1], b2 + 1) * 65536 + byte(X[a3 + 1], b3 + 1) * 16777216
  end
  local function band(a, b)
    a = a % U
    b = b % U
    local a0 = a % 256; a = (a - a0) / 256
    local a1 = a % 256; a = (a - a1) / 256
    local a2 = a % 256; local a3 = (a - a2) / 256
    local b0 = b % 256; b = (b - b0) / 256
    local b1 = b % 256; b = (b - b1) / 256
    local b2 = b % 256; local b3 = (b - b2) / 256
    local r0 = (a0 + b0 - byte(X[a0 + 1], b0 + 1)) / 2
    local r1 = (a1 + b1 - byte(X[a1 + 1], b1 + 1)) / 2
    local r2 = (a2 + b2 - byte(X[a2 + 1], b2 + 1)) / 2
    local r3 = (a3 + b3 - byte(X[a3 + 1], b3 + 1)) / 2
    return r0 + r1 * 256 + r2 * 65536 + r3 * 16777216
  end
  local function bor(a, b)
    a = a % U
    b = b % U
    local a0 = a % 256; a = (a - a0) / 256
    local a1 = a % 256; a = (a - a1) / 256
    local a2 = a % 256; local a3 = (a - a2) / 256
    local b0 = b % 256; b = (b - b0) / 256
    local b1 = b % 256; b = (b - b1) / 256
    local b2 = b % 256; local b3 = (b - b2) / 256
    local r0 = (a0 + b0 + byte(X[a0 + 1], b0 + 1)) / 2
    local r1 = (a1 + b1 + byte(X[a1 + 1], b1 + 1)) / 2
    local r2 = (a2 + b2 + byte(X[a2 + 1], b2 + 1)) / 2
    local r3 = (a3 + b3 + byte(X[a3 + 1], b3 + 1)) / 2
    return r0 + r1 * 256 + r2 * 65536 + r3 * 16777216
  end
  local function lshift(a, n)
    a = a % U
    n = n % 32
    if n == 0 then
      return a
    end
    local s = n % 8
    local w = (n - s) / 8
    local p = 2 ^ s
    local a0 = a % 256; a = (a - a0) / 256
    local a1 = a % 256; a = (a - a1) / 256
    local a2 = a % 256; local a3 = (a - a2) / 256
    local t0 = a0 * p; local l0 = t0 % 256; local k0 = (t0 - l0) / 256
    local t1 = a1 * p; local l1 = t1 % 256; local k1 = (t1 - l1) / 256
    local t2 = a2 * p; local l2 = t2 % 256; local k2 = (t2 - l2) / 256
    local t3 = a3 * p; local l3 = t3 % 256
    local c0, c1, c2, c3 = l0, l1 + k0, l2 + k1, l3 + k2
    if w == 0 then
      return c0 + c1 * 256 + c2 * 65536 + c3 * 16777216
    elseif w == 1 then
      return c0 * 256 + c1 * 65536 + c2 * 16777216
    elseif w == 2 then
      return c0 * 65536 + c1 * 16777216
    end
    return c0 * 16777216
  end
  local function rshift(a, n)
    a = a % U
    n = n % 32
    if n == 0 then
      return a
    end
    local s = n % 8
    local w = (n - s) / 8
    local p = 2 ^ s
    local q = 256 / p
    local a0 = a % 256; a = (a - a0) / 256
    local a1 = a % 256; a = (a - a1) / 256
    local a2 = a % 256; local a3 = (a - a2) / 256
    local l0 = floor(a0 / p); local r0 = a0 - l0 * p
    local l1 = floor(a1 / p); local r1 = a1 - l1 * p
    local l2 = floor(a2 / p); local r2 = a2 - l2 * p
    local l3 = floor(a3 / p); local r3 = a3 - l3 * p
    local c0, c1, c2, c3 = l0 + r1 * q, l1 + r2 * q, l2 + r3 * q, l3
    if w == 0 then
      return c0 + c1 * 256 + c2 * 65536 + c3 * 16777216
    elseif w == 1 then
      return c1 + c2 * 256 + c3 * 65536
    elseif w == 2 then
      return c2 + c3 * 256
    end
    return c3
  end
  local function rol(a, n)
    n = n % 32
    if n == 0 then
      return a % U
    end
    return bor(lshift(a, n), rshift(a, 32 - n))
  end
  return {
    bxor = bxor,
    band = band,
    bor = bor,
    lshift = lshift,
    rshift = rshift,
    rol = rol,
  }
end)()
]=]
  provider_source = template:gsub("ROWS", function()
    return rowsSource()
  end)
  return provider_source
end

function BitProvider.source()
  return providerExpressionSource()
end

function BitProvider.ensure(ast, pipeline)
  if pipeline and pipeline._forkBitSymbol then
    return pipeline._forkBitSymbol
  end
  local source = "local __fp_bit = " .. providerExpressionSource() .. "\n"
  local parsed = Parser:new({ LuaVersion = Enums.LuaVersion.Lua51 }):parse(
    source, Source.internal("BitProvider", source))
  local statement = parsed.body.statements[1]
  Source.fill(statement, Source.generated("BitProvider"))
  -- Provider rows are native host data: never encrypt or extract them.
  Source.walk(statement, function(node)
    node.__forkKeepNative = true
  end)
  local symbol = statement.symbols[1]
  table.insert(ast.body.statements, 1, statement)
  if pipeline then
    pipeline._forkBitSymbol = symbol
  end
  return symbol
end

function BitProvider.bindSymbol(node, symbol, placeholder)
  placeholder = placeholder or "__FP_BIT__"
  return visitAst(node, nil, function(current)
    if current.kind == Ast.AstKind.GlobalVariableExpression and current.name == placeholder then
      return Source.inherit(Ast.VariableExpression(symbol), current)
    end
  end)
end

return BitProvider
