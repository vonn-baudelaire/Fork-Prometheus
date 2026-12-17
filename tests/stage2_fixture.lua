local out = {}

local function emit(...)
  local parts = {}
  for i = 1, select("#", ...) do
    parts[i] = tostring(select(i, ...))
  end
  out[#out + 1] = table.concat(parts, "|")
end

-- arithmetic and strings
emit(tostring(2 + 3 * 4), tostring(2 ^ 3 ^ 2), tostring(-5 % 3), tostring(10 / 4))
emit(("ab"):upper() .. "_" .. ("xyz"):sub(2, 3) .. "_" .. tostring(("a,b"):find(",")))

-- closures, loop-local boxing, break
local fs = {}
for i = 1, 4 do
  if i ~= 3 then
    fs[#fs + 1] = function() return i * i end
  end
  if i == 4 then break end
end
local parts = {}
for _, fn in ipairs(fs) do parts[#parts + 1] = tostring(fn()) end
emit(table.concat(parts, ","))

-- while/repeat with break and continue-like guards
local n, sum = 0, 0
while true do
  n = n + 1
  if n > 5 then break end
  if n ~= 3 then sum = sum + n end
end
local r = 0
repeat
  r = r + 1
  if r == 2 then r = r + 1 end
until r >= 4
emit(tostring(n), tostring(sum), tostring(r))

-- varargs with nil holes and forwarding
local function packn(...)
  return select("#", ...), ...
end
local function count(...)
  return select("#", ...)
end
local c, a, b, d, e = packn("x", nil, "z", nil)
emit(tostring(c), tostring(a), tostring(b), tostring(d), tostring(e))
local packed = {packn(1, nil, 3, nil)}
emit(tostring(packed[1]), tostring(packed[2]), tostring(packed[3]),
  tostring(packed[4]), tostring(packed[5]))
local function pass(...)
  return count(...)
end
emit(tostring(pass(1, nil, 3, nil, 5)), tostring(pass()))

-- multiple returns and tail calls
local function many(a, b)
  return a + 1, b * 2, tostring(a) .. tostring(b)
end
local x, y, z = many(3, 4)
emit(tostring(x), tostring(y), tostring(z))
local function tail(k, acc)
  if k == 0 then return acc end
  return tail(k - 1, acc + k)
end
emit(tostring(tail(120, 0)))

-- coroutines yielding through VM frames
local co = coroutine.create(function(start)
  local first = coroutine.yield(start + 1)
  local second = coroutine.yield(first * 2)
  return second + 3
end)
local ok1, v1 = coroutine.resume(co, 10)
local ok2, v2 = coroutine.resume(co, 20)
local ok3, v3 = coroutine.resume(co, 30)
emit(tostring(ok1), tostring(v1), tostring(ok2), tostring(v2),
  tostring(ok3), tostring(v3), tostring(coroutine.status(co)))
local gen = coroutine.wrap(function()
  for i = 1, 3 do coroutine.yield(i * 10) end
end)
emit(tostring(gen()), tostring(gen()), tostring(gen()))

-- NaN comparisons and loop guards
local nan = 0 / 0
emit(tostring(nan == nan), tostring(nan ~= nan), tostring(nan < 1),
  tostring(nan > 1), tostring(nan <= nan), tostring(nan >= nan))
local loopcount = 0
for _ = 1, nan do loopcount = loopcount + 1 end
emit(tostring(loopcount))

-- metatables
local mt = {
  __index = function(_, k) return "idx:" .. k end,
  __newindex = function(t, k, v) rawset(t, "_" .. k, v) end,
  __add = function(lhs, rhs) return lhs.v + rhs.v end,
  __call = function(self, arg) return self.v * arg end,
  __concat = function(lhs, rhs) return tostring(lhs.v) .. ":" .. tostring(rhs.v) end,
  __tostring = function(self) return "V" .. self.v end,
}
local o1 = setmetatable({ v = 2 }, mt)
local o2 = setmetatable({ v = 5 }, mt)
o1.k = 9
emit(tostring(o1 + o2), tostring(o1(4)), tostring(o1 .. o2), tostring(o1),
  tostring(o1.k), tostring(o1._k), tostring(o1.missing))

-- non-linear branches
local function classify(v)
  if v < 0 then
    return "neg"
  elseif v == 0 then
    return "zero"
  elseif v < 10 then
    return "small"
  elseif v < 100 then
    return "mid"
  else
    return "big"
  end
end
emit(classify(-2), classify(0), classify(5), classify(50), classify(500))

-- generic loops and mixed tables
local t2 = { 10, 20, 30, a = 1, b = 2 }
local total = 0
for i, v in ipairs(t2) do total = total + i * v end
for _, v in pairs({ x = 3, y = 4 }) do total = total + v end
emit(tostring(total))

-- LuaJIT ffi cdata
if type(jit) == "table" then
  local okfi, ffi = pcall(require, "ffi")
  if okfi then
    local arr = ffi.new("int[3]", { 4, 5, 6 })
    local c1 = ffi.new("int64_t", 40)
    local c2 = ffi.new("int64_t", 2)
    emit("ffi", tostring(arr[0] + arr[1] + arr[2]), tostring(c1 + c2))
  else
    emit("ffi", "skip")
  end
else
  emit("ffi", "skip")
end

for _, line in ipairs(out) do
  print(line)
end
