local results = {}

-- closures
local function make_counter(start)
  local n = start
  return function(step)
    n = n + (step or 1)
    return n
  end
end
local counter = make_counter(10)
results[#results + 1] = "counter:" .. counter() .. "," .. counter(5) .. "," .. counter()

-- varargs with nil holes
local function pack(...)
  return select("#", ...), ...
end
local count, a, b, c, d = pack("a", nil, "c", nil)
results[#results + 1] = table.concat({
  tostring(count), tostring(a), tostring(b), tostring(c), tostring(d)
}, "|")
local packed = {pack(1, nil, 3, nil)}
results[#results + 1] = table.concat({
  tostring(#packed), tostring(packed[1]), tostring(packed[2]),
  tostring(packed[3]), tostring(packed[4])
}, ":")

-- metatables
local mt = {
  __index = function(_, k) return "missing:" .. k end,
  __add = function(lhs, rhs) return lhs.value + rhs.value end,
  __tostring = function(self) return "V(" .. self.value .. ")" end,
  __newindex = function(self, k, v) rawset(self, "_" .. k, v) end,
}
local obj = setmetatable({value = 7}, mt)
obj.extra = 99
local obj2 = setmetatable({value = 5}, mt)
results[#results + 1] = tostring(obj + obj2) .. "|" .. tostring(obj.extra) ..
  "|" .. tostring(obj.unknown) .. "|" .. tostring(rawget(obj, "extra"))

-- loops
local sum = 0
for i = 1, 10 do
  if i % 3 == 0 then
    sum = sum + i
  else
    sum = sum - 1
  end
end
local j = 3
while j > 0 do
  sum = sum + j
  j = j - 1
end
repeat
  sum = sum + 1
until sum > 20
local acc = {}
for k, v in ipairs({3, 4, 5}) do
  acc[#acc + 1] = k .. "=" .. v
end
results[#results + 1] = tostring(sum) .. "|" .. table.concat(acc, ",")

-- long strings and binary bytes
local long = "stage1-long-string-fragment-payload-abcdefghijklmnopqrstuvwxyz-0123456789"
local special = "line1\nline2\r\ntab\tquote\"'slash\\nul:\0byte:\1\127\128\255"
results[#results + 1] = long
results[#results + 1] = string.format("%d/%d/%d", #long, #special, special:byte(1))
results[#results + 1] = "left" .. "-" .. "middle" .. "-" .. "right"

-- ffi on LuaJIT
local okffi, ffi = pcall(require, "ffi")
if okffi and ffi then
  local arr = ffi.new("int[2]", 21, 21)
  results[#results + 1] = "ffi:" .. tostring(arr[0] + arr[1])
else
  results[#results + 1] = "ffi:unavailable"
end

print(table.concat(results, "\n"))
