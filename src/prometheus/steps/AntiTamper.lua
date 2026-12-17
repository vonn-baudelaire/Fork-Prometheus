-- This Script is Part of the Fork Prometheus Obfuscator
--
-- AntiTamper.lua
--
-- Silently poisons the string and VM decryption keys when integrity probes fail.
-- A clean environment yields a per-build non-zero baseline so that a naive
-- "zero the poison" edit still leaves the keys wrong.

local Step = require("prometheus.step")
local Ast = require("prometheus.ast")
local Parser = require("prometheus.parser")
local Enums = require("prometheus.enums")
local logger = require("logger")
local Source = require("prometheus.source")
local BitProvider = require("prometheus.bit_provider")

local AntiTamper = Step:extend()
AntiTamper.Description = "Silently poisons decryption when integrity probes fail."
AntiTamper.Name = "Anti Tamper"

AntiTamper.SettingsDescriptor = {
	UseDebug = {
		type = "boolean",
		default = true,
		description = "Retained for configuration compatibility; probes are always silent.",
	},
}

-- Each probe contributes a unique bit when tampered. A clean environment
-- returns the per-build baseline; a tampered one returns the bit mask instead.
local probeTemplate = [[
local function __fp_probe()
  local mask = 0
  local base = __CLEAN_BASE__
  local function fold(cond, bit)
    if cond then
      mask = __FP_BIT__.bor(mask, bit)
    end
  end
  local dump = string.dump
  fold(pcall(dump, string.dump), 1)
  fold(pcall(dump, string.byte), 2)
  fold(pcall(dump, string.char), 4)
  fold(pcall(dump, table.concat), 8)
  fold(pcall(dump, rawget), 16)
  fold(pcall(dump, setmetatable), 32)
  fold(pcall(dump, pcall), 64)
  local ok, dumped = pcall(dump, function() return 1 end)
  fold(not ok or type(dumped) ~= "string" or string.byte(dumped, 1) ~= 27, 128)
  local okmt, mt = pcall(getmetatable, _G)
  fold(not okmt or (type(mt) == "table" and (mt.__index ~= nil or mt.__newindex ~= nil)), 256)
  fold(tostring({}) == tostring({}), 512)
  if mask == 0 then
    return base
  end
  return mask
end
]]

function AntiTamper:init(_) end

local function findKeyDeclaration(ast, symbol)
	local declaration
	Source.walk(ast, function(node)
		if not declaration and node.kind == Ast.AstKind.LocalVariableDeclaration then
			for _, candidate in ipairs(node.symbols) do
				if candidate == symbol then
					declaration = node
					break
				end
			end
		end
	end)
	return declaration
end

local function patchKey(declaration, probeSymbol, bitSymbol, cleanBase)
	local original = declaration.expressions[1]
	local function callXor(left, right)
		return Ast.FunctionCallExpression(
			Ast.IndexExpression(Ast.VariableExpression(bitSymbol), Ast.StringExpression("bxor")),
			{ left, right })
	end
	local drift = callXor(
		Ast.FunctionCallExpression(Ast.VariableExpression(probeSymbol), {}),
		Ast.NumberExpression(cleanBase))
	declaration.expressions[1] = Source.inherit(callXor(original, drift), original)
end

function AntiTamper:apply(ast, pipeline)
	if pipeline and (pipeline.PrettyPrint or pipeline.SourceMap) then
		local reason = pipeline.PrettyPrint and "PrettyPrint" or "SourceMap"
		logger:warn(string.format('"%s" cannot be used with %s, ignoring "%s"', self.Name, reason, self.Name))
		return ast
	end

	local rootSymbol = pipeline and pipeline._forkRootKeySymbol
	local vmSymbol = pipeline and pipeline._forkVmKeySymbol
	if not rootSymbol and not vmSymbol then
		logger:warn('AntiTamper requires EncryptStrings or ForkVmify to run first; skipping')
		return ast
	end

	local cleanBase = math.random(1, 1048575)
	local probeSource = probeTemplate:gsub("__CLEAN_BASE__", function()
		return tostring(cleanBase)
	end)
	local bitSymbol = BitProvider.ensure(ast, pipeline)
	local parsed = Parser:new({ LuaVersion = Enums.LuaVersion.Lua51 }):parse(
		probeSource, Source.internal("AntiTamper.Probe", probeSource))
	BitProvider.bindSymbol(parsed, bitSymbol, "__FP_BIT__")
	local probeDecl = parsed.body.statements[1]
	local probeSymbol = probeDecl.symbol
	local generatedSpan = Source.generated("AntiTamper")
	Source.fill(probeDecl, generatedSpan)
	table.insert(ast.body.statements, 2, probeDecl)

	local patched = false
	for _, symbol in ipairs({ rootSymbol, vmSymbol }) do
		if symbol then
			local declaration = findKeyDeclaration(ast, symbol)
			if declaration then
				patchKey(declaration, probeSymbol, bitSymbol, cleanBase)
				patched = true
			end
		end
	end
	if not patched then
		logger:warn('AntiTamper could not locate a key declaration; skipping')
		table.remove(ast.body.statements, 2)
	end

	return ast
end

return AntiTamper
