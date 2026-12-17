-- Compiles the AST into the ForkVM polymorphic register VM and emits a native
-- runtime that delegates all virtualized behavior to the serialized stream.

local Step = require("prometheus.step")
local Parser = require("prometheus.parser")
local Enums = require("prometheus.enums")
local Source = require("prometheus.source")
local Compiler = require("prometheus.vm.compiler")
local BitProvider = require("prometheus.bit_provider")
local Build = require("prometheus.fork_vm.build")
local Runtime = require("prometheus.fork_vm.runtime")

local ForkVmify = Step:extend()
ForkVmify.Name = "Fork VM"
ForkVmify.Description = "Compiles functions into a polymorphic register VM with CFF blocks and encrypted constants."
ForkVmify.SettingsDescriptor = {}

function ForkVmify:init() end

function ForkVmify:apply(ast, pipeline)
	local proto = Compiler:compile(ast)

	local vmSeed = math.random(1, 1000000000)
	local spec = Build.newSpec(vmSeed)
	local opts = {
		vmSeed = vmSeed,
		ckMul = math.random(32768, 524287) * 2 + 1,
		countKey = -math.random(1024, 16777215),
		kmul = 655393,
		kadd = 17,
		kmod = 2097152,
		bias = 16777216,
	}
	if pipeline and pipeline._forkArmor then
		pipeline._forkBitSymbol = nil
		pipeline._forkRootKeySymbol = nil
		pipeline._forkVmKeySymbol = nil
		pipeline._forkVmRaw = { proto = proto, spec = spec, opts = opts }
		return ast
	end
	local encoded = Build.encode(proto, spec, opts)
	local source = Runtime.source(spec, encoded, opts)

	local parsed = Parser:new({ LuaVersion = Enums.LuaVersion.Lua51 }):parse(
		source, Source.internal("ForkVM", source))
	-- Generated runtime is native host code: keep its strings out of later steps.
	Source.walk(parsed, function(node)
		node.__forkKeepNative = true
	end)

	local first = parsed.body.statements[1]
	local vmKeySymbol = first and first.symbols and first.symbols[1]
	assert(vmKeySymbol, "ForkVM: vm key declaration missing")

	if pipeline then
		pipeline._forkBitSymbol = nil
		pipeline._forkRootKeySymbol = nil
	end
	local bitSymbol = BitProvider.ensure(parsed, pipeline)
	BitProvider.bindSymbol(parsed, bitSymbol, "__FP_BIT__")

	local span = Source.generated("ForkVM")
	for _, statement in ipairs(parsed.body.statements) do
		Source.fill(statement, span)
	end

	if pipeline then
		pipeline._forkVmKeySymbol = vmKeySymbol
		pipeline._forkVmMeta = {
			seed = vmSeed,
			wireCount = #spec.wires,
			protoCount = encoded.S[1],
		}
	end
	return parsed
end

return ForkVmify
