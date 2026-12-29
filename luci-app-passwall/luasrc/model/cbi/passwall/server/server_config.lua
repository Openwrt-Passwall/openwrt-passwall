api = require "luci.passwall.api"
api.set_default_cbi()

m = Map(api.s_config)
m.redirect = api.url("server")

if not arg[1] or not m:get(arg[1]) then
	luci.http.redirect(m.redirect)
	return
end

m:appendTemplate("/server/config_header", {section = arg[1]})

m:appendTemplate("/cbi/nodes_listvalue_com")

user_list = {}
m:foreach("user", function(s)
	user_list[#user_list + 1] = s
end)

local s = m:section(NamedSection, arg[1], "server", translate("Server Config"))
s.addremove = false
s.dynamic = false

local types_dir = "/usr/lib/lua/luci/model/cbi/" .. api.appname .. "/server/type/"
s.val = m:get(arg[1]) or {}

o = s:option(Flag, "enable", translate("Enable"))
o.default = "1"
o.rmempty = false

o = s:option(Value, "remarks", translate("Remarks"))
o.default = translate("Remarks")
o.rmempty = false

local type_option = s:option(ListValue, "type", translate("Type"))
local preview
s.val.type, preview = api.cbi_preview(type_option, "type")

local type_table = {}
for filename in api.fs.dir(types_dir) do
	if filename:match("^%d+_") then
		table.insert(type_table, filename)
	end
end
table.sort(type_table, function(a, b)
	return tonumber(a:match("^%d+")) < tonumber(b:match("^%d+"))
end)

for index, value in ipairs(type_table) do
	local p_func = loadfile(types_dir .. value)
	setfenv(p_func, getfenv(1))(m, s)
end

-- 可用核心由各类型脚本按安装情况注册，失效的预览地址退回原配置。
if preview and not api.is_exist(type_option.keylist, s.val.type) then
	luci.http.redirect(api.url("server_config", arg[1]))
	return
end

-- 服务端换核心时仍从默认协议开始，只有实际保存到无协议控件的核心时才清理旧协议。
local protocol
for _, field in pairs(s.fields) do
	if field.config_option == "protocol" then protocol = field end
end
if preview and protocol and s.val.type ~= m:get(arg[1], "type") then
	protocol.cfgvalue = function() return nil end
end
local write_type = type_option.write
function type_option.write(self, section, value)
	if value ~= m:get(section, "type") and not protocol then
		m:del(section, "protocol")
	end
	return write_type(self, section, value)
end

m:appendTemplate("/server/config_footer", {section = arg[1]})

return api.return_map(m)
