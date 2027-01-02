local api = require "luci.passwall.api"
local has_xray = api.finded_com("xray")
local has_singbox = api.finded_com("sing-box")
api.set_default_cbi()

m = Map()
m:appendTemplate("/rule/navigation", { active = "shunt" })

if has_xray or has_singbox then
	m:appendTemplate("/rule/shunt_rule_list")

	if luci.http.formvalue("cbi.submit") == "1" then
		local group_order = luci.http.formvaluetable("group.order")
		if group_order then
			for k, v in pairs(group_order) do
				if v and v~= "" then
					local new_order = {}
					string.gsub(v, "[^" .. " " .. "]+", function(w)
						new_order[#new_order + 1] = w
					end)
					for idx, name in ipairs(new_order) do
						m.uci:reorder(m.config, name, idx - 1)
					end
				end
			end
		end
	end
end

return api.return_map(m)
