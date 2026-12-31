#!/usr/bin/lua

local api = require ("luci.passwall.api")
local appname = api.appname
local fs = api.fs
local sys = api.sys

local log = api.log

local function valid_number(value, maximum)
	local n = tonumber(value)
	return n and n >= 1 and n <= maximum and n % 1 == 0
end

local function parse_endpoint(value)
	-- 兼容旧配置中的 host#port，parseURL 默认将 # 视为 URL 片段。
	value = value:gsub("#(%d+)$", ":%1")
	local endpoint = api.parseURL(value)
	if not endpoint or endpoint.host ~= value or not endpoint.port then return end
	if value:sub(1, 1) == "[" then
		if not api.datatypes.ip6addr(endpoint.hostname) then return end
	elseif not endpoint.hostname:match("^[%w_.-]+$") then
		return
	end
	return endpoint.hostname, endpoint.port
end

local var = api.get_args(arg)
local haproxy_path = var["-path"]
local haproxy_conf = var["-conf"]
local haproxy_dns = "127.0.0.1"

local cpu_thread = sys.exec('echo -n $(cat /proc/cpuinfo | grep "processor" | wc -l)') or "1"
local health_check_type = api.uci_get_c("@global_haproxy[0]", "health_check_type") or "tcp"
local health_check_inter = api.uci_get_c("@global_haproxy[0]", "health_check_inter") or "60"
local balancingStrategy = api.uci_get_c("@global_haproxy[0]", "balancingStrategy") or "roundrobin"
local console_port = api.uci_get_c("@global_haproxy[0]", "console_port") or "1188"
local bind_local = api.uci_get_c("@global_haproxy[0]", "bind_local") or "0"
local bind_address = "0.0.0.0"
if bind_local == "1" then bind_address = "127.0.0.1" end

log(0, "HAProxy: ")
log(1, api.i18n.translatef("Console Port: %s", console_port))
fs.mkdir(haproxy_path)
local haproxy_file = haproxy_path .. "/" .. haproxy_conf

local tmp_file = haproxy_file .. ".tmp"
local f_out = assert(io.open(tmp_file, "w"))
local function write_config(line)
	assert(f_out:write(line))
end

local haproxy_config = [[
global
	daemon
	log 127.0.0.1 local2
	stats socket {{path}}/haproxy.sock
	nbthread {{nbthread}}
	external-check
	insecure-fork-wanted
	spread-checks 20
	tune.max-checks-per-thread 5

defaults
	mode tcp
	log global
	option tcplog
	option dontlognull
	option abortonclose
	#option forwardfor except 127.0.0.0/8
	option redispatch
	retries 2
	timeout http-request 10s
	timeout queue 1m
	timeout connect 10s
	timeout client 1m
	timeout server 1m
	timeout http-keep-alive 10s
	timeout check 10s
	maxconn 3000

resolvers mydns
	resolve_retries 1
	timeout resolve 5s
	hold valid 600s
{{dns}}
]]

haproxy_config = haproxy_config:gsub("{{path}}",  haproxy_path)
haproxy_config = haproxy_config:gsub("{{nbthread}}",  cpu_thread)

local mydns = ""
local index = 0
string.gsub(haproxy_dns, '[^' .. "," .. ']+', function(w)
	index = index + 1
	local s = w:gsub("#", ":")
	if not s:find(":") then
		s = s .. ":53"
	end
	mydns = mydns .. (index > 1 and "\n" or "") .. "	" .. string.format("nameserver dns%s %s", index, s)
end)
haproxy_config = haproxy_config:gsub("{{dns}}",  mydns)

write_config(haproxy_config)

local listens = {}

api.uci_foreach_c("haproxy_config", function(t)
	if t.enabled == "1" then
		local server_remark
		local server_address
		local server_port
		local lbss = t.lbss
		local listen_port = tonumber(t.haproxy_port) or 0
		t.lbweight = tonumber(t.lbweight or "5")
		if not lbss or lbss == "" or not valid_number(listen_port, 65535) or not valid_number(t.lbweight, 256) then
			log(1, api.i18n.translate("Discard one obviously invalid node."))
			return
		end
		t.lbweight = string.format("%d", t.lbweight)
		local server_node = api.uci_get_c(lbss)
		local hop = (health_check_type == "script_logic") and server_node and (server_node.hysteria_hop or server_node.hysteria2_hop) or nil
		hop = hop and hop:gsub(":", "-") or nil
		if server_node and server_node.address and (server_node.port or hop) then
			server_remark = server_node.address .. ":" .. (server_node.port or hop)
			server_address = server_node.address
			server_port = server_node.port or hop
			t.origin_address = server_address
			t.origin_port = server_port
			if health_check_type == "script_logic" then
				if server_node.type ~= "Socks" then
					local new_port
					local cache = api.get_socks_port_by_cache(server_node[".name"])
					if cache then
						new_port = cache
					else
						new_port = api.get_new_port()
						local config_file = string.format("%s_%s.json", t[".name"], new_port)
						sys.call(string.format('/usr/share/%s/app.sh run_socks "%s"> /dev/null',
							appname,
							string.format("flag=%s node=%s bind=%s socks_port=%s config_file=%s",
								new_port, --flag
								server_node[".name"], --node
								"127.0.0.1", --bind
								new_port, --socks port
								config_file --config file
								)
							)
						)
						api.set_socks_port_to_cache(server_node[".name"], new_port)
					end
					server_address = "127.0.0.1"
					server_port = new_port
				end
			end
		else
			server_address, server_port = parse_endpoint(lbss)
			server_remark = server_address and server_address .. ":" .. server_port
			t.origin_address = server_address
			t.origin_port = server_port
		end
		if server_address and server_address ~= "" and valid_number(server_port, 65535) then
			if not listens[listen_port] then
				listens[listen_port] = {}
			end
			t.server_remark = server_remark
			t.server_address = server_address
			t.server_port = string.format("%d", tonumber(server_port))
			table.insert(listens[listen_port], t)
		else
			log(1, api.i18n.translate("Discard one obviously invalid node."))
		end
	end
end)

local inter = tonumber(health_check_inter:match("^%d+")) or 60
inter = math.max(inter, 20)
-- 限制过渡状态的确认间隔，避免正常检测间隔较长时摘除或恢复过慢。
local fastinter = math.max(10, math.min(15, math.floor(inter / 2)))
local downinter = math.ceil(inter * 1.5)
local inter_arg = string.format("inter %ds fastinter %ds downinter %ds", inter, fastinter, downinter)

local sortTable = {}
for i in pairs(listens) do
	if i ~= nil then
		table.insert(sortTable, i)
	end
end
table.sort(sortTable, function(a,b) return (a < b) end)

local function server_endpoint(o)
	local address = o.server_address:gsub("^%[(.*)%]$", "%1")
	if address:find(":", 1, true) then address = "[" .. address .. "]" end
	return address .. ":" .. o.server_port
end

local check_counts = {}
if health_check_type == "script_logic" then
	for _, port in ipairs(sortTable) do
		for _, o in ipairs(listens[port]) do
			-- 域名可能解析到不同 IP，仅对相同的实际代理端点共享检测。
			if api.is_ip(o.server_address) then
				local endpoint = server_endpoint(o)
				check_counts[endpoint] = (check_counts[endpoint] or 0) + 1
			end
		end
	end
end
local shared_checks = {}
local shared_check_names = {}

for i, port in ipairs(sortTable) do
	log(1, api.i18n.translatef("Entrance %s:%s", bind_address, port))

	write_config("\n" .. string.format([[
listen %s
	bind %s:%s
	mode tcp
	balance %s
]], port, bind_address, port, balancingStrategy))

	if health_check_type == "script_logic" then
		write_config(string.format([[
	option external-check
	external-check command "/usr/share/%s/haproxy_check.sh"
]], appname))
	end

	local count_M, count_B = 1, 1
	for i, o in ipairs(listens[port]) do
		local remark = (o.server_remark or ""):gsub("[%[%]]", "")
		-- 防止重名导致无法运行
		if tostring(o.backup) ~= "1" then
			remark = "M" .. count_M .. "-" .. remark
			count_M = count_M + 1
		else
			remark = "B" .. count_B .. "-" .. remark
			count_B = count_B + 1
		end
		local server = server_endpoint(o)
		local check_arg = "check " .. inter_arg .. " rise 2 fall 2"
		if (check_counts[server] or 0) > 1 then
			local name = shared_check_names[server]
			if not name then
				name = "check_" .. (#shared_checks + 1)
				shared_check_names[server] = name
				table.insert(shared_checks, {name = name, server = server})
			end
			check_arg = "track " .. appname .. "_health_checks/" .. name
		end
		local server_conf = "server {{remark}} {{server}} weight {{weight}} {{resolvers}} {{check_arg}} {{backup}}"
		server_conf = server_conf:gsub("{{remark}}", remark)
		server_conf = server_conf:gsub("{{server}}", server)
		server_conf = server_conf:gsub("{{weight}}", o.lbweight)
		local resolvers = "resolvers mydns"
		if api.is_ip(o.server_address) then
			resolvers = ""
		end
		server_conf = server_conf:gsub("{{resolvers}}", resolvers)
		server_conf = server_conf:gsub("{{check_arg}}", check_arg)
		server_conf = server_conf:gsub("{{backup}}", tostring(o.backup) == "1" and "backup" or "")

		write_config("	" .. api.trim(server_conf) .. "\n")

		if o.export and o.export ~= "0" then
			sys.call(string.format(". /usr/share/%s/utils.sh ; add_ip2route %s %s", appname, o.origin_address, o.export))
		end

		log(2, api.i18n.translatef("Node: %s:%s, Weight: %s", o.origin_address, o.origin_port, o.lbweight))
	end
end

-- 独立检测 backend，避免入口服务器的手动维护状态传播到其他入口。
if #shared_checks > 0 then
	write_config(string.format([[

backend %s_health_checks
	mode tcp
	option external-check
	external-check command "/usr/share/%s/haproxy_check.sh"
]], appname, appname))
	for _, check in ipairs(shared_checks) do
		write_config(string.format("\tserver %s %s check %s rise 2 fall 2\n", check.name, check.server, inter_arg))
	end
end

--控制台配置
local console_user = api.uci_get_c("@global_haproxy[0]", "console_user")
local console_password = api.uci_get_c("@global_haproxy[0]", "console_password")
local str = [[
listen console
	bind 0.0.0.0:%s
	mode http
	stats refresh 30s
	stats uri /
	stats admin if TRUE
	%s
]]
write_config("\n" .. string.format(str, console_port, (console_user and console_user ~= "" and console_password and console_password ~= "") and "stats auth " .. console_user .. ":" .. console_password or ""))

assert(f_out:close())
assert(os.rename(tmp_file, haproxy_file))

--passwall内置健康检查URL
if health_check_type == "script_logic" then
	local probeUrl = api.trim(api.uci_get_c("@global_haproxy[0]", "health_probe_url") or "")
	if probeUrl == "" then probeUrl = "https://www.google.com/generate_204" end
	api.set_cache_var("HAPROXY_PROBE_URL", probeUrl)
end
