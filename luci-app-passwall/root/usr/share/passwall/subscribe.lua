#!/usr/bin/lua

------------------------------------------------
-- @author William Chan <root@williamchan.me>
------------------------------------------------
require 'luci.util'
require 'luci.jsonc'
require 'luci.sys'
local api = require "luci.passwall.api"
local c_config = api.c_config
local datatypes = api.datatypes

loadfile("/usr/share/passwall/clash_subconverter.lua")()

local split = api.split
local base64Decode = api.base64Decode
local jsonParse, jsonStringify = api.jsonc.parse, api.jsonc.stringify
local UrlEncode, UrlDecode = api.UrlEncode, api.UrlDecode
local fs = api.fs
local uci, uci_get, uci_set, uci_del, uci_foreach, uci_save = api.uci, api.uci_get_c, api.uci_set_c, api.uci_del_c, api.uci_foreach_c, api.uci_save_c

-- these global functions are accessed all the time by the event handler
-- so caching them is worth the effort
local tinsert = table.insert
local ssub, slen, schar, sbyte, sformat, sgsub = string.sub, string.len, string.char, string.byte, string.format, string.gsub

-- [[ 逻辑锁 Start ]] --
if not arg[1] then os.exit(0) end
-- Both update scripts use the same lockf lock; the kernel releases it on exit.
local update_lock = api.nixio.open(api.LOCK_PREFIX .. "_sub_rule.lock", api.nixio.open_flags("rdwr", "creat"))
if not update_lock then
	api.log(0, api.i18n.translate("Unable to open the subscription/rule update lock. Exiting."))
	os.exit(1)
end
-- Scheduled updates wait for the lock; manual requests may skip a busy lock.
if not update_lock:lock("tlock") then
	if arg[3] ~= "cron" then
		api.log(0, api.i18n.translate("A subscription or rule update is already running. Skipping this request."))
		os.exit(0)
	end
	local running = ({s = api.i18n.translate("Subscription"), r = api.i18n.translate("Rule Update")})[update_lock:read(1)] or api.i18n.translate("Subscription/Rule Update")
	update_lock:seek(0)
	api.log(0, api.i18n.translatef("[%s] is running; [%s] is queued and waiting...", running, api.i18n.translate("Subscription")))
	if not update_lock:lock("lock") then
		api.log(0, api.i18n.translate("Unable to acquire the update lock. Scheduled task failed."))
		os.exit(1)
	end
end
-- Record the running task in the same file: s = subscription, r = rule update.
update_lock:write("s")
update_lock:seek(0)
api.uci:revert(c_config)
math.randomseed(os.time() + math.floor(os.clock() * 1000))
local restart_required = false
-- [[ 逻辑锁 End ]] --

local has_ss_rust = api.is_finded("sslocal")
local has_ssr = api.is_finded("ssr-local") and api.is_finded("ssr-redir")
local has_singbox = api.finded_com("sing-box")
local has_xray = api.finded_com("xray")
local has_hysteria2 = api.finded_com("hysteria")
local DEFAULT_ALLOWINSECURE = true
-- 展开 DynamicList 每行中的关键字，保留原有空格并忽略空项和重复项。
local function split_filter_keywords(list)
	local keywords, seen = {}, {}
	if type(list) == "string" then list = {list} end
	for _, row in ipairs(list or {}) do
		for keyword in row:gmatch("[^|]+") do
			if not seen[keyword] then
				seen[keyword] = true
				keywords[#keywords + 1] = keyword
			end
		end
	end
	return keywords
end

local DEFAULT_FILTER_KEYWORD = {
	mode = uci_get("@global_subscribe[0]", "filter_keyword_mode") or "0",
	discard_list = split_filter_keywords(uci_get("@global_subscribe[0]", "filter_discard_list")),
	keep_list = split_filter_keywords(uci_get("@global_subscribe[0]", "filter_keep_list"))
}
-- 取节点使用core类型（节点订阅页面未设置时，自动取默认）
local DEFAULT_SS_TYPE = api.get_core("ss_type", {{has_ss_rust,"shadowsocks-rust"},{has_singbox,"sing-box"},{has_xray,"xray"}})
local DEFAULT_TROJAN_TYPE =  api.get_core("trojan_type", {{has_singbox,"sing-box"},{has_xray,"xray"}})
local DEFAULT_VMESS_TYPE = api.get_core("vmess_type", {{has_xray,"xray"},{has_singbox,"sing-box"}})
local DEFAULT_VLESS_TYPE = api.get_core("vless_type", {{has_xray,"xray"},{has_singbox,"sing-box"}})
local DEFAULT_HYSTERIA2_TYPE = api.get_core("hysteria2_type", {{has_hysteria2,"hysteria2"},{has_singbox,"sing-box"},{has_xray,"xray"}})
local DEFAULT_OTHER_TYPE = api.get_core("other_type", {{has_singbox,"sing-box"},{has_xray,"xray"}})
local core_has = {
	["xray"] = has_xray,
	["sing-box"] = has_singbox,
	["shadowsocks-rust"] = has_ss_rust,
	["hysteria2"] = has_hysteria2
}
-- 每个订阅只准备一次过滤配置，5 / 未设置时继承全局。
local function prepare_keyword_filter(sub_cfg)
	local mode = sub_cfg and sub_cfg.filter_keyword_mode
	if mode == "0" or mode == "1" or mode == "2" or mode == "3" or mode == "4" then
		return {
			mode = mode,
			discard_list = split_filter_keywords(sub_cfg.filter_discard_list),
			keep_list = split_filter_keywords(sub_cfg.filter_keep_list)
		}
	end
	return DEFAULT_FILTER_KEYWORD
end

local function match_filter_keywords(value, keywords)
	for _, keyword in ipairs(keywords) do
		if value:find(keyword, 1, true) then
			return true
		end
	end
	return false
end

-- 节点解析出备注后，再按当前订阅的配置判断是否丢弃。
local function is_filter_keyword(filter, value)
	if filter.mode == "1" then
		return match_filter_keywords(value, filter.discard_list)
	elseif filter.mode == "2" then
		return not match_filter_keywords(value, filter.keep_list)
	elseif filter.mode == "3" then
		return match_filter_keywords(value, filter.discard_list) and not match_filter_keywords(value, filter.keep_list)
	elseif filter.mode == "4" then
		return match_filter_keywords(value, filter.discard_list) or not match_filter_keywords(value, filter.keep_list)
	end
	return false
end

local nodeResult = {} -- update result
local isDebug = false
local log_buffer = nil

local log = function(...)
	if log_buffer then
		tinsert(log_buffer, api.format_log(...))
	elseif isDebug == true then
		local result = os.date("%Y-%m-%d %H:%M:%S: ") .. api.format_log(...)
		print(result)
	else
		api.log(...)
	end
end

local function flush_log_buffer()
	local buffered = log_buffer
	log_buffer = nil
	for _, msg in ipairs(buffered or {}) do
		log(0, msg)
	end
end

local nodes_table = {}
for k, e in ipairs(api.get_valid_nodes()) do
	if e.node_type == "normal" then
		nodes_table[#nodes_table + 1] = e
	end
end

-- 获取各项动态配置的当前服务器，可以用 get 和 set， get必须要获取到节点表
local CONFIG = {}
do
	if true then
		local szType = "@global[0]"
		local option = "node"
		local node_id = uci_get(szType, option)
		CONFIG[#CONFIG + 1] = {
			log = true,
			remarks = api.i18n.translate("Node"),
			currentNode = (function(id)
				local section = id and uci_get(id) or nil
				if not section then return nil end
				if section[".type"] == "socks" then
					return { Socks = id }
				end
				return section
			end)(node_id),
			set = function(o, server)
				uci_set(szType, option, server)
				o.newNodeId = server
			end
		}
	end

	if true then
		local i = 0
		local option = "node"
		uci_foreach("socks", function(t)
			i = i + 1
			local id = t[".name"]
			local node_id = t[option]
			CONFIG[#CONFIG + 1] = {
				log = true,
				id = id,
				remarks = api.i18n.translatef("Socks node list [%s]", i),
				currentNode = node_id and uci_get(node_id) or nil,
				set = function(o, server)
					if not server or server == "" then
						if #nodes_table > 0 then
							server = nodes_table[1][".name"]
						end
					end
					uci_set(t[".name"], option, server)
					o.newNodeId = server
				end
			}
			if t.autoswitch_backup_node and #t.autoswitch_backup_node > 0 then
				local flag = api.i18n.translatef("Socks node list [%s]", i) .. " " .. api.i18n.translate("Backup node list")
				local currentNodes = {}
				local newNodes = {}
				for k, asb_node_id in ipairs(t.autoswitch_backup_node) do
					if asb_node_id then
						local currentNode = uci_get(asb_node_id) or {}
						if currentNode[".type"] == "nodes" then
							currentNodes[#currentNodes + 1] = {
								log = true,
								remarks = flag .. "[" .. k .. "]",
								currentNode = currentNode,
								set = function(o, server)
									if server and server ~= "nil" then
										table.insert(o.newNodes, server)
									end
								end
							}
						end
					end
				end
				CONFIG[#CONFIG + 1] = {
					remarks = flag,
					currentNodes = currentNodes,
					newNodes = newNodes,
					set = function(o, newNodes)
						if o then
							if not newNodes then newNodes = o.newNodes end
							uci_set(id, "autoswitch_backup_node", newNodes or {})
						end
					end
				}
			end
		end)
	end

	if true then
		local i = 0
		local option = "lbss"
		local usedNodes = {}
		local function is_ip_port(str)
			if type(str) ~= "string" then return false end
			local ip, port = str:match("^([%d%.]+):(%d+)$")
			return ip and datatypes.ipaddr(ip) and tonumber(port) and tonumber(port) <= 65535
		end
		uci_foreach("haproxy_config", function(t)
			i = i + 1
			local node_id = t[option]
			-- 同一监听端口共用已选节点记录，避免多个后端替换成同一节点。
			local port = t.haproxy_port or ""
			usedNodes[port] = usedNodes[port] or {}
			CONFIG[#CONFIG + 1] = {
				log = true,
				id = t[".name"],
				usedNodes = usedNodes[port],
				remarks = api.i18n.translatef("HAProxy node list [%s]", i),
				currentNode = node_id and uci_get(node_id) or nil,
				set = function(o, server)
					-- 如果当前 lbss 值不是 ip:port 格式，才进行修改
					if not is_ip_port(t[option]) then
						uci_set(t[".name"], option, server)
						o.newNodeId = server
					end
				end,
				delete = function(o)
					-- 如果当前 lbss 值不是 ip:port 格式，才进行删除
					if not is_ip_port(t[option]) then
						uci_del(t[".name"])
					end
				end
			}
		end)
	end

	if true then
		local i = 0
		uci_foreach("acl_rule", function(t)
			i = i + 1
			local option = "node"
			local node_id = t[option]
			CONFIG[#CONFIG + 1] = {
				log = true,
				id = t[".name"],
				remarks = api.i18n.translatef("ACL list [%s]", i),
				currentNode = (function(id)
					local section = id and uci_get(id) or nil
					if not section then return nil end
					if section[".type"] == "socks" then
						return { Socks = id }
					end
					return section
				end)(node_id),
				set = function(o, server)
					uci_set(t[".name"], option, server)
					o.newNodeId = server
				end
			}
		end)
	end

	uci_foreach("nodes", function(node)
		local node_id = node[".name"]
		if node.protocol and node.protocol == '_shunt' then
			local rules = {}
			uci_foreach("shunt_rules", function(e)
				if e[".name"] and e.remarks then
					table.insert(rules, e)
					table.insert(rules, {
						[".name"] = e[".name"] .. "_proxy_tag",
						remarks = e.remarks .. " " .. api.i18n.translate("Preproxy")
					})
				end
			end)
			table.insert(rules, {
				[".name"] = "default_node",
				remarks = api.i18n.translate("Default")
			})
			table.insert(rules, {
				[".name"] = "default_proxy_tag",
				remarks = api.i18n.translate("Default") .. " " .. api.i18n.translate("Preproxy")
			})

			for k, e in pairs(rules) do
				local _node_id = node[e[".name"]] or nil
				if _node_id then
					local section = uci_get(_node_id) or {}
					if section[".type"] == "nodes" then
						CONFIG[#CONFIG + 1] = {
							log = false,
							currentNode = section,
							remarks = api.i18n.translatef("Shunt [%s] node", e.remarks),
							set = function(o, server)
								if not server then server = "" end
								uci_set(node_id, e[".name"], server)
								o.newNodeId = server
							end
						}
					end
				end
			end
		elseif node.protocol and node.protocol == '_balancing' then
			local flag = api.i18n.translatef("Xray Load Balancing node [%s] list", node_id)
			local currentNodes = {}
			local newNodes = {}
			if node.balancing_node then
				for k, b_node_id in pairs(node.balancing_node) do
					currentNodes[#currentNodes + 1] = {
						log = true,
						node = b_node_id,
						currentNode = (function()
							local section = uci_get(b_node_id) or {}
							if section[".type"] == "socks" then
								return { Socks = b_node_id }
							end
							return section
						end)(),
						remarks = b_node_id,
						set = function(o, server)
							if o and server and server ~= "nil" then
								table.insert(o.newNodes, server)
							end
						end
					}
				end
			end
			CONFIG[#CONFIG + 1] = {
				remarks = flag,
				currentNodes = currentNodes,
				newNodes = newNodes,
				set = function(o, newNodes)
					if o then
						if not newNodes then newNodes = o.newNodes end
						uci_set(node_id, "balancing_node", newNodes or {})
					end
				end
			}

			--后备节点
			local currentNode = uci_get(node_id) or nil
			if currentNode and currentNode.fallback_node then
				local section = uci_get(currentNode.fallback_node) or {}
				if section[".type"] == "nodes" then
					CONFIG[#CONFIG + 1] = {
						log = true,
						id = node_id,
						remarks = api.i18n.translatef("Xray Load Balancing node [%s] backup node", node_id),
						currentNode = section,
						set = function(o, server)
							uci_set(node_id, "fallback_node", server)
							o.newNodeId = server
						end,
						delete = function(o)
							uci_del(node_id, "fallback_node")
						end
					}
				end
			end
		elseif node.protocol and node.protocol == '_urltest' then
			local flag = api.i18n.translatef("Sing-Box URLTest node [%s] list", node_id)
			local currentNodes = {}
			local newNodes = {}
			if node.urltest_node then
				for k, u_node_id in pairs(node.urltest_node) do
					currentNodes[#currentNodes + 1] = {
						log = true,
						node = u_node_id,
						currentNode = (function()
							local section = uci_get(u_node_id) or {}
							if section[".type"] == "socks" then
								return { Socks = u_node_id }
							end
							return section
						end)(),
						remarks = u_node_id,
						set = function(o, server)
							if o and server and server ~= "nil" then
								table.insert(o.newNodes, server)
							end
						end
					}
				end
			end
			CONFIG[#CONFIG + 1] = {
				remarks = flag,
				currentNodes = currentNodes,
				newNodes = newNodes,
				set = function(o, newNodes)
					if o then
						if not newNodes then newNodes = o.newNodes end
						uci_set(node_id, "urltest_node", newNodes or {})
					end
				end
			}
		else
			--前置代理节点
			local currentNode = uci_get(node_id) or nil
			if currentNode and currentNode.preproxy_node then
				local section = uci_get(currentNode.preproxy_node) or {}
				if section[".type"] == "nodes" then
					CONFIG[#CONFIG + 1] = {
						log = true,
						id = node_id,
						remarks = api.i18n.translatef("Node [%s] preproxy node", node_id),
						currentNode = uci_get(currentNode.preproxy_node) or nil,
						set = function(o, server)
							uci_set(node_id, "preproxy_node", server)
							o.newNodeId = server
						end,
						delete = function(o)
							uci_del(node_id, "preproxy_node")
						end
					}
				end
			end
			--落地节点
			local currentNode = uci_get(node_id) or nil
			if currentNode and currentNode.to_node then
				local section = uci_get(currentNode.to_node) or {}
				if section[".type"] == "nodes" then
					CONFIG[#CONFIG + 1] = {
						log = true,
						id = node_id,
						remarks = api.i18n.translatef("Node [%s] landing node", node_id),
						currentNode = uci_get(currentNode.to_node) or nil,
						set = function(o, server)
							uci_set(node_id, "to_node", server)
							o.newNodeId = server
						end,
						delete = function(o)
							uci_del(node_id, "to_node")
						end
					}
				end
			end
		end
	end)

	for k, v in pairs(CONFIG) do
		if v.currentNodes and type(v.currentNodes) == "table" then
			for kk, vv in pairs(v.currentNodes) do
				if vv.currentNode == nil then
					CONFIG[k].currentNodes[kk] = nil
				end
			end
		else
			if v.currentNode == nil then
				if v.delete then
					v.delete()
				end
				CONFIG[k] = nil
			end
		end
	end
end

-- 取机场信息（剩余流量、到期时间）
local subscribe_info = {}
local function get_subscribe_info(cfgid, value)
	if type(cfgid) ~= "string" or cfgid == "" or type(value) ~= "string" then
		return
	end
	local info = subscribe_info[cfgid]
	if info and info.expired_date and info.expired_date ~= "" and info.rem_traffic and info.rem_traffic ~= "" then
		return
	end
	value = value:gsub("%s+", "")
	local date_patterns = {"套餐到期：(.+)", "过期时间：(.+)", "有效期至：(.+)", "到期时间：(.+)", "截止日期：(.+)"}
	local expired_date
	for _, p in ipairs(date_patterns) do expired_date = value:match(p) or expired_date end
	local rem_patterns = {"剩余流量：(.+)", "流量剩余：(.+)", "可用流量：(.+)", "套餐剩余：(.+)"}
	local rem_traffic
	for _, p in ipairs(rem_patterns) do rem_traffic = value:match(p) or rem_traffic end
	subscribe_info[cfgid] = subscribe_info[cfgid] or {expired_date = "", rem_traffic = ""}
	if expired_date then
		local function formatDate(str)
			local y, m, d = str:match("(%d%d%d%d)[-/]?(%d%d?)[-/]?(%d%d?)")
			if y and m and d then
				return y .. "." .. m .. "." .. d
			end
			return str
		end
		subscribe_info[cfgid]["expired_date"] = formatDate(expired_date)
	end
	if rem_traffic then
		subscribe_info[cfgid]["rem_traffic"] = rem_traffic
	end
end

-- 设置 ss 协议实现类型
local function set_ss_implementation(ss_type, result)
	if ss_type == "shadowsocks-rust" and has_ss_rust then
		result.type = 'SS-Rust'
	elseif ss_type == "xray" and has_xray then
		result.type = 'Xray'
		result.protocol = 'shadowsocks'
		result.transport = 'raw'
	elseif ss_type == "sing-box" and has_singbox then
		result.type = 'sing-box'
		result.protocol = 'shadowsocks'
	else
		log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "SS", "SS"))
		return nil
	end
	return result
end

local function parse_node_url(content, legacy_auth)
	local input = "node://" .. content
	local url = api.parseURL(input)
	if legacy_auth then
		local auth, endpoint = content:match("^([^@#]*)@(.*)$")
		-- 旧链接先按 @ 拆分，再处理查询串，因此认证信息里可以有未转义的 /。
		if auth then
			-- 认证信息里也可能有未转义的 @，以地址前最后一个为准；路径和参数里的 @ 保持不变。
			local rest = endpoint:match("^([^/?#]*)@")
			if rest then
				auth = auth .. "@" .. rest
				endpoint = endpoint:sub(#rest + 2)
			end
			input = "node://" .. endpoint
			url = api.parseURL(input) or api.parseURL(input, true)
			url.userinfo = auth
		end
	end
	url = url or api.parseURL(input, true)
	if url.userinfo then
		-- 认证信息里的 + 是普通字符，先转义，避免 UrlDecode 把它变成空格。
		url.userinfo = url.userinfo:gsub("%+", "%%2B")
	end
	return url
end

local function node_address(url, default_port)
	local host = url.host or ""
	if url.port then
		-- 订阅结果保留原始端口字符串，包括前导零。
		return url.hostname, host:match(":(%d+)$")
	end
	-- 沿用旧代码对空端口和非数字端口的处理。
	local address, port = host:match("^%[([^%]]+)%]:(.*)$")
	if not address and url.hostname == host then
		address, port = host:match("^([^:]+):(.*)$")
	end
	return address or url.hostname or host, (port and port ~= "") and port or default_port
end

local function parse_host_port(host_port, default_port)
	local host = (host_port or ""):match("^[^/]*")
	if host:find("[@?#]") then
		-- 旧格式解码时已拆出地址，此处将这些字符视为地址的一部分。
		return node_address({ host = host, hostname = host }, default_port)
	end
	return node_address(parse_node_url(host), default_port)
end

local function parse_query(search, mode)
	-- mode 参数 decode 和 plus 都先解码键名再转小写，plus 还保留参数值里的 +。
	-- ech 的值是 Base64 或“域名+DNS”格式，始终保留 +。
	-- 参数值里可能有未编码的 ?，例如 path=/?ed=2560，因此只按 & 拆分。
	local params = {}
	local decode_key = mode == "decode" or mode == "plus"
	for _, item in pairs(split(search, "&")) do
		local pos = item:find("=", 1, true)
		if pos and pos > 1 then
			local key, value = item:sub(1, pos - 1), item:sub(pos + 1)
			if decode_key then
				key = UrlDecode(key)
			end
			if mode == "lower" or decode_key then
				key = key:lower()
			end
			if mode == "plus" or (key == "ech" and mode ~= "raw") then
				value = UrlDecode(value:gsub("%+", "%%2B"))
			elseif mode ~= "raw" then
				value = UrlDecode(value)
			end
			params[key] = value
		end
	end
	return params
end

local function parse_raw_http_list(value)
	if not value or value == "" then return nil end
	-- v2rayN shares RAW HTTP Host and Path lists as comma-separated strings.
	local items = type(value) == "string" and split(value, ",") or value
	if type(items) ~= "table" then return nil end
	local values = {}
	for _, item in ipairs(items) do
		item = api.trim(item)
		if item ~= "" then values[#values + 1] = item end
	end
	return #values > 0 and values or nil
end

-- 处理数据
local function processData(szType, content, add_mode, group, sub_cfg)
	--log(2, content, add_mode, group)
	local sub_allowinsecure = DEFAULT_ALLOWINSECURE
	local sub_ss_type = DEFAULT_SS_TYPE
	local sub_trojan_type = DEFAULT_TROJAN_TYPE
	local sub_vmess_type = DEFAULT_VMESS_TYPE
	local sub_vless_type = DEFAULT_VLESS_TYPE
	local sub_hysteria2_type = DEFAULT_HYSTERIA2_TYPE
	local sub_other_type = DEFAULT_OTHER_TYPE
	local sub_hy_up_mbps, sub_hy_down_mbps = 1000, 1000
	if sub_cfg then
		if sub_cfg.allowInsecure and sub_cfg.allowInsecure ~= "1" then
			sub_allowinsecure = nil
		end
		local ss_type = sub_cfg.ss_type or "global"
		if ss_type ~= "global" and core_has[ss_type] then
			sub_ss_type = ss_type
		end
		local trojan_type = sub_cfg.trojan_type or "global"
		if trojan_type ~= "global" and core_has[trojan_type] then
			sub_trojan_type = trojan_type
		end
		local vmess_type = sub_cfg.vmess_type or "global"
		if vmess_type ~= "global" and core_has[vmess_type] then
			sub_vmess_type = vmess_type
		end
		local vless_type = sub_cfg.vless_type or "global"
		if vless_type ~= "global" and core_has[vless_type] then
			sub_vless_type = vless_type
		end
		local hysteria2_type = sub_cfg.hysteria2_type or "global"
		if hysteria2_type ~= "global" and core_has[hysteria2_type] then
			sub_hysteria2_type = hysteria2_type
		end
		local other_type = sub_cfg.other_type or "global"
		if other_type ~= "global" and core_has[other_type] then
			sub_other_type = other_type
		end
		sub_hy_up_mbps = sub_cfg.hysteria_up_mbps
		sub_hy_down_mbps = sub_cfg.hysteria_down_mbps
	end
	local result = {
		timeout = 60,
		add_mode = add_mode, --0为手动配置,1为导入,2为订阅
		group = group
	}
	--ssr://base64(host:port:protocol:method:obfs:base64pass/?obfsparam=base64param&protoparam=base64param&remarks=base64remarks&group=base64group&udpport=0&uot=0)
	if szType == 'ssr' then
		if not has_ssr then
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "SSR", "shadowsocksr-libev"))
			return nil
		end
		result.type = "SSR"

		local dat = split(content:gsub("/%?", "?"), "%?")
		local hostInfo = split(dat[1], ':')
		if dat[1]:match('%[(.*)%]') then
			result.address = dat[1]:match('%[(.*)%]')
		else
			result.address = hostInfo[#hostInfo-5]
		end
		result.port = hostInfo[#hostInfo-4]
		result.protocol = hostInfo[#hostInfo-3]
		result.method = hostInfo[#hostInfo-2]
		result.obfs = hostInfo[#hostInfo-1]
		result.password = base64Decode(hostInfo[#hostInfo])
		local params = parse_query(dat[2], "raw")
		result.obfs_param = base64Decode(params.obfsparam)
		result.protocol_param = base64Decode(params.protoparam)
		-- local ssr_group = base64Decode(params.group)
		-- if ssr_group then result.ssr_group = ssr_group end
		result.remarks = base64Decode(params.remarks)
	elseif szType == 'vmess' then
		if sub_vmess_type == "sing-box" and has_singbox then
			result.type = 'sing-box'
		elseif sub_vmess_type == "xray" and has_xray then
			result.type = "Xray"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "VMess", "VMess"))
			return nil
		end
		-- vmess://base64(json)
		local info = jsonParse(content)
		if not info then
			-- vmess://base64(auto:uuid@host:port)?tfo=1&remark=xxx&&alterId=0&obfs=websocket&path=%2F&obfsParam=host (obfs ~= ws obfsParam={})
			if content:find("?", 1, true) then
				info = {}
				local parts = split(content:gsub("/%?", "?"), "%?")
				local sp = split(base64Decode(parts[1]), "@")
				local id_info = split(sp[1], ":")
				info.security = (#id_info > 1 and id_info[1] ~= "") and id_info[1] or "auto"
				info.id = id_info[#id_info]

				info.add, info.port = parse_host_port(sp[2], "443")

				local params = parse_query(parts[2])
				info.ps = params.remark or params.remarks
				info.net = (params.obfs == "websocket") and "ws" or (params.obfs or "tcp")
				info.path = params.path
				info.aid = params.alterId or "0"
				info.tls = params.tls
				info.sni = params.peer
				info.tfo = params.tfo
				local op_info = jsonParse(params.obfsParam)
				if op_info then
					if op_info.header then info.type = op_info.header end
					if op_info.Host then info.host = op_info.Host end
				else
					info.host = params.obfsParam
				end
				info.allowinsecure = params.allowInsecure
			else
				log(2, api.i18n.translatef("Skipping %s node. This node URI format cannot be parsed.", "VMess"))
				return nil
			end
		end

		result.alter_id = info.aid
		result.address = info.add
		result.port = info.port
		result.protocol = 'vmess'
		result.uuid = info.id
		result.remarks = info.ps
		-- result.mux = 1
		-- result.mux_concurrency = 8

		info.path = (info.path and info.path ~= "") and UrlDecode(info.path) or nil

		if not info.net then info.net = "tcp" end
		info.net = string.lower(info.net)
		if result.type == "sing-box" and info.net == "raw" then
			info.net = "tcp"
		elseif result.type == "Xray" and info.net == "tcp" then
			info.net = "raw"
		end
		-- Clash 'network: http' = TCP + HTTP/1.1 header obfuscation (no TLS),
		-- i.e. Xray raw transport with tcp header type "http" -- NOT xhttp
		-- (splithttp). Normalize to 'raw' + guise 'http' so the tcp_guise
		-- block below handles it; the server otherwise replies HTTP 400.
		-- 'h2' still maps to xhttp (Xray dropped the standalone h2 transport).
		if info.net == 'http' and result.type == "Xray" then
			info.net = "raw"
			info.type = "http"
			result.transport = "raw"
		elseif info.net == 'h2' or info.net == 'http' then
			info.net = "http"
			result.transport = (result.type == "Xray") and "xhttp" or "http"
		else
			result.transport = info.net
		end
		if info.net == 'ws' then
			result.ws_host = info.host
			result.ws_path = info.path
		end
		if info.net == "http" then
			if result.type == "Xray" then
				result.xhttp_mode = "stream-one"
				result.xhttp_host = info.host
				result.xhttp_path = info.path
			else
				result.http_host = (info.host and info.host ~= "") and { info.host } or nil
				result.http_path = info.path
			end
		end
		if info.net == 'raw' or info.net == 'tcp' then
			if info.type and info.type ~= "http" then
				info.type = "none"
			end
			result.tcp_guise = info.type
			if result.tcp_guise == "http" then
				result.tcp_guise_http_host = parse_raw_http_list(info.host)
				result.tcp_guise_http_path = parse_raw_http_list(info.path)
			end
		end
		if info.net == 'kcp' or info.net == 'mkcp' then
			info.net = "mkcp"
			result.mkcp_guise = info.type
			result.mkcp_seed = info.seed
		end
		if info.net == 'quic' then
			result.quic_guise = info.type
			result.quic_key = info.key
			result.quic_security = info.securty
		end
		if info.net == 'grpc' then
			result.grpc_serviceName = info.path
		end
		if info.net == 'xhttp' then
			result.xhttp_host = info.host
			result.xhttp_path = info.path
		end
		if info.net == 'httpupgrade' then
			result.httpupgrade_host = info.host
			result.httpupgrade_path = info.path
		end
		result.security = info.security or info.scy or "auto"
		if info.tls == "tls" or info.tls == "1" then
			result.tls = "1"
			result.alpn = info.alpn
			if info.fp and info.fp ~= "" then
				result.utls = "1"
				result.fingerprint = info.fp
			end
			result.tls_serverName = (info.sni and info.sni ~= "") and info.sni or info.host
			result.tls_pinSHA256 = info.pcs
			result.tls_CertByName = info.vcn
			local insecure = info.allowinsecure or info.allowInsecure or info.insecure
			result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
		else
			result.tls = "0"
		end

		if info.ech and info.ech ~= "" then
			result.ech = "1"
			result.ech_config = info.ech
		end

		result.tcp_fast_open = info.tfo

		info.fm = (info.fm and info.fm ~= "") and UrlDecode(info.fm) or nil
		result.use_finalmask = (info.fm and info.fm ~= "") and "1" or nil
		result.finalmask = (info.fm and info.fm ~= "") and api.base64Encode(info.fm) or nil

		if result.type == "sing-box" and (result.transport == "mkcp" or result.transport == "xhttp") then
			log(2, api.i18n.translatef("Skip node: %s. Because Sing-Box does not support the %s protocol's %s transmission method, Xray needs to be used instead.", result.remarks, szType, result.transport))
			return nil
		end
	elseif szType == "ss" then
		result = set_ss_implementation(sub_ss_type, result)
		if not result then return nil end

		--SS-URI = "ss://" userinfo "@" hostname ":" port [ "/" ] [ "?" plugin ] [ "#" tag ]
		--userinfo = websafe-base64-encode-utf8(method  ":" password)
		--ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888#Example1
		--ss://cmM0LW1kNTpwYXNzd2Q@192.168.100.1:8888/?plugin=obfs-local%3Bobfs%3Dhttp#Example2
		--ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@192.168.100.1:8888#Example3
		--ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@192.168.100.1:8888/?plugin=v2ray-plugin%3Bserver#Example3
		--ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTp0ZXN0@xxxxxx.com:443?type=ws&path=%2Ftestpath&host=xxxxxx.com&security=tls&fp=&alpn=h3%2Ch2%2Chttp%2F1.1&sni=xxxxxx.com#test-1%40ss
		--ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTp4eHh4eHhAeHh4eC54eHh4eC5jb206NTYwMDE#Hong%20Kong-01

		local url = api.parseURL("ss://" .. content, true)
		result.remarks = UrlDecode(url.hash)
		local info = url.payload
		local params = parse_query(url.search)
		if url.search then
			if params.plugin then
				local plugin_info = params.plugin
				local idx_pn = plugin_info:find(";")
				if idx_pn then
					result.plugin = plugin_info:sub(1, idx_pn - 1)
					result.plugin_opts = plugin_info:sub(idx_pn + 1, #plugin_info)
					-- 部分订阅 ShadowTLS 采用 SIP003
					result.plugin_opts = result.plugin_opts:gsub("^password=", "passwd=")
					result.plugin_opts = result.plugin_opts:gsub(";password=", ";passwd=")
					result.plugin_opts = result.plugin_opts:gsub("^version=([123])", "v%1=1")
					result.plugin_opts = result.plugin_opts:gsub(";version=([123])", ";v%1=1")
				else
					result.plugin = plugin_info
				end
			end
			if result.plugin and result.plugin == "simple-obfs" then
				result.plugin = "obfs-local"
			end
			info = info:gsub("/$", "")
		end

		local hostInfo = split(base64Decode(UrlDecode(info:gsub("%+", "%%2B"))), "@")
		if hostInfo and #hostInfo > 0 then
			local host_port = hostInfo[#hostInfo]
			-- SIP002 要求显式端口，不设置缺省值。
			result.address, result.port = parse_host_port(host_port)

			local userinfo = nil
			if #hostInfo > 2 then
				userinfo = {}
				for i = 1, #hostInfo - 1 do
					tinsert(userinfo, hostInfo[i])
				end
				userinfo = table.concat(userinfo, '@')
			else
				userinfo = base64Decode(hostInfo[1])
			end
			local method, password
			if userinfo:find(":") then
				method = userinfo:sub(1, userinfo:find(":") - 1)
				password = userinfo:sub(userinfo:find(":") + 1, #userinfo)
			else
				password = hostInfo[1]  --一些链接用明文uuid做密码
			end

			local _method = (method or "none"):lower()
			method = (_method == "chacha20-poly1305" and "chacha20-ietf-poly1305") or
				(_method == "xchacha20-poly1305" and "xchacha20-ietf-poly1305") or _method

			result.method = method
			result.ss_method = method
			result.password = password
			result.uot = params.uot
			result.tcp_fast_open = params.tfo
			result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
			result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil

			local need_upgrade = (result.type ~= "Xray" and result.type ~= "sing-box")
				and (params.type and params.type ~= "tcp")
				and (params.headerType and params.headerType ~= "none")
			if has_xray and (need_upgrade or params.type == "xhttp") then
				result.type = "Xray"
				result.protocol = "shadowsocks"
			elseif has_singbox and need_upgrade then
				result.type = "sing-box"
				result.protocol = "shadowsocks"
			end

			if result.plugin then
				if result.type == 'Xray' then
					-- obfs-local插件转换成xray支持的格式
					if result.plugin ~= "obfs-local" then
						result.error_msg = api.i18n.translatef("%s unsupport SS %s plugin.", "Xray", result.plugin)
					else
						local obfs = result.plugin_opts:match("obfs=([^;]+)") or ""
						local obfs_host = result.plugin_opts:match("obfs%-host=([^;]+)") or ""
						if obfs == "" or obfs_host == "" then
							result.error_msg = "SS " .. result.plugin .. " " .. api.i18n.translate("Plugin options Incomplete.")
						end
						if obfs == "http" then
							result.transport = "raw"
							result.tcp_guise = "http"
							result.tcp_guise_http_host = (obfs_host and obfs_host ~= "") and { obfs_host } or nil
							result.tcp_guise_http_path = { "/" }
						elseif obfs == "tls" then
							result.tls = "1"
							result.tls_serverName = obfs_host
							result.tls_allowInsecure = "1"
						end
						result.plugin = nil
						result.plugin_opts = nil
					end
				elseif result.type == 'sing-box' then
					if result.plugin ~= "obfs-local" and result.plugin ~= "v2ray-plugin" and result.plugin ~= "shadow-tls" then
						result.error_msg = api.i18n.translatef("%s unsupport SS %s plugin.", "Sing-Box", result.plugin)
					else
						result.plugin_enabled = "1"
						-- 部分订阅 ShadowTLS 采用 SIP003
						if result.plugin == "shadow-tls" then
							for item in result.plugin_opts:gmatch("[^;]+") do
								local key, value = item:match("^([^=]+)=(.*)$")
								if key == "host" then result.shadowtls_serverName = value end
								if key == "passwd" then result.shadowtls_password = value end
								if key:match("^v[123]$") then result.shadowtls_version = key:sub(2) end
							end
							result.shadowtls = "1"
							result.plugin_opts = nil
							result.plugin_enabled = nil
						end
					end
				else
					result.plugin_enabled = "1"
				end
			end

			if params.type then
				params.type = string.lower(params.type)
				if result.type == "sing-box" and params.type == "raw" then
					params.type = "tcp"
				elseif result.type == "Xray" and params.type == "tcp" then
					params.type = "raw"
				end
				if params.type == "h2" or params.type == "http" then
					params.type = "http"
					result.transport = (result.type == "Xray") and "xhttp" or "http"
				else
					result.transport = params.type
				end
				if result.type ~= "SS-Rust" then
					if params.type == 'ws' then
						result.ws_host = params.host
						result.ws_path = params.path
					end
					if params.type == "http" then
						if result.type == "sing-box" then
							result.transport = "http"
							result.http_host = (params.host and params.host ~= "") and { params.host } or nil
							result.http_path = params.path
						elseif result.type == "Xray" then
							result.transport = "xhttp"
							result.xhttp_mode = "stream-one"
							result.xhttp_host = params.host
							result.xhttp_path = params.path
						end
					end
					if params.type == 'raw' or params.type == 'tcp' then
						result.tcp_guise = params.headerType or "none"
						if result.tcp_guise == "http" then
							result.tcp_guise_http_host = parse_raw_http_list(params.host)
							result.tcp_guise_http_path = parse_raw_http_list(params.path)
						end
					end
					if params.type == 'kcp' or params.type == 'mkcp' then
						result.transport = "mkcp"
						result.mkcp_guise = params.headerType or "none"
						result.mkcp_seed = params.seed
					end
					if params.type == 'quic' then
						result.quic_guise = params.headerType or "none"
						result.quic_key = params.key
						result.quic_security = params.quicSecurity or "none"
					end
					if params.type == 'grpc' then
						if params.path then result.grpc_serviceName = params.path end
						if params.serviceName then result.grpc_serviceName = params.serviceName end
						result.grpc_mode = params.mode or "gun"
					end
					if params.type == 'xhttp' then
						if result.type ~= "Xray" then
							result.error_msg = api.i18n.translatef("Please replace %s to support %s transmission method.", "Xray", "xhttp")
						end
						result.xhttp_host = params.host
						result.xhttp_path = params.path
						result.xhttp_mode = params.mode or "auto"
						result.use_xhttp_extra = (params.extra and params.extra ~= "") and "1" or nil
						result.xhttp_extra = (params.extra and params.extra ~= "") and api.base64Encode(params.extra) or nil
						local success, Data = pcall(jsonParse, params.extra)
						if success and Data then
							local address = (Data.extra and Data.extra.downloadSettings and Data.extra.downloadSettings.address)
									or (Data.downloadSettings and Data.downloadSettings.address)
							result.download_address = (address and address ~= "") and address:gsub("^%[", ""):gsub("%]$", "") or nil
						end
					end
					result.tls = "0"
					if params.security == "tls" or params.security == "reality" then
						result.tls = "1"
						result.tls_serverName = (params.sni and params.sni ~= "") and params.sni or params.host
						result.alpn = params.alpn
						if params.fp and params.fp ~= "" then
							result.utls = "1"
							result.fingerprint = params.fp
						end
						if params.ech and params.ech ~= "" then
							result.ech = "1"
							result.ech_config = params.ech
						end
						result.tls_pinSHA256 = params.pcs
						result.tls_CertByName = params.vcn
						if params.security == "reality" then
							result.reality = "1"
							result.reality_publicKey = params.pbk or nil
							result.reality_shortId = params.sid or nil
							result.reality_spiderX = params.spx or nil
							result.use_mldsa65Verify = (params.pqv and params.pqv ~= "") and "1" or nil
							result.reality_mldsa65Verify = params.pqv or nil
						end
					end
					local insecure = params.allowinsecure or params.allowInsecure or params.insecure
					result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
					result.uot = params.uot or params.udp
				else
					result.error_msg = api.i18n.translate("Please replace Xray or Sing-Box to support more transmission methods in Shadowsocks.")
				end
			end

			if params["shadow-tls"] then
				if result.type ~= "sing-box" and result.type ~= "SS-Rust" then
					result.error_msg =  sub_ss_type .. " " .. api.i18n.translatef("unsupport %s plugin.", "shadow-tls")
				else
					-- 解析SS Shadow-TLS 专用参数
					local function parseShadowTLSParams(b64str, out)
						local ok, data = pcall(jsonParse, base64Decode(b64str))
						if not ok or type(data) ~= "table" then return "" end
						if type(out) == "table" then
							for k, v in pairs(data) do out[k] = v end
						end
						local t = {}
						if data.version then t[#t+1] = "v" .. data.version .. "=1" end
						if data.password then t[#t+1] = "passwd=" .. data.password end
						for k, v in pairs(data) do
							if k ~= "version" and k ~= "password" then
								t[#t+1] = k .. "=" .. tostring(v)
							end
						end
						return table.concat(t, ";")
					end

					if result.type == "SS-Rust" then
						result.plugin_enabled = "1"
						result.plugin = "shadow-tls"
						result.plugin_opts = parseShadowTLSParams(params["shadow-tls"])
					elseif result.type == "sing-box" then
						local shadowtlsOpt = {}
						parseShadowTLSParams(params["shadow-tls"], shadowtlsOpt)
						if next(shadowtlsOpt) then
							result.shadowtls = "1"
							result.shadowtls_version = shadowtlsOpt.version or "1"
							result.shadowtls_password = shadowtlsOpt.password
							result.shadowtls_serverName = shadowtlsOpt.host
							if shadowtlsOpt.fingerprint then
								result.shadowtls_utls = "1"
								result.shadowtls_fingerprint = shadowtlsOpt.fingerprint or "chrome"
							end
						end
					end
				end
			end
		end
	elseif szType == "trojan" then
		if sub_trojan_type == "sing-box" and has_singbox then
			result.type = 'sing-box'
			result.protocol = 'trojan'
		elseif sub_trojan_type == "xray" and has_xray then
			result.type = 'Xray'
			result.protocol = 'trojan'
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "Trojan", "Trojan"))
			return nil
		end

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			result.password = UrlDecode(url.userinfo)
			local params = parse_query(url.search)
			result.address, result.port = node_address(url, "443")

			params.security = params.security or "tls"
			if params.security == "tls" or params.security == "reality" then
				result.tls = '1'
				result.tls_serverName = params.peer or params.sni or ""
				result.alpn = params.alpn
				if params.fp and params.fp ~= "" then
					result.utls = "1"
					result.fingerprint = params.fp
				end
				if params.security == "reality" then
					result.reality = "1"
					result.reality_publicKey = params.pbk or nil
					result.reality_shortId = params.sid or nil
				end
				if params.ech and params.ech ~= "" then
					result.ech = "1"
					result.ech_config = params.ech
				end
				result.tls_pinSHA256 = params.pcs
				result.tls_CertByName = params.vcn
				local insecure = params.allowinsecure or params.allowInsecure or params.insecure
				result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
			end

			if not params.type then params.type = "tcp" end
			params.type = string.lower(params.type)
			if result.type == "sing-box" and params.type == "raw" then
				params.type = "tcp"
			elseif result.type == "Xray" and params.type == "tcp" then
				params.type = "raw"
			end
			if params.type == "h2" or params.type == "http" then
				params.type = "http"
				result.transport = (result.type == "Xray") and "xhttp" or "http"
			else
				result.transport = params.type
			end
			if params.type == 'ws' then
				result.ws_host = params.host
				result.ws_path = params.path
			end
			if params.type == "http" then
				if result.type == "sing-box" then
					result.transport = "http"
					result.http_host = (params.host and params.host ~= "") and { params.host } or nil
					result.http_path = params.path
				elseif result.type == "Xray" then
					result.transport = "xhttp"
					result.xhttp_mode = "stream-one"
					result.xhttp_host = params.host
					result.xhttp_path = params.path
				end
			end
			if params.type == 'raw' or params.type == 'tcp' then
				result.tcp_guise = params.headerType or "none"
				if result.tcp_guise == "http" then
					result.tcp_guise_http_host = parse_raw_http_list(params.host)
					result.tcp_guise_http_path = parse_raw_http_list(params.path)
				end
			end
			if params.type == 'kcp' or params.type == 'mkcp' then
				result.transport = "mkcp"
				result.mkcp_guise = params.headerType or "none"
				result.mkcp_seed = params.seed
			end
			if params.type == 'quic' then
				result.quic_guise = params.headerType or "none"
				result.quic_key = params.key
				result.quic_security = params.quicSecurity or "none"
			end
			if params.type == 'grpc' then
				result.grpc_serviceName = params.serviceName or params.path
				result.grpc_mode = params.mode or "gun"
			end
			if params.type == 'xhttp' then
				result.xhttp_host = params.host
				result.xhttp_path = params.path
			end
			if params.type == 'httpupgrade' then
				result.httpupgrade_host = params.host
				result.httpupgrade_path = params.path
			end

			result.tcp_fast_open = params.tfo
			result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
			result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil

			if result.type == "sing-box" and (result.transport == "mkcp" or result.transport == "xhttp") then
				log(2, api.i18n.translatef("Skip node: %s. Because Sing-Box does not support the %s protocol's %s transmission method, Xray needs to be used instead.", result.remarks, szType, result.transport))
				return nil
			end
		end

	elseif szType == "ssd" then
		result = set_ss_implementation(sub_ss_type, result)
		if not result then return nil end
		result.address = content.server
		result.port = content.port
		result.password = content.password
		result.method = content.encryption
		result.ss_method = content.encryption
		result.plugin = content.plugin
		result.plugin_opts = content.plugin_options
		result.group = content.airport
		result.remarks = content.remarks
	elseif szType == "vless" then
		if sub_vless_type == "sing-box" and has_singbox then
			result.type = 'sing-box'
		elseif sub_vless_type == "xray" and has_xray then
			result.type = "Xray"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "VLESS", "VLESS"))
			return nil
		end
		result.protocol = "vless"
		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			result.uuid = UrlDecode(url.userinfo)
			local params = parse_query(url.search)
			result.address, result.port = node_address(url, "443")

			if not params.type then params.type = "tcp" end
			params.type = string.lower(params.type)
			if ({ xhttp=true, kcp=true, mkcp=true })[params.type] and result.type ~= "Xray" and has_xray then
				result.type = "Xray"
			end
			if result.type == "sing-box" and params.type == "raw" then
				params.type = "tcp"
			elseif result.type == "Xray" and params.type == "tcp" then
				params.type = "raw"
			end
			if params.type == "h2" or params.type == "http" then
				params.type = "http"
				result.transport = (result.type == "Xray") and "xhttp" or "http"
			else
				result.transport = params.type
			end
			if params.type == 'ws' then
				result.ws_host = params.host
				result.ws_path = params.path
			end
			if params.type == "http" then
				if result.type == "sing-box" then
					result.transport = "http"
					result.http_host = (params.host and params.host ~= "") and { params.host } or nil
					result.http_path = params.path
				elseif result.type == "Xray" then
					result.transport = "xhttp"
					result.xhttp_mode = "stream-one"
					result.xhttp_host = params.host
					result.xhttp_path = params.path
				end
			end
			if params.type == 'raw' or params.type == 'tcp' then
				result.tcp_guise = params.headerType or "none"
				if result.tcp_guise == "http" then
					result.tcp_guise_http_host = parse_raw_http_list(params.host)
					result.tcp_guise_http_path = parse_raw_http_list(params.path)
				end
			end
			if params.type == 'kcp' or params.type == 'mkcp' then
				result.transport = "mkcp"
				result.mkcp_guise = params.headerType or "none"
				result.mkcp_seed = params.seed
			end
			if params.type == 'quic' then
				result.quic_guise = params.headerType or "none"
				result.quic_key = params.key
				result.quic_security = params.quicSecurity or "none"
			end
			if params.type == 'grpc' then
				if params.path then result.grpc_serviceName = params.path end
				if params.serviceName then result.grpc_serviceName = params.serviceName end
				result.grpc_mode = params.mode or "gun"
			end
			if params.type == 'xhttp' then
				result.xhttp_host = params.host
				result.xhttp_path = params.path
				result.xhttp_mode = params.mode or "auto"
				result.use_xhttp_extra = (params.extra and params.extra ~= "") and "1" or nil
				result.xhttp_extra = (params.extra and params.extra ~= "") and api.base64Encode(params.extra) or nil
				local success, Data = pcall(jsonParse, params.extra)
				if success and Data then
					local address = (Data.extra and Data.extra.downloadSettings and Data.extra.downloadSettings.address)
							or (Data.downloadSettings and Data.downloadSettings.address)
					result.download_address = (address and address ~= "") and address:gsub("^%[", ""):gsub("%]$", "") or nil
				end
			end
			if params.type == 'httpupgrade' then
				result.httpupgrade_host = params.host
				result.httpupgrade_path = params.path
			end
			result.encryption = params.encryption or "none"
			result.flow = params.flow

			if (not params.security or params.security == "") and params.flow then
				params.security = "tls"
			end

			result.tls = "0"
			if params.security == "tls" or params.security == "reality" then
				result.tls = "1"
				result.tls_serverName = (params.sni and params.sni ~= "") and params.sni or params.host
				result.alpn = params.alpn
				if params.fp and params.fp ~= "" then
					result.utls = "1"
					result.fingerprint = params.fp
				end
				if params.ech and params.ech ~= "" then
					result.ech = "1"
					result.ech_config = params.ech
				end
				result.tls_pinSHA256 = params.pcs
				result.tls_CertByName = params.vcn
				if params.security == "reality" then
					result.reality = "1"
					result.reality_publicKey = params.pbk or nil
					result.reality_shortId = params.sid or nil
					result.reality_spiderX = params.spx or nil
					result.use_mldsa65Verify = (params.pqv and params.pqv ~= "") and "1" or nil
					result.reality_mldsa65Verify = params.pqv or nil
				end
				local insecure = params.allowinsecure or params.allowInsecure or params.insecure
				result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
			end

			result.tcp_fast_open = params.tfo
			result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
			result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil

			if result.type == "sing-box" and (result.transport == "mkcp" or result.transport == "xhttp") then
				log(2, api.i18n.translatef("Skip node: %s. Because Sing-Box does not support the %s protocol's %s transmission method, Xray needs to be used instead.", result.remarks, szType, result.transport))
				return nil
			end
		end
	elseif szType == 'hysteria' then
		if has_singbox then
			result.type = 'sing-box'
			result.protocol = "hysteria"
		else
			log(2, api.i18n.translatef("Skip the %s node because the %s core program is not installed.", "Hysteria", "Sing-Box"))
			return nil
		end

		local url = parse_node_url(content)
		result.remarks = UrlDecode(url.hash)
		local params = parse_query(url.search)
		if url.userinfo then
			result.address, result.port = parse_host_port(url.userinfo .. "@" .. url.host, "443")
		else
			result.address, result.port = node_address(url, "443")
		end
		result.hysteria_obfs = params.obfsParam
		result.hysteria_auth_type = "string"
		result.hysteria_auth_password = params.auth
		result.tls_serverName = params.peer or params.sni or ""
		result.tls_pinSHA256 = params.pcs or params.pinSHA256
		local insecure = params.allowinsecure or params.allowInsecure or params.insecure
		result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
		result.alpn = params.alpn
		result.hysteria_up_mbps = params.upmbps or sub_hy_up_mbps
		result.hysteria_down_mbps = params.downmbps or sub_hy_down_mbps
		result.hysteria_hop = params.mport
		result.tls_CertByName = params.vcn

	elseif szType == 'hysteria2' or szType == 'hy2' then
		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			result.hysteria2_auth_password = UrlDecode(url.userinfo)
		end
		local params = parse_query(url.search, "lower")
		result.address, result.port = node_address(url, "443")
		result.tls_serverName = params.sni
		result.tls_pinSHA256 = params.pcs or params.pinsha256
		result.tls_CertByName = params.vcn
		result.hysteria2_up_mbps = params.upmbps or (sub_cfg and sub_hy_up_mbps or nil)
		result.hysteria2_down_mbps = params.downmbps or (sub_cfg and sub_hy_down_mbps or nil)
		result.hysteria2_hop = params.mport
		result.hysteria2_hop_interval = params.hopinterval or params["hop-interval"]
		if params.ech and params.ech ~= "" then
			result.ech = "1"
			result.ech_config = params.ech
		end
		if params["obfs-password"] or params["obfs_password"] then
			result.hysteria2_obfs_type = params.obfs or "salamander"
			result.hysteria2_obfs_password = params["obfs-password"] or params["obfs_password"]
		end
		if params.obfs == "gecko" then
			result.hysteria2_obfs_MinPacketSize = params.minpacketsize or "512"
			result.hysteria2_obfs_MaxPacketSize = params.maxpacketsize or "1200"
		end
		if (sub_hysteria2_type == "sing-box" and has_singbox) or (sub_hysteria2_type == "xray" and has_xray) then
			local is_singbox = sub_hysteria2_type == "sing-box" and has_singbox
			result.type = is_singbox and 'sing-box' or 'Xray'
			result.protocol = "hysteria2"
			result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
			result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil
		elseif has_hysteria2 then
			result.type = "Hysteria2"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "Hysteria2", "Hysteria2"))
			return nil
		end
		local insecure = params.allowinsecure or params.insecure
		result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
	elseif szType == 'tuic' then
		if has_singbox then
			result.type = 'sing-box'
			result.protocol = "tuic"
		else
			log(2, api.i18n.translatef("Skip the %s node because the %s core program is not installed.", "Tuic", "Sing-Box"))
			return nil
		end

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			local auth = url.userinfo
			local idx = auth:find(":", 1, true)
			if idx then
				result.uuid = UrlDecode(auth:sub(1, idx - 1))
				result.password = UrlDecode(auth:sub(idx + 1))
			else --修正某些链接会把uuid和password之间的:进行编码
				auth = UrlDecode(auth)
				idx = auth:find(":", 1, true)
				if idx then
					result.uuid = auth:sub(1, idx - 1)
					result.password = auth:sub(idx + 1)
				end
			end
		end
		local params = parse_query(url.search, "lower")
		result.address, result.port = node_address(url, "443")
		result.tls_serverName = params.sni
		result.tls_disable_sni = params.disable_sni
		result.tls_CertByName = params.vcn
		result.tls_pinSHA256 = params.pcs or params.pinsha256
		result.tuic_alpn = params.alpn or "h3"
		result.tuic_congestion_control = params.congestion_control or "cubic"
		result.tuic_udp_relay_mode = params.udp_relay_mode or "native"
		local insecure = params.allowinsecure or params.insecure or params.allow_insecure
		result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
	elseif szType == "anytls" then
		if has_singbox then
			result.type = 'sing-box'
			result.protocol = "anytls"
		else
			log(2, api.i18n.translatef("Skip the %s node because the %s core program is not installed.", "AnyTLS", "Sing-Box 1.12"))
			return nil
		end

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			result.password = UrlDecode(url.userinfo)
			local params = parse_query(url.search, "lower")
			result.address, result.port = node_address(url, "443")
			result.tls = "0"
			if not params.security or params.security == "" then
				params.security = "tls"
			end
			if params.security == "tls" or params.security == "reality" then
				result.tls = "1"
				result.tls_serverName = params.sni or params.peer
				result.tls_pinSHA256 = params.pcs or params.pinsha256
				result.alpn = params.alpn
				if params.fp and params.fp ~= "" then
					result.utls = "1"
					result.fingerprint = params.fp
				end
				if params.security == "reality" then
					result.reality = "1"
					result.reality_publicKey = params.pbk or nil
					result.reality_shortId = params.sid or nil
				end
				if params.ech and params.ech ~= "" then
					result.ech = "1"
					result.ech_config = params.ech
				end
			end
			local insecure = params.allowinsecure or params.insecure
			result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
		end
	elseif szType == 'naive+https' or szType == 'naive+quic' then
		if has_singbox then
			result.type = 'sing-box'
			result.protocol = "naive"
		else
			log(2, api.i18n.translatef("Skip the %s node because the %s core program is not installed.", "NaïveProxy", "Sing-Box"))
			return nil
		end

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			local auth = url.userinfo
			local idx = auth:find(":", 1, true)
			-- 先按明文冒号拆分，再分别解码；没有分隔符时整个 userinfo 是密码。
			if idx then
				result.username = UrlDecode(auth:sub(1, idx - 1))
				result.password = UrlDecode(auth:sub(idx + 1))
			else
				result.username = ""
				result.password = UrlDecode(auth)
			end
		end
		local params = parse_query(url.search)
		result.address, result.port = node_address(url, "443")
		result.tls_serverName = params.sni
		result.uot = params.uot
		result.naive_insecure_concurrency = params["insecure-concurrency"] or "0"
		if params.ech and params.ech ~= "" then
			result.ech = "1"
			result.ech_config = params.ech
		end
		if szType == "naive+quic" then
			result.naive_quic = "1"
			result.naive_congestion_control = params.congestion_control or "bbr"
		end
	elseif szType == "snell" then
		if has_singbox then
			result.type = 'sing-box'
			result.protocol = "snell"
		else
			log(2, api.i18n.translatef("Skip the %s node because the %s core program is not installed.", "Snell", "Sing-Box 1.14"))
			return nil
		end

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if url.userinfo then
			result.snell_psk = UrlDecode(url.userinfo)
		end
		local params = parse_query(url.search, "decode")
		result.address, result.port = node_address(url, "443")
		result.snell_psk = params.psk or result.snell_psk
		result.password = params.userkey
		result.snell_version = params.version or "4"
		if result.snell_version == "4" then
			result.snell_obfs_mode = params.obfs or "none"
			result.snell_obfs_host = params['obfs-host'] or params.obfs_host
		else
			result.snell_mode = params.mode or "default"
		end
		result.snell_reuse = (params.reuse == "1") and "1" or "0"
	elseif szType == "wireguard" then
		-- wireguard://<客户端私钥>@<服务器>:<端口>?publicKey=<服务器公钥>&address=<客户端地址>&mtu=1420&persistent-keepalive=25#节点名
		if sub_other_type == "sing-box" and has_singbox then
			result.type = "sing-box"
		elseif sub_other_type == "xray" and has_xray then
			result.type = "Xray"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", "WireGuard", "Xray / sing-box"))
			return nil
		end
		result.protocol = "wireguard"

		local url = parse_node_url(content, true)
		result.remarks = UrlDecode(url.hash)
		if not url.userinfo then return nil end
		result.wireguard_secret_key = UrlDecode(url.userinfo:gsub("%+", "%%2B"))
		local params = parse_query(url.search, "plus")
		result.address, result.port = node_address(url, "51820")
		result.wireguard_public_key = params.publickey
		result.wireguard_preSharedKey = params.presharedkey
		result.wireguard_local_address = {}
		for value in ((params.address or params.ip or "") .. "," .. (params.ipv6 or "")):gmatch("[^,%s]+") do
			result.wireguard_local_address[#result.wireguard_local_address + 1] = value
		end
		result.wireguard_reserved = params.reserved
		result.wireguard_mtu = params.mtu or "1420"
		result.wireguard_keepAlive = params["persistent-keepalive"] or params.keepalive or "0"
		result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
		result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil
	elseif szType == "socks" or szType == "socks5" or szType == "socks5h" or szType == "http" or szType == "https" then
		if sub_other_type == "sing-box" and has_singbox then
			result.type = "sing-box"
		elseif sub_other_type == "xray" and has_xray then
			result.type = "Xray"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", szType, "Xray / sing-box"))
			return nil
		end
		result.protocol = (szType == "http" or szType == "https") and "http" or "socks"

		local url = api.parseURL(szType .. "://" .. content, true)
		result.remarks = UrlDecode(url.hash)
		local Info = url.payload
		local base64_auth = false
		if result.protocol == "socks" and not Info:find("@", 1, true) and not Info:find(":", 1, true) then
			Info = base64Decode(UrlDecode(Info:gsub("%+", "%%2B")))
			base64_auth = true
		end
		local auth, host_port = Info:match("^(.*)@(.*)$")
		host_port = host_port or Info
		auth = auth or ""
		if result.protocol == "socks" and not auth:find(":", 1, true) then
			auth = base64Decode(UrlDecode(auth:gsub("%+", "%%2B")))
			base64_auth = true
		end
		local idx = auth:find(":", 1, true)
		result.username = idx and auth:sub(1, idx - 1) or auth
		result.password = idx and auth:sub(idx + 1) or ""
		if not base64_auth then
			result.username = UrlDecode(result.username:gsub("%+", "%%2B"))
			result.password = UrlDecode(result.password:gsub("%+", "%%2B"))
		end
		local params = parse_query(url.search, "plus")
		local port = result.protocol == "socks" and "1080" or (szType == "https" and "443" or "80")
		result.address, result.port = parse_host_port(host_port, port)
		result.transport = result.type == "Xray" and "raw" or "tcp"
		result.uot = params.uot
		result.tcp_fast_open = params.tfo
		result.tls = szType == "https" and "1" or "0"
		if result.tls == "1" then
			result.tls_serverName = params.sni
			result.alpn = params.alpn
			local insecure = params.allowinsecure or params.insecure or params.allow_insecure
			result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
			result.tls_pinSHA256 = params.pcs
			result.tls_CertByName = params.vcn
			if params.fp and params.fp ~= "" then
				result.utls = "1"
				result.fingerprint = params.fp
			end
			if params.ech and params.ech ~= "" then
				result.ech = "1"
				result.ech_config = params.ech
			end
		end
	elseif szType == "masque" then
		-- masque://<私钥>@<服务器>:<端口>?publickey=<公钥>&address=<地址列表>&alpn=h3&sni=<SNI>#名称
		local url = api.parseURL("masque://" .. content, true)
		result.remarks = UrlDecode(url.hash)
		local auth, host_port = url.payload:match("^(.-)@(.*)$")
		host_port = host_port or url.payload
		auth = auth or ""
		local params = parse_query(url.search, "plus")
		local public_key = params.publickey or params['public-key'] or params.public_key
		local warp = public_key and public_key ~= ""
		local alpn = params.alpn or params.vhttp or params.network or "h3"
		local use_xray = warp or alpn == "h2" or (params.fm and params.fm ~= "") or (params.xmux and params.xmux ~= "")
		if (use_xray or sub_other_type == "xray") and has_xray then
			result.type = "Xray"
		elseif not use_xray and sub_other_type == "sing-box" and has_singbox then
			result.type = "sing-box"
		else
			log(2, api.i18n.translatef("Skipping the %s node is due to incompatibility with the %s core program or incorrect node usage type settings.", szType, "Xray / sing-box"))
			return nil
		end
		result.protocol = "masque"
		result.address, result.port = parse_host_port(host_port, "443")
		local idx = auth:find(":", 1, true)
		result.username = not warp and UrlDecode((idx and auth:sub(1, idx - 1) or auth):gsub("%+", "%%2B")) or nil
		result.password = not warp and idx and UrlDecode(auth:sub(idx + 1):gsub("%+", "%%2B")) or nil
		result.masque_path = params.path
		if result.type == "Xray" then
			result.masque_xmux_connections = params.xmux
		end
		result.tls_serverName = params.sni
		result.tls_pinSHA256 = params.pcs
		if params.ech and params.ech ~= "" then
			result.ech = "1"
			result.ech_config = params.ech
		end
		local headers = params.headers and jsonParse(params.headers) or {}
		local lines = {}
		for key, value in pairs(headers) do
			if key:lower() == "user-agent" then result.user_agent = value
			else lines[#lines + 1] = key .. ": " .. value end
		end
		result.masque_headers = table.concat(lines, "\\n")
		if result.type == "Xray" then
			result.masque_warp = warp and "1" or "0"
			if warp then
				local private_key = params.privatekey or params['private-key'] or params.private_key or UrlDecode(auth:gsub("%+", "%%2B"))
				result.masque_warp_private_key = private_key:gsub("\r\n?", "\n"):gsub("\n", "\\n")
				result.masque_warp_public_key = public_key:gsub("\r\n?", "\n"):gsub("\n", "\\n")
				result.masque_warp_address = {}
				for value in ((params.address or params.ip or "") .. "," .. (params.ipv6 or "")):gmatch("[^,%s]+") do
					result.masque_warp_address[#result.masque_warp_address + 1] = value
				end
			end
			result.alpn = alpn
			result.tls_CertByName = params.vcn
			result.use_finalmask = (params.fm and params.fm ~= "") and "1" or nil
			result.finalmask = (params.fm and params.fm ~= "") and api.base64Encode(params.fm) or nil
		else
			local insecure = params.allowinsecure or params.insecure
			result.tls_allowInsecure = (insecure == "1" or insecure == "0") and insecure or (sub_allowinsecure and "1" or "0")
			result.tls_disable_sni = params.disable_sni
		end
	else
		log(2, api.i18n.translatef("%s type node subscriptions are not currently supported, skip this node.", szType))
		return nil
	end
	if not result.remarks or result.remarks == "" then
		if result.address and result.port then
			result.remarks = result.address .. ':' .. result.port
		else
			result.remarks = "NULL"
		end
	end
	return result
end

local function curl(url, file, ua, mode)
	if not url or url == "" then return 22, 404 end
	local curl_args = {
		"-fskL",
		"--retry 3",
		"--connect-timeout 3",
		"-H 'Accept: */*'",
		"-H 'Accept-Encoding: identity'",
		"--dump-header -",
		"-w '\\n%{http_code}'"
	}

	ua = (ua and ua ~= "") and ua or "passwall"
	ua = (ua == "passwall") and ("passwall/" .. api.get_version():match("^([^-]+)")) or ua
	curl_args[#curl_args + 1] = '--user-agent "' .. ua .. '"'

	local cookie_file = "/tmp/cookie_" .. api.gen_random_char(5)
	curl_args[#curl_args + 1] = '-c "' .. cookie_file .. '" -b "' .. cookie_file .. '"'

	local return_code, result
	if mode == "direct" then
		return_code, result = api.curl_direct(url, file, curl_args)
	elseif mode == "proxy" then
		return_code, result = api.curl_proxy(url, file, curl_args)
	else
		return_code, result = api.curl_auto(url, file, curl_args)
	end

	if result and result ~= "" then
		local body, code = result:match("^(.-)%s*([0-9]+)$")
		if code then
			http_code = tonumber(code) or 0
			header_str = body
		else
			http_code = tonumber(result:match("(%d+)%s*$")) or 0
		end
	end
	if header_str ~= "" then
		header_str = header_str:gsub("\r", "")
	end

	api.remove(cookie_file)

	return return_code, http_code, header_str
end

local function truncate_nodes(group)
	for _, config in pairs(CONFIG) do
		if config.currentNodes and #config.currentNodes > 0 then
			local newNodes = {}
			local removeNodesSet = {}
			for k, v in pairs(config.currentNodes) do
				if v.currentNode and v.currentNode.add_mode == "2" then
					if (not group) or (group:lower() == (v.currentNode.group or ""):lower()) then
						removeNodesSet[v.currentNode[".name"]] = true
					end
				end
			end
			for _, value in ipairs(config.currentNodes) do
				if not removeNodesSet[value.currentNode[".name"]] then
					newNodes[#newNodes + 1] = value.currentNode[".name"]
				end
			end
			if config.set then
				config.set(config, newNodes)
			end
		else
			if config.currentNode and config.currentNode.add_mode == "2" then
				if (not group) or (group:lower() == (config.currentNode.group or ""):lower()) then
					if config.delete then
						config.delete(config)
					elseif config.set then
						config.set(config, "")
					end
				end
			end
		end
	end
	uci_foreach("nodes", function(node)
		if node.add_mode == "2" then
			if (not group) or (group:lower() == (node.group or ""):lower()) then
				uci_del(node['.name'])
			end
		end
	end)
	uci_foreach("subscribe_list", function(o)
		if (not group) or (group:lower() == (o.remark or ""):lower()) then
			uci_del(o['.name'], "md5")
		end
	end)
	uci_save(true)
end

local function match_priority(old, node)
	if old.group ~= node.group then return end
	local same_remarks = old.remarks and old.remarks == node.remarks
	if old.address and old.address == node.address then
		if old.port and node.port and tostring(old.port) == tostring(node.port) then
			if old.type and old.type == node.type then
				-- 第一匹配：类型 + 备注 + 地址 + 端口 + 分组
				if same_remarks then return 1 end
				-- 第二匹配：类型 + 地址 + 端口 + 分组
				return 2
			end
			-- 第三匹配：地址 + 端口 + 分组
			return 3
		end
		-- 第四匹配：地址 + 分组
		return 4
	end
	-- 第五匹配：备注 + 分组
	if same_remarks then return 5 end
end

-- 节点匹配字段及权重：同级候选仅比较身份、分流和协议特征。
-- 匹配字段的权重累加，关键字段权重应大于所有辅助字段权重之和。
local match_fields = {
	-- 用户及认证信息
	uuid = 3, username = 3, password = 3, hysteria_auth_password = 3, hysteria2_auth_password = 3,
	snell_psk = 3, wireguard_public_key = 3, reality_publicKey = 3, masque_warp_public_key = 3,
	-- 路径及服务名称
	ws_path = 3, http_path = 3, xhttp_path = 3, httpupgrade_path = 3,
	tcp_guise_http_path = 3, grpc_serviceName = 3, masque_path = 3,
	-- 请求域名及 SNI
	ws_host = 3, http_host = 3, xhttp_host = 3, httpupgrade_host = 3,
	tcp_guise_http_host = 3, tls_serverName = 3,
	-- 协议及传输方式，仅作辅助
	protocol = 1, transport = 1
}

local function match_score(old, node)
	local score = 0
	for key, weight in pairs(match_fields) do
		local a, b = old[key], node[key]
		-- UCI 列表按内容比较。
		if type(a) == "table" and type(b) == "table" then
			a, b = table.concat(a, "\0"), table.concat(b, "\0")
		end
		if a and a ~= "" and a == b then score = score + weight end
	end
	return score
end

local function select_node(nodes, config, parentConfig)
	local log_level = parentConfig and 2 or 1
	if config.currentNode then
		local server
		if parentConfig and not parentConfig.usedNodes then parentConfig.usedNodes = {} end
		local usedNodes = parentConfig and parentConfig.usedNodes or config.usedNodes
		local current_id = config.currentNode[".name"] or config.currentNode.Socks
		-- 已用于替换其他旧节点的候选节点，不再参与本列表的匹配。
		if usedNodes then
			local available_nodes = {}
			for _, node in pairs(nodes) do
				local used_by = usedNodes[node[".name"]]
				if not used_by or used_by == current_id then
					available_nodes[#available_nodes + 1] = node
				end
			end
			nodes = available_nodes
		end
		-- 全局节点、acl节点、负载均衡、urltest中的 (Socks [端口]) 节点保持原id
		if config.currentNode["Socks"] then
			server = config.currentNode.Socks
		end
		-- 特别优先级 cfgid
		if config.currentNode[".name"] then
			for index, node in pairs(nodes) do
				if node[".name"] == config.currentNode[".name"] then
					if config.log == nil or config.log == true then
						log(log_level, api.i18n.translatef("Update [%s]", config.remarks) .. " " .. api.i18n.translate("Matching node:") .. " " .. node.remarks)
					end
					server = node[".name"]
					break
				end
			end
		end
		-- 优先级越小越优先；仅同级时评分，同分保留先匹配的节点。
		if not server then
			local old = config.currentNode
			local best, priority, score
			for _, node in ipairs(nodes) do
				local level = match_priority(old, node)
				if level and (not priority or level < priority) then
					best, priority, score = node, level, nil
				elseif level and level == priority then
					score = score or match_score(old, best)
					local candidate_score = match_score(old, node)
					if candidate_score > score then
						best, score = node, candidate_score
					end
				end
			end
			if best then
				if config.log == nil or config.log == true then
					log(log_level, api.i18n.translatef("Update [%s]", config.remarks) .. " " .. api.i18n.translatef("Matching node (priority %d):", priority) .. " " .. best.remarks)
				end
				server = best[".name"]
			end
		end
		if not parentConfig and not usedNodes then
			-- 还不行 随便找一个
			if not server then
				if #nodes_table > 0 then
					if config.log == nil or config.log == true then
						log(log_level, api.i18n.translatef("Update [%s]", config.remarks) .. " " .. api.i18n.translate("Unable to find the best matching node, now replaced with:") .. " " .. nodes_table[1].remarks)
					end
					server = nodes_table[1][".name"]
				end
			end
		end
		if server then
			if usedNodes then usedNodes[server] = current_id end
			if parentConfig then
				config.set(parentConfig, server)
			else
				config.set(config, server)
			end
		elseif usedNodes and config.delete then
			-- HAProxy 没有剩余匹配节点时，删除失效引用。
			config.delete(config)
		end
	else
		if not parentConfig then
			config.set(config, "")
		end
	end
end

-- 账户信息只在实际变化时写回，由调用方统一提交。
local function update_subscribe_info()
	local changed = {}
	for cfgid, info in pairs(subscribe_info) do
		for key, value in pairs(info) do
			value = value and value ~= "" and value or nil
			if uci_get(cfgid, key) ~= value then
				if value then
					uci_set(cfgid, key, value)
				else
					uci_del(cfgid, key)
				end
				changed[cfgid] = true
			end
		end
	end
	return changed
end

local function update_node(manual)
	if next(nodeResult) == nil then
		log(1, api.i18n.translate("No node information updates are available."))
		return false
	end

	local group = {}
	for _, v in ipairs(nodeResult) do
		group[v["remark"]:lower()] = true
	end

	if manual == 0 and next(group) then
		uci_foreach("nodes", function(node)
			-- 如果未发现新节点或手动导入的节点就不要删除了...
			if node.add_mode == "2" and (node.group and group[node.group:lower()] == true) then
				uci_del(node['.name'])
			end
		end)
	end
	for _, v in ipairs(nodeResult) do
		local remark = v["remark"]
		local list = v["list"]
		local sub_cfg = v["sub_cfg"]
		local domain_resolver, domain_resolver_dns, domain_resolver_dns_https, domain_strategy
		local preproxy_node_group, to_node_group, outbound_iface_group, chain_node_type = "", "", "", ""
		-- Subscription Group Chain Agent
		local function valid_chain_node(node)
			if not node then return "" end
			local cp = uci_get(node, "chain_proxy") or ""
			local am = uci_get(node, "add_mode") or "0"
			chain_node_type = (cp == "" and am ~= "2") and (uci_get(node, "type") or "") or ""
			if chain_node_type ~= "Xray" and chain_node_type ~= "sing-box" then
				chain_node_type = ""
				return ""
			end
			return node
		end
		if sub_cfg then
			domain_resolver = sub_cfg.domain_resolver
			domain_resolver_dns = sub_cfg.domain_resolver_dns
			domain_resolver_dns_https = sub_cfg.domain_resolver_dns_https
			local map = { UseIPv4v6 = 1, UseIPv6v4 = 1, UseIPv4 = 1, UseIPv6 = 1 }
			domain_strategy = (sub_cfg.domain_strategy and map[sub_cfg.domain_strategy]) and sub_cfg.domain_strategy or nil
			preproxy_node_group = (sub_cfg.chain_proxy == "1") and valid_chain_node(sub_cfg.preproxy_node) or ""
			to_node_group = (sub_cfg.chain_proxy == "2") and valid_chain_node(sub_cfg.to_node) or ""
			outbound_iface_group = (sub_cfg.chain_proxy == "3") and sub_cfg.outbound_iface or ""
			chain_node_type = (outbound_iface_group ~= "") and "iface" or chain_node_type
		end
		for _, vv in ipairs(list) do
			-- 先复制节点字段，再叠加订阅组的 DNS、域名策略和链式代理设置，避免修改解析结果。
			-- 默认分组不写入配置；其余字段在全部组装完成后统一处理数字、空值和列表。
			local values = {}
			for key, value in pairs(vv) do
				if key ~= "group" or value ~= "default" then
					values[key] = value
				end
			end
			local node_type = vv.type
			if node_type == "Xray" or node_type == "sing-box" then
				-- sing-box/xray 节点域名解析
				if domain_resolver and domain_resolver ~= "" and domain_resolver ~= "disable" then
					values.domain_resolver = domain_resolver
					if domain_resolver == "https" and domain_resolver_dns_https then
						values.domain_resolver_dns_https = domain_resolver_dns_https
					elseif (domain_resolver == "udp" or domain_resolver == "tcp") and domain_resolver_dns then
						values.domain_resolver_dns = domain_resolver_dns
					end
				end
				if domain_strategy then
					local ds = domain_strategy
					if node_type == "sing-box" then
						local map = { UseIPv4v6 = "prefer_ipv4", UseIPv6v4 = "prefer_ipv6", UseIPv4 = "ipv4_only", UseIPv6 = "ipv6_only" }
						ds = map[ds] or ""
					end
					values.domain_strategy = ds
				end
				-- 订阅组链式代理
				if chain_node_type ~= "" then
					if preproxy_node_group ~="" then
						values.chain_proxy = "1"
						values.preproxy_node = preproxy_node_group
					elseif to_node_group ~= "" then
						values.chain_proxy = "2"
						values.to_node = to_node_group
					elseif outbound_iface_group ~= "" then
						values.chain_proxy = "3"
						values.outbound_iface = outbound_iface_group
					end
				end
			end
			-- 按 uci_set 的规则把数字转为字符串，省略空字符串和空列表，非空列表保留为 table。
			-- 在覆盖完成后过滤空值，使订阅组的空设置也能清除同名节点字段。
			for key, value in pairs(values) do
				if type(value) == "number" then value = value .. "" end
				values[key] = #value > 0 and value or nil
			end
			-- 整个节点创建时只传一次字段表；ubus UCI 合并为一次请求，原生 UCI 也支持此接口。
			uci:section(c_config, "nodes", api.gen_random_char(), values)
		end
	end
	if next(CONFIG) then
		local nodes = {}
		uci_foreach("nodes", function(node)
			nodes[#nodes + 1] = node
		end)

		for _, config in pairs(CONFIG) do
			if config.currentNodes and #config.currentNodes > 0 then
				if config.remarks and config.currentNodes[1].log ~= false then
					log(1, api.i18n.translatef("Update [%s]", config.remarks))
				end
				for kk, vv in pairs(config.currentNodes) do
					select_node(nodes, vv, config)
				end
				config.set(config)
			else
				select_node(nodes, config)
			end
		end
	end

	return true
end

local function parse_link(raw, add_mode, group, sub_cfg)
	if raw and #raw > 0 then
		local cfgid
		if sub_cfg then
			cfgid = sub_cfg[".name"]
		end
		local keyword_filter = add_mode == "2" and prepare_keyword_filter(sub_cfg)
		local nodes, szType
		local node_list = {}
		-- SSD 似乎是这种格式 ssd:// 开头的
		if raw:find('ssd://') then
			szType = 'ssd'
			local nEnd = select(2, raw:find('ssd://'))
			nodes = base64Decode(raw:sub(nEnd + 1, #raw))
			nodes = jsonParse(nodes)
			local extra = {
				airport = nodes.airport,
				port = nodes.port,
				encryption = nodes.encryption,
				password = nodes.password
			}
			local servers = {}
			-- SS里面包着 干脆直接这样
			for _, server in ipairs(nodes.servers) do
				tinsert(servers, setmetatable(server, { __index = extra }))
			end
			nodes = servers
		else
			-- ssd 外的格式
			if add_mode == "1" then
				nodes = split(raw, "\n")
			else
				nodes = split(base64Decode(raw):gsub("\r\n", "\n"), "\n")
			end
		end

		for _, v in ipairs(nodes) do
			if v and (szType == 'ssd' or not string.match(v, "^%s*$")) then
				xpcall(function ()
					local result
					if szType == 'ssd' then
						result = processData(szType, v, add_mode, group, sub_cfg)
					elseif not szType then
						local node = api.trim(v)
						-- 只在第一个 :// 处拆分，参数和备注里也可能有网址。
						local dat = { node:match("^(.-)://(.+)$") }
						if dat[1] and dat[2] then
							if dat[1] == 'vmess' or dat[1] == 'ssr' then
								local link = api.trim(dat[2]:gsub("#.*$", ""))
								result = processData(dat[1], base64Decode(link), add_mode, group, sub_cfg)
							else
								local link = dat[2]:gsub("&amp;", "&"):gsub("%s*#%s*", "#")  -- 一些奇葩的链接用"&amp;"当做"&"，"#"前后带空格
								result = processData(dat[1], link, add_mode, group, sub_cfg)
							end
						end
					else
						log(2, api.i18n.translate("Skip unknown types:") .. " " .. szType)
					end
					-- log(result)
					if result then
						if result.error_msg then
							log(2, api.i18n.translatef("Discard node: %s, Reason:", result.remarks) .. " " .. result.error_msg)
						elseif not result.type then
							log(2, api.i18n.translatef("Discard node: %s, Reason:", result.remarks) .. " " .. api.i18n.translate("No usable binary was found."))
							-- 过滤无效物理网络节点（回环、全零等非网络出站卡片）
						elseif (add_mode == "2" and is_filter_keyword(keyword_filter, result.remarks)) or not result.address or result.remarks == "NULL" or result.address == "127.0.0.1" or result.address == "0.0.0.0" or
								(not datatypes.hostname(result.address) and not (api.is_ip(result.address))) then
							log(2, api.i18n.translatef("Discard filter nodes: %s type node %s", result.type, result.remarks))
						else
							tinsert(node_list, result)
						end
						if add_mode == "2" then
							get_subscribe_info(cfgid, result.remarks)
						end
					end
				end, function (err)
					--log(err)
					log(2, v, api.i18n.translate("Parsing error, skip this node."))
				end
			)
			end
		end
		if #node_list > 0 then
			if add_mode ~= "2" then
				nodeResult[#nodeResult + 1] = {
					remark = group,
					list = node_list,
					sub_cfg = sub_cfg
				}
			end
		end
		log(2, api.i18n.translatef("Successfully resolved the [%s] node, number: %s", group, #node_list))
		return node_list
	else
		if add_mode == "2" then
			log(2, api.i18n.translatef("Get subscription content for [%s] is empty. This may be due to an invalid subscription address or a network problem. Please diagnose the issue!", group))
		end
		return {}
	end
end

local execute = function()
	do
		local subscribe_list = {}
		local fail_list = {}
		if arg[2] ~= "all" then
			string.gsub(arg[2], '[^' .. "," .. ']+', function(w)
				subscribe_list[#subscribe_list + 1] = uci_get(w) or {}
			end)
		else
			uci_foreach("subscribe_list", function(o)
				subscribe_list[#subscribe_list + 1] = o
			end)
		end

		local manual_sub = arg[3] == "manual"

		for index, value in ipairs(subscribe_list) do
			local cfgid = value[".name"]
			local remark = value.remark or ""
			local url = value.url or ""
			local tmp_file, ua, headers

			local url_is_local
			if fs.access(url) then
				-- debug, reads local files.
				log(1, api.i18n.translatef("Start subscribing: %s", "【" .. remark .. "】" .. url))
				url_is_local = true
				tmp_file = url
			else
				ua = value.user_agent
				local access_mode = value.access_mode
				local result = (not access_mode) and api.i18n.translate("Auto") or (access_mode == "direct" and api.i18n.translate("Direct") or (access_mode == "proxy" and api.i18n.translate("Proxy") or api.i18n.translate("Auto")))
				log(1, api.i18n.translatef("Start subscribing: %s", "【" .. remark .. "】" .. url .. " [" .. result .. "]"))
				tmp_file = "/tmp/" .. cfgid
				local return_code
				return_code, value.http_code, headers = curl(url, tmp_file, ua, access_mode)
				if return_code ~= 0 then
					fail_list[#fail_list + 1] = value
					api.remove(tmp_file)
				end
			end
			if fs.access(tmp_file) then
				if luci.sys.call("[ -f " .. tmp_file .. " ] && sed -i -e '/^[ \t]*$/d' -e '/^[ \t]*\r$/d' " .. tmp_file) == 0 then
					local f = io.open(tmp_file, "r")
					local stdout = f:read("*all")
					f:close()
					local raw_data = api.trim(stdout)
					local auto_dns = value.domain_resolver == nil or value.domain_resolver == ""
					local resolver
					raw_data, resolver = parseClashNode(raw_data, remark, auto_dns)
					if auto_dns and resolver then
						-- Only enrich this run's sub_cfg; keep the subscription's Auto setting.
						value.domain_resolver = resolver.domain_resolver
						value.domain_resolver_dns = resolver.domain_resolver_dns
						value.domain_resolver_dns_https = resolver.domain_resolver_dns_https
					end
					-- 优先提取标准 Clash 订阅响应头中的账户用量与到期时间（不受节点变化与否影响）
					if headers and headers ~= "" then
						subscribe_info[cfgid] = parse_clash_sub_info(headers)
					end
					-- 开启日志事务缓冲：前置解析期间日志暂存，未变更时静默丢弃，避免定时任务刷屏
					log_buffer = {}
					local parsed_nodes = parse_link(raw_data, "2", remark, value)
					if auto_dns and resolver and resolver.nodes then
						for _, node in ipairs(parsed_nodes) do
							local dns = resolver.nodes[node.address:lower():gsub("%.$", "")]
							if dns and (node.type == "Xray" or node.type == "sing-box") then
								node.domain_resolver = dns.domain_resolver
								node.domain_resolver_dns = dns.domain_resolver_dns
								node.domain_resolver_dns_https = dns.domain_resolver_dns_https
							end
						end
					end
					local old_md5 = value.md5 or ""
					local md5_content = jsonStringify(parsed_nodes)
					if value.domain_resolver and value.domain_resolver ~= "" and value.domain_resolver ~= "disable" then
						local protocol = value.domain_resolver
						local dns = (protocol == "udp" or protocol == "tcp") and value.domain_resolver_dns or ""
						local doh = protocol == "https" and value.domain_resolver_dns_https or ""
						md5_content = md5_content .. jsonStringify({protocol, dns or "", doh or ""})
					end
					local new_md5 = #parsed_nodes > 0 and api.md5_string(md5_content) or ""
					-- 节点集合和最终生效的 DNS 都未变化时，跳过节点重写与服务重启。
					if not manual_sub and new_md5 ~= "" and old_md5 == new_md5 then
						log_buffer = nil -- 无物理变动，直接丢弃暂存的丢弃与计数明细
						log(1, api.i18n.translatef("Subscription: [%s] No changes, no update required.", remark))
					else
						-- 节点发生变动时，回放前置解析期间的节点统计与丢弃日志
						flush_log_buffer()
						-- 暂存有效节点及其 MD5，完成节点更新后再一起写入配置。
						if #parsed_nodes > 0 then
							nodeResult[#nodeResult + 1] = {
								remark = remark,
								list = parsed_nodes,
								sub_cfg = value,
								md5 = new_md5
							}
						end
					end
				else
					fail_list[#fail_list + 1] = value
				end
				if not url_is_local then
					api.remove(tmp_file)
				end
			end
		end
		if #fail_list > 0 then
			for index, value in ipairs(fail_list) do
				log(1, api.i18n.translatef("[%s] Subscription failed. This could be due to an invalid subscription address or a network issue. Please diagnose the problem! [%s]", (value.remark or ""), tostring(value.http_code or 0)))
			end
		end
		local nodes_changed = update_node(0)
		local info_changed = update_subscribe_info()
		-- 节点、引用关系和 MD5 必须在同一次提交中保存。
		for _, result in ipairs(nodeResult) do
			uci_set(result.sub_cfg[".name"], "md5", result.md5)
		end
		if nodes_changed or next(info_changed) then
			uci_save(true)
			restart_required = nodes_changed
			for _, value in ipairs(subscribe_list) do
				if info_changed[value[".name"]] then
					log(1, api.i18n.translatef("Refresh subscription [%s] account usage and expiration information.", (value.remark or "")))
				end
			end
		end
	end
end

if arg[1] == "start" then
	log(0, api.i18n.translate("Start subscribing..."))
	xpcall(execute, function(e)
		flush_log_buffer()
		log(1, e)
		if type(debug) == "table" and type(debug.traceback) == "function" then
			log(1, debug.traceback())
		end
		log(1, api.i18n.translate("An error occurred during subscription."))
	end)
	log(0, api.i18n.translate("Subscription complete...") .. "\n")
elseif arg[1] == "add" then
	local f = assert(io.open("/tmp/links.conf", 'r'))
	local raw = f:read('*all')
	f:close()
	raw = parseClashNode(raw, arg[2])
	parse_link(raw, "1", arg[2])
	if update_node(1) then uci_save(true) end
	api.remove("/tmp/links.conf")
elseif arg[1] == "truncate" then
	truncate_nodes(arg[2])
end
update_lock:close()
if restart_required then
	local action = arg[3] == "cron" and " cron" or ""
	luci.sys.call("/etc/init.d/passwall restart" .. action .. " > /dev/null 2>&1 &")
end
