local api = require "luci.passwall.api"

local var = api.get_args(arg)
local FLAG = var["-FLAG"]
local LISTEN_PORT = var["-LISTEN_PORT"]
local DNS_LOCAL = var["-DNS_LOCAL"]
local DNS_TRUST = var["-DNS_TRUST"]
local USE_DIRECT_LIST = var["-USE_DIRECT_LIST"]
local USE_PROXY_LIST = var["-USE_PROXY_LIST"]
local USE_BLOCK_LIST = var["-USE_BLOCK_LIST"]
local GFWLIST = var["-GFWLIST"]
local CHNLIST = var["-CHNLIST"]
local NO_IPV6_TRUST = var["-NO_IPV6_TRUST"]
local DEFAULT_MODE = var["-DEFAULT_MODE"]
local DEFAULT_TAG = var["-DEFAULT_TAG"]
local NO_LOGIC_LOG = var["-NO_LOGIC_LOG"]
local NODE = var["-NODE"]
local NFTFLAG = var["-NFTFLAG"]
local FILTER_HTTPS = var["-FILTER_HTTPS"]
local LOG_FILE = var["-LOG_FILE"]

local sys = api.sys
local fs = api.fs
local datatypes = api.datatypes

local TMP_PATH = api.TMP_PATH
local RULES_PATH = "/usr/share/passwall/rules"
local USER_RULES_PATH = "/etc/passwall/rules"
local CACHE_RULES_PATH = api.CACHE_PATH .. "/user_rules"
local FLAG_PATH = TMP_PATH .. "/acl/" .. FLAG
local config_lines = {}
local tmp_lines = {}
local USE_GEOVIEW = api.uci_get_c("@global_rules[0]", "enable_geoview")
local USE_SHUNT_RULES = var["-USE_SHUNT_RULES"] == "1"
local IS_SHUNT_NODE = api.uci_get_c(NODE, "protocol") == "_shunt"

if not api.is_finded("geoview") then
	USE_GEOVIEW = "0"
end

local function log(...)
	if NO_LOGIC_LOG == "1" then
		return
	end
	api.log(...)
end

local function is_file_nonzero(path)
	if path and #path > 1 and (fs.stat(path, "size") or 0) > 0 then
		return true
	end
	return false
end

local function insert_unique(dest_table, value, lookup_table)
	if not lookup_table[value] then
		table.insert(dest_table, value)
		lookup_table[value] = true
	end
end

local function merge_array(array1, array2)
	for i, line in ipairs(array2) do
		table.insert(array1, #array1 + 1, line)
	end
end

local function insert_array_before(array1, array2, target) --将array2插入到array1的target前面，target不存在则追加
	for i, line in ipairs(array1) do
		if line == target then
			for j = #array2, 1, -1 do
				table.insert(array1, i, array2[j])
			end
			return
		end
	end
	merge_array(array1, array2)
end

local function insert_array_after(array1, array2, target) --将array2插入到array1的target后面，target不存在则追加
	for i, line in ipairs(array1) do
		if line == target then
			for j = 1, #array2 do
				table.insert(array1, i + j, array2[j])
			end
			return
		end
	end
	merge_array(array1, array2)
end

local function get_geosite(list_arg, out_path)
	local geosite_path = api.uci_get_c("@global_rules[0]", "v2ray_location_asset") or "/usr/share/v2ray/"
	geosite_path = geosite_path:match("^(.*)/") .. "/geosite.dat"
	if not is_file_nonzero(geosite_path) then return 1, "File geosite.dat not found" end
	if not list_arg or list_arg == "" then return 1, "Site list cannot be empty" end
	if not out_path or out_path == "" then return 1, "Output path cannot be empty" end
	local bin = api.finded_com("geoview")
	local cmd = string.format("%q -type geosite -append=true -input %q -list %q -output %q -lowmem=true",
		bin, geosite_path, list_arg, out_path)
	return api.exec_call(cmd)
end

sys.call("mkdir -p %s" % FLAG_PATH)
sys.call("mkdir -p %s" % CACHE_RULES_PATH)

local setflag = (NFTFLAG == "1") and "inet@passwall@" or ""

local only_global = (DEFAULT_MODE == "proxy" and CHNLIST == "0" and GFWLIST == "0") and 1

config_lines = {
	LOG_FILE ~= "/dev/null" and "verbose" or "",
	"bind-addr ::",
	"bind-port " .. LISTEN_PORT,
	"china-dns " .. DNS_LOCAL,
	"trust-dns " .. DNS_TRUST,
	tonumber(FILTER_HTTPS) == 1 and "filter-qtype 65" or ""
}

for i = 1, 6 do
	table.insert(config_lines, "#--" .. i)
end

--自定义规则组，后声明的组具有更高优先级
--屏蔽列表
local file_block_host = CACHE_RULES_PATH .. "/block_host"
if not fs.access(file_block_host .. "_ok") then
	api.remove(file_block_host .. "*")
end
local block_geosite_flag = fs.access(file_block_host) and fs.access(file_block_host .. "_ok") and fs.access(file_block_host .. "_geo")
if USE_BLOCK_LIST == "1" and not fs.access(file_block_host) then
	local block_domain, lookup_block_domain = {}, {}
	local geosite_arg = ""
	local f = io.open(USER_RULES_PATH .. "/block_host")
	if f then
		for line in f:lines() do
			if not line:find("#") and line:find("geosite:") then
				line = string.match(line, ":([^:]+)$")
				geosite_arg = geosite_arg .. (geosite_arg ~= "" and "," or "") .. line
			else
				line = api.get_std_domain(line)
				if line ~= "" and not line:find("#") then
					insert_unique(block_domain, line, lookup_block_domain)
				end
			end
		end
		f:close()
	end
	if #block_domain > 0 then
		local f_out = io.open(file_block_host, "w")
		for i = 1, #block_domain do
			f_out:write(block_domain[i] .. "\n")
		end
		f_out:close()
	end
	local success = true
	if USE_GEOVIEW == "1" and geosite_arg ~= "" then
		local code, out = get_geosite(geosite_arg, file_block_host)
		if code == 0 then
			log(2, api.i18n.translatef("Parsed Geosite entries from [%s] into %s.", api.i18n.translate("Block List"), "blocklist"))
			sys.call("touch " .. file_block_host .. "_geo")
		else
			log(2, api.i18n.translatef("Failed to parse Geosite entries from [%s] into %s: %s", api.i18n.translate("Block List"), "blocklist", out))
			success = false
		end
	end
	if success and fs.access(file_block_host) then
		sys.call("touch " .. file_block_host .. "_ok")
	end
end
if USE_BLOCK_LIST == "1" and is_file_nonzero(file_block_host) then
	if block_geosite_flag then
		log(2, api.i18n.translatef("Using cached Geosite results for [%s].", api.i18n.translate("Block List")))
	end
	tmp_lines = {
		"group null",
		"group-dnl " .. file_block_host
	}
	insert_array_after(config_lines, tmp_lines, "#--5")
end

--始终用国内DNS解析节点域名
local file_vpslist = TMP_PATH .. "/vpslist"
if not is_file_nonzero(file_vpslist) then
	local f_out = io.open(file_vpslist, "w")
	local written_domains = {}
	local function process_address(address)
		address = (address or ""):lower()
		if api.vps_domain_exclude(address) then return end
		if datatypes.hostname(address) and not written_domains[address] then
			f_out:write(address .. "\n")
			written_domains[address] = true
		end
	end
	api.uci_foreach_c("nodes", function(t)
		process_address(t.address)
		process_address(t.download_address)
	end)
	f_out:close()
end
if is_file_nonzero(file_vpslist) then
	tmp_lines = {
		"group vpslist",
		"group-dnl " .. file_vpslist,
		"group-upstream " .. DNS_LOCAL
	}
	local BYPASS_NODE = api.get_cache_var("BYPASS_NODE") or "1"
	if BYPASS_NODE ~= "0" then
		local sets = {
			setflag .. "psw_vps",
			setflag .. "psw_vps6"
		}
		table.insert(tmp_lines, "group-ipset " .. table.concat(sets, ","))
	end
	insert_array_after(config_lines, tmp_lines, "#--6")
	log(2, api.i18n.translatef("Node domains (vpslist): %s", DNS_LOCAL or api.i18n.translate("Default")))
end

--直连（白名单）列表
local file_direct_host = CACHE_RULES_PATH .. "/direct_host"
if not fs.access(file_direct_host .. "_ok") then
	api.remove(file_direct_host .. "*")
end
local direct_geosite_flag = fs.access(file_direct_host) and fs.access(file_direct_host .. "_ok") and fs.access(file_direct_host .. "_geo")
if USE_DIRECT_LIST == "1" and not fs.access(file_direct_host) then
	local direct_domain, lookup_direct_domain = {}, {}
	local geosite_arg = ""
	local f = io.open(USER_RULES_PATH .. "/direct_host")
	if f then
		for line in f:lines() do
			if not line:find("#") and line:find("geosite:") then
				line = string.match(line, ":([^:]+)$")
				geosite_arg = geosite_arg .. (geosite_arg ~= "" and "," or "") .. line
			else
				line = api.get_std_domain(line)
				if line ~= "" and not line:find("#") and not line:find(":") then
					insert_unique(direct_domain, line, lookup_direct_domain)
				end
			end
		end
		f:close()
	end
	if #direct_domain > 0 then
		local f_out = io.open(file_direct_host, "w")
		for i = 1, #direct_domain do
			f_out:write(direct_domain[i] .. "\n")
		end
		f_out:close()
	end
	local success = true
	if USE_GEOVIEW == "1" and geosite_arg ~= "" then
		local code, out = get_geosite(geosite_arg, file_direct_host)
		if code == 0 then
			log(2, api.i18n.translatef("Parsed Geosite entries from [%s] into %s.", api.i18n.translate("Direct List"), "whitelist"))
			sys.call("touch " .. file_direct_host .. "_geo")
		else
			log(2, api.i18n.translatef("Failed to parse Geosite entries from [%s] into %s: %s", api.i18n.translate("Direct List"), "whitelist", out))
			success = false
		end
	end
	if success and fs.access(file_direct_host) then
		sys.call("touch " .. file_direct_host .. "_ok")
	end
end
if USE_DIRECT_LIST == "1" and is_file_nonzero(file_direct_host) then
	if direct_geosite_flag then
		log(2, api.i18n.translatef("Using cached Geosite results for [%s].", api.i18n.translate("Direct List")))
	end
	local sets = {
		setflag .. "psw_white",
		setflag .. "psw_white6"
	}
	tmp_lines = {
		"group directlist",
		"group-dnl " .. file_direct_host,
		"group-upstream " .. DNS_LOCAL,
		"group-ipset " .. table.concat(sets, ",")
	}
	insert_array_after(config_lines, tmp_lines, "#--4")
	log(2, api.i18n.translatef("Direct domains (whitelist): %s", DNS_LOCAL or api.i18n.translate("Default")))
end

--代理（黑名单）列表
local file_proxy_host = CACHE_RULES_PATH .. "/proxy_host"
if not fs.access(file_proxy_host .. "_ok") then
	api.remove(file_proxy_host .. "*")
end
local proxy_geosite_flag = fs.access(file_proxy_host) and fs.access(file_proxy_host .. "_ok") and fs.access(file_proxy_host .. "_geo")
if USE_PROXY_LIST == "1" and not fs.access(file_proxy_host) then
	local proxy_domain, lookup_proxy_domain = {}, {}
	local geosite_arg = ""
	local f = io.open(USER_RULES_PATH .. "/proxy_host")
	if f then
		for line in f:lines() do
			if not line:find("#") and line:find("geosite:") then
				line = string.match(line, ":([^:]+)$")
				geosite_arg = geosite_arg .. (geosite_arg ~= "" and "," or "") .. line
			else
				line = api.get_std_domain(line)
				if line ~= "" and not line:find("#") and not line:find(":") then
					insert_unique(proxy_domain, line, lookup_proxy_domain)
				end
			end
		end
		f:close()
	end
	if #proxy_domain > 0 then
		local f_out = io.open(file_proxy_host, "w")
		for i = 1, #proxy_domain do
			f_out:write(proxy_domain[i] .. "\n")
		end
		f_out:close()
	end
	local success = true
	if USE_GEOVIEW == "1" and geosite_arg ~= "" then
		local code, out = get_geosite(geosite_arg, file_proxy_host)
		if code == 0 then
			log(2, api.i18n.translatef("Parsed Geosite entries from [%s] into %s.", api.i18n.translate("Proxy List"), "blacklist"))
			sys.call("touch " .. file_proxy_host .. "_geo")
		else
			log(2, api.i18n.translatef("Failed to parse Geosite entries from [%s] into %s: %s", api.i18n.translate("Proxy List"), "blacklist", out))
			success = false
		end
	end
	if success and fs.access(file_proxy_host) then
		sys.call("touch " .. file_proxy_host .. "_ok")
	end
end
if USE_PROXY_LIST == "1" and is_file_nonzero(file_proxy_host) then
	if proxy_geosite_flag then
		log(2, api.i18n.translatef("Using cached Geosite results for [%s].", api.i18n.translate("Proxy List")))
	end
	local sets = {
		setflag .. "psw_black",
		setflag .. "psw_black6"
	}
	if FLAG ~= "default" then
		sets = {
			setflag .. "psw_" .. FLAG .. "_black",
			setflag .. "psw_" .. FLAG .. "_black6"
		}
	end
	tmp_lines = {
		"group proxylist",
		"group-dnl " .. file_proxy_host,
		"group-upstream " .. DNS_TRUST,
		"group-ipset " .. table.concat(sets, ",")
	}
	if NO_IPV6_TRUST == "1" then table.insert(tmp_lines, "no-ipv6 tag:proxylist") end
	insert_array_after(config_lines, tmp_lines, "#--3")
	log(2, api.i18n.translatef("Proxy domains (blacklist): %s", DNS_TRUST or api.i18n.translate("Default")))
end

--内置组(chn/gfw)优先级在自定义组后
--GFW列表
if GFWLIST == "1" and is_file_nonzero(RULES_PATH .. "/gfwlist") then
	local sets = {
		setflag .. "psw_gfw",
		setflag .. "psw_gfw6"
	}
	if FLAG ~= "default" then
		sets = {
			setflag .. "psw_" .. FLAG .. "_gfw",
			setflag .. "psw_" .. FLAG .. "_gfw6"
		}
	end
	tmp_lines = {
		"gfwlist-file " .. RULES_PATH .. "/gfwlist",
		"add-taggfw-ip " .. table.concat(sets, ",")
	}
	if NO_IPV6_TRUST == "1" then table.insert(tmp_lines, "no-ipv6 tag:gfw") end
	merge_array(config_lines, tmp_lines)
	log(2, api.i18n.translatef("Blocked domains (gfwlist): %s", DNS_TRUST or api.i18n.translate("Default")))
end

--中国列表
if CHNLIST ~= "0" and is_file_nonzero(RULES_PATH .. "/chnlist") then
	if CHNLIST == "direct" then
		local sets = {
			setflag .. "psw_chn",
			setflag .. "psw_chn6"
		}
		local suffix = (NFTFLAG == "1") and "_static" or ""
		tmp_lines = {
			"chnlist-file " .. RULES_PATH .. "/chnlist",
			"ipset-name4 " .. setflag .. "psw_chn" .. suffix,
			"ipset-name6 " .. setflag .. "psw_chn6" .. suffix,
			"add-tagchn-ip" .. ((NFTFLAG == "1") and (" " .. table.concat(sets, ",")) or "")
		}
		merge_array(config_lines, tmp_lines)
		log(2, api.i18n.translatef("China domains (chnlist): %s", DNS_LOCAL or api.i18n.translate("Default")))
	end

	--回中国模式
	if CHNLIST == "proxy" then
		local sets = {
			setflag .. "psw_chn",
			setflag .. "psw_chn6"
		}
		tmp_lines = {
			"group chn_proxy",
			"group-dnl " .. RULES_PATH .. "/chnlist",
			"group-upstream " .. DNS_TRUST,
			"group-ipset " .. table.concat(sets, ",")
		}
		if NO_IPV6_TRUST == "1" then table.insert(tmp_lines, "no-ipv6 tag:chn_proxy") end
		insert_array_after(config_lines, tmp_lines, "#--1")
		log(2, api.i18n.translatef("China domains (chnlist): %s", DNS_TRUST or api.i18n.translate("Default")))
	end
end

-- 分流节点规则只补充防火墙未覆盖的域名。直连、黑洞和代理规则均交给核心按完整条件匹配。
if IS_SHUNT_NODE and USE_SHUNT_RULES then
	local cache_dir = CACHE_RULES_PATH .. "/" .. FLAG
	local shunt_file = cache_dir .. "/shunt_host"
	local md5_file = cache_dir .. "/md5.txt"
	local node = api.uci_get_c(NODE)
	local rules = {}
	api.uci_foreach_c("shunt_rules", function(s)
		local target = node[s[".name"]]
		if target and node.shunt_group == s.group then
			table.insert(rules, s.domain_list or "")
			if target == "_default" then target = node.default_node or "_direct" end
			if target ~= "_direct" and target ~= "_blackhole" then
				log(2, api.i18n.translatef("Sing-Box/Xray shunt rule (%s): %s", s.remarks, DNS_TRUST or api.i18n.translate("Default")))
			end
		end
	end)

	-- 缓存只依赖生效的域名和上层列表，切换分流出口无需重新解析。
	local domains = table.concat(rules, "\n")
	if GFWLIST == "1" and CHNLIST == "0" then
		domains = domains:gsub("[^\r\n]+", function(line)
			if line:match("^%s*geosite:[cC][nN]%s*$") then return "" end
		end)
	end
	local inputs = {"shunt_host", USE_GEOVIEW or "0", domains}
	local lists = {}
	local function exclude_list(path)
		if is_file_nonzero(path) then
			table.insert(lists, path)
			table.insert(inputs, api.md5_file(path))
		end
	end
	exclude_list(file_vpslist)
	if USE_BLOCK_LIST == "1" then exclude_list(file_block_host) end
	if USE_DIRECT_LIST == "1" then exclude_list(file_direct_host) end
	if USE_PROXY_LIST == "1" then exclude_list(file_proxy_host) end
	if GFWLIST == "1" then exclude_list(RULES_PATH .. "/gfwlist") end
	-- GFW 模式不启用中国列表组，仍需排除其中的域名，避免分流规则将其送入核心。
	if CHNLIST ~= "0" or GFWLIST == "1" then exclude_list(RULES_PATH .. "/chnlist") end
	local shunt_geosite_flag = USE_GEOVIEW == "1" and domains:find("geosite:")
	if shunt_geosite_flag then
		local dir = api.uci_get_c("@global_rules[0]", "v2ray_location_asset") or "/usr/share/v2ray/"
		local path = dir:match("^(.*)/") .. "/geosite.dat"
		table.insert(inputs, path .. ":" .. (fs.stat(path, "mtime") or 0) .. ":" .. (fs.stat(path, "size") or 0))
	end
	local md5 = api.md5_string(table.concat(inputs, "\0"))
	if md5 == "" or not fs.access(shunt_file) or fs.readfile(md5_file) ~= md5 then
		fs.mkdirr(cache_dir)
		fs.unlink(md5_file)
		local excluded, seen = {}, {}
		for _, path in ipairs(lists) do
			for line in io.lines(path) do
				excluded[line:lower()] = true
			end
		end

		local out = assert(io.open(shunt_file .. ".tmp", "w"))
		local function add_domain(line)
			local domain = api.get_std_domain(line):lower()
			if domain == "" or seen[domain] then return end
			-- 上层列表中的父域名也覆盖子域名，不能只比较完整字符串。
			local suffix = domain
			while suffix do
				if excluded[suffix] then return end
				suffix = suffix:match("^[^.]+%.(.+)$")
			end
			seen[domain] = true
			out:write(domain, "\n")
		end
		local geosite, tags = {}, {}
		for line in domains:gmatch("[^\r\n]+") do
			if not line:find("#") and not line:find("regexp:") and not line:find("ext:") and not line:find("rule-set:") and not line:find("rs:") then
				if line:find("geosite:") then
					local tag = line:match(":([^:]+)$")
					if tag then insert_unique(geosite, tag, tags) end
				else
					add_domain(line:match("domain:(.+)$") or line:match("full:(.+)$") or line)
				end
			end
		end
		local success = true
		if USE_GEOVIEW == "1" and #geosite > 0 then
			local geo_file = shunt_file .. ".geo"
			fs.unlink(geo_file)
			local code, err = get_geosite(table.concat(geosite, ","), geo_file)
			if code == 0 then
				if fs.access(geo_file) then
					for line in io.lines(geo_file) do add_domain(line) end
				end
				log(2, api.i18n.translate("Parsed Geosite entries for the shunt node."))
			else
				success = false
				log(2, api.i18n.translatef("Failed to parse Geosite entries for the shunt node: %s", err))
			end
			fs.unlink(geo_file)
		end
		assert(out:close())
		assert(os.rename(shunt_file .. ".tmp", shunt_file))
		if success and md5 ~= "" then fs.writefile(md5_file, md5) end
	elseif shunt_geosite_flag then
		log(2, api.i18n.translatef("Using cached Geosite results for [%s].", api.i18n.translate("Shunt node")))
	end

	if is_file_nonzero(shunt_file) then
		local sets = {
			setflag .. "psw_shunt",
			setflag .. "psw_shunt6"
		}
		if FLAG ~= "default" then
			sets = {
				setflag .. "psw_" .. FLAG .. "_shunt",
				setflag .. "psw_" .. FLAG .. "_shunt6"
			}
		end
		tmp_lines = {
			"group shuntlist",
			"group-dnl " .. shunt_file,
			"group-upstream " .. DNS_TRUST,
			"group-ipset " .. table.concat(sets, ",")
		}
		insert_array_after(config_lines, tmp_lines, "#--2")
	end
end

--只使用gfwlist模式，GFW列表以外的域名及默认使用本地DNS
if GFWLIST == "1" and CHNLIST == "0" then DEFAULT_TAG = "chn" end

--回中国模式，中国列表以外的域名及默认使用本地DNS
if CHNLIST == "proxy" then DEFAULT_TAG = "chn" end

--全局模式，默认使用远程DNS
if only_global then
	DEFAULT_TAG = "gfw"
	if NO_IPV6_TRUST == "1" and not IS_SHUNT_NODE then
		table.insert(config_lines, "no-ipv6")
	end
end

--是否接受直连 DNS 空响应
if DEFAULT_TAG == "none_noip" then table.insert(config_lines, "noip-as-chnip") end

if not DEFAULT_TAG or DEFAULT_TAG == "smart" or DEFAULT_TAG == "none_noip" then DEFAULT_TAG = "none" end

table.insert(config_lines, "default-tag " .. DEFAULT_TAG)

if DEFAULT_TAG == "none" then
	table.insert(config_lines, "verdict-cache 5000")
end

table.insert(config_lines, "hosts")

if DEFAULT_TAG == "chn" then
	log(2, api.i18n.translatef("Default DNS: %s", DNS_LOCAL))
elseif  DEFAULT_TAG == "gfw" then
	log(2, api.i18n.translatef("Default DNS: %s", DNS_TRUST))
else
	log(2, api.i18n.translatef("Default DNS: %s", api.i18n.translate("Smart match")))
end

--输出配置文件
if #config_lines > 0 then
	for i = 1, #config_lines do
		line = config_lines[i]
		if line ~= "" and not line:find("^#--") then
			print(line)
		end
	end
end

log(2, api.i18n.translatef("%s is the upstream resolver for Dnsmasq. Incorrect DNS settings can break domain routing for direct and proxied traffic.", "ChinaDNS-NG"))
