#!/bin/sh
# Copyright (C) 2018-2020 L-WRT Team
# Copyright (C) 2021-2025 xiaorouji
# Copyright (C) 2026 Openwrt-Passwall Organization

. /lib/functions.sh
. /lib/functions/service.sh
. /usr/share/libubox/jshn.sh

. /usr/share/passwall/utils.sh
GLOBAL_ACL_PATH=${TMP_ACL_PATH}/default
LUA_UTIL_PATH=/usr/lib/lua/luci/passwall
UTIL_SINGBOX=$LUA_UTIL_PATH/util_sing-box.lua
UTIL_SS=$LUA_UTIL_PATH/util_shadowsocks.lua
UTIL_XRAY=$LUA_UTIL_PATH/util_xray.lua
UTIL_NAIVE=$LUA_UTIL_PATH/util_naiveproxy.lua
UTIL_HYSTERIA2=$LUA_UTIL_PATH/util_hysteria2.lua
SINGBOX_BIN=$(first_type $(config_n_get @global_app[0] sing_box_file) sing-box)
XRAY_BIN=$(first_type $(config_n_get @global_app[0] xray_file) xray)

check_run_environment() {
	local bypass_node=$(config_n_get @global_other[0] bypass_node 1)
	local prefer_nft=$(config_n_get @global_forwarding[0] prefer_nft 1)
	local dnsmasq_info=$(dnsmasq -v 2>/dev/null)
	local dnsmasq_ver=$(echo "$dnsmasq_info" | sed -n '1s/.*version \([0-9.]*\).*/\1/p')
	# local dnsmasq_opts=$(echo "$dnsmasq_info" | grep -i "Compile time options")
	local dnsmasq_ipset=0; echo "$dnsmasq_info" | grep -qw "ipset" && dnsmasq_ipset=1
	local dnsmasq_nftset=0; echo "$dnsmasq_info" | grep -qw "nftset" && dnsmasq_nftset=1
	local has_ipt=0; { command -v iptables-legacy || command -v iptables; } >/dev/null && has_ipt=1
	local has_ipset=$(command -v ipset >/dev/null && echo 1 || echo 0)
	local has_fw4=$(command -v fw4 >/dev/null && echo 1 || echo 0)
	if [ "$prefer_nft" = "1" ]; then
		if [ "$dnsmasq_nftset" -eq 1 ] && [ "$has_fw4" -eq 1 ]; then
			USE_TABLES="nftables"
		elif [ "$has_ipset" -eq 1 ] && [ "$has_ipt" -eq 1 ] && [ "$dnsmasq_ipset" -eq 1 ]; then
			log_i18n 0 "Warning: The %s application environment is incomplete. Switch to %s. (%s)" "nftables (fw4)" "iptables" "has_fw4:$has_fw4/dnsmasq_nftset:$dnsmasq_nftset"
			USE_TABLES="iptables"
		fi
	else
		if [ "$has_ipset" -eq 1 ] && [ "$has_ipt" -eq 1 ] && [ "$dnsmasq_ipset" -eq 1 ]; then
			USE_TABLES="iptables"
		elif [ "$dnsmasq_nftset" -eq 1 ] && [ "$has_fw4" -eq 1 ]; then
			log_i18n 0 "Warning: The %s application environment is incomplete. Switch to %s. (%s)" "iptables (fw3)" "nftables" "has_ipt:$has_ipt/has_ipset:$has_ipset/dnsmasq_ipset:$dnsmasq_ipset"
			USE_TABLES="nftables"
		fi
	fi

	if [ -n "$USE_TABLES" ]; then
		local dep_list
		local file_path="/usr/lib/opkg/info"
		local file_ext=".control"
		[ -d "/lib/apk/packages" ] && { file_path="/lib/apk/packages"; file_ext=".list"; }

		if [ "$USE_TABLES" = "iptables" ]; then
			dep_list="iptables-mod-tproxy iptables-mod-socket iptables-mod-iprange iptables-mod-conntrack-extra iptables-mod-extra kmod-ipt-nat"
		else
			dep_list="kmod-nft-socket kmod-nft-tproxy kmod-nft-nat kmod-nf-reject kmod-nf-reject6"
			nftflag=1
			local v_num=$(echo "$dnsmasq_ver" | tr -cd '0-9')
			if [ "${v_num:-0}" -lt 292 ]; then
				log_i18n 0 "Note: Dnsmasq (%s) is below 2.92. Upgrading is recommended to improve stability." "$dnsmasq_ver"
			fi
		fi
		local pkg
		for pkg in $dep_list; do
			if [ ! -s "${file_path}/${pkg}${file_ext}" ]; then
				log_i18n 0 "Warning: %s transparent proxy is missing basic dependency %s!" "${USE_TABLES}" "${pkg}"
				if [ "$pkg" = "iptables-mod-extra" ] && [ "$bypass_node" = "0" ]; then
					bypass_node=1
					log_i18n 0 "Warning: %s was not found. Temporarily bypassing node IPs to prevent proxy loops." "${pkg}"
				fi
			fi
		done
	else
		log 0 "$(i18n "Warning: Not compatible with any transparent proxy system environment.") (has_fw4:$has_fw4/has_ipt:$has_ipt/has_ipset:$has_ipset/dnsmasq_nftset:$dnsmasq_nftset/dnsmasq_ipset:$dnsmasq_ipset)"
	fi
	set_cache_var "BYPASS_NODE" "$bypass_node"
}

run_ipt2socks() {
	local flag tcp_tproxy local_port socks_address socks_port socks_username socks_password log_file param
	for param in "$@"; do
		case "$param" in
			flag=*) flag="${param#*=}" ;;
			tcp_tproxy=*) tcp_tproxy="${param#*=}" ;;
			local_port=*) local_port="${param#*=}" ;;
			socks_address=*) socks_address="${param#*=}" ;;
			socks_port=*) socks_port="${param#*=}" ;;
			socks_username=*) socks_username="${param#*=}" ;;
			socks_password=*) socks_password="${param#*=}" ;;
			log_file=*) log_file="${param#*=}" ;;
		esac
	done
	[ -n "$log_file" ] || log_file="/dev/null"
	socks_address=$(get_host_ip "ipv4" "$socks_address")
	set -- -o 60 -n 65535 -v
	[ -n "$socks_username" ] && [ -n "$socks_password" ] && set -- "$@" -a "$socks_username" -k "$socks_password"
	[ -n "$tcp_tproxy" ] || set -- "$@" -R
	flag="${flag}_TCP_UDP"
	ln_run "$(first_type ipt2socks)" "ipt2socks_${flag}" "$log_file" -l "$local_port" -b 0.0.0.0 -B :: -s "$socks_address" -p "$socks_port" "$@"
}

run_singbox() {
	local flag type node redir_port tcp_proxy_way socks_address socks_port socks_username socks_password http_address http_port http_username http_password
	local dns_listen_port direct_dns_query_strategy direct_dns_port direct_dns_udp_server direct_dns_tcp_server remote_dns_protocol remote_dns_udp_server remote_dns_tcp_server remote_dns_doh remote_dns_client_ip remote_fakedns remote_dns_query_strategy remote_rewrite_ttl dns_cache dns_socks_address dns_socks_port
	local loglevel log_file config_file server_host server_port no_run use_proxy_list use_gfw_list chn_list run_in_global
	eval_set_val "$@"
	[ -z "$type" ] && {
		type=$(echo $(config_n_get $node type) | tr 'A-Z' 'a-z')
		[ "$type" != "sing-box" ] && [ -n "$SINGBOX_BIN" ] && type="sing-box"
	}
	[ -z "$type" ] && return 1
	[ -n "$log_file" ] || log_file="/dev/null"
	json_init
	if [ "$log_file" = "/dev/null" ]; then
		json_add_string "log" "0"
	else
		json_add_string "log" "1"
		json_add_string "logfile" "${log_file}"
	fi
	[ -z "$loglevel" ] && loglevel=$(config_n_get @global[0] loglevel "warn")
	json_add_string "loglevel" "$loglevel"

	[ -n "$flag" ] && json_add_string "flag" "$flag"
	[ -n "$node" ] && json_add_string "node" "$node"
	[ -n "$use_proxy_list" ] && json_add_string "use_proxy_list" "$use_proxy_list"
	[ -n "$use_gfw_list" ] && json_add_string "use_gfw_list" "$use_gfw_list"
	[ -n "$chn_list" ] && json_add_string "chn_list" "$chn_list"
	[ -n "$server_host" ] && json_add_string "server_host" "$server_host"
	[ -n "$server_port" ] && json_add_string "server_port" "$server_port"
	[ -n "$redir_port" ] && json_add_string "redir_port" "$redir_port"
	[ -n "$tcp_proxy_way" ] && json_add_string "tcp_proxy_way" "$tcp_proxy_way"
	[ -n "$socks_address" ] && json_add_string "local_socks_address" "$socks_address"
	[ -n "$socks_port" ] && json_add_string "local_socks_port" "$socks_port"
	[ -n "$socks_username" ] && [ -n "$socks_password" ] && {
		json_add_string "local_socks_username" "$socks_username"
		json_add_string "local_socks_password" "$socks_password"
	}
	[ -n "$http_address" ] && json_add_string "local_http_address" "$http_address"
	[ -n "$http_port" ] && json_add_string "local_http_port" "$http_port"
	[ -n "$http_username" ] && [ -n "$http_password" ] && {
		json_add_string "local_http_username" "$http_username"
		json_add_string "local_http_password" "$http_password"
	}
	[ -n "$dns_socks_address" ] && [ -n "$dns_socks_port" ] && {
		json_add_string "dns_socks_address" "${dns_socks_address}"
		json_add_string "dns_socks_port" "${dns_socks_port}"
	}
	[ -n "$dns_listen_port" ] && json_add_string "dns_listen_port" "${dns_listen_port}"
	[ -n "$dns_cache" ] && json_add_string "dns_cache" "${dns_cache}"

	if [ -n "$direct_dns_udp_server" ]; then
		direct_dns_port=$(echo ${direct_dns_udp_server} | awk -F '#' '{print $2}')
		json_add_string "direct_dns_udp_server" "$(echo ${direct_dns_udp_server} | awk -F '#' '{print $1}')"
	elif [ -n "$direct_dns_tcp_server" ]; then
		direct_dns_port=$(echo ${direct_dns_tcp_server} | awk -F '#' '{print $2}')
		json_add_string "direct_dns_tcp_server" "$(echo ${direct_dns_tcp_server} | awk -F '#' '{print $1}')"
	else
		json_add_string "direct_dns_udp_server" "$(echo ${LOCAL_DNS} | awk -F '#' '{print $1}')"
		direct_dns_port=$(echo ${LOCAL_DNS} | awk -F '#' '{print $2}')
	fi
	json_add_string "direct_dns_port" "${direct_dns_port:-53}"
	direct_dns_query_strategy=${direct_dns_query_strategy:-UseIP}
	json_add_string "direct_dns_query_strategy" "${direct_dns_query_strategy}"

	[ -n "$remote_dns_query_strategy" ] && json_add_string "remote_dns_query_strategy" "${remote_dns_query_strategy}"
	remote_dns_protocol=${remote_dns_protocol:-tcp}
	case "$remote_dns_protocol" in
		udp|quic)
			local _dns_address=$(echo "$remote_dns_udp_server" | awk -F '#' '{print $1}')
			local default_port=53
			[ "$remote_dns_protocol" = "quic" ] && {
				default_port=853
				json_add_string "remote_dns_quic" "1"
			}
			local _dns_port=$(echo "$remote_dns_udp_server" | awk -F '#' -v def="$default_port" '{print ($2 ? $2 : def)}')
			json_add_string "remote_dns_udp_server" "$_dns_address"
			json_add_string "remote_dns_udp_port" "$_dns_port"
		;;
		tcp|tls)
			local _dns_address=$(echo "$remote_dns_tcp_server" | awk -F '#' '{print $1}')
			local default_port=53
			[ "$remote_dns_protocol" = "tls" ] && {
				default_port=853
				json_add_string "remote_dns_tls" "1"
			}
			local _dns_port=$(echo "$remote_dns_tcp_server" | awk -F '#' -v def="$default_port" '{print ($2 ? $2 : def)}')
			json_add_string "remote_dns_tcp_server" "$_dns_address"
			json_add_string "remote_dns_tcp_port" "$_dns_port"
		;;
		doh|http3)
			json_add_string "remote_dns_doh" "$remote_dns_doh"
			[ "$remote_dns_protocol" = "http3" ] && json_add_string "remote_dns_http3" "1"
		;;
	esac

	[ -n "$remote_dns_client_ip" ] && json_add_string "remote_dns_client_ip" "${remote_dns_client_ip}"
	[ "$remote_fakedns" = "1" ] && json_add_string "remote_dns_fake" "1"
	[ -n "$remote_rewrite_ttl" ] && json_add_string "remote_rewrite_ttl" "${remote_rewrite_ttl}"
	[ -n "$no_run" ] && json_add_string "no_run" "1"
	[ -n "$run_in_global" ] && json_add_string "run_in_global" "1"
	local _json_arg="$(json_dump)"
	lua $UTIL_SINGBOX gen_config "${_json_arg}" > $config_file
	[ -n "$no_run" ] && return

	local test_log_file=$log_file
	local status=0
	[ "$test_log_file" = "/dev/null" ] && test_log_file="${TMP_PATH}/${config_file##*/}_test.log"
	[ -n "$run_in_global" ] && {
		$SINGBOX_BIN check -c "$config_file" > $test_log_file 2>&1; status=$?
	}
	if [ "${status}" = 0 ]; then
		ln_run "$SINGBOX_BIN" "sing-box" "${log_file}" run -c "$config_file"
	else
		log_i18n 0 "%s failed to start because configuration file %s failed validation. Error details:" "Sing-box" "$config_file"
		cat ${test_log_file} >> ${LOG_FILE}
	fi
	[ "$test_log_file" != "$log_file" ] && rm -f "${test_log_file}"
}

run_xray() {
	local flag type node redir_port tcp_proxy_way socks_address socks_port socks_username socks_password http_address http_port http_username http_password
	local dns_listen_port direct_dns_query_strategy direct_dns_port direct_dns_udp_server direct_dns_tcp_server remote_dns_protocol remote_dns_udp_server remote_dns_tcp_server remote_dns_doh remote_dns_client_ip remote_fakedns remote_dns_query_strategy dns_cache dns_socks_address dns_socks_port
	local loglevel log_file config_file server_host server_port no_run use_proxy_list use_gfw_list chn_list run_in_global
	eval_set_val "$@"
	[ -z "$type" ] && {
		type=$(echo $(config_n_get $node type) | tr 'A-Z' 'a-z')
		[ "$type" != "xray" ] && [ -n "$XRAY_BIN" ] && type="xray"
	}
	[ -z "$type" ] && return 1
	json_init
	[ -n "$log_file" ] || log_file="/dev/null"
	[ -z "$loglevel" ] && loglevel=$(config_n_get @global[0] loglevel "warning")
	[ -n "$flag" ] && json_add_string "flag" "$flag"
	[ -n "$node" ] && json_add_string "node" "$node"
	[ -n "$use_proxy_list" ] && json_add_string "use_proxy_list" "$use_proxy_list"
	[ -n "$use_gfw_list" ] && json_add_string "use_gfw_list" "$use_gfw_list"
	[ -n "$chn_list" ] && json_add_string "chn_list" "$chn_list"
	[ -n "$server_host" ] && json_add_string "server_host" "$server_host"
	[ -n "$server_port" ] && json_add_string "server_port" "$server_port"
	[ -n "$redir_port" ] && json_add_string "redir_port" "$redir_port"
	[ -n "$tcp_proxy_way" ] && json_add_string "tcp_proxy_way" "$tcp_proxy_way"
	[ -n "$socks_address" ] && json_add_string "local_socks_address" "$socks_address"
	[ -n "$socks_port" ] && json_add_string "local_socks_port" "$socks_port"
	[ -n "$socks_username" ] && [ -n "$socks_password" ] && {
		json_add_string "local_socks_username" "$socks_username"
		json_add_string "local_socks_password" "$socks_password"
	}
	[ -n "$http_address" ] && json_add_string "local_http_address" "$http_address"
	[ -n "$http_port" ] && json_add_string "local_http_port" "$http_port"
	[ -n "$http_username" ] && [ -n "$http_password" ] && {
		json_add_string "local_http_username" "$http_username"
		json_add_string "local_http_password" "$http_password"
	}
	[ -n "$dns_socks_address" ] && [ -n "$dns_socks_port" ] && {
		json_add_string "dns_socks_address" "${dns_socks_address}"
		json_add_string "dns_socks_port" "${dns_socks_port}"
	}
	[ -n "$dns_listen_port" ] && json_add_string "dns_listen_port" "${dns_listen_port}"

	if [ -n "$direct_dns_udp_server" ]; then
		direct_dns_port=$(echo ${direct_dns_udp_server} | awk -F '#' '{print $2}')
		json_add_string "direct_dns_udp_server" "$(echo ${direct_dns_udp_server} | awk -F '#' '{print $1}')"
	elif [ -n "$direct_dns_tcp_server" ]; then
		direct_dns_port=$(echo ${direct_dns_tcp_server} | awk -F '#' '{print $2}')
		json_add_string "direct_dns_tcp_server" "$(echo ${direct_dns_tcp_server} | awk -F '#' '{print $1}')"
	else
		json_add_string "direct_dns_udp_server" "$(echo ${LOCAL_DNS} | awk -F '#' '{print $1}')"
		direct_dns_port=$(echo ${LOCAL_DNS} | awk -F '#' '{print $2}')
	fi
	json_add_string "direct_dns_port" "${direct_dns_port:-53}"

	direct_dns_query_strategy=${direct_dns_query_strategy:-UseIP}
	json_add_string "direct_dns_query_strategy" "${direct_dns_query_strategy}"
	[ -n "$remote_dns_query_strategy" ] && json_add_string "remote_dns_query_strategy" "${remote_dns_query_strategy}"
	[ -n "$remote_dns_client_ip" ] && json_add_string "remote_dns_client_ip" "${remote_dns_client_ip}"
	[ "$remote_fakedns" = "1" ] && json_add_string "remote_dns_fake" "1"
	[ -n "$dns_cache" ] && json_add_string "dns_cache" "${dns_cache}"

	case "$remote_dns_protocol" in
		udp)
			local _dns_address=$(echo "$remote_dns_udp_server" | awk -F '#' '{print $1}')
			local _dns_port=$(echo "$remote_dns_udp_server" | awk -F '#' '{print ($2 ? $2 : 53)}')
			json_add_string "remote_dns_udp_server" "$_dns_address"
			json_add_string "remote_dns_udp_port" "$_dns_port"
		;;
		tcp)
			local _dns_address=$(echo "$remote_dns_tcp_server" | awk -F '#' '{print $1}')
			local _dns_port=$(echo "$remote_dns_tcp_server" | awk -F '#' '{print ($2 ? $2 : 53)}')
			json_add_string "remote_dns_tcp_server" "$_dns_address"
			json_add_string "remote_dns_tcp_port" "$_dns_port"
		;;
		doh)
			json_add_string "remote_dns_doh" "${remote_dns_doh}"
		;;
	esac

	json_add_string "loglevel" "$loglevel"
	[ -n "$no_run" ] && json_add_string "no_run" "1"
	[ -n "$run_in_global" ] && json_add_string "run_in_global" "1"
	local _json_arg="$(json_dump)"
	lua $UTIL_XRAY gen_config "${_json_arg}" > $config_file
	[ -n "$no_run" ] && return

	local test_log_file=$log_file
	local status=0
	[ "$test_log_file" = "/dev/null" ] && test_log_file="${TMP_PATH}/${config_file##*/}_test.log"
	[ -n "$run_in_global" ] && {
		$XRAY_BIN run -test -c "$config_file" > $test_log_file; status=$?
	}
	if [ "${status}" = 0 ]; then
		ln_run "$XRAY_BIN" "xray" "${log_file}" run -c "$config_file"
	else
		log_i18n 0 "%s failed to start because configuration file %s failed validation. Error details:" "Xray" "$config_file"
		cat ${test_log_file} >> ${LOG_FILE}
	fi
	[ "$test_log_file" != "$log_file" ] && rm -f "${test_log_file}"
}

run_dns2socks() {
	local flag socks socks_address socks_port socks_username socks_password listen_address listen_port dns cache log_file
	local _extra_param=""
	eval_set_val "$@"
	[ -n "$flag" ] && flag="_${flag}"
	[ -n "$log_file" ] || log_file="/dev/null"
	dns=$(format_dns $dns 53)
	[ -n "$socks" ] && {
		socks="${socks//#/:}"
		socks_address=$(echo $socks | awk -F ':' '{print $1}')
		socks_port=$(echo $socks | awk -F ':' '{print $2}')
	}
	[ -n "$socks_username" ] && [ -n "$socks_password" ] && _extra_param="${_extra_param} /u $socks_username /p $socks_password"
	[ -z "$cache" ] && cache=1
	[ "$cache" = "0" ] && _extra_param="${_extra_param} /d"
	ln_run "$(first_type dns2socks)" "dns2socks${flag}" $log_file ${_extra_param} "${socks_address}:${socks_port}" "${dns}" "${listen_address}:${listen_port}"
}

run_chinadns_ng() {
	local _flag _listen_port _dns_local _dns_trust _no_ipv6_trust _use_direct_list _use_proxy_list _gfwlist _chnlist _default_mode _use_shunt_rules _default_tag _no_logic_log _node _filter_https _log
	local _extra_param=""
	eval_set_val "$@"

	local _CONF_FILE=$TMP_ACL_PATH/$_flag/chinadns_ng.conf
	local _LOG_FILE="/dev/null"
	[ "${_log}" = "1" ] && _LOG_FILE=$TMP_ACL_PATH/$_flag/chinadns_ng.log

	_extra_param="-FLAG ${_flag} -NODE ${_node} -LISTEN_PORT ${_listen_port} -DNS_LOCAL ${_dns_local} -DNS_TRUST ${_dns_trust}"
	_extra_param="${_extra_param} -USE_DIRECT_LIST ${_use_direct_list} -USE_PROXY_LIST ${_use_proxy_list} -USE_BLOCK_LIST ${_use_block_list}"
	_extra_param="${_extra_param} -GFWLIST ${_gfwlist} -CHNLIST ${_chnlist} -NO_IPV6_TRUST ${_no_ipv6_trust} -DEFAULT_MODE ${_default_mode} -USE_SHUNT_RULES ${_use_shunt_rules}"
	_extra_param="${_extra_param} -DEFAULT_TAG ${_default_tag} -NFTFLAG ${nftflag} -NO_LOGIC_LOG ${_no_logic_log}"
	_extra_param="${_extra_param} -FILTER_HTTPS ${_filter_https} -LOG_FILE ${_LOG_FILE}"

	lua $APP_PATH/helper_chinadns_add.lua ${_extra_param} > ${_CONF_FILE}
	ln_run "$(first_type chinadns-ng)" chinadns-ng "${_LOG_FILE}" -C ${_CONF_FILE}
}

run_socks() {
	local flag node bind socks_port config_file http_port http_config_file relay_port log_file no_run loglevel
	eval_set_val "$@"
	[ -n "$config_file" ] && [ -z "$(echo ${config_file} | grep $TMP_PATH)" ] && config_file=$TMP_PATH/$config_file
	[ -n "$http_port" ] || http_port=0
	[ -n "$http_config_file" ] && [ -z "$(echo ${http_config_file} | grep $TMP_PATH)" ] && http_config_file=$TMP_PATH/$http_config_file
	if [ -z "$log_file" ] || [ "$log_file" = "/dev/null" ]; then
		log_file="/dev/null"
	elif [ "${log_file#"$TMP_PATH/"}" = "$log_file" ]; then
		log_file=$TMP_PATH/$log_file
	fi
	loglevel=${loglevel:-warn}

	local type=$(echo $(config_n_get $node type) | tr 'A-Z' 'a-z')
	local remarks=$(config_n_get $node remarks)
	local server_host=$(config_n_get $node address)
	local server_port=$(config_n_get $node port)

	if [ "$(config_get_type $node)" = "socks" ]; then
		type="socks"
		server_host="127.0.0.1"
		remarks="$(i18n "Socks configuration (port %s)" "$server_port")"
	fi

	[ -n "$relay_port" ] && {
		server_host="127.0.0.1"
		server_port=$relay_port
	}
	local error_msg tmp

	if [ -n "$server_host" ] && [ -n "$server_port" ]; then
		check_host $server_host
		[ $? != 0 ] && {
			log_i18n 1 "Socks node: [%s]%s is an invalid server address and cannot be started!" "$remarks" "${server_host}"
			return 1
		}
		tmp="${server_host}:${server_port}"
	else
		error_msg=1
	fi

	if [ "$type" = "sing-box" ] || [ "$type" = "xray" ]; then
		local protocol=$(config_n_get $node protocol)
		if [ "$protocol" = "_balancing" ] || [ "$protocol" = "_shunt" ] || [ "$protocol" = "_iface" ] || [ "$protocol" = "_urltest" ]; then
			unset error_msg
		fi
	fi

	if [ -n "${error_msg}" ] && { [ -n "$(config_n_get $node hysteria_hop)" ] || [ -n "$(config_n_get $node hysteria2_hop)" ] || [ "$(config_n_get $node hysteria2_realms)" = "1" ]; }; then
		unset error_msg
	fi

	[ -n "${error_msg}" ] && {
		[ "$bind" != "127.0.0.1" ] && log_i18n 1 "Socks node: [%s]%s, start failed %s:%s %s" "$remarks" "${tmp}" "${bind}" "${socks_port}" "$(i18n "For some reason, the configuration for this Socks service has been lost, and its startup has been aborted!")"
		return 1
	}
	[ "$bind" != "127.0.0.1" ] && log_i18n 1 "Socks node: [%s]%s, starting %s:%s" "$remarks" "${tmp}" "${bind}" "${socks_port}"

	json_init
	json_add_string "node" "${node}"
	json_add_string "server_host" "${server_host}"
	json_add_string "server_port" "${server_port}"
	case "$type" in
	socks)
		local socks_username=$(config_n_get $node username)
		local socks_password=$(config_n_get $node password)
		[ "$http_port" != "0" ] && {
			http_flag=1
			config_file="${config_file%%.*}+http${config_file#${config_file%%.*}}"
			json_add_string "local_http_address" "$bind"
			json_add_string "local_http_port" "$http_port"
		}
		json_add_null "server_host"
		json_add_null "server_port"
		json_add_string "local_socks_address" "$bind"
		json_add_string "local_socks_port" "$socks_port"
		json_add_string "server_proto" "socks"
		json_add_string "server_address" "${server_host}"
		json_add_string "server_port" "${server_port}"
		json_add_string "server_username" "${socks_username}"
		json_add_string "server_password" "${socks_password}"
		if [ -n "${SINGBOX_BIN}" ]; then
			type="sing-box"
			local bin="${SINGBOX_BIN}"
			local util="${UTIL_SINGBOX}"
		elif [ -n "${XRAY_BIN}" ]; then
			type="xray"
			local bin="${XRAY_BIN}"
			local util="${UTIL_XRAY}"
		fi
		[ -n "${bin}" ] && [ -n "${util}" ] && {
			lua ${util} gen_proto_config "$(json_dump)" > $config_file
			[ -n "$no_run" ] || ln_run "$bin" $type $log_file run -c "$config_file"
		}
		unset bin util
	;;
	sing-box)
		[ "$http_port" != "0" ] && {
			http_flag=1
			config_file="${config_file%%.*}+http${config_file#${config_file%%.*}}"
			local _args="http_address=$bind http_port=$http_port"
		}
		[ -n "$relay_port" ] && _args="${_args} server_host=$server_host server_port=$server_port"
		[ -n "$no_run" ] && _args="${_args} no_run=1"
		run_singbox flag=$flag node=$node socks_address=$bind socks_port=$socks_port config_file=$config_file log_file=$log_file loglevel=$loglevel ${_args}
	;;
	xray)
		[ "$http_port" != "0" ] && {
			http_flag=1
			config_file="${config_file%%.*}+http${config_file#${config_file%%.*}}"
			local _args="http_address=$bind http_port=$http_port"
		}
		[ -n "$relay_port" ] && _args="${_args} server_host=$server_host server_port=$server_port"
		[ -n "$no_run" ] && _args="${_args} no_run=1"
		run_xray flag=$flag node=$node socks_address=$bind socks_port=$socks_port config_file=$config_file log_file=$log_file loglevel=$loglevel ${_args}
	;;
	naiveproxy)
		json_add_string "run_type" "socks"
		json_add_string "local_addr" "$bind"
		json_add_string "local_port" "$socks_port"
		lua $UTIL_NAIVE gen_config "$(json_dump)" > $config_file
		[ -n "$no_run" ] || ln_run "$(first_type naive)" naive $log_file "$config_file"
	;;
	ssr)
		json_add_string "local_addr" "$bind"
		json_add_string "local_port" "$socks_port"
		lua $UTIL_SS gen_config "$(json_dump)" > $config_file
		[ -n "$no_run" ] || ln_run "$(first_type ssr-local)" "ssr-local" $log_file -c "$config_file" -v -u
	;;
	ss-rust)
		[ "$http_port" != "0" ] && {
			http_flag=1
			config_file="${config_file%%.*}+http${config_file#${config_file%%.*}}"
			json_add_string "local_http_address" "$bind"
			json_add_string "local_http_port" "$http_port"
		}
		[ -n "$no_run" ] || {
			local plugin_sh="${config_file%.json}_plugin.sh"
			json_add_string "plugin_sh" "$plugin_sh"
		}
		json_add_string "local_socks_address" "$bind"
		json_add_string "local_socks_port" "$socks_port"
		json_add_string "loglevel" "$loglevel"
		lua $UTIL_SS gen_config "$(json_dump)" > $config_file
		[ -n "$no_run" ] || ln_run "$(first_type sslocal)" "sslocal" $log_file -c "$config_file" -v
	;;
	hysteria2)
		[ "$http_port" != "0" ] && {
			http_flag=1
			config_file="${config_file%%.*}+http${config_file#${config_file%%.*}}"
			json_add_string "local_http_address" "$bind"
			json_add_string "local_http_port" "$http_port"
		}
		json_add_string "local_socks_address" "$bind"
		json_add_string "local_socks_port" "$socks_port"
		lua $UTIL_HYSTERIA2 gen_config "$(json_dump)" > $config_file
		[ -n "$no_run" ] || {
			HYSTERIA_LOG_LEVEL="$loglevel" \
			ln_run "$(first_type "$(config_n_get @global_app[0] hysteria_file)")" "hysteria" $log_file -c "$config_file" client
		}
	;;
	esac

	# http to socks
	[ -z "$http_flag" ] && [ "$http_port" != "0" ] && [ -n "$http_config_file" ] && [ "$type" != "sing-box" ] && [ "$type" != "xray" ] && [ "$type" != "socks" ] && {
		local http_type
		json_init
		json_add_string "local_http_address" "$bind"
		json_add_string "local_http_port" "$http_port"
		json_add_string "server_proto" "socks"
		json_add_string "server_address" "127.0.0.1"
		json_add_string "server_port" "$socks_port"
		json_add_string "server_username" "$_username"
		json_add_string "server_password" "$_password"
		if [ -n "${SINGBOX_BIN}" ]; then
			http_type="sing-box"
			local bin="${SINGBOX_BIN}"
			local util="${UTIL_SINGBOX}"
		elif [ -n "${XRAY_BIN}" ]; then
			http_type="xray"
			local bin="${XRAY_BIN}"
			local util="${UTIL_XRAY}"
		fi
		[ -n "${bin}" ] && [ -n "${util}" ] && {
			lua ${util} gen_proto_config "$(json_dump)" > $http_config_file
			[ -n "$no_run" ] || ln_run "$bin" "$http_type" /dev/null run -c "$http_config_file"
		}
		unset bin util
	}
	unset http_flag

	[ -z "$no_run" ] && [ "${server_host}" != "127.0.0.1" ] && [ "$type" != "sing-box" ] && [ "$type" != "xray" ] && echo "${node}" >> $TMP_PATH/direct_node_list
}

start_global() {
	[ -z "$NODE" ] && return 1
	local config_file=${GLOBAL_ACL_PATH}/global.json
	local log_file=${GLOBAL_ACL_PATH}/global.log

	local remarks=$(config_n_get $NODE remarks)
	local server_host=$(config_n_get $NODE address)
	local port=$(config_n_get $NODE port)
	local type=$(echo $(config_n_get $NODE type) | tr 'A-Z' 'a-z')

	local is_socks_cfg=0
	[ "$(config_get_type $NODE)" = "socks" ] && is_socks_cfg=1

	if [ "$type" = "socks" ] || [ "$is_socks_cfg" = "1" ] ; then
		if [ "${DNS_MODE}" = "xray" ]; then
			type="xray"
		elif [ "${DNS_MODE}" = "sing-box" ]; then
			type="sing-box"
		elif [ -n "${SINGBOX_BIN}" ]; then
			type="sing-box"
		elif [ -n "${XRAY_BIN}" ]; then
			type="xray"
		else
			type="socks"
		fi
		if [ "$is_socks_cfg" = "1" ] ; then
			server_host="127.0.0.1"
			remarks="$(i18n "Socks configuration (port %s)" "$port")"
		fi
	fi

	local enable_log=$(config_n_get @global[0] log_node 1)
	[ "$enable_log" != "1" ] && log_file="/dev/null"
	[ -n "$server_host" ] && [ -n "$port" ] && {
		check_host $server_host
		[ $? != 0 ] && {
			log_i18n 0 "Global node [%s] cannot start. Invalid server address: %s" "$remarks" "${server_host}"
			return 1
		}
	}
	log_i18n 0 "Global node [%s] listening on port %s" "$remarks" "$REDIR_PORT"
	local on_node_socks=1
	local node_socks_bind_local=$(config_n_get @global[0] node_socks_bind_local 1)
	local node_socks_bind="127.0.0.1"
	[ "${node_socks_bind_local}" != "1" ] && node_socks_bind="0.0.0.0"
	GLOBAL_SOCKS_port=$(config_n_get @global[0] node_socks_port 1070)
	GLOBAL_HTTP_port=$(config_n_get @global[0] node_http_port 0)
	[ "$GLOBAL_HTTP_port" != "0" ] && local on_node_http=1
	if [ $PROXY_IPV6 = "1" ]; then
		log_i18n 0 "To enable experimental IPv6 transparent proxy (TProxy), please ensure your node and type support IPv6!"
	fi
	if [ "${TCP_PROXY_WAY}" = "redirect" ]; then
		can_ipt=$(echo "$REDIRECT_LIST" | grep "$type")
	elif [ "${TCP_PROXY_WAY}" = "tproxy" ]; then
		can_ipt=$(echo "$TPROXY_LIST" | grep "$type")
	fi
	[ -z "$can_ipt" ] && type="socks"

	json_init
	json_add_string "node" "$NODE"

	local _socks_flag node_socks_flag node_http_flag _socks_address _socks_port _socks_username _socks_password
	case "$type" in
	socks)
		_socks_flag=1
		_socks_address=$server_host
		_socks_port=$port
		_socks_username=$(config_n_get $NODE username)
		_socks_password=$(config_n_get $NODE password)
		[ -z "$can_ipt" ] && {
			local _config_file="global_${NODE}_socks.json"
			_socks_address="127.0.0.1"
			_socks_port=$GLOBAL_SOCKS_port
			run_socks flag="global" node=$NODE bind=${node_socks_bind} socks_port=${_socks_port} config_file=${_config_file} http_port=${GLOBAL_HTTP_port} http_config_file=${GLOBAL_ACL_PATH}/global_socks_http.json
			node_socks_flag=1
			[ "$on_node_http" = "1" ] && node_http_flag=1
			unset _socks_username
			unset _socks_password
		}
	;;
	sing-box)
		local _flag="global"
		local _args="run_in_global=1"
		[ "$on_node_socks" = "1" ] && {
			node_socks_flag=1
			_args="${_args} socks_address=${node_socks_bind} socks_port=${GLOBAL_SOCKS_port}"
		}
		[ "$on_node_http" = "1" ] && {
			node_http_flag=1
			_args="${_args} http_port=${GLOBAL_HTTP_port}"
		}

		local protocol=$(config_n_get $NODE protocol)
		local v2ray_dns_mode=$(config_n_get @global[0] v2ray_dns_mode tcp)
		[ "${DNS_MODE}" != "sing-box" ] && [ "$protocol" = "_shunt" ] && {
			DNS_MODE="sing-box"
		}

		[ "$protocol" = "_shunt" ] && {
			local geoip_path="${GEO_DIR%/}/geoip.dat"
			local geosite_path="${GEO_DIR%/}/geosite.dat"
			if [ ! -s "$geoip_path" ] || [ ! -s "$geosite_path" ]; then
				log_i18n 0 "Missing Geo rule files. The TCP %s shunt node may not work correctly." "Sing-Box"
			fi
			[ "$(config_n_get $NODE fakedns)" = "1" ] && {
				USE_FAKEDNS=1
				GLOBAL_SHUNT_NODE_FAKEDNS=1
			}
		}

		[ "${DNS_MODE}" = "sing-box" ] && {
			NO_PLUGIN_DNS=1
			_args="${_args} remote_dns_query_strategy=${REMOTE_DNS_QUERY_STRATEGY}"
			DNSMASQ_FILTER_PROXY_IPV6=0
			local _remote_dns_client_ip=$(config_n_get @global[0] remote_dns_client_ip)
			[ -n "${_remote_dns_client_ip}" ] && _args="${_args} remote_dns_client_ip=${_remote_dns_client_ip}"
			[ "${DNS_CACHE}" = "0" ] && _args="${_args} dns_cache=0"
			resolve_dns_port=$(get_new_port "$NEXT_DNS_LISTEN_PORT" tcp,udp)
			[ -n "$resolve_dns_port" ] || return 1
			_args="${_args} dns_listen_port=${resolve_dns_port}"

			case "$(get_direct_dns_mode)" in
				udp)
					_args="${_args} direct_dns_udp_server=$(normalize_dns "$(config_n_get @global[0] direct_dns 223.5.5.5:53)")"
				;;
				tcp)
					_args="${_args} direct_dns_tcp_server=$(normalize_dns "$(config_n_get @global[0] direct_dns 223.5.5.5:53)")"
				;;
			esac

			_args="${_args} remote_dns_protocol=${v2ray_dns_mode}"
			case "$v2ray_dns_mode" in
				udp|quic)
					_args="${_args} remote_dns_udp_server=${REMOTE_DNS}"
					resolve_dns_log="Sing-Box DNS(127.0.0.1#${resolve_dns_port}) -> ${v2ray_dns_mode}://${REMOTE_DNS}"
				;;
				tcp|tls)
					_args="${_args} remote_dns_tcp_server=${REMOTE_DNS}"
					resolve_dns_log="Sing-Box DNS(127.0.0.1#${resolve_dns_port}) -> ${v2ray_dns_mode}://${REMOTE_DNS}"
				;;
				doh|http3)
					local remote_dns_doh=$(config_n_get @global[0] remote_dns_doh "https://1.1.1.1/dns-query")
					_args="${_args} remote_dns_doh=${remote_dns_doh}"
					resolve_dns_log="Sing-Box DNS(127.0.0.1#${resolve_dns_port}) -> ${remote_dns_doh}"
				;;
			esac
			local remote_fakedns=$(config_n_get @global[0] remote_fakedns 0)
			[ "${remote_fakedns}" = "1" ] && {
				REMOTE_FAKEDNS=1
				_args="${_args} remote_fakedns=1"
				resolve_dns_log="${resolve_dns_log} + FakeDNS"
				USE_FAKEDNS=1
			}
			_args="${_args} remote_rewrite_ttl=$(config_n_get @global[0] remote_rewrite_ttl)"
			NEXT_DNS_LISTEN_PORT=$(expr $resolve_dns_port + 1)
		}
		_args="${_args} use_proxy_list=$USE_PROXY_LIST use_gfw_list=$USE_GFW_LIST chn_list=$CHN_LIST"
		run_singbox flag=$_flag node=$NODE redir_port=$REDIR_PORT tcp_proxy_way=$TCP_PROXY_WAY config_file=$config_file log_file=$log_file ${_args}
	;;
	xray)
		local _flag="global"
		local _args="run_in_global=1"
		[ "$on_node_socks" = "1" ] && {
			node_socks_flag=1
			_args="${_args} socks_address=${node_socks_bind} socks_port=${GLOBAL_SOCKS_port}"
		}
		[ "$on_node_http" = "1" ] && {
			node_http_flag=1
			_args="${_args} http_port=${GLOBAL_HTTP_port}"
		}

		local protocol=$(config_n_get $NODE protocol)
		local v2ray_dns_mode=$(config_n_get @global[0] v2ray_dns_mode tcp)
		[ "${DNS_MODE}" != "xray" ] && [ "$protocol" = "_shunt" ] && {
			DNS_MODE="xray"
			case "$v2ray_dns_mode" in http3|tls|quic)
				v2ray_dns_mode="tcp"
				REMOTE_DNS="1.1.1.1#53"
				;;
			esac
		}

		[ "$protocol" = "_shunt" ] && {
			local geoip_path="${GEO_DIR%/}/geoip.dat"
			local geosite_path="${GEO_DIR%/}/geosite.dat"
			if [ ! -s "$geoip_path" ] || [ ! -s "$geosite_path" ]; then
				log_i18n 0 "Missing Geo rule files. The TCP %s shunt node may not work correctly." "Xray"
			fi
			[ "$(config_n_get $NODE fakedns)" = "1" ] && {
				USE_FAKEDNS=1
				GLOBAL_SHUNT_NODE_FAKEDNS=1
			}
		}

		[ "${DNS_MODE}" = "xray" ] && {
			NO_PLUGIN_DNS=1
			_args="${_args} remote_dns_query_strategy=${REMOTE_DNS_QUERY_STRATEGY}"
			DNSMASQ_FILTER_PROXY_IPV6=0
			local _remote_dns_client_ip=$(config_n_get @global[0] remote_dns_client_ip)
			[ -n "${_remote_dns_client_ip}" ] && _args="${_args} remote_dns_client_ip=${_remote_dns_client_ip}"
			[ "${DNS_CACHE}" = "0" ] && _args="${_args} dns_cache=0"
			resolve_dns_port=$(get_new_port "$NEXT_DNS_LISTEN_PORT" tcp,udp)
			[ -n "$resolve_dns_port" ] || return 1
			_args="${_args} dns_listen_port=${resolve_dns_port}"

			case "$(get_direct_dns_mode)" in
				udp)
					_args="${_args} direct_dns_udp_server=$(normalize_dns "$(config_n_get @global[0] direct_dns 223.5.5.5:53)")"
				;;
				tcp)
					_args="${_args} direct_dns_tcp_server=$(normalize_dns "$(config_n_get @global[0] direct_dns 223.5.5.5:53)")"
				;;
			esac

			_args="${_args} remote_dns_protocol=${v2ray_dns_mode}"
			case "$v2ray_dns_mode" in
				udp|tcp)
					local _proto="$v2ray_dns_mode"
					_args="${_args} remote_dns_${_proto}_server=${REMOTE_DNS}"
					resolve_dns_log="Xray DNS(127.0.0.1#${resolve_dns_port}) -> ${_proto}://${REMOTE_DNS}"
				;;
				doh)
					local remote_dns_doh=$(config_n_get @global[0] remote_dns_doh "https://1.1.1.1/dns-query")
					_args="${_args} remote_dns_doh=${remote_dns_doh}"
					resolve_dns_log="Xray DNS(127.0.0.1#${resolve_dns_port}) -> ${remote_dns_doh}"
				;;
			esac
			local remote_fakedns=$(config_n_get @global[0] remote_fakedns 0)
			[ "${remote_fakedns}" = "1" ] && {
				REMOTE_FAKEDNS=1
				_args="${_args} remote_fakedns=1"
				resolve_dns_log="${resolve_dns_log} + FakeDNS"
				USE_FAKEDNS=1
			}
			NEXT_DNS_LISTEN_PORT=$(expr $resolve_dns_port + 1)
		}
		_args="${_args} use_proxy_list=$USE_PROXY_LIST use_gfw_list=$USE_GFW_LIST chn_list=$CHN_LIST"
		run_xray flag=$_flag node=$NODE redir_port=$REDIR_PORT tcp_proxy_way=$TCP_PROXY_WAY config_file=$config_file log_file=$log_file ${_args}
	;;
	naiveproxy)
		json_add_string "run_type" "redir"
		json_add_string "local_addr" "0.0.0.0"
		json_add_string "local_port" "$REDIR_PORT"
		lua $UTIL_NAIVE gen_config "$(json_dump)" > $config_file
		ln_run "$(first_type naive)" naive $log_file "$config_file"
		log_i18n 0 "NaiveProxy does not support UDP forwarding."
	;;
	ssr)
		[ "${TCP_PROXY_WAY}" = "tproxy" ] && json_add_string "tcp_tproxy" "true"
		local _extra_param="-u"
		json_add_string "local_addr" "0.0.0.0"
		json_add_string "local_port" "$REDIR_PORT"
		lua $UTIL_SS gen_config "$(json_dump)" > $config_file
		ln_run "$(first_type ssr-redir)" "ssr-redir" $log_file -c "$config_file" -v ${_extra_param}
	;;
	ss-rust)
		json_add_string "local_redir_port" "$REDIR_PORT"
		[ "$PROXY_IPV6" = "1" ] && json_add_string "local_redir_address" "::"
		[ "${TCP_PROXY_WAY}" = "tproxy" ] && json_add_string "tcp_tproxy" "true"
		[ "$on_node_socks" = "1" ] && {
			node_socks_flag=1
			json_add_string "local_socks_address" "${node_socks_bind}"
			json_add_string "local_socks_port" "${GLOBAL_SOCKS_port}"
		}
		[ "$on_node_http" = "1" ] && {
			node_http_flag=1
			json_add_string "local_http_port" "${GLOBAL_HTTP_port}"
		}
		local plugin_sh="${config_file%.json}_plugin.sh"
		json_add_string "plugin_sh" "$plugin_sh"
		json_add_string "loglevel" "$(config_n_get @global[0] loglevel "warn")"
		lua $UTIL_SS gen_config "$(json_dump)" > $config_file
		ln_run "$(first_type sslocal)" "sslocal" $log_file -c "$config_file" -v
	;;
	hysteria2)
		json_add_string "local_redir_port" "$REDIR_PORT"
		[ "$on_node_socks" = "1" ] && {
			node_socks_flag=1
			json_add_string "local_socks_address" "${node_socks_bind}"
			json_add_string "local_socks_port" "${GLOBAL_SOCKS_port}"
		}
		[ "$on_node_http" = "1" ] && {
			node_http_flag=1
			json_add_string "local_http_port" "${GLOBAL_HTTP_port}"
		}
		json_add_string "tcp_proxy_way" "${TCP_PROXY_WAY}"
		lua $UTIL_HYSTERIA2 gen_config "$(json_dump)" > $config_file
		local loglevel=$(config_n_get @global[0] loglevel "warn")
		HYSTERIA_LOG_LEVEL="$loglevel" \
		ln_run "$(first_type "$(config_n_get @global_app[0] hysteria_file)")" "hysteria" $log_file -c "$config_file" client
	;;
	esac
	if [ -n "${_socks_flag}" ]; then
		local _socks_tproxy=""
		[ "${TCP_PROXY_WAY}" = "tproxy" ] && _socks_tproxy="1"
		run_ipt2socks flag=default tcp_tproxy="${_socks_tproxy}" local_port="${REDIR_PORT}" socks_address="${_socks_address}" socks_port="${_socks_port}" socks_username="${_socks_username}" socks_password="${_socks_password}" log_file="${log_file}"
	fi

	[ -z "$node_socks_flag" ] && {
		[ "$on_node_socks" = "1" ] && {
			local config_file=${GLOBAL_ACL_PATH}/global_socks.json
			local log_file=${GLOBAL_ACL_PATH}/global_socks.log
			local http_port=0
			local http_config_file=${GLOBAL_ACL_PATH}/global_socks_http.json
			[ "$on_node_http" = "1" ] && [ -z "$node_http_flag" ] && {
				http_port=$GLOBAL_HTTP_port
			}
			run_socks flag=TCP node=$NODE bind=$node_socks_bind socks_port=$GLOBAL_SOCKS_port config_file=$config_file http_port=$http_port http_config_file=$http_config_file
		}
	}

	[ "$on_node_socks" = "1" ] && {
		GLOBAL_SOCKS_server="127.0.0.1:$GLOBAL_SOCKS_port"
		set_cache_var "GLOBAL_SOCKS_server" "${GLOBAL_SOCKS_server}"
	}
	[ "$type" != "sing-box" ] && [ "$type" != "xray" ] && echo "${NODE}" >> $TMP_PATH/direct_node_list
	set_cache_var "ACL_GLOBAL_node" "$NODE"
	set_cache_var "ACL_GLOBAL_redir_port" "$REDIR_PORT"
}

start_socks() {
	[ "$SOCKS_ENABLED" = "1" ] && {
		local ids=$(uci show $CONFIG | grep "=socks" | awk -F '.' '{print $2}' | awk -F '=' '{print $1}')
		[ -n "$ids" ] && {
			log_i18n 0 "Analyzing the node configuration of the Socks service..."
			for id in $ids; do
				local enabled=$(config_n_get $id enabled 0)
				[ "$enabled" = "0" ] && continue
				local node=$(config_n_get $id node)
				[ -z "$node" ] && continue
				local bind_local=$(config_n_get $id bind_local 0)
				local bind="0.0.0.0"
				[ "$bind_local" = "1" ] && bind="127.0.0.1"
				local port=$(config_n_get $id port)
				local config_file="${id}.json"
				local log_file="${id}.log"
				local log=$(config_n_get $id log 1)
				[ "$log" = "0" ] && log_file=""
				local http_port=$(config_n_get $id http_port 0)
				local http_config_file="${id}_http.json"
				local enable_autoswitch=$(config_n_get $id enable_autoswitch 0)
				local no_rec=0
				[ "$enable_autoswitch" = "1" ] && no_rec=1
				NO_REC_PROCESS=$no_rec $APP_PATH/app.sh run_socks flag=$id node=$node bind=$bind socks_port=$port config_file=$config_file http_port=$http_port http_config_file=$http_config_file log_file=$log_file
				set_cache_var "${id}" "$node"
				#自动切换逻辑
				[ "$enable_autoswitch" = "1" ] && { $APP_PATH/socks_auto_switch.sh ${id} > /dev/null 2>&1 & }
			done
		}
	}
}

socks_node_switch() {
	local flag new_node
	eval_set_val "$@"
	[ -n "$flag" ] && [ -n "$new_node" ] && {
		local suffix pf filename
		# 结束 SS 插件进程
		for suffix in "" "+http"; do
			pf="$TMP_PATH/${flag}${suffix}_plugin.pid"
			[ -s "$pf" ] && kill -9 "$(head -n1 "$pf")" >/dev/null 2>&1
		done

		busybox pgrep -af "$TMP_BIN_PATH" | awk -v P1="${flag}" 'BEGIN{IGNORECASE=1}$0~P1 && !/acl\/|acl_/{print $1}' | xargs kill -9 >/dev/null 2>&1
		for suffix in "" "+http" "_http"; do
			rm -rf "$TMP_PATH/${flag}${suffix}"*
		done

		for filename in $(ls ${TMP_SCRIPT_FUNC_PATH}); do
			grep -q "${flag}" "${TMP_SCRIPT_FUNC_PATH}/${filename}" && \
				rm -f "${TMP_SCRIPT_FUNC_PATH}/${filename}" "${TMP_PATH}/script_rstats/${filename}.count"
		done
		local bind_local=$(config_n_get $flag bind_local 0)
		local bind="0.0.0.0"
		[ "$bind_local" = "1" ] && bind="127.0.0.1"
		local port=$(config_n_get $flag port)
		local config_file="${flag}.json"
		local log_file="${flag}.log"
		local log=$(config_n_get $flag log 1)
		[ "$log" = "0" ] && log_file=""
		local http_port=$(config_n_get $flag http_port 0)
		local http_config_file="${flag}_http.json"
		LOG_FILE="/dev/null"
		run_socks flag=$flag node=$new_node bind=$bind socks_port=$port config_file=$config_file http_port=$http_port http_config_file=$http_config_file log_file=$log_file
		sleep 2s
		[ "$(check_port_exists "$port" tcp)" = "0" ] && return 1
		set_cache_var "${flag}" "$new_node"
		return 0
	}
}

clean_crontab() {
	touch /etc/crontabs/root
	#sed -i "/${CONFIG}/d" /etc/crontabs/root >/dev/null 2>&1
	sed -i "/$(echo "/etc/init.d/${CONFIG}" | sed 's#\/#\\\/#g')/d" /etc/crontabs/root >/dev/null 2>&1
	sed -i "/$(echo "lua ${APP_PATH}/rule_update.lua log" | sed 's#\/#\\\/#g')/d" /etc/crontabs/root >/dev/null 2>&1
	sed -i "/$(echo "lua ${APP_PATH}/subscribe.lua start" | sed 's#\/#\\\/#g')/d" /etc/crontabs/root >/dev/null 2>&1

	busybox pgrep -af "${CONFIG}/" | awk '/tasks\.sh/{print $1}' | xargs kill -9 >/dev/null 2>&1
	rm -f ${LOCK_PATH}/${CONFIG}_tasks.lock
}

start_crontab() {
	local update_loop
	local setsid_cmd=""
	command -v setsid >/dev/null 2>&1 && setsid_cmd="setsid "

	if [ "$ENABLED_DEFAULT_ACL" = "1" ] || [ "$ENABLED_ACLS" = "1" ]; then
		local start_daemon=$(config_n_get @global_delay[0] start_daemon 0)
		[ "$start_daemon" = "1" ] && { $APP_PATH/monitor.sh > /dev/null 2>&1 & }
	fi

	if [ "$1" = "cron" ]; then
		log_i18n 0 "The task is currently running automatically as a scheduled task; no reconfiguration of the scheduled task is required."
		return
	fi

	clean_crontab

	if [ "$ENABLED" != "1" ]; then
		[ -x /etc/init.d/cron ] && /etc/init.d/cron restart >/dev/null 2>&1
		return
	fi

	build_time() {
		local w="$1"
		local t="$2"
		local h m
		if echo "$t" | grep -q ':'; then
			h="${t%%:*}"
			m="${t##*:}"
		else
			h="$t"
			m=0
		fi
		h=$(printf '%s' "$h" | sed 's/^0*//')
		m=$(printf '%s' "$m" | sed 's/^0*//')
		h=$(printf '%d' "${h:-0}")
		m=$(printf '%d' "${m:-0}")
		local expr="$m $h * * $w"
		[ "$w" = "7" ] && expr="$m $h * * *"
		echo "$expr"
	}

	add_service_cron() {
		local week="$1"
		local time="$2"
		local action="$3"
		local logmsg="$4"
		[ -z "$week" ] && return
		local svr_t=$(build_time "$week" "$time")
		if [ "$week" = "8" ]; then
			update_loop=1
		else
			echo "$svr_t ${setsid_cmd}/etc/init.d/$CONFIG $action cron > /dev/null 2>&1 &" >>/etc/crontabs/root
		fi
		log 0 "$logmsg"
	}

	# ===== stop/start/restart =====
	add_service_cron "$(config_n_get @global_delay[0] stop_week_mode)" "$(config_n_get @global_delay[0] stop_time_mode)" "stop" "$(i18n "Scheduled tasks: Auto stop service.")"

	add_service_cron "$(config_n_get @global_delay[0] start_week_mode)" "$(config_n_get @global_delay[0] start_time_mode)" "start" "$(i18n "Scheduled tasks: Auto start service.")"

	add_service_cron "$(config_n_get @global_delay[0] restart_week_mode)" "$(config_n_get @global_delay[0] restart_time_mode)" "restart" "$(i18n "Scheduled tasks: Auto restart service.")"

	# ===== rule update =====
	local rules_update_week_mode=$(config_n_get @global_rules[0] update_week_mode)
	local rules_update_time_mode=$(config_n_get @global_rules[0] update_time_mode)
	if [ -n "$rules_update_week_mode" ]; then
		local rule_t=$(build_time "$rules_update_week_mode" "$rules_update_time_mode")
		if [ "$rules_update_week_mode" = "8" ]; then
			update_loop=1
		else
			echo "$rule_t ${setsid_cmd}lua $APP_PATH/rule_update.lua log all cron > /dev/null 2>&1 &" >>/etc/crontabs/root
		fi
		log_i18n 0 "Scheduled tasks: Auto update rules."
	fi

	# ===== subscribe =====
	local TMP_SUB_PATH=$TMP_PATH/sub_crontabs
	mkdir -p "$TMP_SUB_PATH"
	local item remark sub_update_week_mode sub_update_time_mode
	for item in $(uci show ${CONFIG} | grep "=subscribe_list" | cut -d '.' -sf 2 | cut -d '=' -sf 1); do
		sub_update_week_mode=$(config_n_get $item update_week_mode)
		if [ -n "$sub_update_week_mode" ]; then
			remark=$(config_n_get "$item" remark)
			sub_update_time_mode=$(config_n_get $item update_time_mode)
			echo "$item" >> "$TMP_SUB_PATH/${sub_update_week_mode}_${sub_update_time_mode}"
			log_i18n 0 "Scheduled tasks: Auto update [%s] subscription." "$remark"
		fi
	done
	if [ -d "$TMP_SUB_PATH" ]; then
		local name cfgids
		for name in $(ls "$TMP_SUB_PATH"); do
			sub_update_week_mode=${name%_*}
			sub_update_time_mode=${name#*_}
			cfgids=$(tr '\n' ',' < "$TMP_SUB_PATH/$name" | sed 's/,$//')
			local sub_t=$(build_time "$sub_update_week_mode" "$sub_update_time_mode")
			if [ "$sub_update_week_mode" = "8" ]; then
				update_loop=1
			else
				echo "$sub_t ${setsid_cmd}lua $APP_PATH/subscribe.lua start $cfgids cron > /dev/null 2>&1 &" >>/etc/crontabs/root
			fi
		done
		rm -rf "$TMP_SUB_PATH"
	fi

	# ===== loop =====
	if [ "$ENABLED_DEFAULT_ACL" = "1" ] || [ "$ENABLED_ACLS" = "1" ]; then
		if [ "$update_loop" = "1" ]; then
			$APP_PATH/tasks.sh > /dev/null 2>&1 &
			log_i18n 0 "Auto updates: Starts a cyclical update process."
		fi
	else
		log_i18n 0 "Running in no proxy mode, it only allows scheduled tasks for starting and stopping services."
	fi

	[ -x /etc/init.d/cron ] && /etc/init.d/cron restart >/dev/null 2>&1
}

stop_crontab() {
	[ "$1" = "cron" ] && return
	clean_crontab
	[ -x /etc/init.d/cron ] && /etc/init.d/cron restart >/dev/null 2>&1
	#echolog "清除定时执行命令。"
}

get_direct_dns_mode() {
	# SmartDNS 使用独立直连列表，其余 DNS 分流模式继续读取原来的设置。
	if [ "$ENABLED_DEFAULT_ACL" = "1" ] && [ "$DNS_SHUNT" = "smartdns" ]; then
		echo auto
	else
		config_n_get @global[0] direct_dns_mode "auto"
	fi
}

# TCP 和 UDP 共用 DNS，任一协议默认直连且未排除全部端口时，都需要补充分流域名。
need_shunt_rules() {
	local tcp_mode="$1" udp_mode="$2" tcp_ports="$3" udp_ports="$4"
	[ "$tcp_ports" = "default" ] && tcp_ports=$TCP_NO_REDIR_PORTS
	[ "$udp_ports" = "default" ] && udp_ports=$UDP_NO_REDIR_PORTS
	[ "$tcp_mode" = "disable" ] && ! has_1_65535 "$tcp_ports" && return 0
	[ "$udp_mode" = "disable" ] && ! has_1_65535 "$udp_ports" && return 0
	return 1
}

start_dns() {
	log_i18n 0 "DNS resolution:"

	local china_ng_local_dns="${LOCAL_DNS}"
	local v2ray_local_dns
	local direct_dns_mode=$(get_direct_dns_mode)

	local use_shunt_rules=0
	need_shunt_rules "$TCP_PROXY_MODE" "$UDP_PROXY_MODE" "$TCP_NO_REDIR_PORTS" "$UDP_NO_REDIR_PORTS" && use_shunt_rules=1

	# 复用全局 DNS 的 ACL 可以单独设置不代理端口，需一并考虑。
	local ACL_RULE_DNSMASQ=0 acl_section acl_node tcp_ports udp_ports
	for acl_section in $(uci show ${CONFIG} | grep "=acl_rule" | cut -d '.' -sf 2 | cut -d '=' -sf 1); do
		[ "$(config_n_get "$acl_section" enabled)" = "1" ] || continue
		[ "$(config_n_get "$acl_section" dns_shunt)" = "dnsmasq" ] && ACL_RULE_DNSMASQ=1
		if [ "$ENABLED_ACLS" = "1" ] && [ "$use_shunt_rules" = "0" ] &&
			{ [ "$TCP_PROXY_MODE" = "disable" ] || [ "$UDP_PROXY_MODE" = "disable" ]; }; then
			[ "$(config_n_get "$acl_section" mode 1)" = "0" ] && continue
			acl_node=$(config_n_get "$acl_section" node)
			[ "$acl_node" = "default" ] || [ "$(config_n_get "$acl_section" use_global_config 0)" = "1" ] || continue
			tcp_ports=$(config_n_get "$acl_section" tcp_no_redir_ports "$TCP_NO_REDIR_PORTS")
			udp_ports=$(config_n_get "$acl_section" udp_no_redir_ports "$UDP_NO_REDIR_PORTS")
			need_shunt_rules "$TCP_PROXY_MODE" "$UDP_PROXY_MODE" "$tcp_ports" "$udp_ports" && use_shunt_rules=1
		fi
	done

	case "$direct_dns_mode" in
		udp)
			LOCAL_DNS=$(normalize_dns "$(config_n_get @global[0] direct_dns 223.5.5.5:53)")
			set_cache_var "LOCAL_DNS" "$LOCAL_DNS"
			china_ng_local_dns=${LOCAL_DNS}
			v2ray_local_dns="direct_dns_udp_server=${LOCAL_DNS}"
		;;
		tcp)
			local DIRECT_DNS=$(normalize_dns "$(config_n_get @global[0] direct_dns 223.5.5.5:53)")
			china_ng_local_dns="tcp://${DIRECT_DNS}"
			v2ray_local_dns="direct_dns_tcp_server=${DIRECT_DNS}"

			# ChinaDNS-NG and SmartDNS can query TCP upstreams directly.
			if { [ "$DNS_SHUNT" != "chinadns-ng" ] && [ "$DNS_SHUNT" != "smartdns" ]; } || [ "$ACL_RULE_DNSMASQ" = "1" ]; then
				LOCAL_DNS="127.0.0.1#${NEXT_DNS_LISTEN_PORT}"
				set_cache_var "LOCAL_DNS" "$LOCAL_DNS"
				ln_run "$(first_type chinadns-ng)" chinadns-ng "/dev/null" -b :: -l ${NEXT_DNS_LISTEN_PORT} -c ${china_ng_local_dns} -d chn
				log 2 "ChinaDNS-NG(${LOCAL_DNS}) -> ${china_ng_local_dns}"
				log_i18n 2 "Make sure the upstream DNS server for direct connections supports TCP queries."
				NEXT_DNS_LISTEN_PORT=$(expr $NEXT_DNS_LISTEN_PORT + 1)
			fi
		;;
		auto)
			#Automatic logic is already done by default
			:
		;;
	esac

	# 追加直连DNS到iptables/nftables
	add_default_port() {
		[ -z "$1" ] && echo "" || echo "$1" | awk -F',' '{for(i=1;i<=NF;i++){if($i !~ /#/) $i=$i"#53";} print $0;}' OFS=','
	}
	LOCAL_DNS=$(add_default_port "$LOCAL_DNS")
	set_cache_var "LOCAL_DNS" "$LOCAL_DNS"
	IPT_APPEND_DNS=$(add_default_port "${IPT_APPEND_DNS:-$LOCAL_DNS}")
	echo "$IPT_APPEND_DNS" | grep -q -E "(^|,)$LOCAL_DNS(,|$)" || IPT_APPEND_DNS="${IPT_APPEND_DNS:+$IPT_APPEND_DNS,}$LOCAL_DNS"
	[ -n "$DIRECT_DNS" ] && {
		DIRECT_DNS=$(add_default_port "$DIRECT_DNS")
		echo "$IPT_APPEND_DNS" | grep -q -E "(^|,)$DIRECT_DNS(,|$)" || IPT_APPEND_DNS="${IPT_APPEND_DNS:+$IPT_APPEND_DNS,}$DIRECT_DNS"
	}
	# 排除127.0.0.1的条目
	IPT_APPEND_DNS=$(echo "$IPT_APPEND_DNS" | awk -F',' '{for(i=1;i<=NF;i++) if($i !~ /^127\.0\.0\.1/) printf (i>1?",":"") $i; print ""}' | sed 's/^,\|,$//g')

	TUN_DNS="127.0.0.1#${NEXT_DNS_LISTEN_PORT}"
	[ -n "${NO_PLUGIN_DNS}" ] && TUN_DNS="127.0.0.1#${resolve_dns_port}"

	case "$DNS_MODE" in
	dns2socks)
		local dns2socks_socks_server=$(echo $(config_n_get @global[0] socks_server 127.0.0.1:1080) | sed "s/#/:/g")
		run_dns2socks socks=$dns2socks_socks_server listen_address=127.0.0.1 listen_port=${NEXT_DNS_LISTEN_PORT} dns=$REMOTE_DNS cache=$DNS_CACHE
		log 2 "dns2socks(${TUN_DNS})，${dns2socks_socks_server} -> tcp://${REMOTE_DNS}"
	;;
	sing-box)
		[ -z "${NO_PLUGIN_DNS}" ] && {
			local config_file=${GLOBAL_ACL_PATH}/DNS.json
			# local log_file=${GLOBAL_ACL_PATH}/DNS.log
			local log_file=/dev/null
			local _args="type=$DNS_MODE config_file=$config_file log_file=$log_file"
			[ "${DNS_CACHE}" = "0" ] && _args="${_args} dns_cache=0"
			_args="${_args} direct_dns_query_strategy=${DIRECT_DNS_QUERY_STRATEGY}"
			_args="${_args} remote_dns_query_strategy=${REMOTE_DNS_QUERY_STRATEGY}"
			DNSMASQ_FILTER_PROXY_IPV6=0
			local remote_fakedns=$(config_n_get @global[0] remote_fakedns 0)
			[ "${remote_fakedns}" = "1" ] && {
				REMOTE_FAKEDNS=1
				_args="${_args} remote_fakedns=1"
				USE_FAKEDNS=1
			}
			_args="${_args} remote_rewrite_ttl=$(config_n_get @global[0] remote_rewrite_ttl)"
			local _remote_dns_client_ip=$(config_n_get @global[0] remote_dns_client_ip)
			[ -n "${_remote_dns_client_ip}" ] && _args="${_args} remote_dns_client_ip=${_remote_dns_client_ip}"
			local v2ray_dns_mode=$(config_n_get @global[0] v2ray_dns_mode tcp)
			_args="${_args} dns_listen_port=${NEXT_DNS_LISTEN_PORT}"
			_args="${_args} remote_dns_protocol=${v2ray_dns_mode}"
			case "$v2ray_dns_mode" in
				udp|quic)
					_args="${_args} remote_dns_udp_server=${REMOTE_DNS}"
					log 2 "Sing-Box DNS(${TUN_DNS}) -> ${v2ray_dns_mode}://${REMOTE_DNS}"
				;;
				tcp|tls)
					_args="${_args} remote_dns_tcp_server=${REMOTE_DNS}"
					log 2 "Sing-Box DNS(${TUN_DNS}) -> ${v2ray_dns_mode}://${REMOTE_DNS}"
				;;
				doh|http3)
					local remote_dns_doh=$(config_n_get @global[0] remote_dns_doh "https://1.1.1.1/dns-query")
					_args="${_args} remote_dns_doh=${remote_dns_doh}"
					log 2 "Sing-Box DNS(${TUN_DNS}) -> ${remote_dns_doh}"
				;;
			esac
			_args="${_args} dns_socks_address=127.0.0.1 dns_socks_port=${GLOBAL_SOCKS_port}"
			[ -n "${v2ray_local_dns}" ] && _args="${_args} ${v2ray_local_dns}"
			run_singbox ${_args}
		}
	;;
	xray)
		[ -z "${NO_PLUGIN_DNS}" ] && {
			local config_file=${GLOBAL_ACL_PATH}/DNS.json
			# local log_file=${GLOBAL_ACL_PATH}/DNS.log
			local log_file=/dev/null
			local _args="type=$DNS_MODE config_file=$config_file log_file=$log_file"
			[ "${DNS_CACHE}" = "0" ] && _args="${_args} dns_cache=0"
			_args="${_args} direct_dns_query_strategy=${DIRECT_DNS_QUERY_STRATEGY}"
			_args="${_args} remote_dns_query_strategy=${REMOTE_DNS_QUERY_STRATEGY}"
			DNSMASQ_FILTER_PROXY_IPV6=0
			local remote_fakedns=$(config_n_get @global[0] remote_fakedns 0)
			[ "${remote_fakedns}" = "1" ] && {
				REMOTE_FAKEDNS=1
				_args="${_args} remote_fakedns=1"
				USE_FAKEDNS=1
			}
			local _remote_dns_client_ip=$(config_n_get @global[0] remote_dns_client_ip)
			[ -n "${_remote_dns_client_ip}" ] && _args="${_args} remote_dns_client_ip=${_remote_dns_client_ip}"
			local v2ray_dns_mode=$(config_n_get @global[0] v2ray_dns_mode tcp)
			_args="${_args} dns_listen_port=${NEXT_DNS_LISTEN_PORT}"
			_args="${_args} remote_dns_protocol=${v2ray_dns_mode}"
			case "$v2ray_dns_mode" in
				udp|tcp)
					local _proto="$v2ray_dns_mode"
					_args="${_args} remote_dns_${_proto}_server=${REMOTE_DNS}"
					log 2 "Xray DNS(${TUN_DNS}) -> ${_proto}://${REMOTE_DNS}"
				;;
				doh)
					local remote_dns_doh=$(config_n_get @global[0] remote_dns_doh "https://1.1.1.1/dns-query")
					_args="${_args} remote_dns_doh=${remote_dns_doh}"
					log 2 "Xray DNS(${TUN_DNS}) -> ${remote_dns_doh}"
				;;
			esac
			_args="${_args} dns_socks_address=127.0.0.1 dns_socks_port=${GLOBAL_SOCKS_port}"
			[ -n "${v2ray_local_dns}" ] && _args="${_args} ${v2ray_local_dns}"
			run_xray ${_args}
		}
	;;
	udp)
		UDP_PROXY_DNS=1
		local china_ng_listen_port=${NEXT_DNS_LISTEN_PORT}
		local china_ng_trust_dns="udp://${REMOTE_DNS}"
		if [ "$DNS_SHUNT" != "chinadns-ng" ] && [ "$FILTER_PROXY_IPV6" = "1" ]; then
			DNSMASQ_FILTER_PROXY_IPV6=0
			local no_ipv6_trust="-N"
			ln_run "$(first_type chinadns-ng)" chinadns-ng "/dev/null" -b :: -l ${china_ng_listen_port} -t ${china_ng_trust_dns} -d gfw ${no_ipv6_trust}
			log 2 "ChinaDNS-NG(${TUN_DNS}) -> ${china_ng_trust_dns}"
		else
			TUN_DNS=${REMOTE_DNS}
			log 2 "udp://${TUN_DNS}"
		fi
	;;
	tcp)
		TCP_PROXY_DNS=1
		local china_ng_listen_port=${NEXT_DNS_LISTEN_PORT}
		local china_ng_trust_dns="tcp://${REMOTE_DNS}"
		[ "$DNS_SHUNT" != "chinadns-ng" ] && {
			[ "$FILTER_PROXY_IPV6" = "1" ] && DNSMASQ_FILTER_PROXY_IPV6=0 && local no_ipv6_trust="-N"
			ln_run "$(first_type chinadns-ng)" chinadns-ng "/dev/null" -b :: -l ${china_ng_listen_port} -t ${china_ng_trust_dns} -d gfw ${no_ipv6_trust}
			log 2 "ChinaDNS-NG(${TUN_DNS}) -> ${china_ng_trust_dns}"
		}
	;;
	esac

	[ -n "${resolve_dns_log}" ] && log 2 "${resolve_dns_log}"

	[ -n "${TCP_PROXY_DNS}" ] && log_i18n 2 "Check that the upstream DNS server supports TCP queries. If it is not reached directly, enable the TCP proxy and verify forwarding."
	[ -n "${UDP_PROXY_DNS}" ] && log_i18n 2 "Check that the upstream DNS server supports UDP queries and a UDP node is in use. If the server is not reached directly, enable the UDP proxy and verify forwarding."

	local china_ng_listen=0
	[ "${DNS_SHUNT}" = "smartdns" ] && {
		local smartdns_bin=$(first_type smartdns)
		if [ -n "$smartdns_bin" ]; then
			rm -rf $TMP_PATH2/dnsmasq_default*
			local smartdns_remote_dns=$(config_n_get @global[0] smartdns_remote_dns)
			if [ -n "${smartdns_remote_dns}" ] && [ "${smartdns_remote_dns}" != "nil" ]; then
				smartdns_remote_dns=$(echo ${smartdns_remote_dns} | tr -s ' ' '|')
			else
				smartdns_remote_dns="tcp://1.1.1.1"
			fi
			local smartdns_default_dns=$(config_n_get @global[0] smartdns_default_dns direct)
			local smartdns_listen_port=$(get_new_port "$(expr $NEXT_DNS_LISTEN_PORT + 1)")
			[ -n "$smartdns_listen_port" ] || {
				log_i18n 2 "SmartDNS could not find an available DNS listening port."
				return 1
			}
			local smartdns_config="${GLOBAL_ACL_PATH}/smartdns.conf"
			local subnet_ip=$(config_n_get @global[0] remote_dns_client_ip)
			log_i18n 2 "SmartDNS (127.0.0.1#%s), direct DNS: %s -> group (direct)" "${smartdns_listen_port}" "${SMARTDNS_DIRECT_DNS}"
			[ "${SMARTDNS_LOCAL_PORT:-0}" != "0" ] && log_i18n 2 "SmartDNS direct listener: %s -> group (direct)" "${LOCAL_DNS}"

			lua "$APP_PATH/helper_smartdns_add.lua" -FLAG "default" \
				-LISTEN_PORT "$smartdns_listen_port" -DIRECT_DNS "$SMARTDNS_DIRECT_DNS" -LOCAL_PORT "${SMARTDNS_LOCAL_PORT:-0}" -DNS_REDIRECT "${DNS_REDIRECT}" \
				-REMOTE_PROXY_SERVER "${GLOBAL_SOCKS_server}" -USE_DEFAULT_DNS "${smartdns_default_dns}" \
				-REMOTE_DNS "${smartdns_remote_dns}" -DNS_MODE "${DNS_MODE:-socks}" -TUN_DNS "${TUN_DNS}" \
				-USE_DIRECT_LIST "${USE_DIRECT_LIST}" -USE_PROXY_LIST "${USE_PROXY_LIST}" -USE_BLOCK_LIST "${USE_BLOCK_LIST}" -USE_GFW_LIST "${USE_GFW_LIST}" -CHN_LIST "${CHN_LIST}" \
				-NODE "${NODE}" -DEFAULT_PROXY_MODE "${TCP_PROXY_MODE}" -USE_SHUNT_RULES "$use_shunt_rules" -NO_PROXY_IPV6 "${FILTER_PROXY_IPV6:-0}" -NFTFLAG "${nftflag:-0}" \
				-SUBNET "${subnet_ip:-0}" -NO_LOGIC_LOG "${NO_LOGIC_LOG:-0}" \
				-LOG "$(config_n_get @global[0] log_smartdns 0)" \
				-LOG_LEVEL "$(config_n_get @global[0] smartdns_log_level error)" \
				-LOG_SIZE "$(config_n_get @global[0] smartdns_log_size 1)" \
				-UI "$(config_n_get @global[0] smartdns_ui 0)" \
				-UI_PORT "$(config_n_get @global[0] smartdns_ui_port 9880)" \
				-UI_DATA_DIR "$(config_n_get @global[0] smartdns_ui_data_dir "$TMP_PATH2/smartdns")" \
				-UI_LOG_MAX_AGE "$(config_n_get @global[0] smartdns_ui_log_max_age 7)" || {
				log_i18n 2 "Failed to generate the SmartDNS configuration."
				return 1
			}
			ln_run "$smartdns_bin" smartdns "/dev/null" -f -c "$smartdns_config" -p "${GLOBAL_ACL_PATH}/smartdns.pid"
			china_ng_listen="127.0.0.1#${smartdns_listen_port},::1#${smartdns_listen_port}"
			USE_DEFAULT_DNS="chinadns_ng"
		else
			DNS_SHUNT="dnsmasq"
			log_i18n 2 "SmartDNS is not installed. Using Dnsmasq for DNS resolution."
		fi
	}

	[ "${DNS_SHUNT}" = "chinadns-ng" ] && [ -n "$(first_type chinadns-ng)" ] && {
		chinadns_ng_min=2024.04.13
		chinadns_ng_now=$($(first_type chinadns-ng) -V | grep -i "ChinaDNS-NG " | awk '{print $2}')
		if [ $(check_ver "$chinadns_ng_now" "$chinadns_ng_min") = 1 ]; then
			log_i18n 2 "Warning: ChinaDNS-NG version %s is installed. Upgrade to %s or later to avoid DNS issues." "$chinadns_ng_now" "$chinadns_ng_min"
		fi

		[ "$FILTER_PROXY_IPV6" = "1" ] && DNSMASQ_FILTER_PROXY_IPV6=0
		[ -z "${china_ng_listen_port}" ] && local china_ng_listen_port=$(expr $NEXT_DNS_LISTEN_PORT + 1)
		china_ng_listen="127.0.0.1#${china_ng_listen_port}"
		[ -z "${china_ng_trust_dns}" ] && local china_ng_trust_dns=${TUN_DNS}

		log_i18n 2 "ChinaDNS-NG (%s), direct DNS: %s, trusted DNS: %s" "${china_ng_listen}" "${china_ng_local_dns}" "${china_ng_trust_dns}"

		china_ng_listen="${china_ng_listen},::1#${china_ng_listen_port}"

		run_chinadns_ng \
			_flag="default" \
			_listen_port=${china_ng_listen_port} \
			_dns_local=${china_ng_local_dns} \
			_dns_trust=${china_ng_trust_dns} \
			_no_ipv6_trust=${FILTER_PROXY_IPV6} \
			_use_direct_list=${USE_DIRECT_LIST} \
			_use_proxy_list=${USE_PROXY_LIST} \
			_use_block_list=${USE_BLOCK_LIST} \
			_gfwlist=${USE_GFW_LIST} \
			_chnlist=${CHN_LIST} \
			_default_mode=${TCP_PROXY_MODE} _use_shunt_rules=${use_shunt_rules} \
			_default_tag=$(config_n_get @global[0] chinadns_ng_default_tag smart) \
			_no_logic_log=0 \
			_node=${NODE} \
			_filter_https=$(config_n_get @global[0] force_https_soa 0) \
			_log=$(config_n_get @global[0] log_chinadns_ng 0)

		USE_DEFAULT_DNS="chinadns_ng"
	}

	[ "$USE_DEFAULT_DNS" = "remote" ] && {
		dnsmasq_version=$(dnsmasq -v | grep -i "Dnsmasq version " | awk '{print $3}')
		[ "$(check_ver "$dnsmasq_version" "2.87")" = "1" ] && log_i18n 0 "Dnsmasq versions earlier than 2.87 may not work correctly."
	}

	local DNSMASQ_TUN_DNS=$(normalize_dns $TUN_DNS 53)
	local RUN_NEW_DNSMASQ=1
	RUN_NEW_DNSMASQ=${DNS_REDIRECT}
	if [ "${RUN_NEW_DNSMASQ}" = "0" ]; then
		#The old logic will be removed in the future.
		#Run a copy dnsmasq instance, DNS hijack that don't need a proxy devices.
		[ "1" = "0" ] && {
			DIRECT_DNSMASQ_PORT=$(get_new_port 11400)
			DIRECT_DNSMASQ_CONF=${GLOBAL_ACL_PATH}/direct_dnsmasq.conf
			DIRECT_DNSMASQ_CONF_PATH=${GLOBAL_ACL_PATH}/direct_dnsmasq.d
			mkdir -p ${DIRECT_DNSMASQ_CONF_PATH}
			lua $APP_PATH/helper_dnsmasq.lua copy_instance -LISTEN_PORT ${DIRECT_DNSMASQ_PORT} -DNSMASQ_CONF ${DIRECT_DNSMASQ_CONF} -TMP_DNSMASQ_PATH ${DIRECT_DNSMASQ_CONF_PATH}
			ln_run "$(first_type dnsmasq)" "dnsmasq_direct" "/dev/null" -C ${DIRECT_DNSMASQ_CONF} -x ${GLOBAL_ACL_PATH}/direct_dnsmasq.pid
			echo "${DIRECT_DNSMASQ_PORT}" > ${GLOBAL_ACL_PATH}/direct_dnsmasq_port
		}

		#Rewrite the default DNS service configuration
		#Modify the default dnsmasq service
		lua $APP_PATH/helper_dnsmasq.lua stretch
		lua $APP_PATH/helper_dnsmasq.lua add_rule -FLAG "default" -TMP_DNSMASQ_PATH ${GLOBAL_DNSMASQ_CONF_PATH} -DNSMASQ_CONF_FILE ${GLOBAL_DNSMASQ_CONF} \
			-DEFAULT_DNS ${DEFAULT_DNS} -LOCAL_DNS ${LOCAL_DNS} -TUN_DNS ${DNSMASQ_TUN_DNS} \
			-USE_DEFAULT_DNS "${USE_DEFAULT_DNS:-direct}" -CHINADNS_DNS ${china_ng_listen:-0} \
			-USE_DIRECT_LIST "${USE_DIRECT_LIST}" -USE_PROXY_LIST "${USE_PROXY_LIST}" -USE_BLOCK_LIST "${USE_BLOCK_LIST}" -USE_GFW_LIST "${USE_GFW_LIST}" -CHN_LIST "${CHN_LIST}" \
			-NODE ${NODE} -DEFAULT_PROXY_MODE ${TCP_PROXY_MODE} -USE_SHUNT_RULES "$use_shunt_rules" -NO_PROXY_IPV6 ${DNSMASQ_FILTER_PROXY_IPV6:-0} -NFTFLAG ${nftflag:-0} \
			-NO_LOGIC_LOG ${NO_LOGIC_LOG:-0}
		uci -q delete dhcp.@dnsmasq[0].min_cache_ttl
		uci -q add_list dhcp.@dnsmasq[0].addnmount=${GLOBAL_DNSMASQ_CONF_PATH}
		uci -q commit dhcp
		lua $APP_PATH/helper_dnsmasq.lua logic_restart -LOG 1
	elif [ "${DNS_SHUNT}" = "smartdns" ]; then
		# SmartDNS reads DHCP leases itself; no forwarding dnsmasq instance is needed.
		DNS_REDIRECT_PORT=${smartdns_listen_port}
		set_cache_var "ACL_default_dns_port" "${DNS_REDIRECT_PORT}"
	else
		#Run a copy dnsmasq instance, DNS hijack for that need proxy devices.
		GLOBAL_DNSMASQ_PORT=$(get_new_port 11400)
		GLOBAL_DNSMASQ_CONF=${GLOBAL_ACL_PATH}/dnsmasq.conf
		GLOBAL_DNSMASQ_CONF_PATH=${GLOBAL_ACL_PATH}/dnsmasq.d
		lua $APP_PATH/helper_dnsmasq.lua add_rule -FLAG "default" -TMP_DNSMASQ_PATH ${GLOBAL_DNSMASQ_CONF_PATH} -DNSMASQ_CONF_FILE ${GLOBAL_DNSMASQ_CONF} \
			-LISTEN_PORT ${GLOBAL_DNSMASQ_PORT} -DEFAULT_DNS ${DEFAULT_DNS} -LOCAL_DNS ${LOCAL_DNS} -TUN_DNS ${DNSMASQ_TUN_DNS} \
			-USE_DEFAULT_DNS "${USE_DEFAULT_DNS:-direct}" -CHINADNS_DNS ${china_ng_listen:-0} \
			-USE_DIRECT_LIST "${USE_DIRECT_LIST}" -USE_PROXY_LIST "${USE_PROXY_LIST}" -USE_BLOCK_LIST "${USE_BLOCK_LIST}" -USE_GFW_LIST "${USE_GFW_LIST}" -CHN_LIST "${CHN_LIST}" \
			-NODE ${NODE} -DEFAULT_PROXY_MODE ${TCP_PROXY_MODE} -USE_SHUNT_RULES "$use_shunt_rules" -NO_PROXY_IPV6 ${DNSMASQ_FILTER_PROXY_IPV6:-0} -NFTFLAG ${nftflag:-0} \
			-NO_LOGIC_LOG ${NO_LOGIC_LOG:-0}
		ln_run "$(first_type dnsmasq)" "dnsmasq_default" "/dev/null" -C ${GLOBAL_DNSMASQ_CONF} -x ${GLOBAL_ACL_PATH}/dnsmasq.pid
		set_cache_var "ACL_default_dns_port" "${GLOBAL_DNSMASQ_PORT}"
		DNS_REDIRECT_PORT=${GLOBAL_DNSMASQ_PORT}
		#dhcp.leases to hosts
		$APP_PATH/lease2hosts.sh > /dev/null 2>&1 &
	fi
}

start_haproxy() {
	[ "$(config_n_get @global_haproxy[0] balancing_enable 0)" != "1" ] && return
	local haproxy_ver=$($(first_type haproxy) -v 2>/dev/null | awk 'NR==1 {print $3}' | cut -d'-' -f1)
	if [ "$(check_ver "$haproxy_ver" "3.0.0")" = "1" ]; then
		log_i18n 0 "HAProxy %s is too old to start load balancing. Upgrade to version 3.0 or later." "$haproxy_ver"
		return
	fi
	local haproxy_path=$TMP_PATH/haproxy
	local haproxy_conf="config.cfg"
	lua "$APP_PATH/haproxy.lua" -path "$haproxy_path" -conf "$haproxy_conf" || {
		log_i18n 0 "HAProxy configuration generation failed."
		return 1
	}
	ln_run "$(first_type haproxy)" haproxy "/dev/null" -f "${haproxy_path}/${haproxy_conf}"
}

acl_app() {
	local items=$(uci show ${CONFIG} | grep "=acl_rule" | cut -d '.' -sf 2 | cut -d '=' -sf 1)
	if [ -z "$items" ]; then
		ENABLED_ACLS=0
		set_cache_var ENABLED_ACLS $ENABLED_ACLS
		return
	else
		local has_enabled use_shunt_rules
		local sid
		local socks_port redir_port dns_port dnsmasq_port chinadns_port
		local msg msg2
		socks_port=11100
		redir_port=11200
		dns_port=11300
		dnsmasq_port=${GLOBAL_DNSMASQ_PORT:-11400}
		chinadns_port=11500
		for sid in $items; do
			[ "$(config_n_get $sid enabled)" = "1" ] || continue
			has_enabled=1
			eval $(uci -q show "${CONFIG}.${sid}" | cut -d'.' -sf 3-)

			log=${log:-0}
			loglevel=${loglevel:-warn}
			log_chinadns_ng=${log_chinadns_ng:-0}

			if [ -n "${sources}" ]; then
				for s in $sources; do
					local s2
					is_iprange=$(lua_api "iprange(\"${s}\")")
					if [ "${is_iprange}" = "true" ]; then
						s2="iprange:${s}"
					elif [ -n "$(echo ${s} | grep '^ipset:')" ]; then
						s2="ipset:${s}"
					else
						_ip_or_mac=$(lua_api "ip_or_mac(\"${s}\")")
						if [ "${_ip_or_mac}" = "ip" ]; then
							s2="ip:${s}"
						elif [ "${_ip_or_mac}" = "mac" ]; then
							s2="mac:${s}"
						fi
					fi
					[ -n "${s2}" ] && source_list="${source_list}\n${s2}"
					unset s2
				done
			else
				source_list="any"
			fi

			local acl_path=${TMP_ACL_PATH}/$sid
			mkdir -p ${acl_path}
			[ -n "${source_list}" ] && printf "%b\n" "${source_list}" | sed '/^$/d' > ${acl_path}/source_list

			use_global_config=${use_global_config:-0}
			[ "${use_global_config}" = "1" ] && {
				node="default"
			}
			tcp_no_redir_ports=${tcp_no_redir_ports:-${TCP_NO_REDIR_PORTS}}
			udp_no_redir_ports=${udp_no_redir_ports:-${UDP_NO_REDIR_PORTS}}
			if has_1_65535 "$tcp_no_redir_ports" && has_1_65535 "$udp_no_redir_ports"; then
				unset use_global_config
				unset node
			else
				use_direct_list=${use_direct_list:-1}
				use_proxy_list=${use_proxy_list:-1}
				use_block_list=${use_block_list:-1}
				use_gfw_list=${use_gfw_list:-1}
				chn_list=${chn_list:-direct}
				tcp_proxy_mode=${tcp_proxy_mode:-proxy}
				udp_proxy_mode=${udp_proxy_mode:-proxy}
				filter_proxy_ipv6=${filter_proxy_ipv6:-0}
				dnsmasq_filter_proxy_ipv6=${filter_proxy_ipv6}
				dns_shunt=${dns_shunt:-dnsmasq}
				dns_mode=${dns_mode:-dns2socks}
				v2ray_dns_mode=${v2ray_dns_mode:-tcp}
				remote_dns=$(normalize_dns "${remote_dns:-1.1.1.1}")
				use_default_dns=${use_default_dns:-direct}
			fi

			[ -n "$node" ] && {
				local GLOBAL_NODE=$(get_cache_var "ACL_GLOBAL_node")
				if [ "$node" = "default" ]; then
					if [ -n "${GLOBAL_NODE}" ]; then
						local GLOBAL_redir_port=$(get_cache_var "ACL_GLOBAL_redir_port")
						set_cache_var "ACL_${sid}_node" "${GLOBAL_NODE}"
						set_cache_var "ACL_${sid}_redir_port" "${GLOBAL_redir_port}"
						set_cache_var "ACL_${sid}_dns_port" "${DNS_REDIRECT_PORT:-${GLOBAL_DNSMASQ_PORT}}"
						set_cache_var "ACL_${sid}_default" "1"
						[ "$GLOBAL_SHUNT_NODE_FAKEDNS" = "1" ] && use_fakedns=1
					else
						log_i18n 2 "Global nodes are not enabled, skip [%s]." "${remarks}"
					fi
				else
					([ "$(config_get_type $node)" = "nodes" ] || [ "$(config_get_type $node)" = "socks" ]) && {
						local type protocol
						if [ "$(config_get_type $node)" = "socks" ]; then
							if [ "${dns_mode}" = "xray" ]; then
								type="xray"
							elif [ "${dns_mode}" = "sing-box" ]; then
								type="sing-box"
							elif [ -n "${SINGBOX_BIN}" ]; then
								type="sing-box"
							elif [ -n "${XRAY_BIN}" ]; then
								type="xray"
							fi
						else
							type=$(echo $(config_n_get $node type) | tr 'A-Z' 'a-z')
							protocol=$(config_n_get $node protocol)
						fi
						([ "$type" = "sing-box" ] || [ "$type" = "xray" ]) && [ "$protocol" = "_shunt" ] && [ "$type" != "$dns_mode" ] && {
							dns_mode=$type
							[ "$type" = "xray" ] && {
								case "$v2ray_dns_mode" in http3|tls|quic)
									v2ray_dns_mode="tcp"
									remote_dns="1.1.1.1#53"
									;;
								esac
							}
						}

						local dns_cache_str="${dns_mode}_${v2ray_dns_mode}_${remote_dns}_${remote_dns_doh}_${remote_dns_client_ip}_${remote_fakedns}_${remote_rewrite_ttl}_${filter_proxy_ipv6}"
						dns_cache_key="$(echo -n "${dns_cache_str}" | md5sum | cut -d " " -f1)"

						if [ "$remote_fakedns" = "1" ] || ([ "$protocol" = "_shunt" ] && [ "$(config_n_get $node fakedns)" = "1" ]); then
							use_fakedns=1
						fi

						use_shunt_rules=0
						need_shunt_rules "$tcp_proxy_mode" "$udp_proxy_mode" "$tcp_no_redir_ports" "$udp_no_redir_ports" && use_shunt_rules=1
						run_dns() {
							local dns_fwd_port=$1
							[ -z "$dns_fwd_port" ] && {
								dns_port=$(get_new_port $(expr $dns_port + 1))
								dns_fwd_port=$dns_port
								if [ "$dns_mode" = "dns2socks" ]; then
									run_dns2socks flag=acl_${sid} socks_address=127.0.0.1 socks_port=$socks_port listen_address=0.0.0.0 listen_port=$dns_fwd_port dns=$remote_dns cache=1
								elif [ "$dns_mode" = "sing-box" ] || [ "$dns_mode" = "xray" ]; then
									config_file=$TMP_ACL_PATH/${node}_SOCKS_${socks_port}_DNS.json
									remote_dns_doh=${remote_dns_doh:-https://1.1.1.1/dns-query}
									local type=${dns_mode}
									[ "${dns_mode}" = "sing-box" ] && type="singbox"
									dnsmasq_filter_proxy_ipv6=0
									remote_dns_query_strategy="UseIP"
									[ "$filter_proxy_ipv6" = "1" ] && {
										remote_dns_query_strategy="UseIPv4"
										set_cache_var "node_${node}_${dns_cache_key}_ipv6" "0"
									}
									run_${type} flag=acl_${sid} type=$dns_mode dns_socks_address=127.0.0.1 dns_socks_port=$socks_port dns_listen_port=$dns_fwd_port \
										remote_dns_protocol=${v2ray_dns_mode} remote_dns_udp_server=${remote_dns} remote_dns_tcp_server=${remote_dns} remote_dns_doh="${remote_dns_doh}" \
										remote_dns_query_strategy=${remote_dns_query_strategy} remote_dns_client_ip=${remote_dns_client_ip} remote_rewrite_ttl=${remote_rewrite_ttl:-30} config_file=$config_file
								fi
								set_cache_var "node_${node}_${dns_cache_key}" "$dns_fwd_port"
							}

							[ "$dns_shunt" = "chinadns-ng" ] && [ -n "$(first_type chinadns-ng)" ] && {
								chinadns_ng_min=2024.04.13
								chinadns_ng_now=$($(first_type chinadns-ng) -V | grep -i "ChinaDNS-NG " | awk '{print $2}')
								if [ $(check_ver "$chinadns_ng_now" "$chinadns_ng_min") = 1 ]; then
									log_i18n 2 "Warning: ChinaDNS-NG version %s is installed. Upgrade to %s or later to avoid DNS issues." "$chinadns_ng_now" "$chinadns_ng_min"
								fi

								[ "$filter_proxy_ipv6" = "1" ] && dnsmasq_filter_proxy_ipv6=0
								chinadns_port=$(expr $chinadns_port + 1)
								_china_ng_listen="127.0.0.1#${chinadns_port},::1#${chinadns_port}"

								_chinadns_local_dns="${LOCAL_DNS}"
								_direct_dns_mode=$(get_direct_dns_mode)
								case "${_direct_dns_mode}" in
									udp)
										_chinadns_local_dns=$(normalize_dns "$(config_n_get @global[0] direct_dns 223.5.5.5:53)")
									;;
									tcp)
										_chinadns_local_dns="tcp://$(normalize_dns "$(config_n_get @global[0] direct_dns 223.5.5.5:53)")"
									;;
								esac

								run_chinadns_ng \
									_flag="$sid" \
									_listen_port=${chinadns_port} \
									_dns_local=${_chinadns_local_dns} \
									_dns_trust=127.0.0.1#${dns_fwd_port} \
									_no_ipv6_trust=${filter_proxy_ipv6} \
									_use_direct_list=${use_direct_list} \
									_use_proxy_list=${use_proxy_list} \
									_use_block_list=${use_block_list} \
									_gfwlist=${use_gfw_list} \
									_chnlist=${chn_list} \
									_default_mode=${tcp_proxy_mode} _use_shunt_rules=${use_shunt_rules} \
									_default_tag=${chinadns_ng_default_tag:-smart} \
									_no_logic_log=1 \
									_node=${node} \
									_filter_https=${force_https_soa:-0} \
									_log=${log_chinadns_ng}

								use_default_dns="chinadns_ng"
							}

							([ "$filter_proxy_ipv6" = "1" ] && [ "$dnsmasq_filter_proxy_ipv6" = "1" ]) && {
								dnsmasq_filter_proxy_ipv6=$(get_cache_var "node_${node}_${dns_cache_key}_ipv6")
								dnsmasq_filter_proxy_ipv6=${dnsmasq_filter_proxy_ipv6:-1}
							}

							dnsmasq_port=$(get_new_port $(expr $dnsmasq_port + 1))
							local dnsmasq_conf=${acl_path}/dnsmasq.conf
							local dnsmasq_conf_path=${acl_path}/dnsmasq.d
							lua $APP_PATH/helper_dnsmasq.lua add_rule -FLAG ${sid} -TMP_DNSMASQ_PATH ${dnsmasq_conf_path} -DNSMASQ_CONF_FILE ${dnsmasq_conf} \
								-LISTEN_PORT ${dnsmasq_port} -DEFAULT_DNS ${DEFAULT_DNS} -LOCAL_DNS $LOCAL_DNS \
								-USE_DIRECT_LIST "${use_direct_list}" -USE_PROXY_LIST "${use_proxy_list}" -USE_BLOCK_LIST "${use_block_list}" -USE_GFW_LIST "${use_gfw_list}" -CHN_LIST "${chn_list}" \
								-TUN_DNS "127.0.0.1#${dns_fwd_port}" -USE_DEFAULT_DNS "${use_default_dns:-direct}" -CHINADNS_DNS ${_china_ng_listen:-0} \
								-NODE $node -DEFAULT_PROXY_MODE ${tcp_proxy_mode} -USE_SHUNT_RULES "$use_shunt_rules" -NO_PROXY_IPV6 ${dnsmasq_filter_proxy_ipv6:-0} -NFTFLAG ${nftflag:-0} \
								-NO_LOGIC_LOG 1
							ln_run "$(first_type dnsmasq)" "dnsmasq_${sid}" "/dev/null" -C ${dnsmasq_conf} -x ${acl_path}/dnsmasq.pid
							set_cache_var "ACL_${sid}_dns_port" "${dnsmasq_port}"
							#dhcp.leases to hosts
							$APP_PATH/lease2hosts.sh > /dev/null 2>&1 &
						}
						local _redir_port=$(get_cache_var "acl_node_${node}_redir_port")
						local _socks_port=$(get_cache_var "acl_node_${node}_socks_port")
						local _enable_log=$(get_cache_var "acl_node_${node}_enable_log")
						local _dns_port
						if [ -n "${_socks_port}" ] && [ -n "${_redir_port}" ] && [ "${_enable_log}" != "1" ] && [ "${log}" != "1" ]; then
							socks_port=${_socks_port}
							node_port=${_redir_port}
							_dns_port=$(get_cache_var "node_${node}_${dns_cache_key}")
							run_dns ${_dns_port}
						else
							socks_port=$(get_new_port $(expr $socks_port + 1))
							set_cache_var "acl_node_${node}_socks_port" "${socks_port}"
							redir_port=$(get_new_port $(expr $redir_port + 1))
							set_cache_var "acl_node_${node}_redir_port" "${redir_port}"
							node_port=$redir_port
							local log_file="/dev/null"
							[ "${log}" = "1" ] && {
								log_file="${TMP_ACL_PATH}/${sid}/node.log"
								set_cache_var "acl_node_${node}_enable_log" "1"
							}

							if [ "${type}" = "sing-box" ] || [ "${type}" = "xray" ]; then
								config_file="acl/${node}_${redir_port}.json"
								_extra_param="socks_address=127.0.0.1 socks_port=$socks_port"
								[ "${type}" = "${dns_mode}" ] && {
									dns_port=$(get_new_port $(expr $dns_port + 1))
									_dns_port=$dns_port
									dnsmasq_filter_proxy_ipv6=0
									remote_dns_query_strategy="UseIP"
									[ "$filter_proxy_ipv6" = "1" ] && {
										remote_dns_query_strategy="UseIPv4"
										set_cache_var "node_${node}_${dns_cache_key}_ipv6" "0"
									}
									remote_dns_doh=${remote_dns_doh:-https://1.1.1.1/dns-query}
									_extra_param="${_extra_param} dns_listen_port=${_dns_port} remote_dns_protocol=${v2ray_dns_mode} remote_dns_udp_server=${remote_dns} remote_dns_tcp_server=${remote_dns}"
									_extra_param="${_extra_param} remote_dns_doh=${remote_dns_doh} remote_dns_query_strategy=${remote_dns_query_strategy} remote_fakedns=${remote_fakedns:-0} remote_dns_client_ip=${remote_dns_client_ip}"
								}
								_extra_param="${_extra_param} tcp_proxy_way=$TCP_PROXY_WAY"
								config_file="$TMP_PATH/$config_file"
								[ "${type}" = "sing-box" ] && {
									type="singbox"
									_extra_param="${_extra_param} remote_rewrite_ttl=${remote_rewrite_ttl:-30}"
								}
								_extra_param="${_extra_param} use_proxy_list=$use_proxy_list use_gfw_list=$use_gfw_list chn_list=$chn_list"
								run_${type} flag=$node node=$node redir_port=$redir_port ${_extra_param} config_file=$config_file log_file=$log_file loglevel=$loglevel
							else
								config_file="acl/${node}_SOCKS_${socks_port}.json"
								run_socks flag=$node node=$node bind=127.0.0.1 socks_port=$socks_port config_file=$config_file log_file=$log_file loglevel=$loglevel
								# log_file=$TMP_ACL_PATH/ipt2socks_${node}_${redir_port}.log
								log_file="/dev/null"
								run_ipt2socks flag=acl_${node} tcp_tproxy=${is_tproxy} local_port=$redir_port socks_address=127.0.0.1 socks_port=$socks_port log_file=$log_file
							fi
							run_dns ${_dns_port}
						fi
						set_cache_var "ACL_${sid}_node" "${node}"
						set_cache_var "ACL_${sid}_redir_port" "${node_port}"
					}
				fi
				[ "${use_fakedns}" = "1" ] && set_cache_var "ACL_${sid}_fakedns" "1"
			}
			unset enabled sid remarks sources interface tcp_no_redir_ports udp_no_redir_ports use_global_config node use_direct_list use_proxy_list use_block_list use_gfw_list chn_list tcp_proxy_mode udp_proxy_mode filter_proxy_ipv6 dns_mode remote_dns v2ray_dns_mode remote_dns_doh remote_dns_client_ip
			unset _ip _mac _iprange _ipset _ip_or_mac source_list node_port config_file _extra_param dns_cache_key log loglevel log_chinadns_ng
			unset _china_ng_listen _chinadns_local_dns _direct_dns_mode chinadns_ng_default_tag dnsmasq_filter_proxy_ipv6 remote_fakedns force_https_soa use_fakedns remote_rewrite_ttl dns_shunt use_default_dns
		done
		unset socks_port redir_port dns_port dnsmasq_port chinadns_port
		[ -n "${has_enabled}" ] || {
			ENABLED_ACLS=0
			set_cache_var ENABLED_ACLS $ENABLED_ACLS
		}
	fi
}

wait_core_ready() {
	local ports
	ports=$(awk -F= '
		/^ACL_.*_(redir|dns)_port=/ {
			gsub(/'\''/, "", $2)
			if ($2 ~ /^[0-9]+$/ && !seen[$2]++)
				all = all ? all " " $2 : $2
		}
		END { print all }
	' "$TMP_PATH/var" 2>/dev/null)
	[ -n "$ports" ] || return 0
	log_i18n 0 "Waiting for proxy core to be ready..."
	local step=1 max_iter=10 i=0 pending
	command -v usleep >/dev/null 2>&1 && { step=0; max_iter=50; }
	while :; do
		pending=$(netstat -tuln 2>/dev/null | awk -v ports="$ports" '
			$1 ~ /^(tcp|udp)6?$/ && $4 ~ /:[0-9]+$/ {
				sub(/^.*:/, "", $4)
				listening[substr($1, 1, 3), $4] = 1
			}
			END {
				n = split(ports, p, " ")
				for (i = 1; i <= n; i++) {
					if (!listening["tcp", p[i]]) printf " %s/tcp", p[i]
					if (!listening["udp", p[i]]) printf " %s/udp", p[i]
				}
			}
		') || return 1
		[ -z "$pending" ] && {
			log_i18n 0 "Proxy core is ready."
			return 0
		}
		i=$((i + 1))
		[ "$i" -ge "$max_iter" ] && break
		[ "$step" = "0" ] && usleep 200000 || sleep 1
	done
	log_i18n 0 "Proxy core failed to listen on ports: %s within 10s." "${pending# }"
	return 1
}

start() {
	busybox pgrep -f ${TMP_PATH}/bin > /dev/null 2>&1 && {
		logger -t PSW-RESTART "Upgrade or overload residue is detected, and the subprocess is being called to perform complete cleaning..."
		(stop "$1")
		sleep 2
	}
	mkdir -p /tmp/etc /tmp/log $TMP_PATH $TMP_BIN_PATH $TMP_SCRIPT_FUNC_PATH $TMP_ROUTE_PATH $TMP_ACL_PATH $TMP_PATH2
	set_cache_var "LOCAL_DNS" "$LOCAL_DNS"
	get_config
	GEO_DIR=$(config_n_get @global_rules[0] v2ray_location_asset "/usr/share/v2ray/")
	export XRAY_LOCATION_ASSET="$TMP_PATH2/geodata"
	mkdir -p "$XRAY_LOCATION_ASSET" 2>/dev/null
	local geo_file
	for geo_file in "${GEO_DIR%/}"/*.dat; do
		[ -f "$geo_file" ] || continue
		ln -sf "$geo_file" "$XRAY_LOCATION_ASSET/${geo_file##*/}" 2>/dev/null
	done
	export ENABLE_DEPRECATED_GEOSITE=true
	export ENABLE_DEPRECATED_GEOIP=true
	export SS_SYSTEM_DNS_RESOLVER_FORCE_BUILTIN=1
	ulimit -n 65535
	start_haproxy
	start_socks
	nftflag=0
	USE_TABLES=""
	check_run_environment
	set_cache_var "USE_TABLES" "$USE_TABLES"
	if [ "$ENABLED_DEFAULT_ACL" = 1 ] || [ "$ENABLED_ACLS" = 1 ]; then
		[ "$(uci -q get dhcp.@dnsmasq[0].dns_redirect)" = "1" ] && {
			uci -q set ${CONFIG}.@global[0].dnsmasq_dns_redirect='1'
			uci -q commit ${CONFIG}
			uci -q set dhcp.@dnsmasq[0].dns_redirect='0'
			uci -q commit dhcp
			lua $APP_PATH/helper_dnsmasq.lua restart -LOG 0
		}
	fi
	[ "$ENABLED_DEFAULT_ACL" = 1 ] && {
		mkdir -p ${GLOBAL_ACL_PATH}
		start_global || {
			log_i18n 0 "The global node failed to start. Stopping the service."
			stop
			return 1
		}
		start_dns || {
			log_i18n 0 "DNS failed to start. Stopping the service."
			stop
			return 1
		}
	}
	local ACL_APP_STARTED=0
	if [ "$USE_TABLES" = "nftables" ] && [ "$(config_n_get @global_forwarding[0] reload_blackhole 0)" = "1" ] &&
	   { [ "$ENABLED_DEFAULT_ACL" = "1" ] || [ "$ENABLED_ACLS" = "1" ]; }; then
		[ "$ENABLED_ACLS" = "1" ] && {
			[ "${TCP_PROXY_WAY}" = "tproxy" ] && is_tproxy="TPROXY" || unset is_tproxy
			acl_app
			ACL_APP_STARTED=1
		}
		wait_core_ready || {
			log_i18n 0 "Proxy core failed to start. Stopping the service."
			PASSWALL_RESTART=0 stop
			return 1
		}
		source $APP_PATH/${USE_TABLES}.sh start || {
			PASSWALL_RESTART=0 "$APP_PATH/app.sh" stop
			return 1
		}
	else
		[ -n "$USE_TABLES" ] && source $APP_PATH/${USE_TABLES}.sh start
	fi
	if [ "$ENABLED_DEFAULT_ACL" = 1 ] || [ "$ENABLED_ACLS" = 1 ]; then
		bridge_nf_ipt=$(sysctl -e -n net.bridge.bridge-nf-call-iptables)
		set_cache_var "bak_bridge_nf_ipt" "$bridge_nf_ipt"
		sysctl -w net.bridge.bridge-nf-call-iptables=0 >/dev/null 2>&1
		[ "$PROXY_IPV6" = "1" ] && {
			bridge_nf_ip6t=$(sysctl -e -n net.bridge.bridge-nf-call-ip6tables)
			set_cache_var "bak_bridge_nf_ip6t" "$bridge_nf_ip6t"
			sysctl -w net.bridge.bridge-nf-call-ip6tables=0 >/dev/null 2>&1
		}
	fi

	start_crontab "$1"
	log 0 "$(i18n "Running complete!")\n"

	[ "$ENABLED" = 1 ] && [ "$1" = "boot" ] && {
		local cfgids item
		for item in $(uci show ${CONFIG} | grep "=subscribe_list" | cut -d '.' -sf 2 | cut -d '=' -sf 1); do
			if [ "$(config_n_get "$item" boot_update 0)" = "1" ]; then
				cfgids="${cfgids:+$cfgids,}$item"
			fi
		done
		[ -n "$cfgids" ] && {
			sleep 5
			lua $APP_PATH/subscribe.lua start $cfgids cron > /dev/null 2>&1 &
		}
	}
	return 0
}

stop() {
	clean_log
	eval_cache_var
	if [ "${PASSWALL_RESTART:-0}" = "1" ] && [ "$USE_TABLES" = "nftables" ] &&
	   [ "$(config_n_get @global_forwarding[0] prefer_nft 1)" = "1" ] &&
	   [ "$(config_n_get @global_forwarding[0] reload_blackhole 0)" = "1" ] &&
	   { [ "$ENABLED_DEFAULT_ACL" = "1" ] || [ "$ENABLED_ACLS" = "1" ]; } &&
	   { [ "$(config_n_get @global[0] enabled 0)" = "1" ] || [ "$(config_n_get @global[0] acl_enable 0)" = "1" ]; }; then
		source $APP_PATH/nftables.sh blackhole
	else
		[ -n "$USE_TABLES" ] && source $APP_PATH/${USE_TABLES}.sh stop
	fi
	delete_ip2route
	# 结束 SS 插件进程
	# kill_all xray-plugin v2ray-plugin obfs-local shadow-tls
	local pid_file pid
	find "$TMP_PATH" -type f -name '*_plugin.pid' 2>/dev/null | while read -r pid_file; do
		read -r pid < "$pid_file"
		if [ -n "$pid" ]; then
			kill -9 "$pid" >/dev/null 2>&1
		fi
	done
	busybox pgrep -af "${CONFIG}/monitor\.sh" | xargs -r kill -9 >/dev/null 2>&1
	busybox pgrep -f "sleep.*(6s|9s|58s)" | xargs -r kill -9 >/dev/null 2>&1
	busybox pgrep -af "${CONFIG}/" | awk '! /app\.sh|subscribe\.lua|rule_update\.lua|tasks\.sh|server_app\.lua|ujail/{print $1}' | xargs -r kill -9 >/dev/null 2>&1
	unset XRAY_LOCATION_ASSET
	unset SS_SYSTEM_DNS_RESOLVER_FORCE_BUILTIN
	stop_crontab "$1"
	rm -rf $GLOBAL_DNSMASQ_CONF
	rm -rf $GLOBAL_DNSMASQ_CONF_PATH
	[ "1" = "1" ] && {
		#restore logic
		bak_dnsmasq_dns_redirect=$(config_n_get @global[0] dnsmasq_dns_redirect)
		[ -n "${bak_dnsmasq_dns_redirect}" ] && {
			uci -q set dhcp.@dnsmasq[0].dns_redirect="${bak_dnsmasq_dns_redirect}"
			uci -q commit dhcp
			uci -q delete ${CONFIG}.@global[0].dnsmasq_dns_redirect
			uci -q commit ${CONFIG}
		}
		if [ -z "${ACL_default_dns_port}" ] || [ -n "${bak_dnsmasq_dns_redirect}" ]; then
			uci -q del_list dhcp.@dnsmasq[0].addnmount="${GLOBAL_DNSMASQ_CONF_PATH}"
			uci -q commit dhcp
			# 重启前后都由全局代理使用系统 dnsmasq 时，交给 start_dns() 加载新配置。
			# 单独停服、禁用全局代理、切换模式或启动失败时，由 stop() 恢复系统 DNS。
			local restart_dnsmasq=1
			if [ "${PASSWALL_RESTART:-0}" = "1" ] && [ "$ENABLED_DEFAULT_ACL" = "1" ] && [ -z "$ACL_default_dns_port" ] &&
			   [ "$(config_n_get @global[0] enabled 0)" = "1" ] && [ "$(config_n_get @global[0] dns_redirect 1)" = "0" ]; then
				local next_node=$(config_n_get @global[0] node)
				if [ -n "$next_node" ]; then
					case "$(config_get_type "$next_node")" in
						nodes|socks) restart_dnsmasq=0 ;;
					esac
				fi
			fi
			[ "$restart_dnsmasq" = "1" ] && lua $APP_PATH/helper_dnsmasq.lua restart -LOG 0
		fi
		[ -n "${bak_bridge_nf_ipt}" ] && sysctl -w net.bridge.bridge-nf-call-iptables=${bak_bridge_nf_ipt} >/dev/null 2>&1
		[ -n "${bak_bridge_nf_ip6t}" ] && sysctl -w net.bridge.bridge-nf-call-ip6tables=${bak_bridge_nf_ip6t} >/dev/null 2>&1
	}
	rm -rf $TMP_PATH
	log_i18n 0 "Clearing and closing related programs and cache complete."
	exit 0
}

get_config() {
	ENABLED_DEFAULT_ACL=0
	REDIR_PORT=$(echo $(get_new_port 1041 tcp,udp))
	ENABLED=$(config_n_get @global[0] enabled 0)
	SOCKS_ENABLED=$(config_n_get @global[0] socks_enabled 0)
	NODE=$(config_n_get @global[0] node)

	[ "$ENABLED" = 1 ] && {
		if [ -n "$NODE" ] && ([ "$(config_get_type $NODE)" = "nodes" ] || [ "$(config_get_type $NODE)" = "socks" ]); then
			ENABLED_DEFAULT_ACL=1
		fi
	}
	ENABLED_ACLS=$(config_n_get @global[0] acl_enable 0)
	set_cache_var ENABLED_DEFAULT_ACL $ENABLED_DEFAULT_ACL
	set_cache_var ENABLED_ACLS $ENABLED_ACLS

	TCP_PROXY_WAY=$(config_n_get @global_forwarding[0] tcp_proxy_way redirect)
	PROXY_IPV6=$(config_n_get @global_forwarding[0] ipv6_tproxy 0)
	TCP_REDIR_PORTS=$(config_n_get @global_forwarding[0] tcp_redir_ports '80,443')
	UDP_REDIR_PORTS=$(config_n_get @global_forwarding[0] udp_redir_ports '1:65535')
	TCP_NO_REDIR_PORTS=$(config_n_get @global_forwarding[0] tcp_no_redir_ports 'disable')
	UDP_NO_REDIR_PORTS=$(config_n_get @global_forwarding[0] udp_no_redir_ports 'disable')
	TCP_PROXY_DROP_PORTS=$(config_n_get @global_forwarding[0] tcp_proxy_drop_ports 'disable')
	UDP_PROXY_DROP_PORTS=$(config_n_get @global_forwarding[0] udp_proxy_drop_ports '80,443')
	USE_DIRECT_LIST=$(config_n_get @global[0] use_direct_list 1)
	USE_PROXY_LIST=$(config_n_get @global[0] use_proxy_list 1)
	USE_BLOCK_LIST=$(config_n_get @global[0] use_block_list 1)
	USE_GFW_LIST=$(config_n_get @global[0] use_gfw_list 1)
	CHN_LIST=$(config_n_get @global[0] chn_list direct)
	TCP_PROXY_MODE=$(config_n_get @global[0] tcp_proxy_mode proxy)
	UDP_PROXY_MODE=$(config_n_get @global[0] udp_proxy_mode proxy)
	[ "${TCP_PROXY_MODE}" != "disable" ] && TCP_PROXY_MODE="proxy"
	[ "${UDP_PROXY_MODE}" != "disable" ] && UDP_PROXY_MODE="proxy"
	LOCALHOST_PROXY=$(config_n_get @global[0] localhost_proxy 1)
	[ "${LOCALHOST_PROXY}" = 1 ] && {
		LOCALHOST_TCP_PROXY_MODE=$TCP_PROXY_MODE
		LOCALHOST_UDP_PROXY_MODE=$UDP_PROXY_MODE
	}
	CLIENT_PROXY=$(config_n_get @global[0] client_proxy 1)
	DNS_SHUNT=$(config_n_get @global[0] dns_shunt dnsmasq)
	[ -z "$(first_type $DNS_SHUNT)" ] && DNS_SHUNT="dnsmasq"
	DNS_MODE=$(config_n_get @global[0] dns_mode tcp)
	[ "$DNS_SHUNT" = "smartdns" ] && DNS_MODE=$(config_n_get @global[0] smartdns_dns_mode socks)
	REMOTE_DNS=$(normalize_dns "$(config_n_get @global[0] remote_dns 1.1.1.1)")
	USE_DEFAULT_DNS=$(config_n_get @global[0] use_default_dns direct)
	FILTER_PROXY_IPV6=$(config_n_get @global[0] filter_proxy_ipv6 0)
	DNS_REDIRECT=$(config_n_get @global[0] dns_redirect 1)

	REDIRECT_LIST="socks ss-rust ssr sing-box xray naiveproxy hysteria2"
	TPROXY_LIST="socks ss-rust ssr sing-box xray hysteria2"

	NEXT_DNS_LISTEN_PORT=$(get_new_port 15353 tcp,udp)
	TUN_DNS="127.0.0.1#${NEXT_DNS_LISTEN_PORT}"
	DNS_CACHE=0
	DIRECT_DNS_QUERY_STRATEGY="UseIP"
	REMOTE_DNS_QUERY_STRATEGY="UseIP"
	[ "$FILTER_PROXY_IPV6" = "1" ] && REMOTE_DNS_QUERY_STRATEGY="UseIPv4"
	DNSMASQ_FILTER_PROXY_IPV6=${FILTER_PROXY_IPV6}

	IPT_APPEND_DNS=${LOCAL_DNS}

	DNSMASQ_CONF_DIR=/tmp/dnsmasq.d
	DEFAULT_DNSMASQ_CFGID="$(uci -q show "dhcp.@dnsmasq[0]" | awk 'NR==1 {split($0, conf, /[.=]/); print conf[2]}')"
	if [ -f "/var/etc/dnsmasq.conf.$DEFAULT_DNSMASQ_CFGID" ]; then
		DNSMASQ_CONF_DIR="$(awk -F '=' '/^conf-dir=/ {print $2}' "/var/etc/dnsmasq.conf.$DEFAULT_DNSMASQ_CFGID")"
		if [ -n "$DNSMASQ_CONF_DIR" ]; then
			DNSMASQ_CONF_DIR=${DNSMASQ_CONF_DIR%*/}
		else
			DNSMASQ_CONF_DIR="/tmp/dnsmasq.d"
		fi
	fi
	set_cache_var GLOBAL_DNSMASQ_CONF ${DNSMASQ_CONF_DIR}/dnsmasq-${CONFIG}.conf
	set_cache_var GLOBAL_DNSMASQ_CONF_PATH ${GLOBAL_ACL_PATH}/dnsmasq.d

	SMARTDNS_LOCAL_PORT=0
	SMARTDNS_DIRECT_DNS=
	if [ "$ENABLED_DEFAULT_ACL" = "1" ] && [ "$DNS_SHUNT" = "smartdns" ]; then
		# 显式列出空白字符，兼容未启用字符类支持的 BusyBox tr。
		SMARTDNS_DIRECT_DNS=$(config_n_get @global[0] smartdns_direct_dns | tr -s ' \t\r\n\v\f' '|' | sed 's/^|//;s/|$//')
		[ "$SMARTDNS_DIRECT_DNS" = "nil" ] && SMARTDNS_DIRECT_DNS=
		if [ -z "$SMARTDNS_DIRECT_DNS" ]; then
			SMARTDNS_DIRECT_DNS="$LOCAL_DNS"
		else
			local smartdns_single_dns="${SMARTDNS_DIRECT_DNS%%,*}"
			local smartdns_protocol=udp
			case "$smartdns_single_dns" in
				*://*)
					smartdns_protocol=$(printf '%s' "${smartdns_single_dns%%://*}" | tr 'A-Z' 'a-z')
					smartdns_single_dns="${smartdns_single_dns#*://}"
				;;
			esac
			if [ "${SMARTDNS_DIRECT_DNS#*|}" = "$SMARTDNS_DIRECT_DNS" ] && [ "$smartdns_protocol" = "udp" ]; then
				LOCAL_DNS=$(normalize_dns "$smartdns_single_dns" 53)
				local smartdns_host_ip="${SMARTDNS_DIRECT_DNS#*,}"
				[ "$smartdns_host_ip" != "$SMARTDNS_DIRECT_DNS" ] && [ -n "$smartdns_host_ip" ] && \
					LOCAL_DNS=$(normalize_dns "$smartdns_host_ip" "${LOCAL_DNS##*#}")
			else
				SMARTDNS_LOCAL_PORT=${NEXT_DNS_LISTEN_PORT}
				NEXT_DNS_LISTEN_PORT=$(expr $NEXT_DNS_LISTEN_PORT + 1)
				LOCAL_DNS="127.0.0.1#${SMARTDNS_LOCAL_PORT}"
			fi
		fi
		set_cache_var "LOCAL_DNS" "$LOCAL_DNS"
	fi
}

get_local_dns() {
	RESOLVFILE=/tmp/resolv.conf.d/resolv.conf.auto
	[ -f "${RESOLVFILE}" ] && [ -s "${RESOLVFILE}" ] || RESOLVFILE=/tmp/resolv.conf.auto

	ISP_DNS=$(grep -Eo "$IPv4_REGEX" "$RESOLVFILE" 2>/dev/null | grep -Ev '^(0\.0\.0\.0|127\.0\.0\.1)$' | awk '!seen[$0]++')
	ISP_DNS6=$(grep -Eo "$IPv6_REGEX" "$RESOLVFILE" 2>/dev/null | awk -F% '{print $1}' | grep -Ev '^::1$|^::$' | awk '!seen[$0]++')

	DEFAULT_DNS=$(uci show dhcp.@dnsmasq[0] | grep "\.server=" | awk -F '=' '{print $2}' | sed "s/'//g" | tr ' ' '\n' | grep -v "\/" | sed ':label;N;s/\n/,/;b label')
	[ -z "${DEFAULT_DNS}" ] && [ "$(echo $ISP_DNS | tr ' ' '\n' | wc -l)" -ge 1 ] && DEFAULT_DNS=$(echo -n $ISP_DNS | tr ' ' '\n' | tr '\n' ',' | sed 's/,$//')
	LOCAL_DNS="${DEFAULT_DNS:-223.5.5.5}"
	LOCAL_DNS="${LOCAL_DNS%%,*}"
}

get_local_dns

arg1=$1
shift
case $arg1 in
run_socks)
	run_socks "$@"
	;;
socks_node_switch)
	socks_node_switch "$@"
	;;
start)
	start "$@"
	;;
stop)
	stop "$@"
	;;
esac
