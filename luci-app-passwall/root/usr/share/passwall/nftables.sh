#!/bin/sh

DIR="$(cd "$(dirname "$0")" && pwd)"
MY_PATH=$DIR/nftables.sh
UTILS_PATH=$DIR/utils.sh
NFTABLE_NAME="inet passwall"
NFTSET_LOCAL="psw_local"
NFTSET_WAN="psw_wan"
NFTSET_LAN="psw_lan"
NFTSET_VPS="psw_vps"
NFTSET_SHUNT="psw_shunt"
NFTSET_GFW="psw_gfw"
NFTSET_CHN="psw_chn"
NFTSET_BLACK="psw_black"
NFTSET_WHITE="psw_white"
NFTSET_BLOCK="psw_block"

NFTSET_LOCAL6="psw_local6"
NFTSET_WAN6="psw_wan6"
NFTSET_LAN6="psw_lan6"
NFTSET_VPS6="psw_vps6"
NFTSET_SHUNT6="psw_shunt6"
NFTSET_GFW6="psw_gfw6"
NFTSET_CHN6="psw_chn6"
NFTSET_BLACK6="psw_black6"
NFTSET_WHITE6="psw_white6"
NFTSET_BLOCK6="psw_block6"

# IPv4 static sets
#Keep the variable names consistent with those in `nft_rule_dual`\rule_update.lua
NFTSET_CHN_STATIC="${NFTSET_CHN}_static"
NFTSET_BLACK_STATIC="${NFTSET_BLACK}_static"
NFTSET_WHITE_STATIC="${NFTSET_WHITE}_static"
NFTSET_BLOCK_STATIC="${NFTSET_BLOCK}_static"
NFTSET_SHUNT_STATIC="${NFTSET_SHUNT}_static"

# IPv6 static sets
#Keep the variable names consistent with those in `nft_rule_dual`\rule_update.lua
NFTSET_CHN6_STATIC="${NFTSET_CHN6}_static"
NFTSET_BLACK6_STATIC="${NFTSET_BLACK6}_static"
NFTSET_WHITE6_STATIC="${NFTSET_WHITE6}_static"
NFTSET_BLOCK6_STATIC="${NFTSET_BLOCK6}_static"
NFTSET_SHUNT6_STATIC="${NFTSET_SHUNT6}_static"

# ASCII code for PSW1.Use whatever,just not the same.
# Keep the 0x00ff0000 field clear to avoid Tailscale connmark restoration.
FWMARK="0x50005731"

FWI=$(uci -q get firewall.passwall.path 2>/dev/null)
FAKE_IP="198.18.0.0/16"
FAKE_IP_6="2001:2::/48"

USE_GEOVIEW=0
EXCLUDE_VPSIP="^(0\.0\.0\.0|127\.0\.0\.1|1\.1\.1\.1|1\.1\.1\.2|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9)$"

factor() {
	local ports="$1"
	if [ -z "$1" ] || [ -z "$2" ] || [ "$ports" = "1:65535" ]; then
		echo ""
	# acl mac address
	elif echo "$1" | grep -qE '([A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}'; then
		echo "$2 {$1}"
	else
		ports=$(echo "$ports" | tr -d ' ' | sed 's/:/-/g' | tr ',' '\n' | awk '!a[$0]++' | grep -v '^$')
		[ -z "$ports" ] && { echo ""; return; }
		if echo "$ports" | grep -q '^1-65535$'; then
			echo ""
			return
		fi
		local port
		local port_list=""
		for port in $ports; do
			port_list="${port_list},$port"
		done
		port_list="${port_list#,}"
		echo "$2 {$port_list}"
	fi
}

insert_rule_before() {
	[ $# -ge 4 ] || {
		return 1
	}
	local table_name="${1}"; shift
	local chain_name="${1}"; shift
	local keyword="${1}"; shift
	local rule="${1}"; shift
	local default_index="${1}"; shift
	default_index=${default_index:-0}
	local _index=$(nft -a list chain $table_name $chain_name 2>/dev/null | grep "$keyword" | awk -F '# handle ' '{print$2}' | head -n 1 | awk '{print $1}')
	if [ -z "${_index}" ] && [ "${default_index}" = "0" ]; then
		nft "add rule $table_name $chain_name $rule"
	else
		if [ -z "${_index}" ]; then
			_index=${default_index}
		fi
		nft "insert rule $table_name $chain_name position $_index $rule"
	fi
}

insert_rule_after() {
	[ $# -ge 4 ] || {
		return 1
	}
	local table_name="${1}"; shift
	local chain_name="${1}"; shift
	local keyword="${1}"; shift
	local rule="${1}"; shift
	local default_index="${1}"; shift
	default_index=${default_index:-0}
	local _index=$(nft -a list chain $table_name $chain_name 2>/dev/null | grep "$keyword" | awk -F '# handle ' '{print$2}' | head -n 1 | awk '{print $1}')
	if [ -z "${_index}" ] && [ "${default_index}" = "0" ]; then
		nft "add rule $table_name $chain_name $rule"
	else
		if [ -z "${_index}" ]; then
			_index=${default_index}
		fi
		nft "add rule $table_name $chain_name position $_index $rule"
	fi
}

RULE_LAST_INDEX() {
	[ $# -ge 3 ] || {
		log_i18n 1 "Incorrect index listing method (%s), execution terminated!" "nftables"
		return 1
	}
	local table_name="${1}"; shift
	local chain_name="${1}"; shift
	local keyword="${1}"; shift
	local default="${1:-0}"; shift
	local _index=$(nft -a list chain $table_name $chain_name 2>/dev/null | grep "$keyword" | awk -F '# handle ' '{print$2}' | head -n 1 | awk '{print $1}')
	echo "${_index:-${default}}"
}

nft_rule() {
	if [ -n "${NFT_ATOMIC_BATCH:-}" ]; then
		printf '%s\n' "$*" >> "$NFT_ATOMIC_BATCH"
	else
		nft "$@"
	fi
}

proxy_sink() {
	local action="$1" name="PSW_SINK_$2" prefix="$3"
	if [ "${RELOAD_BLACKHOLE:-0}" != "1" ]; then
		printf '%s' "${prefix}${action}"
		return
	fi
	if ! grep -Fxq "$name" "$TMP_PATH/psw_sinks" 2>/dev/null; then
		printf '%s\n' "$name" >> "$TMP_PATH/psw_sinks"
		nft_rule "add chain $NFTABLE_NAME $name" >/dev/null
		nft_rule "flush chain $NFTABLE_NAME $name" >/dev/null
		if [ "$2" = "ICMP" ]; then
			nft_rule "add rule $NFTABLE_NAME $name counter $action" >/dev/null
		else
			nft_rule "add rule $NFTABLE_NAME $name meta l4proto { tcp, udp } counter $action" >/dev/null
		fi
	fi
	printf '%s' "${prefix}jump $name"
}

REDIRECT() {
	if [ -z "${1:-}" ]; then
		proxy_sink "redirect" "ICMP" "counter "
		return
	fi
	case "${2:-}" in
		TPROXY) proxy_sink "tproxy to :$1" "TPROXY_$1" "counter meta mark ${FWMARK} " ;;
		TPROXY4) proxy_sink "tproxy ip to :$1" "TPROXY4_$1" "counter meta mark ${FWMARK} " ;;
		TPROXY6) proxy_sink "tproxy ip6 to :$1" "TPROXY6_$1" "counter meta mark ${FWMARK} " ;;
		*) proxy_sink "redirect to :$1" "REDIR_$1" "counter " ;;
	esac
}

gen_nft_tables() {
	nft -f - <<-EOF
	table $NFTABLE_NAME {
		chain dstnat {
			type nat hook prerouting priority dstnat - 1; policy accept;
		}
		chain mangle_prerouting {
			type filter hook prerouting priority mangle - 1; policy accept;
		}
		chain mangle_output {
			type route hook output priority mangle - 1; policy accept;
		}
		chain nat_output {
			type nat hook output priority -1; policy accept;
		}
	}
	EOF
}

nft_rule_dual() {
	local chain_name="${1}"
	local match_condition="${2}"
	local target_set="${3}"
	local final_action="${4}"
	# 第5个参数是为 ACL 复用 NFTSET_BLACK_STATIC 准备的
	nft_rule "add rule $NFTABLE_NAME $chain_name $match_condition @${target_set} ${final_action}"
	local static_set="${5:-${target_set}_static}"
	nft_rule "add rule $NFTABLE_NAME $chain_name $match_condition @${static_set} ${final_action}"
}

# Avoid terminal stdin or open-ended pipes to prevent hanging.
insert_nftset() {
	local nftset_name="${1}"; shift
	[ -n "$nftset_name" ] || return 0

	awk -v n="$nftset_name" -v t="$NFTABLE_NAME" '
		BEGIN {
			RS = "[ \t\n\r]+"
			ORS = ""
		}
		$0 != "" {
			if (!first) {
				printf "add element %s %s { \n", t, n
				first = 1
			} else {
				print ",\n"
			}
			printf " %s", $0
		}
		END {
			if (first) {
				print "\n }\n"
			}
		}' | nft -f -
}

dns_nftsets_need_interval() {
	[ "$ENABLED_DEFAULT_ACL" = "1" ] && [ "$DNS_SHUNT" = "chinadns-ng" ] && return 0
	[ "$ENABLED_ACLS" = "1" ] && [ -n "$(first_type chinadns-ng)" ] || return 1

	local config section node tcp_ports udp_ports
	# Keep the interval format if we cannot read the ACL configuration.
	config=$(uci -q show "$CONFIG") || return 0
	# Like acl_app(), only consider ACLs with their own DNS instance.
	for section in $(printf '%s\n' "$config" | awk -F '[.=]' 'NF == 3 && $3 == "acl_rule" { print $2 }'); do
		[ "$(config_n_get "$section" enabled)" = "1" ] || continue
		[ "$(config_n_get "$section" dns_shunt)" = "chinadns-ng" ] || continue
		[ "$(config_n_get "$section" use_global_config 0)" != "1" ] || continue
		node=$(config_n_get "$section" node)
		[ -n "$node" ] && [ "$node" != "default" ] || continue
		case "$(config_get_type "$node")" in
			nodes|socks) ;;
			*) continue ;;
		esac
		tcp_ports=$(config_n_get "$section" tcp_no_redir_ports "$TCP_NO_REDIR_PORTS")
		udp_ports=$(config_n_get "$section" udp_no_redir_ports "$UDP_NO_REDIR_PORTS")
		has_1_65535 "$tcp_ports" && has_1_65535 "$udp_ports" && continue
		return 0
	done
	return 1
}

# Set the action and flags in the calling gen_nftset() scope.
dns_nftset_plan() {
	local name="$1" existing has_interval=0
	if existing=$(nft -t list set $NFTABLE_NAME "$name" 2>/dev/null); then
		action=keep
	else
		action=create
	fi
	# Cache the DNS mode decision for the remaining sets.
	if [ -z "${dns_nftset_flags:-}" ]; then
		dns_nftset_flags="timeout"
		dns_nftsets_need_interval && dns_nftset_flags="interval, timeout"
	fi
	flags="$dns_nftset_flags"
	[ "$action" = "keep" ] || return 0
	if printf '%s\n' "$existing" | grep -Eq '^[[:space:]]*flags[[:space:]]+([^,]+,[[:space:]]*)*interval([[:space:],]|$)'; then
		has_interval=1
	fi
	case "$flags:$has_interval" in
		interval,*:0|timeout:1) action=replace ;;
	esac
}

gen_nftset() {
	local name="$1" ip_type="$2" timeout="$3"
	if [ "$timeout" = "0" ]; then
		nft -t list set $NFTABLE_NAME "$name" >/dev/null 2>&1 ||
			nft "add set $NFTABLE_NAME $name { type $ip_type; flags interval; auto-merge; }"
		return $?
	fi

	local action flags
	dns_nftset_plan "$name"
	[ "$action" = "keep" ] && return 0
	local definition="{ type $ip_type; flags $flags; timeout $timeout; gc-interval 1h; }"
	case "$action" in
		create) nft "add set $NFTABLE_NAME $name $definition" ;;
		replace)
			# Set flags cannot be changed in place. Replace the set atomically.
			if [ "${RELOAD_BLACKHOLE:-0}" = "1" ] && nft list chain $NFTABLE_NAME PSW_RULE >/dev/null 2>&1; then
				grep -Fxq "delete set $NFTABLE_NAME $name" "$TMP_PATH/atomic_set_replace.nft" 2>/dev/null ||
					cat >> "$TMP_PATH/atomic_set_replace.nft" <<-EOF
					delete set $NFTABLE_NAME $name
					create set $NFTABLE_NAME $name $definition
					EOF
			else
				nft -f - <<-EOF
				delete set $NFTABLE_NAME $name
				create set $NFTABLE_NAME $name $definition
				EOF
			fi
			;;
	esac
}

get_jump_nft() {
	case "$1" in
	direct)
		echo "mark != ${FWMARK} counter return"
		;;
	proxy)
		if [ -n "$2" ] && [ -n "$(echo $2 | grep "^counter")" ]; then
			echo "$2"
		else
			echo "$(REDIRECT $2 $3)"
		fi
		;;
	esac
}

load_acl() {
	{ [ "$ENABLED_ACLS" = "1" ] || { [ "$ENABLED_DEFAULT_ACL" = "1" ] && [ "$CLIENT_PROXY" = "1" ]; }; } && log_i18n 1 "Access Control:"
	[ "$ENABLED_ACLS" = 1 ] && {
		[ "$ACL_APP_STARTED" = "1" ] || acl_app
		for sid in $(ls -F ${TMP_ACL_PATH} | grep '/$' | awk -F '/' '{print $1}' | grep -v 'default'); do
			eval "$(uci -q show "${CONFIG}.${sid}" | cut -d'.' -sf 3-)"

			mode=${mode:-0}
			tcp_no_redir_ports=${tcp_no_redir_ports:-default}
			udp_no_redir_ports=${udp_no_redir_ports:-default}
			use_global_config=${use_global_config:-0}
			tcp_proxy_drop_ports=${tcp_proxy_drop_ports:-default}
			udp_proxy_drop_ports=${udp_proxy_drop_ports:-default}
			tcp_redir_ports=${tcp_redir_ports:-default}
			udp_redir_ports=${udp_redir_ports:-default}
			use_direct_list=${use_direct_list:-1}
			use_proxy_list=${use_proxy_list:-1}
			use_block_list=${use_block_list:-1}
			use_gfw_list=${use_gfw_list:-1}
			chn_list=${chn_list:-direct}
			tcp_proxy_mode=${tcp_proxy_mode:-proxy}
			udp_proxy_mode=${udp_proxy_mode:-proxy}
			[ "$mode" = "0" ] && {
				tcp_no_redir_ports="1:65535"
				udp_no_redir_ports="1:65535"
			}
			[ "$tcp_no_redir_ports" = "default" ] && tcp_no_redir_ports=$TCP_NO_REDIR_PORTS
			[ "$udp_no_redir_ports" = "default" ] && udp_no_redir_ports=$UDP_NO_REDIR_PORTS
			[ "$tcp_proxy_drop_ports" = "default" ] && tcp_proxy_drop_ports=$TCP_PROXY_DROP_PORTS
			[ "$udp_proxy_drop_ports" = "default" ] && udp_proxy_drop_ports=$UDP_PROXY_DROP_PORTS
			[ "$tcp_redir_ports" = "default" ] && tcp_redir_ports=$TCP_REDIR_PORTS
			[ "$udp_redir_ports" = "default" ] && udp_redir_ports=$UDP_REDIR_PORTS

			[ "$node" = "default" ] && use_global_config=1
			[ -n "$(get_cache_var "ACL_${sid}_node")" ] && node=$(get_cache_var "ACL_${sid}_node")
			[ -n "$(get_cache_var "ACL_${sid}_redir_port")" ] && {
				tcp_port=$(get_cache_var "ACL_${sid}_redir_port")
				udp_port=$tcp_port
			}
			[ -n "$(get_cache_var "ACL_${sid}_dns_port")" ] && dns_redirect_port=$(get_cache_var "ACL_${sid}_dns_port")
			[ -n "$(get_cache_var "ACL_${sid}_fakedns")" ] && use_fakedns=$(get_cache_var "ACL_${sid}_fakedns")

			[ "$use_global_config" = "1" ] && unset node

			[ -n "$node" ] && {
				if [ "$(config_get_type $node)" = "socks" ]; then
					node_remark="$(i18n "Socks configuration (port %s)" "$(config_n_get $node port)")"
				else
					node_remark=$(config_n_get $node remarks)
				fi
			}
			use_shunt_node=0
			[ -n "$node" ] && [ "$(config_n_get $node protocol)" = "_shunt" ] && use_shunt_node=1

			[ "${use_global_config}" = "1" ] && {
				if [ "$(config_get_type $NODE)" = "socks" ]; then
					node_remark="$(i18n "Socks configuration (port %s)" "$(config_n_get $NODE port)")"
				else
					node_remark=$(config_n_get $NODE remarks)
				fi
				use_direct_list=${USE_DIRECT_LIST}
				use_proxy_list=${USE_PROXY_LIST}
				use_block_list=${USE_BLOCK_LIST}
				use_gfw_list=${USE_GFW_LIST}
				chn_list=${CHN_LIST}
				tcp_proxy_mode=${TCP_PROXY_MODE}
				udp_proxy_mode=${UDP_PROXY_MODE}
				use_shunt_node=${USE_SHUNT_NODE}
				dns_redirect_port=${DNS_REDIRECT_PORT}
				black_set_name=${NFTSET_BLACK}
				black6_set_name=${NFTSET_BLACK6}
				gfw_set_name=${NFTSET_GFW}
				gfw6_set_name=${NFTSET_GFW6}
				shunt_set_name=${NFTSET_SHUNT}
				shunt_set_name_static=${NFTSET_SHUNT_STATIC}
				shunt6_set_name=${NFTSET_SHUNT6}
				shunt6_set_name_static=${NFTSET_SHUNT6_STATIC}
				use_fakedns=${USE_FAKEDNS}
			}

			# 共享全局配置的 ACL 已继承防火墙的中国列表策略。
			local shunt_geoip_exclude='^geoip:private'
			if [ "$use_shunt_node" = "1" ] && [ "$use_gfw_list" = "1" ] && [ "$chn_list" = "0" ] &&
				[ "$tcp_proxy_mode" = "disable" ] && [ "$udp_proxy_mode" = "disable" ]; then
				chn_list=direct
				shunt_geoip_exclude='^geoip:private|^geoip:cn[[:space:]]*$'
			fi

			_acl_list=${TMP_ACL_PATH}/${sid}/source_list

			for i in $(cat $_acl_list); do
				local _ipt_source _ipv4
				local msg
				if [ -n "${interface}" ]; then
					local gateway device
					network_get_gateway gateway "${interface}"
					network_get_device device "${interface}"
					# network_get_device returns empty for non-UP interfaces (e.g. auto='0').
					# Try ubus directly, then check if the name is a kernel device.
					[ -z "${device}" ] && device=$(ubus call "network.interface.${interface}" status 2>/dev/null | jsonfilter -e '@.device' 2>/dev/null)
					[ -z "${device}" ] && [ -d "/sys/class/net/${interface}" ] && device="${interface}"
					[ -z "${device}" ] && device="${interface}"
					_ipt_source="iifname ${device} "
					msg="$(i18n "Source iface [%s]," "${device}")"
				else
					msg="$(i18n "Source iface [%s]," "$(i18n "All")")"
				fi
				if [ -n "$(echo ${i} | grep '^iprange:')" ]; then
					_iprange=$(echo ${i} | sed 's#iprange:##g')
					_ipt_source=$(factor ${_iprange} "${_ipt_source}ip saddr")
					msg="${msg}$(i18n "IP range [%s]," "${_iprange}")"
					_ipv4="1"
					unset _iprange
				elif [ -n "$(echo ${i} | grep '^ipset:')" ]; then
					_ipset=$(echo ${i} | sed 's#ipset:##g')
					_ipt_source="${_ipt_source}ip saddr @${_ipset}"
					msg="${msg}Nftset$(i18n "[%s]," "${_ipset}")"
					unset _ipset
				elif [ -n "$(echo ${i} | grep '^ip:')" ]; then
					_ip=$(echo ${i} | sed 's#ip:##g')
					_ipt_source=$(factor ${_ip} "${_ipt_source}ip saddr")
					msg="${msg}IP$(i18n "[%s]," "${_ip}")"
					_ipv4="1"
					unset _ip
				elif [ -n "$(echo ${i} | grep '^mac:')" ]; then
					_mac=$(echo ${i} | sed 's#mac:##g')
					_ipt_source=$(factor ${_mac} "${_ipt_source}ether saddr")
					msg="${msg}MAC$(i18n "[%s]," "${_mac}")"
					unset _mac
				elif [ -n "$(echo ${i} | grep '^any')" ]; then
					msg="${msg}$(i18n "All device,")"
				else
					continue
				fi
				msg="$(i18n "[%s]," "${remarks}")${msg}"

				[ "$tcp_no_redir_ports" != "disable" ] && {
					if ! has_1_65535 "$tcp_no_redir_ports"; then
						nft_rule "add rule $NFTABLE_NAME $nft_prerouting_chain ${_ipt_source} ip protocol tcp $(factor $tcp_no_redir_ports "tcp dport") counter return comment \"$remarks\""
						[ "$_ipv4" != "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 ${_ipt_source} meta l4proto tcp $(factor $tcp_no_redir_ports "tcp dport") counter return comment \"$remarks\""
						log 2 "${msg}$(i18n "not proxy %s port [%s]" "TCP" "${tcp_no_redir_ports}")"
					else
						#结束时会return，无需加多余的规则。
						unset tcp_port
						log 2 "${msg}$(i18n "not proxy all %s" "TCP")"
					fi
				}

				[ "$udp_no_redir_ports" != "disable" ] && {
					if ! has_1_65535 "$udp_no_redir_ports"; then
						nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ${_ipt_source} $(factor $udp_no_redir_ports "udp dport") counter return comment \"$remarks\""
						[ "$_ipv4" != "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ${_ipt_source} $(factor $udp_no_redir_ports "udp dport") counter return comment \"$remarks\"" 2>/dev/null
						log 2 "${msg}$(i18n "not proxy %s port [%s]" "UDP" "${udp_no_redir_ports}")"
					else
						#结束时会return，无需加多余的规则。
						unset udp_port
						log 2 "${msg}$(i18n "not proxy all %s" "UDP")"
					fi
				}

				local dns_redirect
				[ $(config_n_get @global[0] dns_redirect "1") = "1" ] && dns_redirect=53
				if ([ -n "$tcp_port" ] && [ -n "${tcp_proxy_mode}" ]) || ([ -n "$udp_port" ] && [ -n "${udp_proxy_mode}" ]); then
					[ "${use_proxy_list}" = "1" ] && {
						[ "${use_global_config}" = "0" ] && {
							black_set_name="psw_${sid}_black"
							black6_set_name="psw_${sid}_black6"
							gen_nftset $black_set_name ipv4_addr "2d"
							gen_nftset $black6_set_name ipv6_addr "2d"
						}
					}
					[ "${use_gfw_list}" = "1" ] && {
						[ "${use_global_config}" = "0" ] && {
							gfw_set_name="psw_${sid}_gfw"
							gfw6_set_name="psw_${sid}_gfw6"
							gen_nftset $gfw_set_name ipv4_addr "2d"
							gen_nftset $gfw6_set_name ipv6_addr "2d"
						}
					}
					[ "${use_shunt_node}" = "1" ] && {
						[ "${use_global_config}" = "0" ] && {
							shunt_set_name="psw_${sid}_shunt"
							shunt_set_name_static="psw_${sid}_shunt_static"
							shunt6_set_name="psw_${sid}_shunt6"
							shunt6_set_name_static="psw_${sid}_shunt6_static"
							gen_nftset $shunt_set_name ipv4_addr "2d"
							gen_nftset $shunt_set_name_static ipv4_addr 0
							gen_nftset $shunt6_set_name ipv6_addr "2d"
							gen_nftset $shunt6_set_name_static ipv6_addr 0
							# 预加载分流规则 ip 到 nftset
							local GEOIP_CODE=""
							local shunt_ids=$(uci show $CONFIG | grep "=shunt_rules" | awk -F '.' '{print $2}' | awk -F '=' '{print $1}')
							local shunt_group=$(config_n_get $node shunt_group)
							local shunt_id
							for shunt_id in $shunt_ids; do
								[ "${shunt_group}" != "$(config_n_get ${shunt_id} group)" ] && continue
								config_n_get $shunt_id ip_list | sed 's/#.*//' | grep -E "$IPv4_REGEX" | insert_nftset $shunt_set_name_static
								config_n_get $shunt_id ip_list | sed 's/#.*//' | grep -E "$IPv6_REGEX" | insert_nftset $shunt6_set_name_static
								[ "$USE_GEOVIEW" = "1" ] && {
									local geoip_code=$(config_n_get $shunt_id ip_list | tr -s "\r\n" "\n" | sed -e "/^$/d" | grep -E "^geoip:" | grep -Eiv "$shunt_geoip_exclude" | sed -E 's/^geoip:(.*)/\1/' | sed ':a;N;$!ba;s/\n/,/g')
									[ -n "$geoip_code" ] && GEOIP_CODE="${GEOIP_CODE:+$GEOIP_CODE,}$geoip_code"
								}
							done
							if [ -n "$GEOIP_CODE" ]; then
								get_geoip $GEOIP_CODE ipv4 | insert_nftset $shunt_set_name_static
								get_geoip $GEOIP_CODE ipv6 | insert_nftset $shunt6_set_name_static
							fi
						}
					}
					[ -n "${dns_redirect_port}" ] && dns_redirect=${dns_redirect_port}
				else
					[ -n "${DIRECT_DNSMASQ_PORT}" ] && dns_redirect=${DIRECT_DNSMASQ_PORT}
				fi

				if [ -n "$dns_redirect" ]; then
					nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ${_ipt_source} udp dport 53 counter return comment \"$remarks\""
					nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol tcp ${_ipt_source} tcp dport 53 counter return comment \"$remarks\""
					nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ${_ipt_source} udp dport 53 counter return comment \"$remarks\""
					nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp ${_ipt_source} tcp dport 53 counter return comment \"$remarks\""
					local dns_action="counter redirect to :$dns_redirect"
					[ "$dns_redirect" = "53" ] || dns_action="$(REDIRECT "$dns_redirect")"
					nft_rule "add rule $NFTABLE_NAME PSW_DNS meta l4proto udp ${_ipt_source} udp dport 53 ${dns_action} comment \"$remarks\""
					nft_rule "add rule $NFTABLE_NAME PSW_DNS meta l4proto tcp ${_ipt_source} tcp dport 53 ${dns_action} comment \"$remarks\""
					[ -z "$(get_cache_var "ACL_${sid}_default")" ] && log 2 "${msg}$(i18n "DNS will redirected to the dedicated DNS server [%s]." "${dns_redirect}")"
				fi

				[ -n "$tcp_port" ] || [ -n "$udp_port" ] && {
					[ "${use_block_list}" = "1" ] && nft_rule_dual "PSW_MANGLE" "${_ipt_source} ip daddr" "$NFTSET_BLOCK" "counter reject comment \"$remarks\""
					[ "${use_block_list}" = "1" ] && [ -z "${is_tproxy}" ] && nft_rule_dual "PSW_NAT" "${_ipt_source} ip daddr" "$NFTSET_BLOCK" "counter reject comment \"$remarks\""
					[ "${use_direct_list}" = "1" ] && nft_rule_dual "PSW_MANGLE" "${_ipt_source} ip daddr" "$NFTSET_WHITE" "counter return comment \"$remarks\""
					[ "${use_direct_list}" = "1" ] && [ -z "${is_tproxy}" ] && nft_rule_dual "PSW_NAT" "${_ipt_source} ip daddr" "$NFTSET_WHITE" "counter return comment \"$remarks\""
					[ "$PROXY_IPV6" = "1" ] && [ "$_ipv4" != "1" ] && {
						[ "${use_block_list}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "${_ipt_source} ip6 daddr" "$NFTSET_BLOCK6" "counter reject comment \"$remarks\""
						[ "${use_direct_list}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "${_ipt_source} ip6 daddr" "$NFTSET_WHITE6" "counter return comment \"$remarks\""
					}

					[ "$tcp_proxy_drop_ports" != "disable" ] && {
						[ "$PROXY_IPV6" = "1" ] && [ "$_ipv4" != "1" ] && {
							[ "${use_fakedns}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") ip6 daddr $FAKE_IP_6 counter reject comment \"$remarks\"" 2>/dev/null
							[ "${use_proxy_list}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") ip6 daddr" "$black6_set_name" "counter reject comment \"$remarks\"" "$NFTSET_BLACK6_STATIC" 2>/dev/null
							[ "${use_gfw_list}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") ip6 daddr @$gfw6_set_name counter reject comment \"$remarks\"" 2>/dev/null
							[ "${chn_list}" != "0" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${chn_list} "counter reject") comment \"$remarks\"" 2>/dev/null
							[ "${use_shunt_node}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") ip6 daddr" "$shunt6_set_name" "counter reject comment \"$remarks\"" 2>/dev/null
							[ "${tcp_proxy_mode}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") counter reject comment \"$remarks\"" 2>/dev/null
						}
						[ "${use_fakedns}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_prerouting_chain ip protocol tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") ip daddr $FAKE_IP counter reject comment \"$remarks\""
						[ "${use_proxy_list}" = "1" ] && nft_rule_dual "$nft_prerouting_chain" "ip protocol tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") ip daddr" "$black_set_name" "counter reject comment \"$remarks\"" "$NFTSET_BLACK_STATIC"
						[ "${use_gfw_list}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_prerouting_chain ip protocol tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") ip daddr @$gfw_set_name counter reject comment \"$remarks\""
						[ "${chn_list}" != "0" ] && nft_rule_dual "$nft_prerouting_chain" "ip protocol tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${chn_list} "counter reject") comment \"$remarks\""
						[ "${use_shunt_node}" = "1" ] && nft_rule_dual "$nft_prerouting_chain" "ip protocol tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") ip daddr" "$shunt_set_name" "counter reject comment \"$remarks\""
						[ "${tcp_proxy_mode}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME $nft_prerouting_chain ip protocol tcp ${_ipt_source} $(factor $tcp_proxy_drop_ports "tcp dport") counter reject comment \"$remarks\""
						log_i18n 2 "%sBlock proxied %s ports [%s]" "${msg}" "TCP" "${tcp_proxy_drop_ports}"
					}

					[ "$udp_proxy_drop_ports" != "disable" ] && {
						[ "$PROXY_IPV6" = "1" ] && [ "$_ipv4" != "1" ] && {
							[ "${use_fakedns}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") ip6 daddr $FAKE_IP_6 counter reject comment \"$remarks\"" 2>/dev/null
							[ "${use_proxy_list}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") ip6 daddr" "$black6_set_name" "counter reject comment \"$remarks\"" "$NFTSET_BLACK6_STATIC" 2>/dev/null
							[ "${use_gfw_list}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") ip6 daddr @$gfw6_set_name counter reject comment \"$remarks\"" 2>/dev/null
							[ "${chn_list}" != "0" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${chn_list} "counter reject") comment \"$remarks\"" 2>/dev/null
							[ "${use_shunt_node}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") ip6 daddr" "$shunt6_set_name" "counter reject comment \"$remarks\"" 2>/dev/null
							[ "${udp_proxy_mode}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") counter reject comment \"$remarks\"" 2>/dev/null
						}
						[ "${use_fakedns}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") ip daddr $FAKE_IP counter reject comment \"$remarks\"" 2>/dev/null
						[ "${use_proxy_list}" = "1" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") ip daddr" "$black_set_name" "counter reject comment \"$remarks\"" "$NFTSET_BLACK_STATIC" 2>/dev/null
						[ "${use_gfw_list}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") ip daddr @$gfw_set_name counter reject comment \"$remarks\"" 2>/dev/null
						[ "${chn_list}" != "0" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${chn_list} "counter reject") comment \"$remarks\"" 2>/dev/null
						[ "${use_shunt_node}" = "1" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") ip daddr" "$shunt_set_name" "counter reject comment \"$remarks\"" 2>/dev/null
						[ "${udp_proxy_mode}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ${_ipt_source} $(factor $udp_proxy_drop_ports "udp dport") counter reject comment \"$remarks\"" 2>/dev/null
						log_i18n 2 "%sBlock proxied %s ports [%s]" "${msg}" "UDP" "${udp_proxy_drop_ports}"
					}
				}

				[ -n "$tcp_port" ] && {
					if [ -n "${tcp_proxy_mode}" ]; then
						msg2="${msg}$(i18n "Use the %s node [%s]" "TCP" "$node_remark")"
						if [ -n "${is_tproxy}" ]; then
							msg2="${msg2}(TPROXY:${tcp_port})"
							nft_chain="PSW_MANGLE"
							nft_j="counter jump PSW_RULE"
						else
							msg2="${msg2}(REDIRECT:${tcp_port})"
							nft_chain="PSW_NAT"
							nft_j="$(REDIRECT $tcp_port)"
						fi

						[ "$accept_icmp" = "1" ] && {
							[ "${use_direct_list}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "ip protocol icmp ${_ipt_source} ip daddr" "$NFTSET_WHITE" "counter return comment \"$remarks\""
							[ "${use_fakedns}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip protocol icmp ${_ipt_source} ip daddr $FAKE_IP $(REDIRECT) comment \"$remarks\""
							[ "${use_proxy_list}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "ip protocol icmp ${_ipt_source} ip daddr" "$black_set_name" "$(REDIRECT) comment \"$remarks\"" "$NFTSET_BLACK_STATIC"
							[ "${use_gfw_list}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip protocol icmp ${_ipt_source} ip daddr @$gfw_set_name $(REDIRECT) comment \"$remarks\""
							[ "${chn_list}" != "0" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "ip protocol icmp ${_ipt_source} ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${chn_list}) comment \"$remarks\""
							[ "${use_shunt_node}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "ip protocol icmp ${_ipt_source} ip daddr" "$shunt_set_name" "$(REDIRECT) comment \"$remarks\""
							[ "${tcp_proxy_mode}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip protocol icmp ${_ipt_source} $(REDIRECT) comment \"$remarks\""
							nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip protocol icmp ${_ipt_source} return comment \"$remarks\""
						}

						[ "$accept_icmpv6" = "1" ] && [ "$PROXY_IPV6" = "1" ] && [ "$_ipv4" != "1" ] && {
							[ "${use_direct_list}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "meta l4proto icmpv6 ${_ipt_source} ip6 daddr" "$NFTSET_WHITE6" "counter return comment \"$remarks\"" 2>/dev/null
							[ "${use_fakedns}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT meta l4proto icmpv6 ${_ipt_source} ip6 daddr $FAKE_IP_6 $(REDIRECT) comment \"$remarks\"" 2>/dev/null
							[ "${use_proxy_list}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "meta l4proto icmpv6 ${_ipt_source} ip6 daddr" "$black6_set_name" "$(REDIRECT) comment \"$remarks\"" "$NFTSET_BLACK6_STATIC" 2>/dev/null
							[ "${use_gfw_list}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT meta l4proto icmpv6 ${_ipt_source} ip6 daddr @$gfw6_set_name $(REDIRECT) comment \"$remarks\"" 2>/dev/null
							[ "${chn_list}" != "0" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "meta l4proto icmpv6 ${_ipt_source} ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${chn_list}) comment \"$remarks\"" 2>/dev/null
							[ "${use_shunt_node}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "meta l4proto icmpv6 ${_ipt_source} ip6 daddr" "$shunt6_set_name" "$(REDIRECT) comment \"$remarks\"" 2>/dev/null
							[ "${tcp_proxy_mode}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT meta l4proto icmpv6 ${_ipt_source} $(REDIRECT) comment \"$remarks\"" 2>/dev/null
							nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT meta l4proto icmpv6 ${_ipt_source} return comment \"$remarks\"" 2>/dev/null
						}

						[ "${use_fakedns}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp ${_ipt_source} ip daddr $FAKE_IP ${nft_j} comment \"$remarks\""
						[ "${use_proxy_list}" = "1" ] && nft_rule_dual "$nft_chain" "ip protocol tcp ${_ipt_source} $(factor $tcp_redir_ports "tcp dport") ip daddr" "$black_set_name" "${nft_j} comment \"$remarks\"" "$NFTSET_BLACK_STATIC"
						[ "${use_gfw_list}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp ${_ipt_source} $(factor $tcp_redir_ports "tcp dport") ip daddr @$gfw_set_name ${nft_j} comment \"$remarks\""
						[ "${chn_list}" != "0" ] && nft_rule_dual "$nft_chain" "ip protocol tcp ${_ipt_source} $(factor $tcp_redir_ports "tcp dport") ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${chn_list} "${nft_j}") comment \"$remarks\""
						[ "${use_shunt_node}" = "1" ] && nft_rule_dual "$nft_chain" "ip protocol tcp ${_ipt_source} $(factor $tcp_redir_ports "tcp dport") ip daddr" "$shunt_set_name" "${nft_j} comment \"$remarks\""
						[ "${tcp_proxy_mode}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp ${_ipt_source} $(factor $tcp_redir_ports "tcp dport") ${nft_j} comment \"$remarks\""
						[ -n "${is_tproxy}" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp ${_ipt_source} $(REDIRECT $tcp_port TPROXY4) comment \"$remarks\""

						[ "$PROXY_IPV6" = "1" ] && [ "$_ipv4" != "1" ] && {
							[ "${use_fakedns}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp ${_ipt_source} ip6 daddr $FAKE_IP_6 counter jump PSW_RULE comment \"$remarks\""
							[ "${use_proxy_list}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp ${_ipt_source} $(factor $tcp_redir_ports "tcp dport") ip6 daddr" "$black6_set_name" "counter jump PSW_RULE comment \"$remarks\"" "$NFTSET_BLACK6_STATIC" 2>/dev/null
							[ "${use_gfw_list}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp ${_ipt_source} $(factor $tcp_redir_ports "tcp dport") ip6 daddr @$gfw6_set_name counter jump PSW_RULE comment \"$remarks\"" 2>/dev/null
							[ "${chn_list}" != "0" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp ${_ipt_source} $(factor $tcp_redir_ports "tcp dport") ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${chn_list} "counter jump PSW_RULE") comment \"$remarks\"" 2>/dev/null
							[ "${use_shunt_node}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp ${_ipt_source} $(factor $tcp_redir_ports "tcp dport") ip6 daddr" "$shunt6_set_name" "counter jump PSW_RULE comment \"$remarks\"" 2>/dev/null
							[ "${tcp_proxy_mode}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp ${_ipt_source} $(factor $tcp_redir_ports "tcp dport") counter jump PSW_RULE comment \"$remarks\"" 2>/dev/null
							nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp ${_ipt_source} $(REDIRECT $tcp_port TPROXY6) comment \"$remarks\"" 2>/dev/null
						}
					else
						msg2="$(i18n "%sBypass the proxy for %s" "${msg}" "TCP")"
					fi
					log 2 "${msg2}"
				}

				nft_rule "add rule $NFTABLE_NAME $nft_prerouting_chain ip protocol tcp ${_ipt_source} counter return comment \"$remarks\""
				[ "$_ipv4" != "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp ${_ipt_source} counter return comment \"$remarks\"" 2>/dev/null

				[ -n "$udp_port" ] && {
					if [ -n "${udp_proxy_mode}" ]; then
						msg2="${msg}$(i18n "Use the %s node [%s]" "UDP" "$node_remark")"
						msg2="${msg2}(TPROXY:${udp_port})"

						[ "${use_fakedns}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ${_ipt_source} ip daddr $FAKE_IP counter jump PSW_RULE comment \"$remarks\""
						[ "${use_proxy_list}" = "1" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp ${_ipt_source} $(factor $udp_redir_ports "udp dport") ip daddr" "$black_set_name" "counter jump PSW_RULE comment \"$remarks\"" "$NFTSET_BLACK_STATIC"
						[ "${use_gfw_list}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ${_ipt_source} $(factor $udp_redir_ports "udp dport") ip daddr @$gfw_set_name counter jump PSW_RULE comment \"$remarks\""
						[ "${chn_list}" != "0" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp ${_ipt_source} $(factor $udp_redir_ports "udp dport") ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${chn_list} "counter jump PSW_RULE") comment \"$remarks\""
						[ "${use_shunt_node}" = "1" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp ${_ipt_source} $(factor $udp_redir_ports "udp dport") ip daddr" "$shunt_set_name" "counter jump PSW_RULE comment \"$remarks\""
						[ "${udp_proxy_mode}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ${_ipt_source} $(factor $udp_redir_ports "udp dport") counter jump PSW_RULE comment \"$remarks\""
						nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ${_ipt_source} $(REDIRECT $udp_port TPROXY4) comment \"$remarks\""

						[ "$PROXY_IPV6" = "1" ] && [ "$_ipv4" != "1" ] && {
							[ "${use_fakedns}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ${_ipt_source} ip6 daddr $FAKE_IP_6 counter jump PSW_RULE comment \"$remarks\""
							[ "${use_proxy_list}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp ${_ipt_source} $(factor $udp_redir_ports "udp dport") ip6 daddr" "$black6_set_name" "counter jump PSW_RULE comment \"$remarks\"" "$NFTSET_BLACK6_STATIC" 2>/dev/null
							[ "${use_gfw_list}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ${_ipt_source} $(factor $udp_redir_ports "udp dport") ip6 daddr @$gfw6_set_name counter jump PSW_RULE comment \"$remarks\"" 2>/dev/null
							[ "${chn_list}" != "0" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp ${_ipt_source} $(factor $udp_redir_ports "udp dport") ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${chn_list} "counter jump PSW_RULE") comment \"$remarks\"" 2>/dev/null
							[ "${use_shunt_node}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp ${_ipt_source} $(factor $udp_redir_ports "udp dport") ip6 daddr" "$shunt6_set_name" "counter jump PSW_RULE comment \"$remarks\"" 2>/dev/null
							[ "${udp_proxy_mode}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ${_ipt_source} $(factor $udp_redir_ports "udp dport") counter jump PSW_RULE comment \"$remarks\"" 2>/dev/null
							nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ${_ipt_source} $(REDIRECT $udp_port TPROXY6) comment \"$remarks\"" 2>/dev/null
						}
					else
						msg2="$(i18n "%sBypass the proxy for %s" "${msg}" "UDP")"
					fi
					log 2 "${msg2}"
				}
				nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ${_ipt_source} counter return comment \"$remarks\""
				[ "$_ipv4" != "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ${_ipt_source} counter return comment \"$remarks\"" 2>/dev/null
				unset nft_chain nft_j _ipt_source msg msg2 _ipv4
			done
			unset enabled sid remarks sources use_global_config use_direct_list use_proxy_list use_block_list use_gfw_list chn_list tcp_proxy_mode udp_proxy_mode dns_redirect_port tcp_no_redir_ports udp_no_redir_ports tcp_proxy_drop_ports udp_proxy_drop_ports tcp_redir_ports udp_redir_ports node interface
			unset tcp_port udp_port node_remark _acl_list use_shunt_node dns_redirect use_fakedns
		done
	}

	[ "$ENABLED_DEFAULT_ACL" = 1 ] && [ "$CLIENT_PROXY" = 1 ] && {
		msg="$(i18n "[Default],") "
		[ "$TCP_NO_REDIR_PORTS" != "disable" ] && {
			nft_rule "add rule $NFTABLE_NAME $nft_prerouting_chain ip protocol tcp $(factor $TCP_NO_REDIR_PORTS "tcp dport") counter return comment \"默认\""
			nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp $(factor $TCP_NO_REDIR_PORTS "tcp dport") counter return comment \"默认\""
			if ! has_1_65535 "$TCP_NO_REDIR_PORTS"; then
				log 2 "${msg}$(i18n "not proxy %s port [%s]" "TCP" "${TCP_NO_REDIR_PORTS}")"
			else
				unset TCP_PROXY_MODE
				log 2 "${msg}$(i18n "not proxy all %s" "TCP")"
			fi
		}

		[ "$UDP_NO_REDIR_PORTS" != "disable" ] && {
			nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp $(factor $UDP_NO_REDIR_PORTS "udp dport") counter return comment \"默认\""
			nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp $(factor $UDP_NO_REDIR_PORTS "udp dport") counter return comment \"默认\""
			if ! has_1_65535 "$UDP_NO_REDIR_PORTS"; then
				log 2 "${msg}$(i18n "not proxy %s port [%s]" "UDP" "${UDP_NO_REDIR_PORTS}")"
			else
				unset UDP_PROXY_MODE
				log 2 "${msg}$(i18n "not proxy all %s" "UDP")"
			fi
		}

		local DNS_REDIRECT
		[ $(config_n_get @global[0] dns_redirect "1") = "1" ] && DNS_REDIRECT=53
		if [ -n "$NODE" ] && ([ -n "${TCP_PROXY_MODE}" ] || [ -n "${UDP_PROXY_MODE}" ]); then
			[ -n "${DNS_REDIRECT_PORT}" ] && DNS_REDIRECT=${DNS_REDIRECT_PORT}
		else
			[ -n "${DIRECT_DNSMASQ_PORT}" ] && DNS_REDIRECT=${DIRECT_DNSMASQ_PORT}
		fi

		if [ -n "$DNS_REDIRECT" ]; then
			nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp udp dport 53 counter return comment \"默认\""
			nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol tcp tcp dport 53 counter return comment \"默认\""
			nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp udp dport 53 counter return comment \"默认\""
			nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp tcp dport 53 counter return comment \"默认\""
			local dns_action="counter redirect to :${DNS_REDIRECT}"
			[ "$DNS_REDIRECT" = "53" ] || dns_action="$(REDIRECT "${DNS_REDIRECT}")"
			nft_rule "add rule $NFTABLE_NAME PSW_DNS meta l4proto udp udp dport 53 ${dns_action} comment \"默认\""
			nft_rule "add rule $NFTABLE_NAME PSW_DNS meta l4proto tcp tcp dport 53 ${dns_action} comment \"默认\""
			[ "$DNS_REDIRECT" = "53" ] || {
				log 2 "${msg}$(i18n "DNS will redirected to the dedicated DNS server [%s]." "${DNS_REDIRECT}")"
			}
		fi

		[ -n "${TCP_PROXY_MODE}" ] || [ -n "${UDP_PROXY_MODE}" ] && {
			[ "${USE_BLOCK_LIST}" = "1" ] && nft_rule_dual "PSW_MANGLE" "ip daddr" "$NFTSET_BLOCK" "counter reject comment \"默认\""
			[ "${USE_BLOCK_LIST}" = "1" ] && [ -z "${is_tproxy}" ] && nft_rule_dual "PSW_NAT" "ip daddr" "$NFTSET_BLOCK" "counter reject comment \"默认\""
			[ "${USE_DIRECT_LIST}" = "1" ] && nft_rule_dual "PSW_MANGLE" "ip daddr" "$NFTSET_WHITE" "counter return comment \"默认\""
			[ "${USE_DIRECT_LIST}" = "1" ] && [ -z "${is_tproxy}" ] && nft_rule_dual "PSW_NAT" "ip daddr" "$NFTSET_WHITE" "counter return comment \"默认\""
			[ "$PROXY_IPV6" = "1" ] && {
				[ "${USE_BLOCK_LIST}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "ip6 daddr" "$NFTSET_BLOCK6" "counter reject comment \"默认\""
				[ "${USE_DIRECT_LIST}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "ip6 daddr" "$NFTSET_WHITE6" "counter return comment \"默认\""
			}

			[ "$TCP_PROXY_DROP_PORTS" != "disable" ] && {
				[ "$PROXY_IPV6" = "1" ] && {
					[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") ip6 daddr $FAKE_IP_6 counter reject comment \"默认\""
					[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") ip6 daddr" "$NFTSET_BLACK6" "counter reject comment \"默认\""
					[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") ip6 daddr @$NFTSET_GFW6 counter reject comment \"默认\""
					[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${CHN_LIST} "counter reject") comment \"默认\""
					[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") ip6 daddr" "$NFTSET_SHUNT6" "counter reject comment \"默认\""
					[ "${TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject comment \"默认\""
				}

				[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_prerouting_chain ip protocol tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") ip daddr $FAKE_IP counter reject comment \"默认\""
				[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "$nft_prerouting_chain" "ip protocol tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") ip daddr" "$NFTSET_BLACK" "counter reject comment \"默认\""
				[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_prerouting_chain ip protocol tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") ip daddr @$NFTSET_GFW counter reject comment \"默认\""
				[ "${CHN_LIST}" != "0" ] && nft_rule_dual "$nft_prerouting_chain" "ip protocol tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${CHN_LIST} "counter reject") comment \"默认\""
				[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "$nft_prerouting_chain" "ip protocol tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") ip daddr" "$NFTSET_SHUNT" "counter reject comment \"默认\""
				[ "${TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME $nft_prerouting_chain ip protocol tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject comment \"默认\""
				log_i18n 2 "%sBlock proxied %s ports [%s]" "${msg}" "TCP" "${TCP_PROXY_DROP_PORTS}"
			}

			[ "$UDP_PROXY_DROP_PORTS" != "disable" ] && {
				[ "$PROXY_IPV6" = "1" ] && {
					[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") ip6 daddr $FAKE_IP_6 counter reject comment \"默认\""
					[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") ip6 daddr" "$NFTSET_BLACK6" "counter reject comment \"默认\""
					[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") ip6 daddr @$NFTSET_GFW6 counter reject comment \"默认\""
					[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${CHN_LIST} "counter reject") comment \"默认\""
					[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") ip6 daddr" "$NFTSET_SHUNT6" "counter reject comment \"默认\""
					[ "${UDP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject comment \"默认\""
				}
				[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") ip daddr $FAKE_IP counter reject comment \"默认\""
				[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") ip daddr" "$NFTSET_BLACK" "counter reject comment \"默认\""
				[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") ip daddr @$NFTSET_GFW counter reject comment \"默认\""
				[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${CHN_LIST} "counter reject") comment \"默认\""
				[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") ip daddr" "$NFTSET_SHUNT" "counter reject comment \"默认\""
				[ "${UDP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject comment \"默认\""
				log_i18n 2 "%sBlock proxied %s ports [%s]" "${msg}" "UDP" "${UDP_PROXY_DROP_PORTS}"
			}
		}

		#  加载TCP默认代理模式
		if [ -n "${TCP_PROXY_MODE}" ]; then
			[ -n "$NODE" ] && {
				if [ "$(config_get_type $NODE)" = "socks" ]; then
					msg2="${msg}$(i18n "Use the %s node [%s]" "TCP" "$(i18n "Socks configuration (port %s)" "$(config_n_get $NODE port)")")"
				else
					msg2="${msg}$(i18n "Use the %s node [%s]" "TCP" "$(config_n_get $NODE remarks)")"
				fi
				if [ -n "${is_tproxy}" ]; then
					msg2="${msg2}(TPROXY:${REDIR_PORT})"
					nft_chain="PSW_MANGLE"
					nft_j="counter jump PSW_RULE"
				else
					msg2="${msg2}(REDIRECT:${REDIR_PORT})"
					nft_chain="PSW_NAT"
					nft_j="$(REDIRECT $REDIR_PORT)"
				fi

				[ "$accept_icmp" = "1" ] && {
					[ "${USE_DIRECT_LIST}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "ip daddr" "$NFTSET_WHITE" "counter return comment \"默认\""
					[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip protocol icmp ip daddr $FAKE_IP $(REDIRECT) comment \"默认\""
					[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "ip protocol icmp ip daddr" "$NFTSET_BLACK" "$(REDIRECT) comment \"默认\""
					[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip protocol icmp ip daddr @$NFTSET_GFW $(REDIRECT) comment \"默认\""
					[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "ip protocol icmp ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${CHN_LIST}) comment \"默认\""
					[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "ip protocol icmp ip daddr" "$NFTSET_SHUNT" "$(REDIRECT) comment \"默认\""
					[ "${TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip protocol icmp $(REDIRECT) comment \"默认\""
					nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip protocol icmp return comment \"默认\""
				}

				[ "$accept_icmpv6" = "1" ] && [ "$PROXY_IPV6" = "1" ] && {
					[ "${USE_DIRECT_LIST}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "ip6 daddr" "$NFTSET_WHITE6" "counter return comment \"默认\""
					[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT meta l4proto icmpv6 ip6 daddr $FAKE_IP_6 $(REDIRECT) comment \"默认\""
					[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "meta l4proto icmpv6 ip6 daddr" "$NFTSET_BLACK6" "$(REDIRECT) comment \"默认\""
					[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT meta l4proto icmpv6 ip6 daddr @$NFTSET_GFW6 $(REDIRECT) comment \"默认\""
					[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "meta l4proto icmpv6 ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${CHN_LIST}) comment \"默认\""
					[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "meta l4proto icmpv6 ip6 daddr" "$NFTSET_SHUNT6" "$(REDIRECT) comment \"默认\""
					[ "${TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT meta l4proto icmpv6 $(REDIRECT) comment \"默认\""
					nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT meta l4proto icmpv6 return comment \"默认\""
				}

				[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp ip daddr $FAKE_IP ${nft_j} comment \"默认\""
				[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "$nft_chain" "ip protocol tcp $(factor $TCP_REDIR_PORTS "tcp dport") ip daddr" "$NFTSET_BLACK" "${nft_j} comment \"默认\""
				[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp $(factor $TCP_REDIR_PORTS "tcp dport") ip daddr @$NFTSET_GFW ${nft_j} comment \"默认\""
				[ "${CHN_LIST}" != "0" ] && nft_rule_dual "$nft_chain" "ip protocol tcp $(factor $TCP_REDIR_PORTS "tcp dport") ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${CHN_LIST} "${nft_j}") comment \"默认\""
				[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "$nft_chain" "ip protocol tcp $(factor $TCP_REDIR_PORTS "tcp dport") ip daddr" "$NFTSET_SHUNT" "${nft_j} comment \"默认\""
				[ "${TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp $(factor $TCP_REDIR_PORTS "tcp dport") ${nft_j} comment \"默认\""
				[ -n "${is_tproxy}" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp $(REDIRECT $REDIR_PORT TPROXY4) comment \"默认\""
				nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp counter return comment \"默认\""

				[ "$PROXY_IPV6" = "1" ] && {
					[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp ip6 daddr $FAKE_IP_6 counter jump PSW_RULE comment \"默认\""
					[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp $(factor $TCP_REDIR_PORTS "tcp dport") ip6 daddr" "$NFTSET_BLACK6" "counter jump PSW_RULE comment \"默认\""
					[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp $(factor $TCP_REDIR_PORTS "tcp dport") ip6 daddr @$NFTSET_GFW6 counter jump PSW_RULE comment \"默认\""
					[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp $(factor $TCP_REDIR_PORTS "tcp dport") ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${CHN_LIST} "counter jump PSW_RULE") comment \"默认\""
					[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto tcp $(factor $TCP_REDIR_PORTS "tcp dport") ip6 daddr" "$NFTSET_SHUNT6" "counter jump PSW_RULE comment \"默认\""
					[ "${TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp $(factor $TCP_REDIR_PORTS "tcp dport") counter jump PSW_RULE comment \"默认\""
					nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp $(REDIRECT $REDIR_PORT TPROXY6) comment \"默认\""
					nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp counter return comment \"默认\""
				}

				log 2 "${msg2}"
			}
		fi

		#  加载UDP默认代理模式
		if [ -n "${UDP_PROXY_MODE}" ]; then
			[ -n "$NODE" ] && {
				if [ "$(config_get_type $NODE)" = "socks" ]; then
					msg2="${msg}$(i18n "Use the %s node [%s]" "UDP" "$(i18n "Socks configuration (port %s)" "$(config_n_get $NODE port)")")(TPROXY:${REDIR_PORT})"
				else
					msg2="${msg}$(i18n "Use the %s node [%s]" "UDP" "$(config_n_get $NODE remarks)")(TPROXY:${REDIR_PORT})"
				fi

				[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp ip daddr $FAKE_IP counter jump PSW_RULE comment \"默认\""
				[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp $(factor $UDP_REDIR_PORTS "udp dport") ip daddr" "$NFTSET_BLACK" "counter jump PSW_RULE comment \"默认\""
				[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp $(factor $UDP_REDIR_PORTS "udp dport") ip daddr @$NFTSET_GFW counter jump PSW_RULE comment \"默认\""
				[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp $(factor $UDP_REDIR_PORTS "udp dport") ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${CHN_LIST} "counter jump PSW_RULE") comment \"默认\""
				[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_MANGLE" "ip protocol udp $(factor $UDP_REDIR_PORTS "udp dport") ip daddr" "$NFTSET_SHUNT" "counter jump PSW_RULE comment \"默认\""
				[ "${UDP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp $(factor $UDP_REDIR_PORTS "udp dport") counter jump PSW_RULE comment \"默认\""
				nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp $(REDIRECT $REDIR_PORT TPROXY4) comment \"默认\""
				nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp counter return comment \"默认\""

				[ "$PROXY_IPV6" = "1" ] && {
					[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp ip6 daddr $FAKE_IP_6 counter jump PSW_RULE comment \"默认\""
					[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp $(factor $UDP_REDIR_PORTS "udp dport") ip6 daddr" "$NFTSET_BLACK6" "counter jump PSW_RULE comment \"默认\""
					[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp $(factor $UDP_REDIR_PORTS "udp dport") ip6 daddr @$NFTSET_GFW6 counter jump PSW_RULE comment \"默认\""
					[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp $(factor $UDP_REDIR_PORTS "udp dport") ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${CHN_LIST} "counter jump PSW_RULE") comment \"默认\""
					[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_MANGLE_V6" "meta l4proto udp $(factor $UDP_REDIR_PORTS "udp dport") ip6 daddr" "$NFTSET_SHUNT6" "counter jump PSW_RULE comment \"默认\""
					[ "${UDP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp $(factor $UDP_REDIR_PORTS "udp dport") counter jump PSW_RULE comment \"默认\""
					nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp $(REDIRECT $REDIR_PORT TPROXY6) comment \"默认\""
					nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp counter return comment \"默认\""
				}

				log 2 "${msg2}"
			}
		fi
	}
}

filter_haproxy() {
	[ "$(config_n_get @global_haproxy[0] balancing_enable 0)" != "1" ] && return
	for item in $(uci show $CONFIG | grep ".lbss=" | cut -d "'" -f 2); do
		get_host_ip "ipv4" "$(echo $item | awk -F ":" '{print $1}')" 1
	done | grep -Ev "$EXCLUDE_VPSIP" | insert_nftset $NFTSET_VPS
	log_i18n 1 "Add node to the load balancer is directly connected to %s[%s]." "nftset" "$NFTSET_VPS"
}

filter_vps_addr() {
	for server_host in "$@"; do
		get_host_ip "ipv4" "${server_host}"
	done | grep -Ev "$EXCLUDE_VPSIP" | insert_nftset $NFTSET_VPS

	for server_host in "$@"; do
		get_host_ip "ipv6" "${server_host}"
	done | insert_nftset $NFTSET_VPS6
}

filter_vpsip() {
	local vps_addrs=$(uci show $CONFIG | grep -E "(\.address=|\.download_address=)" | cut -d "'" -f 2 | grep -Ev "$EXCLUDE_VPSIP")
	local ipv4_addrs=$(echo "$vps_addrs" | grep -Eo "$IPv4_REGEX")
	[ -n "$ipv4_addrs" ] && {
		echo "$ipv4_addrs" | insert_nftset $NFTSET_VPS
		log_i18n 1 "Add all %s nodes to %s[%s] direct connection complete." "IPv4" "nftset" "$NFTSET_VPS"
	}
	local ipv6_addrs=$(echo "$vps_addrs" | grep -Eo "$IPv6_REGEX")
	[ -n "$ipv6_addrs" ] && {
		echo "$ipv6_addrs" | insert_nftset $NFTSET_VPS6
		log_i18n 1 "Add all %s nodes to %s[%s] direct connection complete." "IPv6" "nftset" "$NFTSET_VPS6"
	}
}

filter_server_port() {
	local address="$1"
	local port=$(echo "$2" | tr ':' '-' | tr -d ' ')
	local stream=$(echo "$3" | tr 'A-Z' 'a-z')
	local _is_tproxy="$4"
	local _ip_type _port_expr _ver
	local _nft_output_chain="PSW_OUTPUT_NAT"
	[ "$stream" = "udp" ] && _is_tproxy="TPROXY"
	[ -n "$_is_tproxy" ] && _nft_output_chain="PSW_OUTPUT_MANGLE"
	case "$port" in
		*,*) _port_expr="{ $port }" ;;
		*)   _port_expr="$port" ;;
	esac
	for _ver in 4 6; do
		[ "$_ver" = "4" ] && _ip_type="ip"
		[ "$_ver" = "6" ] && _ip_type="ip6" && _nft_output_chain="PSW_OUTPUT_MANGLE_V6"
		nft list chain "$NFTABLE_NAME" "$_nft_output_chain" 2>/dev/null | grep -q "comment \"${address}:${port}:${stream}\"" || \
		nft insert rule "$NFTABLE_NAME" "$_nft_output_chain" meta l4proto "$stream" $_ip_type daddr "$address" "$stream" dport $_port_expr return comment "\"${address}:${port}:${stream}\"" 2>/dev/null
	done
}

filter_node() {
	local node="$1" stream="$2" _is_tproxy="$3"
	[ -z "$node" ] && return 1
	local address=$(config_n_get "$node" address)
	local port=$(config_n_get "$node" port)
	local hop=$(config_n_get "$node" hysteria2_hop)
	[ -n "$hop" ] && port="${port:+$port,}$hop"
	[ -z "$address" ] && return 1
	echo "$address" | grep -Eq "$EXCLUDE_VPSIP" && return 1
	[ -z "$port" ] && return 1
	filter_server_port "$address" "$port" "$stream" "$_is_tproxy"
}

filter_direct_node_list() {
	[ ! -s "$TMP_PATH/direct_node_list" ] && return
	local _is_tproxy
	[ "$(config_n_get @global_forwarding[0] tcp_proxy_way redirect)" = "tproxy" ] && _is_tproxy="TPROXY"
	awk '!seen[$0]++' "$TMP_PATH/direct_node_list" | while read -r _node_id; do
		filter_node "$_node_id" TCP "$_is_tproxy"
		filter_node "$_node_id" UDP
		unset _node_id
	done
}

del_script_mwan3() {
	[ -s "/etc/init.d/mwan3" ] && sed -i "/${CONFIG}/d" /etc/init.d/mwan3 >/dev/null 2>&1
}

add_script_mwan3() {
	del_script_mwan3
	[ -s "/etc/init.d/mwan3" ] && {
		sed -i '/start_service()/,/}/ s/^}/    \/usr\/share\/passwall\/nftables.sh mwan3_start\n}/' /etc/init.d/mwan3
		sed -i '/stop_service().*{/a \    \/usr\/share\/passwall\/nftables.sh mwan3_stop' /etc/init.d/mwan3
	}
}

MWAN3_RULE_ARGS="-m connmark --mark ${FWMARK}/0xffffffff -j RETURN"

mwan3_stop() {
	nft list chain ip mangle mwan3_hook >/dev/null 2>&1 || return 0
	local handles=$(nft -a list chain ip mangle mwan3_hook 2>/dev/null | grep "${FWMARK}" | awk -F '# handle ' '{print$2}')
	for handle in $handles; do
		nft delete rule ip mangle mwan3_hook handle ${handle} 2>/dev/null
	done
	while iptables -w 5 -t mangle -D mwan3_hook ${MWAN3_RULE_ARGS} >/dev/null 2>&1; do :; done
}

mwan3_start() {
	nft list chain ip mangle mwan3_hook >/dev/null 2>&1 || return 0
	mwan3_stop
	iptables -w 5 -t mangle -I mwan3_hook 1 ${MWAN3_RULE_ARGS} >/dev/null 2>&1 || \
		logger -t passwall "mwan3: failed to add ${FWMARK} exemption rule to mangle/mwan3_hook"
}

update_wan_sets() {
	local log=$1

	[ -z "$(command -v get_wan_ips)" ] && . "$UTILS_PATH"

	(
		flock -x 9 || exit 1

		local WAN_IP=$(get_wan_ips ip4)
		[ -n "$WAN_IP" ] && {
			# nft flush set $NFTABLE_NAME $NFTSET_WAN
			echo "$WAN_IP" | insert_nftset $NFTSET_WAN
			[ "$log" = "log" ] && {
				local wan_ip
				for wan_ip in $WAN_IP; do
					log_i18n 2 "[%s] Added WAN %s to %s [%s]: %s" "$?" "IPv4" "nftset" "$NFTSET_WAN" "${wan_ip}"
				done
			}
		}

		local WAN6_IP=$(get_wan_ips ip6)
		[ -n "${WAN6_IP}" ] && {
			# nft flush set $NFTABLE_NAME $NFTSET_WAN6
			echo "$WAN6_IP" | insert_nftset $NFTSET_WAN6
			[ "$log" = "log" ] && {
				local wan6_ip
				for wan6_ip in $WAN6_IP; do
					log_i18n 2 "[%s] Added WAN %s to %s [%s]: %s" "$?" "IPv6" "nftset" "$NFTSET_WAN6" "${wan6_ip}"
				done
			}
		}
	) 9>"${LOCK_PATH}/${CONFIG}_update_wan_sets.lock"
}

update_lan_sets() {
	[ -z "$(command -v get_lan_devices)" ] && . "$UTILS_PATH"

	[ "$(config_n_get @global_forwarding[0] lan_ip_direct 1)" = "1" ] || return 0

	(
		flock -x 9 || exit 1

		local devices=$(get_lan_devices)
		[ -n "$devices" ] || exit 0
		get_lan_cidrs 4 $devices | insert_nftset "$NFTSET_LAN"
		get_lan_cidrs 6 $devices | insert_nftset "$NFTSET_LAN6"
	) 9>"${LOCK_PATH}/${CONFIG}_update_lan_sets.lock"
}

set_tproxy_sysctl() {
	# Disable IPv4 rp_filter for TPROXY compatibility.
	sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1
	sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1
	# Tailscale may enable mark-based source validation, which conflicts with TPROXY routing.
	sysctl -w net.ipv4.conf.all.src_valid_mark=0 >/dev/null 2>&1
	sysctl -w net.ipv4.conf.default.src_valid_mark=0 >/dev/null 2>&1
	local f
	for f in /proc/sys/net/ipv4/conf/*/rp_filter /proc/sys/net/ipv4/conf/*/src_valid_mark; do
		echo 0 > "$f" 2>/dev/null
	done
}

add_firewall_rule() {
	local RELOAD_BLACKHOLE=0
	[ "$(config_n_get @global_forwarding[0] reload_blackhole 0)" = "1" ] && RELOAD_BLACKHOLE=1
	# Keep ISP DNS exceptions separate from any cached node addresses.
	if [ "$BYPASS_NODE" = "0" ]; then
		local NFTSET_VPS=psw_isp_dns NFTSET_VPS6=psw_isp_dns6
	fi
	log_i18n 0 "Starting to load %s firewall rules..." "nftables"
	gen_nft_tables
	rm -f "$TMP_PATH/atomic_set_replace.nft" "$TMP_PATH/psw_sinks"
	if [ -f "$TMP_PATH2/.blackhole_flush_sets" ]; then
		local table_out flush_batch
		if table_out=$(nft -t list table $NFTABLE_NAME 2>/dev/null); then
			flush_batch=$(printf '%s\n' "$table_out" | awk -v table="$NFTABLE_NAME" '
				$1 == "set" && $3 == "{" && $2 ~ /^psw_[[:alnum:]_]+$/ && $2 !~ /^psw_(lan|local|wan|vps|isp_dns)6?$/ {
					print "flush set", table, $2
				}
			')
			if [ -z "$flush_batch" ] || printf '%s\n' "$flush_batch" | nft -f - 2>/dev/null; then
				rm -f "$TMP_PATH2/.blackhole_flush_sets"
			fi
		fi
	fi
	add_script_mwan3
	mwan3_start
	set_tproxy_sysctl
	gen_nftset $NFTSET_WAN ipv4_addr 0
	gen_nftset $NFTSET_VPS ipv4_addr 0
	gen_nftset $NFTSET_GFW ipv4_addr "2d"
	gen_nftset $NFTSET_LOCAL ipv4_addr 0
	gen_nftset $NFTSET_LAN ipv4_addr 0
	gen_lanlist | insert_nftset $NFTSET_LAN
	gen_nftset $NFTSET_CHN ipv4_addr "2d"
	if [ -f $RULES_PATH/chnroute.nft ] && [ -s $RULES_PATH/chnroute.nft ] && [ $(awk 'END{print NR}' $RULES_PATH/chnroute.nft) -ge 8 ]; then
		nft -f $RULES_PATH/chnroute.nft
	else
		gen_nftset $NFTSET_CHN_STATIC ipv4_addr 0
		cat $RULES_PATH/chnroute | tr -s '\n' | sed 's/#.*//' | insert_nftset $NFTSET_CHN_STATIC
	fi
	gen_nftset $NFTSET_BLACK ipv4_addr "2d"
	gen_nftset $NFTSET_BLACK_STATIC ipv4_addr 0
	gen_nftset $NFTSET_WHITE ipv4_addr "2d"
	gen_nftset $NFTSET_WHITE_STATIC ipv4_addr 0
	gen_nftset $NFTSET_BLOCK ipv4_addr "2d"
	gen_nftset $NFTSET_BLOCK_STATIC ipv4_addr 0
	gen_nftset $NFTSET_SHUNT ipv4_addr "2d"
	gen_nftset $NFTSET_SHUNT_STATIC ipv4_addr 0

	gen_nftset $NFTSET_WAN6 ipv6_addr 0
	gen_nftset $NFTSET_VPS6 ipv6_addr 0
	gen_nftset $NFTSET_GFW6 ipv6_addr "2d"
	gen_nftset $NFTSET_LOCAL6 ipv6_addr 0
	gen_nftset $NFTSET_LAN6 ipv6_addr 0
	gen_lanlist_6 | insert_nftset $NFTSET_LAN6
	gen_nftset $NFTSET_CHN6 ipv6_addr "2d"
	if [ -f $RULES_PATH/chnroute6.nft ] && [ -s $RULES_PATH/chnroute6.nft ] && [ $(awk 'END{print NR}' $RULES_PATH/chnroute6.nft) -ge 8 ]; then
		#echolog "使用缓存加载chnroute6..."
		nft -f $RULES_PATH/chnroute6.nft
	else
		gen_nftset $NFTSET_CHN6_STATIC ipv6_addr 0
		cat $RULES_PATH/chnroute6 | tr -s '\n' | sed 's/#.*//' | insert_nftset $NFTSET_CHN6_STATIC
	fi
	gen_nftset $NFTSET_BLACK6 ipv6_addr "2d"
	gen_nftset $NFTSET_BLACK6_STATIC ipv6_addr 0
	gen_nftset $NFTSET_WHITE6 ipv6_addr "2d"
	gen_nftset $NFTSET_WHITE6_STATIC ipv6_addr 0
	gen_nftset $NFTSET_BLOCK6 ipv6_addr "2d"
	gen_nftset $NFTSET_BLOCK6_STATIC ipv6_addr 0
	gen_nftset $NFTSET_SHUNT6 ipv6_addr "2d"
	gen_nftset $NFTSET_SHUNT6_STATIC ipv6_addr 0

	#导入规则列表、分流规则中的IP列表
	local USE_PROXY_LIST_ALL=${USE_PROXY_LIST}
	local USE_DIRECT_LIST_ALL=${USE_DIRECT_LIST}
	local USE_BLOCK_LIST_ALL=${USE_BLOCK_LIST}
	USE_SHUNT_NODE=0
	USE_GEOVIEW=$(config_n_get @global_rules[0] enable_geoview)
	[ -z "$(first_type $(config_n_get @global_app[0] geoview_file) geoview)" ] && USE_GEOVIEW=0

	[ -n "$NODE" ] && [ "$(config_n_get $NODE protocol)" = "_shunt" ] && USE_SHUNT_NODE=1

	# GFW 模式下先直连中国 IP，避免分流集合将国内流量送入核心。仅在防火墙内生效。
	local shunt_geoip_exclude='^geoip:private'
	if [ "$USE_SHUNT_NODE" = "1" ] && [ "$USE_GFW_LIST" = "1" ] && [ "$CHN_LIST" = "0" ] &&
		[ "$TCP_PROXY_MODE" = "disable" ] && [ "$UDP_PROXY_MODE" = "disable" ]; then
		local CHN_LIST=direct
		shunt_geoip_exclude='^geoip:private|^geoip:cn[[:space:]]*$'
	fi

	for acl_section in $(uci show ${CONFIG} | grep "=acl_rule" | cut -d '.' -sf 2 | cut -d '=' -sf 1); do
		[ "$(config_n_get $acl_section enabled)" != "1" ] && continue
		[ "$(config_n_get $acl_section use_global_config 0)" != "1" ] && {
			[ "$(config_n_get $acl_section use_direct_list 1)" = "1" ] && USE_DIRECT_LIST_ALL=1
			[ "$(config_n_get $acl_section use_proxy_list 1)" = "1" ] && USE_PROXY_LIST_ALL=1
			[ "$(config_n_get $acl_section use_block_list 1)" = "1" ] && USE_BLOCK_LIST_ALL=1
		}
	done

	#直连列表
	[ "$USE_DIRECT_LIST_ALL" = "1" ] && {
		cat $USER_RULES_PATH/direct_ip | sed 's/#.*//' | grep -E "$IPv4_REGEX" | insert_nftset $NFTSET_WHITE_STATIC
		cat $USER_RULES_PATH/direct_ip | sed 's/#.*//' | grep -E "$IPv6_REGEX" | insert_nftset $NFTSET_WHITE6_STATIC
		[ "$USE_GEOVIEW" = "1" ] && {
			local GEOIP_CODE=$(cat $USER_RULES_PATH/direct_ip | tr -s "\r\n" "\n" | sed -e "/^$/d" | grep -E "^geoip:" | grep -v "^geoip:private" | sed -E 's/^geoip:(.*)/\1/' | sed ':a;N;$!ba;s/\n/,/g')
			if [ -n "$GEOIP_CODE" ]; then
				get_geoip $GEOIP_CODE ipv4 | insert_nftset $NFTSET_WHITE_STATIC
				get_geoip $GEOIP_CODE ipv6 | insert_nftset $NFTSET_WHITE6_STATIC
				log_i18n 2 "[%s] Parsed and added direct list GeoIP entries to %s." "$?" "NFTSET"
			fi
		}
	}

	#代理列表
	[ "$USE_PROXY_LIST_ALL" = "1" ] && {
		cat $USER_RULES_PATH/proxy_ip | sed 's/#.*//' | grep -E "$IPv4_REGEX" | insert_nftset $NFTSET_BLACK_STATIC
		cat $USER_RULES_PATH/proxy_ip | sed 's/#.*//' | grep -E "$IPv6_REGEX" | insert_nftset $NFTSET_BLACK6_STATIC
		[ "$USE_GEOVIEW" = "1" ] && {
			local GEOIP_CODE=$(cat $USER_RULES_PATH/proxy_ip | tr -s "\r\n" "\n" | sed -e "/^$/d" | grep -E "^geoip:" | grep -v "^geoip:private" | sed -E 's/^geoip:(.*)/\1/' | sed ':a;N;$!ba;s/\n/,/g')
			if [ -n "$GEOIP_CODE" ]; then
				get_geoip $GEOIP_CODE ipv4 | insert_nftset $NFTSET_BLACK_STATIC
				get_geoip $GEOIP_CODE ipv6 | insert_nftset $NFTSET_BLACK6_STATIC
				log_i18n 2 "[%s] Parsed and added proxy list GeoIP entries to %s." "$?" "NFTSET"
			fi
		}
	}

	#屏蔽列表
	[ "$USE_BLOCK_LIST_ALL" = "1" ] && {
		cat $USER_RULES_PATH/block_ip | sed 's/#.*//' | grep -E "$IPv4_REGEX" | insert_nftset $NFTSET_BLOCK_STATIC
		cat $USER_RULES_PATH/block_ip | sed 's/#.*//' | grep -E "$IPv6_REGEX" | insert_nftset $NFTSET_BLOCK6_STATIC
		[ "$USE_GEOVIEW" = "1" ] && {
			local GEOIP_CODE=$(cat $USER_RULES_PATH/block_ip | tr -s "\r\n" "\n" | sed -e "/^$/d" | grep -E "^geoip:" | grep -v "^geoip:private" | sed -E 's/^geoip:(.*)/\1/' | sed ':a;N;$!ba;s/\n/,/g')
			if [ -n "$GEOIP_CODE" ]; then
				get_geoip $GEOIP_CODE ipv4 | insert_nftset $NFTSET_BLOCK_STATIC
				get_geoip $GEOIP_CODE ipv6 | insert_nftset $NFTSET_BLOCK6_STATIC
				log_i18n 2 "[%s] Parsed and added block list GeoIP entries to %s." "$?" "NFTSET"
			fi
		}
	}

	#分流列表
	[ "$USE_SHUNT_NODE" = "1" ] && {
		local GEOIP_CODE=""
		local shunt_ids=$(uci show $CONFIG | grep "=shunt_rules" | awk -F '.' '{print $2}' | awk -F '=' '{print $1}')
		local shunt_group=$(config_n_get $NODE shunt_group)
		local shunt_id
		for shunt_id in $shunt_ids; do
			[ "${shunt_group}" != "$(config_n_get ${shunt_id} group)" ] && continue
			config_n_get $shunt_id ip_list | sed 's/#.*//' | grep -E "$IPv4_REGEX" | insert_nftset $NFTSET_SHUNT_STATIC
			config_n_get $shunt_id ip_list | sed 's/#.*//' | grep -E "$IPv6_REGEX" | insert_nftset $NFTSET_SHUNT6_STATIC
			[ "$USE_GEOVIEW" = "1" ] && {
				local geoip_code=$(config_n_get $shunt_id ip_list | tr -s "\r\n" "\n" | sed -e "/^$/d" | grep -E "^geoip:" | grep -Eiv "$shunt_geoip_exclude" | sed -E 's/^geoip:(.*)/\1/' | sed ':a;N;$!ba;s/\n/,/g')
				[ -n "$geoip_code" ] && GEOIP_CODE="${GEOIP_CODE:+$GEOIP_CODE,}$geoip_code"
			}
		done
		if [ -n "$GEOIP_CODE" ]; then
			get_geoip $GEOIP_CODE ipv4 | insert_nftset $NFTSET_SHUNT_STATIC
			get_geoip $GEOIP_CODE ipv6 | insert_nftset $NFTSET_SHUNT6_STATIC
			log_i18n 2 "[%s] Parsed and added shunt node GeoIP entries to %s." "$?" "NFTSET"
		fi
	}

	get_local_ips ip4 | insert_nftset $NFTSET_LOCAL
	get_local_ips ip6 | insert_nftset $NFTSET_LOCAL6

	update_lan_sets
	update_wan_sets "log"

	[ -n "$ISP_DNS" ] && {
		#echolog "处理 ISP DNS 例外..."
		echo "$ISP_DNS" | insert_nftset $NFTSET_VPS
		local isp_dns_status=$?
		for ispip in $ISP_DNS; do
			log_i18n 2 "[%s] Added ISP %s DNS to %s [%s]: %s" "$isp_dns_status" "IPv4" "nftset" "$NFTSET_VPS" "${ispip}"
		done
	}

	[ -n "$ISP_DNS6" ] && {
		#echolog "处理 ISP IPv6 DNS 例外..."
		echo "$ISP_DNS6" | insert_nftset $NFTSET_VPS6
		local isp_dns_status=$?
		for ispip6 in $ISP_DNS6; do
			log_i18n 2 "[%s] Added ISP %s DNS to %s [%s]: %s" "$isp_dns_status" "IPv6" "nftset" "$NFTSET_VPS6" "${ispip6}"
		done
	}

	#  过滤所有节点IP
	[ "$BYPASS_NODE" != "0" ] && {
		filter_vpsip > /dev/null 2>&1 &
		filter_haproxy > /dev/null 2>&1 &
		# Prevent some conditions
		filter_vps_addr $(config_n_get $NODE address) $(config_n_get $NODE download_address) > /dev/null 2>&1 &
	}

	accept_icmp=$(config_n_get @global_forwarding[0] accept_icmp 0)
	accept_icmpv6=$(config_n_get @global_forwarding[0] accept_icmpv6 0)

	if [ "${TCP_PROXY_WAY}" = "redirect" ]; then
		unset is_tproxy
		nft_prerouting_chain="PSW_NAT"
		nft_output_chain="PSW_OUTPUT_NAT"
	elif [ "${TCP_PROXY_WAY}" = "tproxy" ]; then
		is_tproxy="TPROXY"
		nft_prerouting_chain="PSW_MANGLE"
		nft_output_chain="PSW_OUTPUT_MANGLE"
	fi

	local NFT_ATOMIC_BATCH=""
	if [ "$RELOAD_BLACKHOLE" = "1" ] && nft list chain $NFTABLE_NAME PSW_RULE >/dev/null 2>&1; then
		NFT_ATOMIC_BATCH="$TMP_PATH/atomic_reload.nft"
		: > "$NFT_ATOMIC_BATCH"
	fi
	nft_rule "add chain $NFTABLE_NAME PSW_DIVERT"
	nft_rule "flush chain $NFTABLE_NAME PSW_DIVERT"
	# Only TCP, UDP Invalid.
	nft_rule "add rule $NFTABLE_NAME PSW_DIVERT meta l4proto tcp socket transparent 1 mark set ${FWMARK} counter accept"

	nft_rule "add chain $NFTABLE_NAME PSW_DNS"
	nft_rule "flush chain $NFTABLE_NAME PSW_DNS"
	if [ $(config_n_get @global[0] dns_redirect "1") = "0" ]; then
		#Only hijack when dest address is local IP
		nft_rule "insert rule $NFTABLE_NAME dstnat ip saddr @${NFTSET_LAN} ip daddr @${NFTSET_LOCAL} jump PSW_DNS"
		nft_rule "insert rule $NFTABLE_NAME dstnat ip6 saddr @${NFTSET_LAN6} ip6 daddr @${NFTSET_LOCAL6} jump PSW_DNS"
	else
		nft_rule "insert rule $NFTABLE_NAME dstnat ip saddr @${NFTSET_LAN} jump PSW_DNS"
		nft_rule "insert rule $NFTABLE_NAME dstnat ip6 saddr @${NFTSET_LAN6} jump PSW_DNS"
	fi

	# for ipv4 ipv6 tproxy mark
	nft_rule "add chain $NFTABLE_NAME PSW_RULE"
	nft_rule "flush chain $NFTABLE_NAME PSW_RULE"
	nft_rule "add rule $NFTABLE_NAME PSW_RULE counter meta mark set ct mark"
	nft_rule "add rule $NFTABLE_NAME PSW_RULE meta mark ${FWMARK} counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_RULE tcp flags & (fin|syn|rst|ack) == syn counter meta mark set ${FWMARK}"
	nft_rule "add rule $NFTABLE_NAME PSW_RULE meta l4proto udp ct state { new, related } counter meta mark set ${FWMARK}"
	nft_rule "add rule $NFTABLE_NAME PSW_RULE counter ct mark set mark"

	#ipv4 tproxy mode and udp
	nft_rule "add chain $NFTABLE_NAME PSW_MANGLE"
	nft_rule "flush chain $NFTABLE_NAME PSW_MANGLE"
	nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip daddr @$NFTSET_LAN counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip daddr @$NFTSET_VPS counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ct direction reply counter return"

	nft_rule "add chain $NFTABLE_NAME PSW_OUTPUT_MANGLE"
	nft_rule "flush chain $NFTABLE_NAME PSW_OUTPUT_MANGLE"
	nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip daddr @$NFTSET_LAN counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip daddr @$NFTSET_VPS counter return"
	[ "${USE_BLOCK_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE" "ip daddr" "$NFTSET_BLOCK" "counter reject"
	[ "${USE_DIRECT_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE" "ip daddr" "$NFTSET_WHITE" "counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ct direction reply counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE meta mark and 0xff == 0xff counter return"

	# jump chains
	nft_rule "add rule $NFTABLE_NAME mangle_prerouting counter jump PSW_DIVERT"
	nft_rule "add rule $NFTABLE_NAME mangle_prerouting ip protocol udp counter jump PSW_MANGLE"
	[ -n "${is_tproxy}" ] && nft_rule "add rule $NFTABLE_NAME mangle_prerouting ip protocol tcp counter jump PSW_MANGLE"

	#ipv4 tcp redirect mode
	[ -z "${is_tproxy}" ] && {
		nft_rule "add chain $NFTABLE_NAME PSW_NAT"
		nft_rule "flush chain $NFTABLE_NAME PSW_NAT"
		nft_rule "add rule $NFTABLE_NAME PSW_NAT ip daddr @$NFTSET_LAN counter return"
		nft_rule "add rule $NFTABLE_NAME PSW_NAT ip daddr @$NFTSET_VPS counter return"
		nft_rule "add rule $NFTABLE_NAME dstnat ip protocol tcp counter jump PSW_NAT"

		nft_rule "add chain $NFTABLE_NAME PSW_OUTPUT_NAT"
		nft_rule "flush chain $NFTABLE_NAME PSW_OUTPUT_NAT"
		nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_NAT ip daddr @$NFTSET_LAN counter return"
		nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_NAT ip daddr @$NFTSET_VPS counter return"
		[ "${USE_BLOCK_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_NAT" "ip daddr" "$NFTSET_BLOCK" "counter reject"
		[ "${USE_DIRECT_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_NAT" "ip daddr" "$NFTSET_WHITE" "counter return"
		nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_NAT meta mark and 0xff == 0xff counter return"
	}

	#icmp ipv6-icmp redirect
	if [ "$accept_icmp" = "1" ] || [ "$accept_icmpv6" = "1" ]; then
		nft_rule "add chain $NFTABLE_NAME PSW_ICMP_REDIRECT"
		nft_rule "flush chain $NFTABLE_NAME PSW_ICMP_REDIRECT"
		nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip daddr @$NFTSET_LAN counter return"
		nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip daddr @$NFTSET_VPS counter return"

		[ "$accept_icmpv6" = "1" ] && {
			nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip6 daddr @$NFTSET_LAN6 counter return"
			nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT ip6 daddr @$NFTSET_VPS6 counter return"
		}

		[ "$accept_icmp" = "1" ] && {
			nft_rule "add rule $NFTABLE_NAME dstnat meta l4proto icmp counter jump PSW_ICMP_REDIRECT"
			nft_rule "add rule $NFTABLE_NAME nat_output meta l4proto icmp counter jump PSW_ICMP_REDIRECT"
		}
		[ "$accept_icmpv6" = "1" ] && {
			nft_rule "add rule $NFTABLE_NAME dstnat meta l4proto icmpv6 counter jump PSW_ICMP_REDIRECT"
			nft_rule "add rule $NFTABLE_NAME nat_output meta l4proto icmpv6 counter jump PSW_ICMP_REDIRECT"
		}
	fi

	#ipv4 wan_ip
	[ -z "${is_tproxy}" ] && nft_rule "add rule $NFTABLE_NAME PSW_NAT ip daddr @$NFTSET_WAN counter return comment \"WAN_IP_RETURN\""
	nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip daddr @$NFTSET_WAN counter return comment \"WAN_IP_RETURN\""

	ip rule add fwmark ${FWMARK} table 999 priority 999
	ip route add local 0.0.0.0/0 dev lo table 999

	#ipv6 tproxy mode and udp
	nft_rule "add chain $NFTABLE_NAME PSW_MANGLE_V6"
	nft_rule "flush chain $NFTABLE_NAME PSW_MANGLE_V6"
	nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 ip6 daddr @$NFTSET_LAN6 counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 ip6 daddr @$NFTSET_VPS6 counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 ct direction reply counter return"

	nft_rule "add chain $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6"
	nft_rule "flush chain $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6"
	nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 ip6 daddr @$NFTSET_LAN6 counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 ip6 daddr @$NFTSET_VPS6 counter return"
	[ "${USE_BLOCK_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "ip6 daddr" "$NFTSET_BLOCK6" "counter reject"
	[ "${USE_DIRECT_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "ip6 daddr" "$NFTSET_WHITE6" "counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 ct direction reply counter return"
	nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta mark and 0xff == 0xff counter return"

	[ -n "$IPT_APPEND_DNS" ] && {
		local local_dns dns_address dns_port
		for local_dns in $(echo $IPT_APPEND_DNS | tr ',' ' '); do
			dns_address=$(echo "$local_dns" | sed -E 's/(@|\[)?([0-9a-fA-F:.]+)(@|#|$).*/\2/')
			dns_port=$(echo "$local_dns" | sed -nE 's/.*#([0-9]+)$/\1/p')
			if echo "$dns_address" | grep -q -v ':'; then
				nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol udp ip daddr ${dns_address} $(factor ${dns_port:-53} "udp dport") counter return"
				nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol tcp ip daddr ${dns_address} $(factor ${dns_port:-53} "tcp dport") counter return"
				[ -z "${is_tproxy}" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_NAT ip protocol tcp ip daddr ${dns_address} $(factor ${dns_port:-53} "tcp dport") counter return"
				log_i18n 1 "Add direct DNS to %s: %s" "nftables" "${dns_address}:${dns_port:-53}"
			else
				nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto udp ip6 daddr ${dns_address} $(factor ${dns_port:-53} "udp dport") counter return"
				nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto tcp ip6 daddr ${dns_address} $(factor ${dns_port:-53} "tcp dport") counter return"
				log_i18n 1 "Add direct DNS to %s: %s" "nftables" "[${dns_address}]:${dns_port:-53}"
			fi
		done
	}

	# jump chains
	[ "$PROXY_IPV6" = "1" ] && {
		nft_rule "add rule $NFTABLE_NAME mangle_prerouting meta nfproto {ipv6} counter jump PSW_MANGLE_V6"
		nft_rule "add rule $NFTABLE_NAME mangle_output meta nfproto {ipv6} counter jump PSW_OUTPUT_MANGLE_V6 comment \"PSW_OUTPUT_MANGLE\""

		nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 ip6 daddr @$NFTSET_WAN6 counter return comment \"WAN6_IP_RETURN\""

		ip -6 rule add fwmark ${FWMARK} table 999 priority 999
		ip -6 route add local ::/0 dev lo table 999
	}

	[ "$ENABLED_DEFAULT_ACL" = 1 ] && {
		msg="$(i18n "[Local],")"

		[ "$TCP_NO_REDIR_PORTS" != "disable" ] && {
			nft_rule "add rule $NFTABLE_NAME $nft_output_chain ip protocol tcp $(factor $TCP_NO_REDIR_PORTS "tcp dport") counter return"
			nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto tcp $(factor $TCP_NO_REDIR_PORTS "tcp dport") counter return"
			if ! has_1_65535 "$TCP_NO_REDIR_PORTS"; then
				log 2 "${msg}$(i18n "not proxy %s port [%s]" "TCP" "${TCP_NO_REDIR_PORTS}")"
			else
				unset LOCALHOST_TCP_PROXY_MODE
				log 2 "${msg}$(i18n "not proxy all %s" "TCP")"
			fi
		}

		[ "$UDP_NO_REDIR_PORTS" != "disable" ] && {
			nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol udp $(factor $UDP_NO_REDIR_PORTS "udp dport") counter return"
			nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto udp $(factor $UDP_NO_REDIR_PORTS "udp dport") counter return"
			if ! has_1_65535 "$UDP_NO_REDIR_PORTS"; then
				log 2 "${msg}$(i18n "not proxy %s port [%s]" "UDP" "${UDP_NO_REDIR_PORTS}")"
			else
				unset LOCALHOST_UDP_PROXY_MODE
				log 2 "${msg}$(i18n "not proxy all %s" "UDP")"
			fi
		}

		if [ -n "$NODE" ] && ([ -n "${LOCALHOST_TCP_PROXY_MODE}" ] || [ -n "${LOCALHOST_UDP_PROXY_MODE}" ]); then
			[ -n "$DNS_REDIRECT_PORT" ] && {
				nft_rule "add rule $NFTABLE_NAME nat_output meta l4proto udp oif lo udp dport 53 $(REDIRECT "$DNS_REDIRECT_PORT") comment \"PSW_DNS\""
				nft_rule "add rule $NFTABLE_NAME nat_output meta l4proto tcp oif lo tcp dport 53 $(REDIRECT "$DNS_REDIRECT_PORT") comment \"PSW_DNS\""
			}
		fi

		[ -n "${LOCALHOST_TCP_PROXY_MODE}" ] || [ -n "${LOCALHOST_UDP_PROXY_MODE}" ] && {
			[ "$TCP_PROXY_DROP_PORTS" != "disable" ] && {
				[ "$PROXY_IPV6" = "1" ] && {
					[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto tcp ip6 daddr $FAKE_IP_6 $(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject"
					[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto tcp ip6 daddr" "$NFTSET_BLACK6" "$(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject"
					[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto tcp ip6 daddr @$NFTSET_GFW6 $(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject"
					[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto tcp ip6 daddr" "$NFTSET_CHN6" "$(factor $TCP_PROXY_DROP_PORTS "tcp dport") $(get_jump_nft ${CHN_LIST} "counter reject")"
					[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto tcp ip6 daddr" "$NFTSET_SHUNT6" "$(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject"
					[ "${LOCALHOST_TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject"
				}
				[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_output_chain ip protocol tcp ip daddr $FAKE_IP $(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject"
				[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "$nft_output_chain" "ip protocol tcp ip daddr" "$NFTSET_BLACK" "$(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject"
				[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_output_chain ip protocol tcp ip daddr @$NFTSET_GFW $(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject"
				[ "${CHN_LIST}" != "0" ] && nft_rule_dual "$nft_output_chain" "ip protocol tcp ip daddr" "$NFTSET_CHN" "$(factor $TCP_PROXY_DROP_PORTS "tcp dport") $(get_jump_nft ${CHN_LIST} "counter reject")"
				[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "$nft_output_chain" "ip protocol tcp ip daddr" "$NFTSET_SHUNT" "$(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject"
				[ "${LOCALHOST_TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME $nft_output_chain ip protocol tcp $(factor $TCP_PROXY_DROP_PORTS "tcp dport") counter reject"
				log_i18n 2 "%sBlock proxied %s ports [%s]" "${msg}" "TCP" "${TCP_PROXY_DROP_PORTS}"
			}

			[ "$UDP_PROXY_DROP_PORTS" != "disable" ] && {
				[ "$PROXY_IPV6" = "1" ] && {
					[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto udp ip6 daddr $FAKE_IP_6 $(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject"
					[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto udp ip6 daddr" "$NFTSET_BLACK6" "$(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject"
					[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto udp ip6 daddr @$NFTSET_GFW6 $(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject"
					[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto udp ip6 daddr" "$NFTSET_CHN6" "$(factor $UDP_PROXY_DROP_PORTS "udp dport") $(get_jump_nft ${CHN_LIST} "counter reject")"
					[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto udp ip6 daddr" "$NFTSET_SHUNT6" "$(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject"
					[ "${LOCALHOST_UDP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject"
				}
				[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol udp ip daddr $FAKE_IP $(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject"
				[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE" "ip protocol udp ip daddr" "$NFTSET_BLACK" "$(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject"
				[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol udp ip daddr @$NFTSET_GFW $(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject"
				[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_OUTPUT_MANGLE" "ip protocol udp ip daddr" "$NFTSET_CHN" "$(factor $UDP_PROXY_DROP_PORTS "udp dport") $(get_jump_nft ${CHN_LIST} "counter reject")"
				[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE" "ip protocol udp ip daddr" "$NFTSET_SHUNT" "$(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject"
				[ "${LOCALHOST_UDP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol udp $(factor $UDP_PROXY_DROP_PORTS "udp dport") counter reject"
				log_i18n 2 "%sBlock proxied %s ports [%s]" "${msg}" "UDP" "${UDP_PROXY_DROP_PORTS}"
			}
		}

		# 加载路由器自身代理 TCP
		if [ -n "$NODE" ]; then
			_proxy_tcp_access() {
				[ -n "${2}" ] || return 0
				if echo "${2}" | grep -q -v ':'; then
					nft "get element $NFTABLE_NAME $NFTSET_LAN {${2}}" &>/dev/null
					[ $? -eq 0 ] && {
						log_i18n 2 "Upstream DNS server %s is on the direct list. Skipping forced %s proxy forwarding for %s/%s." "${2}" "TCP" "TCP" "${3}"
						return 0
					}
					if [ -z "${is_tproxy}" ]; then
						nft_rule "insert rule $NFTABLE_NAME PSW_OUTPUT_NAT ip protocol tcp ip daddr ${2} tcp dport ${3} $(REDIRECT $REDIR_PORT)"
					else
						nft_rule "insert rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol tcp ip daddr ${2} tcp dport ${3} counter jump PSW_RULE"
						nft_rule "insert rule $NFTABLE_NAME PSW_MANGLE ip protocol tcp iif lo tcp dport ${3} ip daddr ${2} $(REDIRECT $REDIR_PORT TPROXY4) comment \"本机\""
					fi
					log_i18n 2 "[%s] Added upstream DNS server %s:%s to the router's %s proxy forwarding chain." "$?" "${2}" "${3}" "TCP"
				else
					nft "get element $NFTABLE_NAME $NFTSET_LAN6 {${2}}" &>/dev/null
					[ $? -eq 0 ] && {
						log_i18n 2 "Upstream DNS server %s is on the direct list. Skipping forced %s proxy forwarding for %s/%s." "${2}" "TCP" "TCP" "${3}"
						return 0
					}
					nft_rule "insert rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto tcp ip6 daddr ${2} tcp dport ${3} counter jump PSW_RULE"
					nft_rule "insert rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp iif lo tcp dport ${3} ip6 daddr ${2} $(REDIRECT $REDIR_PORT TPROXY6) comment \"本机\""
					log_i18n 2 "[%s] Added upstream DNS server [%s]:%s to the router's %s proxy forwarding chain. Verify that the node supports IPv6 and enable IPv6 transparent proxying." "$?" "${2}" "${3}" "TCP"
				fi
			}
			[ "$TCP_PROXY_DNS" = 1 ] && hosts_foreach REMOTE_DNS _proxy_tcp_access 53

			[ "$accept_icmp" = "1" ] && {
				[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT oif lo ip protocol icmp ip daddr $FAKE_IP $(REDIRECT)"
				[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "oif lo ip protocol icmp ip daddr" "$NFTSET_BLACK" "$(REDIRECT)"
				[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT oif lo ip protocol icmp ip daddr @$NFTSET_GFW $(REDIRECT)"
				[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "oif lo ip protocol icmp ip daddr" "$NFTSET_CHN" "$(get_jump_nft ${CHN_LIST})"
				[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "oif lo ip protocol icmp ip daddr" "$NFTSET_SHUNT" "$(REDIRECT)"
				[ -n "${LOCALHOST_TCP_PROXY_MODE}" ] && [ "${LOCALHOST_TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT oif lo ip protocol icmp $(REDIRECT)"
				nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT oif lo ip protocol icmp counter return"
			}

			[ "$accept_icmpv6" = "1" ] && {
				[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT oif lo meta l4proto icmpv6 ip6 daddr $FAKE_IP_6 $(REDIRECT)"
				[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "oif lo meta l4proto icmpv6 ip6 daddr" "$NFTSET_BLACK6" "$(REDIRECT)"
				[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT oif lo meta l4proto icmpv6 ip6 daddr @$NFTSET_GFW6 $(REDIRECT)"
				[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "oif lo meta l4proto icmpv6 ip6 daddr" "$NFTSET_CHN6" "$(get_jump_nft ${CHN_LIST})"
				[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_ICMP_REDIRECT" "oif lo meta l4proto icmpv6 ip6 daddr" "$NFTSET_SHUNT6" "$(REDIRECT)"
				[ -n "${LOCALHOST_TCP_PROXY_MODE}" ] && [ "${LOCALHOST_TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT oif lo meta l4proto icmpv6 $(REDIRECT)"
				nft_rule "add rule $NFTABLE_NAME PSW_ICMP_REDIRECT oif lo meta l4proto icmpv6 counter return"
			}

			if [ -n "${is_tproxy}" ]; then
				nft_chain="PSW_OUTPUT_MANGLE"
				nft_j="counter jump PSW_RULE"
			else
				nft_chain="PSW_OUTPUT_NAT"
				nft_j="$(REDIRECT $REDIR_PORT)"
			fi

			[ -n "${LOCALHOST_TCP_PROXY_MODE}" ] && {
				[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp ip daddr $FAKE_IP ${nft_j}"
				[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "$nft_chain" "ip protocol tcp ip daddr" "$NFTSET_BLACK" "$(factor $TCP_REDIR_PORTS "tcp dport") ${nft_j}"
				[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp ip daddr @$NFTSET_GFW $(factor $TCP_REDIR_PORTS "tcp dport") ${nft_j}"
				[ "${CHN_LIST}" != "0" ] && nft_rule_dual "$nft_chain" "ip protocol tcp ip daddr" "$NFTSET_CHN" "$(factor $TCP_REDIR_PORTS "tcp dport") $(get_jump_nft ${CHN_LIST} "${nft_j}")"
				[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "$nft_chain" "ip protocol tcp ip daddr" "$NFTSET_SHUNT" "$(factor $TCP_REDIR_PORTS "tcp dport") ${nft_j}"
				[ "${LOCALHOST_TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME $nft_chain ip protocol tcp $(factor $TCP_REDIR_PORTS "tcp dport") ${nft_j}"
				[ -n "${is_tproxy}" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol tcp iif lo $(REDIRECT $REDIR_PORT TPROXY4) comment \"本机\""
			}
			[ -n "${is_tproxy}" ] && nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol tcp iif lo counter return comment \"本机\""
			[ -n "${is_tproxy}" ] && nft_rule "add rule $NFTABLE_NAME mangle_output ip protocol tcp counter jump PSW_OUTPUT_MANGLE comment \"PSW_OUTPUT_MANGLE\""
			[ -z "${is_tproxy}" ] && nft_rule "add rule $NFTABLE_NAME nat_output ip protocol tcp counter jump PSW_OUTPUT_NAT"

			[ "$PROXY_IPV6" = "1" ] && {
				[ -n "${LOCALHOST_TCP_PROXY_MODE}" ] && {
					[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto tcp ip6 daddr $FAKE_IP_6 counter jump PSW_RULE"
					[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto tcp ip6 daddr" "$NFTSET_BLACK6" "$(factor $TCP_REDIR_PORTS "tcp dport") counter jump PSW_RULE"
					[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto tcp ip6 daddr @$NFTSET_GFW6 $(factor $TCP_REDIR_PORTS "tcp dport") counter jump PSW_RULE"
					[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto tcp ip6 daddr" "$NFTSET_CHN6" "$(factor $TCP_REDIR_PORTS "tcp dport") $(get_jump_nft ${CHN_LIST} "counter jump PSW_RULE")"
					[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto tcp ip6 daddr" "$NFTSET_SHUNT6" "$(factor $TCP_REDIR_PORTS "tcp dport") counter jump PSW_RULE"
					[ "${LOCALHOST_TCP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto tcp $(factor $TCP_REDIR_PORTS "tcp dport") counter jump PSW_RULE"
					nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp iif lo $(REDIRECT $REDIR_PORT TPROXY6) comment \"本机\""
				}
				nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto tcp iif lo counter return comment \"本机\""
			}
		fi

		# 加载路由器自身代理 UDP
		if [ -n "$NODE" ]; then
			_proxy_udp_access() {
				[ -n "${2}" ] || return 0
				if echo "${2}" | grep -q -v ':'; then
					nft "get element $NFTABLE_NAME $NFTSET_LAN {${2}}" &>/dev/null
					[ $? = 0 ] && {
						log_i18n 2 "Upstream DNS server %s is on the direct list. Skipping forced %s proxy forwarding for %s/%s." "${2}" "UDP" "UDP" "${3}"
						return 0
					}
					nft_rule "insert rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol udp ip daddr ${2} udp dport ${3} counter jump PSW_RULE"
					nft_rule "insert rule $NFTABLE_NAME PSW_MANGLE ip protocol udp iif lo ip daddr ${2} $(REDIRECT $REDIR_PORT TPROXY4) comment \"本机\""
					log_i18n 2 "[%s] Added upstream DNS server %s:%s to the router's %s proxy forwarding chain." "$?" "${2}" "${3}" "UDP"
				else
					nft "get element $NFTABLE_NAME $NFTSET_LAN6 {${2}}" &>/dev/null
					[ $? = 0 ] && {
						log_i18n 2 "Upstream DNS server %s is on the direct list. Skipping forced %s proxy forwarding for %s/%s." "${2}" "UDP" "UDP" "${3}"
						return 0
					}
					nft_rule "insert rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto udp ip6 daddr ${2} udp dport ${3} counter jump PSW_RULE"
					nft_rule "insert rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp iif lo ip6 daddr ${2} $(REDIRECT $REDIR_PORT TPROXY6) comment \"本机\""
					log_i18n 2 "[%s] Added upstream DNS server [%s]:%s to the router's %s proxy forwarding chain. Verify that the node supports IPv6 and enable IPv6 transparent proxying." "$?" "${2}" "${3}" "UDP"
				fi
			}
			[ -n "${UDP_PROXY_DNS}" ] && hosts_foreach REMOTE_DNS _proxy_udp_access 53
			[ -n "${LOCALHOST_UDP_PROXY_MODE}" ] && {
				[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol udp ip daddr $FAKE_IP counter jump PSW_RULE"
				[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE" "ip protocol udp ip daddr" "$NFTSET_BLACK" "$(factor $UDP_REDIR_PORTS "udp dport") counter jump PSW_RULE"
				[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol udp ip daddr @$NFTSET_GFW $(factor $UDP_REDIR_PORTS "udp dport") counter jump PSW_RULE"
				[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_OUTPUT_MANGLE" "ip protocol udp ip daddr" "$NFTSET_CHN" "$(factor $UDP_REDIR_PORTS "udp dport") $(get_jump_nft ${CHN_LIST} "counter jump PSW_RULE")"
				[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE" "ip protocol udp ip daddr" "$NFTSET_SHUNT" "$(factor $UDP_REDIR_PORTS "udp dport") counter jump PSW_RULE"
				[ "${LOCALHOST_UDP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE ip protocol udp $(factor $UDP_REDIR_PORTS "udp dport") counter jump PSW_RULE"
				nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp iif lo $(REDIRECT $REDIR_PORT TPROXY4) comment \"本机\""
			}
			nft_rule "add rule $NFTABLE_NAME PSW_MANGLE ip protocol udp iif lo counter return comment \"本机\""
			nft_rule "add rule $NFTABLE_NAME mangle_output ip protocol udp counter jump PSW_OUTPUT_MANGLE comment \"PSW_OUTPUT_MANGLE\""

			[ "$PROXY_IPV6" = "1" ] && {
				[ -n "${LOCALHOST_UDP_PROXY_MODE}" ] && {
					[ "${USE_FAKEDNS}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto udp ip6 daddr $FAKE_IP_6 counter jump PSW_RULE"
					[ "${USE_PROXY_LIST}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto udp ip6 daddr" "$NFTSET_BLACK6" "$(factor $UDP_REDIR_PORTS "udp dport") counter jump PSW_RULE"
					[ "${USE_GFW_LIST}" = "1" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto udp ip6 daddr @$NFTSET_GFW6 $(factor $UDP_REDIR_PORTS "udp dport") counter jump PSW_RULE"
					[ "${CHN_LIST}" != "0" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto udp ip6 daddr" "$NFTSET_CHN6" "$(factor $UDP_REDIR_PORTS "udp dport") $(get_jump_nft ${CHN_LIST} "counter jump PSW_RULE")"
					[ "${USE_SHUNT_NODE}" = "1" ] && nft_rule_dual "PSW_OUTPUT_MANGLE_V6" "meta l4proto udp ip6 daddr" "$NFTSET_SHUNT6" "$(factor $UDP_REDIR_PORTS "udp dport") counter jump PSW_RULE"
					[ "${LOCALHOST_UDP_PROXY_MODE}" != "disable" ] && nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 meta l4proto udp $(factor $UDP_REDIR_PORTS "udp dport") counter jump PSW_RULE"
					nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp iif lo $(REDIRECT $REDIR_PORT TPROXY6) comment \"本机\""
				}
				nft_rule "add rule $NFTABLE_NAME PSW_MANGLE_V6 meta l4proto udp iif lo counter return comment \"本机\""
			}
		fi

		nft_rule "add rule $NFTABLE_NAME mangle_output oif lo counter return comment \"PSW_OUTPUT_MANGLE\""
		nft_rule "add rule $NFTABLE_NAME mangle_output meta mark ${FWMARK} counter return comment \"PSW_OUTPUT_MANGLE\""
	}

	#  加载ACLS
	load_acl

	[ -d "${TMP_IFACE_PATH}" ] && {
		for iface in $(ls ${TMP_IFACE_PATH}); do
			nft_rule "add rule $NFTABLE_NAME $nft_output_chain oif $iface counter return"
			nft_rule "add rule $NFTABLE_NAME PSW_OUTPUT_MANGLE_V6 oif $iface counter return"
		done
	}

	nft_rule "insert rule $NFTABLE_NAME mangle_output meta skgid $DIRECT_GID counter return comment \"PSW_DIRECT\""
	nft_rule "insert rule $NFTABLE_NAME nat_output meta skgid $DIRECT_GID counter return comment \"PSW_DIRECT\""

	if [ -n "$NFT_ATOMIC_BATCH" ]; then
		local del_batch rc=1 attempt
		for attempt in 1 2; do
			if del_batch=$(delete_nftables_batch chains_only print); then
				if {
					[ -n "$del_batch" ] && printf '%s\n' "$del_batch"
					[ -f "$TMP_PATH/atomic_set_replace.nft" ] && cat "$TMP_PATH/atomic_set_replace.nft"
					cat "$NFT_ATOMIC_BATCH"
				} | nft -f -; then
					rc=0
					break
				fi
			fi
		done
		rm -f "$NFT_ATOMIC_BATCH" "$TMP_PATH/atomic_set_replace.nft" "$TMP_PATH/psw_sinks"
		[ "$rc" = "0" ] || return 1
	else
		rm -f "$TMP_PATH/psw_sinks"
	fi

	if [ "$BYPASS_NODE" != "0" ]; then
		filter_direct_node_list > /dev/null 2>&1 &
	fi

	log_i18n 0 "%s firewall rules load complete!" "nftables"
}

delete_nftables_batch() {
	local flush_sets="$1"
	local rules tables batch
	if ! rules=$(nft -t -a list table $NFTABLE_NAME 2>&1); then
		if tables=$(nft list tables) && ! printf '%s\n' "$tables" | grep -Fxq "table $NFTABLE_NAME"; then
			return 0
		fi
		printf '%s\n' "$rules" >&2
		return 1
	fi

	local sets="$NFTSET_LOCAL $NFTSET_LOCAL6"
	sets="$sets $NFTSET_WAN $NFTSET_WAN6"
	sets="$sets $NFTSET_LAN $NFTSET_LAN6"
	sets="$sets $NFTSET_VPS $NFTSET_VPS6 psw_isp_dns psw_isp_dns6"
	#sets="$sets $NFTSET_SHUNT $NFTSET_SHUNT6"
	sets="$sets $NFTSET_SHUNT_STATIC $NFTSET_SHUNT6_STATIC"
	#sets="$sets $NFTSET_GFW $NFTSET_GFW6"
	#sets="$sets $NFTSET_CHN $NFTSET_CHN6"
	sets="$sets $NFTSET_CHN_STATIC $NFTSET_CHN6_STATIC"
	#sets="$sets $NFTSET_BLACK $NFTSET_BLACK6"
	sets="$sets $NFTSET_BLACK_STATIC $NFTSET_BLACK6_STATIC"
	sets="$sets $NFTSET_BLOCK $NFTSET_BLOCK6"
	sets="$sets $NFTSET_BLOCK_STATIC $NFTSET_BLOCK6_STATIC"
	sets="$sets $NFTSET_WHITE $NFTSET_WHITE6"
	sets="$sets $NFTSET_WHITE_STATIC $NFTSET_WHITE6_STATIC"

	batch=$(printf '%s\n' "$rules" | awk -v table="$NFTABLE_NAME" -v sets="$sets" -v flush_sets="$flush_sets" '
		BEGIN {
			count = split(sets, names, /[[:space:]]+/)
			for (i = 1; i <= count; i++)
				delete_set[names[i]] = 1
		}
		$1 == "chain" && $3 == "{" {
			chain = $2
			if (chain ~ /^PSW_[[:alnum:]_]+$/)
				chains[++chain_count] = chain
			next
		}
		$1 == "}" { chain = "" }
		chain ~ /^(dstnat|srcnat|nat_output|mangle_prerouting|mangle_output)$/ && /# handle [0-9]+$/ {
			if (/[[:space:]](jump|goto) PSW_[[:alnum:]_]+( comment ".*")?[[:space:]]+# handle / ||
			    /[[:space:]]comment "PSW_[[:alnum:]_]+"[[:space:]]+# handle /)
				print "delete rule", table, chain, "handle", $NF
		}
		$1 == "set" && $3 == "{" && $2 ~ /^psw_[[:alnum:]_]+$/ {
			if (flush_sets != "chains_only" && (flush_sets == 1 || $2 in delete_set || $2 ~ /^psw_.+_shunt6?_static$/))
				sets_to_delete[++set_count] = $2
		}
		END {
			# 先清空所有 PassWall 链以解除相互引用，再删除这些链。
			for (i = 1; i <= chain_count; i++)
				print "flush chain", table, chains[i]
			for (i = 1; i <= chain_count; i++)
				print "delete chain", table, chains[i]
			for (i = 1; i <= set_count; i++)
				print "delete set", table, sets_to_delete[i]
		}
	') || return 1
	[ -z "$batch" ] && return 0
	if [ "$2" = "print" ]; then
		printf '%s\n' "$batch"
	else
		printf '%s\n' "$batch" | nft -f -
	fi
}

del_firewall_rule() {
	local status=0
	# 防火墙可能在读取规则后重载，失败时重新读取并重试。
	if ! delete_nftables_batch "$1" 2>/dev/null && ! delete_nftables_batch "$1" 2>/dev/null; then
		status=1
	fi

	ip rule del fwmark ${FWMARK} 2>/dev/null
	ip route del local 0.0.0.0/0 dev lo table 999 2>/dev/null

	ip -6 rule del fwmark ${FWMARK} 2>/dev/null
	ip -6 route del local ::/0 dev lo table 999 2>/dev/null

	del_script_mwan3

	[ "$status" = "0" ] && log_i18n 0 "Delete %s rules is complete." "nftables"
	return "$status"
}

flush_include() {
	echo '#!/bin/sh' >$FWI
}

gen_include() {
	local nft_chain_file=$TMP_PATH/PSW_RULE.nft
	local tmp_file="${nft_chain_file}.$$"
	nft list table $NFTABLE_NAME > "$tmp_file" && mv -f "$tmp_file" "$nft_chain_file" || {
		rm -f "$tmp_file"
		return 1
	}
	flush_include

	local __nft=" "
	__nft=$(cat <<- EOF

		if ! nft list chain $NFTABLE_NAME mangle_prerouting | grep -q PSW_DIVERT; then
			nft -f "${nft_chain_file}" || return 1
		fi

		${MY_PATH} update_lan_sets
		${MY_PATH} update_wan_sets
	EOF
	)

	cat <<-EOF >> $FWI
	${__nft}

	return 0
	EOF
	return 0
}

blackhole_nftables() {
	local rules batch
	rules=$(nft -t list table $NFTABLE_NAME 2>/dev/null) || return 1
	batch=$(printf '%s\n' "$rules" | awk -v table="$NFTABLE_NAME" '
		$1 == "chain" && $3 == "{" {
			if ($2 == "PSW_DIVERT")
				print "flush chain", table, "PSW_DIVERT"
			else if ($2 == "PSW_RULE" || $2 ~ /^PSW_SINK_[[:alnum:]_]+$/) {
				print "flush chain", table, $2
				print "add rule", table, $2, "counter drop"
			}
		}
	') || return 1
	[ -z "$batch" ] && return 0
	printf '%s\n' "$batch" | nft -f -
}

clear_nftset_cache() {
	log_i18n 0 "Clear %s." "NFTSet"
	uci -q delete ${CONFIG}.@global[0].flush_set
	uci -q commit ${CONFIG}
	rm -rf $TMP_PATH2/singbox*
	rm -rf $TMP_PATH2/dnsmasq*
	rm -rf $TMP_PATH2/geo_output
	rm -rf $TMP_PATH2/geodata
	rm -rf $TMP_PATH2/user_rules
}

blackhole() {
	[ -z "$(command -v log_i18n)" ] && . "$UTILS_PATH"
	if blackhole_nftables; then
		ip rule del fwmark ${FWMARK} 2>/dev/null
		ip route del local 0.0.0.0/0 dev lo table 999 2>/dev/null
		ip -6 rule del fwmark ${FWMARK} 2>/dev/null
		ip -6 route del local ::/0 dev lo table 999 2>/dev/null
		if [ "$(config_n_get @global[0] flush_set_on_reboot 0)" = "1" ] || [ "$(config_n_get @global[0] flush_set 0)" = "1" ]; then
			clear_nftset_cache
			mkdir -p "$TMP_PATH2"
			: > "$TMP_PATH2/.blackhole_flush_sets"
		fi
		flush_include 2>/dev/null || :
		log_i18n 0 "Switched %s proxy rules to blackhole during reload." "nftables"
	else
		stop
	fi
}

start() {
	local reload_blackhole=$(config_n_get @global_forwarding[0] reload_blackhole 0)
	[ "$ENABLED_DEFAULT_ACL" = 0 ] && [ "$ENABLED_ACLS" = 0 ] && {
		[ "$reload_blackhole" = "1" ] && nft list chain $NFTABLE_NAME PSW_RULE >/dev/null 2>&1 && stop
		return 0
	}
	if [ "$reload_blackhole" = "1" ]; then
		add_firewall_rule || {
			stop
			return 1
		}
	else
		add_firewall_rule
	fi
	gen_include
}

stop() {
	[ -z "$(command -v log_i18n)" ] && . "$UTILS_PATH"
	local flush_sets=0
	if [ -f "$TMP_PATH2/.blackhole_flush_sets" ] || [ "$(config_n_get @global[0] flush_set_on_reboot 0)" = "1" ] || [ "$(config_n_get @global[0] flush_set 0)" = "1" ]; then
		flush_sets=1
	fi
	rm -f "$TMP_PATH2/.blackhole_flush_sets" "$TMP_PATH/atomic_set_replace.nft" "$TMP_PATH/psw_sinks"
	if del_firewall_rule "$flush_sets" && [ "$flush_sets" = "1" ]; then
		clear_nftset_cache
	fi
	flush_include 2>/dev/null || :
}

arg1=$1
shift
case $arg1 in
filter_direct_node_list)
	[ -z "$(command -v get_cache_var)" ] && . "$UTILS_PATH"
	[ "$(get_cache_var BYPASS_NODE)" = "0" ] || filter_direct_node_list
	;;
mwan3_start)
	mwan3_start
	;;
mwan3_stop)
	mwan3_stop
	;;
update_wan_sets)
	update_wan_sets "$@"
	;;
update_lan_sets)
	update_lan_sets
	;;
blackhole)
	blackhole
	;;
stop)
	stop
	;;
start)
	start
	;;
*) ;;
esac
