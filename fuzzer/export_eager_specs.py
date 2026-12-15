#!/usr/bin/env python3
"""Export callable Syzkaller models from EAGER path results and audited bindings.

This exporter preserves incomplete recovery explicitly. It never turns an
unknown ioctl argument into a successful complete model: ioctl commands with
neither a source-audited schema nor encoded direction/size remain partial.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path


SOCKET_APIS = {"proto_register", "can_proto_register", "sock_register", "bt_sock_register",
               "register_netdev", "register_netdevice", "register_pppox_proto",
               "hci_register_dev", "hci_intel hci_dev setup", "vsock_core_register"}
SYSFS_APIS = {"sysfs_create_file", "sysfs_create_group", "sysfs_create_bin_file",
              "device_create_file", "ptp_clock_register", "sysfs_attribute_group"}
PROC_APIS = {"proc_create", "proc_create_data", "proc_create_seq",
             "proc_create_seq_private", "proc_create_net", "proc_create_net_data",
             "proc_create_single", "proc_create_single_data"}
MODEL_BLOCKERS = (
    "path_analysis_missing_or_failed", "socket_family_protocol_not_resolved",
    "sysfs_attribute_path_not_resolved", "proc_entry_path_not_resolved",
    "user_resource_path_not_resolved", "tty_line_discipline_activation_not_modeled",
    "tty_tiocm_callback_needs_ioctl_adapter", "socket_entry_adapter_missing",
    "netlink_protocol_not_resolved",
    "ppp_compressor_profile_not_resolved",
    "no_ioctl_command_recovered", "ioctl_argument_shape_unresolved:",
    "bidirectional_ioctl_payload:", "socket_entry_without_consumable_handler",
)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def ident(value):
    return re.sub(r"[^A-Za-z0-9_]", "_", value)


def load_json(path):
    return json.loads(Path(path).read_text())


def ioctl_encoding(command):
    command = int(command, 0) if isinstance(command, str) else int(command)
    direction = (command >> 30) & 3
    size = (command >> 16) & 0x3fff
    return {"direction_bits": direction, "encoded_size": size}


def is_socket_binding(handler):
    return (bool(SOCKET_APIS.intersection(handler.get("registration_api", "").split("+")))
            or handler.get("operation") == "socket")


def netlink_protocol(apis):
    if apis & {"genl_register_family", "genl_small_ops", "wpan_phy_new",
               "cfg802154_ops"}:
        return 16  # NETLINK_GENERIC
    if "sock_diag_register" in apis:
        return 4  # NETLINK_SOCK_DIAG
    if apis & {"rtnl_link_register", "rtnl_register_module", "rtnl_link_ops",
               "wwan_core syscall interface", "register_netdevice_notifier"}:
        return 0  # NETLINK_ROUTE
    return None


PPP_OPTIONS = {
    "bsd_comp": [(21, 3)],
    "ppp_deflate": [(26, 4), (24, 4)],
    "ppp_mppe": [(18, 6)],
}
MODULE_SOCKET_PROFILES = {
    "can": [
        {"id": "can_raw", "domain": 29, "type": 3, "protocol": 1},
        {"id": "can_bcm", "domain": 29, "type": 2, "protocol": 2},
    ],
    "pppox": [
        {"id": "pppox_pptp", "domain": 24, "type": 2, "protocol": 2},
        {"id": "pppox_ol2tp", "domain": 24, "type": 2, "protocol": 1},
    ],
    "btsdio": [
        {"id": "hci_raw", "domain": 31, "type": 3, "protocol": 1},
    ],
    "btintel": [
        {"id": "hci_raw", "domain": 31, "type": 3, "protocol": 1},
    ],
    "vmw_vsock_virtio_transport": [
        {"id": "vsock_stream", "domain": 40, "type": 1, "protocol": 0},
        {"id": "vsock_seqpacket", "domain": 40, "type": 5, "protocol": 0},
    ],
}
NETDEV_IOCTL = {
    "ndo_change_mtu": 0x8922,
    "ndo_set_mac_address": 0x8924,
    "ndo_open": 0x8914,
    "ndo_stop": 0x8914,
    "ndo_set_rx_mode": 0x8931,
    "ndo_vlan_rx_add_vid": 0x8983,
    "ndo_vlan_rx_kill_vid": 0x8983,
    "ndo_siocdevprivate": 0x89F0,
    "ndo_do_ioctl": 0x89F0,
}


def format_type_definitions(types):
    definitions = []
    for item in types or []:
        fields = "\n".join(f"\t{field['name']} {field['type']}"
                            for field in item["fields"])
        definitions.append(f"{item['name']} {{\n{fields}\n}}")
    return definitions


def apply_alignment_constraints(type_definitions, constraints):
    for constraint in constraints or []:
        if constraint.get("predicate") != "aligned_to":
            continue
        field_name = constraint.get("field_name")
        alignment = constraint.get("alignment")
        if not field_name or not isinstance(alignment, int) or alignment < 1:
            continue
        for item in type_definitions or []:
            for field in item.get("fields", []):
                if field.get("name") != field_name:
                    continue
                match = re.fullmatch(r"int(8|16|32|64)(?:\[(-?\d+):(-?\d+)\])?",
                                     field.get("type", ""))
                if not match:
                    continue
                bits = int(match.group(1))
                unsigned = field.get("unsigned", False)
                low = int(match.group(2)) if match.group(2) is not None else (
                    0 if unsigned else -(1 << (bits - 1)))
                high = int(match.group(3)) if match.group(3) is not None else (
                    (1 << bits) - 1 if unsigned else (1 << (bits - 1)) - 1)
                field["type"] = f"int{bits}[{low}:{high}, {alignment}]"
    return type_definitions


def operation_models(module, handler, analysis, audit, resolved_commands=(), adapter=None):
    """Return syscall declarations, evidence, and model completeness."""
    name = ident(module["id"] + "_" + handler["name"])
    fd = ident((adapter or {}).get("binding_overrides", {}).get(
        "fd_resource", "fd_" + module["id"]))
    lines, evidence, partial, inferred_types = [], [], [], []
    ops = handler.get("operations_by_version", {}).get(
        handler.get("version"), handler.get("operations") or [handler.get("operation")])
    socket = is_socket_binding(handler)
    source_api = handler.get("registration_api")
    apis = set(source_api.split("+"))
    sysfs = bool(apis & SYSFS_APIS) or handler.get("field") in ("show", "store")
    if "write" in ops and "read" in ops:
        open_flags = 2  # O_RDWR
    elif "write" in ops:
        open_flags = 1  # O_WRONLY
    elif any(op in ("ioctl", "compat_ioctl") for op in ops):
        open_flags = 2  # O_RDWR
    else:
        open_flags = 0  # O_RDONLY

    if socket:
        # Socket arguments must come from a source-resolved family/protocol
        # profile. A generic socket() would not establish the target binding.
        profiles = (adapter or {}).get("socket_profiles", [])
        if not profiles and handler.get("socket_profile"):
            profiles = [handler["socket_profile"]]
        version = handler.get("version")
        if version:
            profiles = [profile for profile in profiles
                        if not profile.get("versions") or version in profile["versions"]]
        if not profiles:
            partial.append("socket_family_protocol_not_resolved")
        for profile in profiles:
            profile_name = ident(profile.get("id", "default"))
            lines.append(
                f"socket${name}_{profile_name}(domain const[{profile['domain']}], "
                f"type const[{profile['type']}], protocol const[{profile['protocol']}]) {fd}")
            evidence.append({"kind": "socket_profile", "profile": profile,
                             "source_evidence": (adapter or {}).get("source_evidence", [])})
    elif "ppp_data" in ops and "ppp_register_compressor" in apis:
        pass  # The PPP-specific /dev/ppp activation sequence is emitted below.
    elif ("ptp_clock_register" in apis and
          set(ops) & {"clock_gettime", "clock_settime", "clock_adjtime"}):
        lines.extend([
            f'openat${name}_ptp(dirfd const[-100], '
            'pathname ptr[in, string["/dev/ptp0"]], flags const[2], '
            f'mode const[0]) {fd}',
            f"ioctl${name}_ptp_caps(fd {fd}, cmd const[2152748289], "
            "arg ptr[out, array[int8, 80]])",
        ])
        inferred_types.append({"name": "eager_ptp_timespec", "fields": [
            {"name": "sec", "type": "int64"},
            {"name": "nsec", "type": "int64[0:999999999]"},
        ]})
        if "clock_gettime" in ops:
            lines.append(
                f"clock_gettime${name}(id int32, "
                "tp ptr[out, eager_ptp_timespec])")
        if "clock_settime" in ops:
            lines.append(
                f"clock_settime${name}(id int32, "
                "tp ptr[in, eager_ptp_timespec])")
        if "clock_adjtime" in ops:
            lines.append(
                f"clock_adjtime${name}(id int32, "
                "tx ptr[inout, array[int8, 208]])")
        evidence.append({"kind": "ptp_clock_syscall_path",
                         "registration_api": "ptp_clock_register",
                         "clockid": "FD_TO_CLOCKID(ptp fd); represented as int32",
                         "device_path": "/dev/ptp0"})
    elif "tcp_register_ulp" in apis:
        lines.extend([
            f"socket${name}_tcp(domain const[2], type const[1], "
            f"protocol const[6]) {fd}",
            f"setsockopt${name}_tls_ulp(fd {fd}, level const[6], "
            "optname const[31], optval ptr[in, string[\"tls\"]], "
            "optlen const[4])",
        ])
        evidence.append({"kind": "tcp_ulp_syscall_path",
                         "registration_api": "tcp_register_ulp",
                         "socket": "AF_INET/SOCK_STREAM/IPPROTO_TCP",
                         "activation": "TCP_ULP=\"tls\""})
    elif ("cross-module hci_dev_ops callback" in apis or
          "exported HCI helper imported by btusb/hci_uart" in apis):
        profile = {"id": "hci_raw", "domain": 31, "type": 3, "protocol": 1}
        lines.extend([
            f"socket${name}_hci(domain const[31], type const[3], "
            f"protocol const[1]) {fd}",
            f"ioctl${name}_hcidevup(fd {fd}, cmd const[1074022601], "
            "arg ptr[in, int32])",
        ])
        evidence.append({"kind": "cross_module_hci_setup_path",
                         "control_ioctl": "HCIDEVUP",
                         "provider_api": sorted(apis),
                         "socket_profile": profile,
                         "description": "HCI device setup dispatches registered hdev setup helpers"})
    elif set(ops) & {"netlink", "netlink_aux", "rtnetlink_device_state"}:
        protocol = netlink_protocol(apis)
        if protocol is None:
            partial.append("netlink_protocol_not_resolved")
        else:
            lines.append(
                f"socket${name}_netlink(domain const[16], type const[3], "
                f"protocol const[{protocol}]) {fd}")
            lines.append(
                f"sendto${name}_netlink(fd {fd}, buf ptr[in, array[int8]], "
                "len len[buf], f const[0], addr ptr[in, eager_nl_sockaddr], "
                "addrlen const[12])")
            inferred_types.append({"name": "eager_nl_sockaddr", "fields": [
                {"name": "nl_family", "type": "const[16, int16]"},
                {"name": "nl_pad", "type": "const[0, int16]"},
                {"name": "nl_pid", "type": "const[0, int32]"},
                {"name": "nl_groups", "type": "const[0, int32]"},
            ]})
            evidence.append({"kind": "netlink_syscall_path",
                             "registration_apis": sorted(apis),
                             "protocol": protocol,
                             "payload": "opaque bytes; netlink attribute semantics not inferred"})
    elif "SIOCETHTOOL" in apis or any("mii_if_info" in api for api in apis):
        lines.append(
            f"socket${name}_netdev_ioctl(domain const[2], type const[2], "
            f"protocol const[0]) {fd}")
        evidence.append({"kind": "network_ioctl_socket_path",
                         "registration_apis": sorted(apis),
                         "socket_domain": 2, "socket_type": 2})
    elif "net_device" in ops:
        field = handler.get("field", "")
        lines.extend([
            f"socket${name}_netdev(domain const[2], type const[2], "
            f"protocol const[0]) {fd}",
            f"sendto${name}_netdev(fd {fd}, buf ptr[in, array[int8]], "
            "len len[buf], f const[0], addr ptr[in, array[int8, 16]], "
            "addrlen const[16])",
        ])
        command = NETDEV_IOCTL.get(field)
        if command is not None:
            lines.append(
                f"ioctl${name}_netdev_{command:x}(fd {fd}, "
                f"cmd const[{command}], arg ptr[inout, array[int8, 40]])")
            evidence.append({"kind": "net_device_ioctl_path", "field": field,
                             "command": command, "argument": "opaque ifreq bytes"})
        evidence.append({"kind": "network_data_syscall_path", "field": field,
                         "socket_domain": 2, "socket_type": 2,
                         "payload": "opaque bytes; source callback table is module-registered"})
    elif "block_io" in ops and module["id"] == "virtio_pci":
        lines.extend([
            f'openat${name}_virtio(dirfd const[-100], '
            'pathname ptr[in, string["/dev/block/vda"]], flags const[2], '
            f'mode const[0]) {fd}',
            f"read${name}_virtio(fd {fd}, buf ptr[out, array[int8]], "
            "count len[buf])",
            f"write${name}_virtio(fd {fd}, buf ptr[in, array[int8]], "
            "count len[buf])",
        ])
        evidence.append({"kind": "block_io_syscall_path",
                         "path": "/dev/block/vda",
                         "description": "guest block I/O reaches virtio_pci transport notify"})
    else:
        anonymous_fd = ("anon_inode_getfd" in apis or
                        fd != "fd_" + ident(module["id"]))
        if anonymous_fd:
            evidence.append({"kind": "anonymous_fd_consumer", "resource": fd,
                             "producer": (adapter or {}).get("activation_profile")})
        path = handler.get("user_path")
        if anonymous_fd:
            path = None
        elif not path and module["id"] == "ptp" and sysfs:
            attribute = handler["name"]
            for suffix in ("_show", "_store"):
                if attribute.endswith(suffix):
                    attribute = attribute[:-len(suffix)]
                    break
            path = f"/sys/class/ptp/ptp0/{attribute}"
        if not anonymous_fd and not path and module["id"] == "kheaders":
            path = module.get("dev_path")
        if not anonymous_fd and not path and not sysfs:
            path = module.get("dev_path")
        proc_entry = bool(apis & PROC_APIS)
        if anonymous_fd:
            pass
        elif proc_entry and not handler.get("user_path"):
            partial.append("proc_entry_path_not_resolved")
        elif path and path.startswith("/"):
            if sysfs and not (handler.get("user_path") or
                              module["id"] in ("ptp", "kheaders")):
                partial.append("sysfs_attribute_path_not_resolved")
            else:
                lines.append(
                    f'openat${name}(dirfd const[-100], '
                    f'pathname ptr[in, string["{path}"]], flags const[{open_flags}], '
                    f'mode const[0]) {fd}')
            evidence.append({"kind": "path", "path": path, "registration_api": source_api})
        else:
            partial.append("user_resource_path_not_resolved")

    if "tty_register_ldisc" in apis:
        if not (adapter or {}).get("setup_syscalls"):
            partial.append("tty_line_discipline_activation_not_modeled")
    if (any(token in handler["name"] for token in ("tiocmget", "tiocmset")) and
            not (adapter or {}).get("ioctl_commands")):
        partial.append("tty_tiocm_callback_needs_ioctl_adapter")

    for syscall in ("read", "write"):
        if syscall not in ops:
            continue
        direction = "out" if syscall == "read" else "in"
        lines.append(
            f"{syscall}${name}(fd {fd}, buf ptr[{direction}, array[int8]], "
            "count len[buf])")
        evidence.append({"kind": "buffer_syscall", "operation": syscall,
                         "direction": direction, "length": "count=len[buf]"})

    # sendto/recvfrom are user-facing entry points for the kernel's
    # socket_ops.sendmsg/recvmsg callbacks. Keep the payload opaque unless
    # source analysis recovered a protocol-specific message schema.
    for operation, syscall in (("sendmsg", "sendto"), ("recvmsg", "recvfrom")):
        if operation not in ops:
            continue
        if syscall == "sendto":
            lines.append(
                f"sendto${name}(fd {fd}, buf ptr[in, array[int8]], "
                "len len[buf], f const[0], "
                "addr ptr[in, array[int8], opt], addrlen len[addr])")
        else:
            lines.append(
                f"recvfrom${name}(fd {fd}, buf ptr[out, array[int8]], "
                "len len[buf], f const[0], "
                "addr ptr[out, array[int8], opt], "
                "addrlen ptr[inout, len[addr, int32]])")
        evidence.append({"kind": "socket_message_syscall", "operation": operation,
                         "syscall": syscall,
                         "source_callback": handler.get("name"),
                         "payload": "opaque byte buffer; no protocol schema inferred"})

    if "ppp_data" in ops and "ppp_register_compressor" in apis:
        profiles = PPP_OPTIONS.get(module["id"], [])
        if not profiles:
            partial.append("ppp_compressor_profile_not_resolved")
        else:
            for protocol, option_length in profiles:
                option_type = f"eager_ppp_opt_{ident(module['id'])}_{protocol}"
                data_type = f"eager_ppp_option_data_{ident(module['id'])}_{protocol}"
                inferred_types.extend([
                    {"name": option_type, "fields": [
                        {"name": "protocol", "type": f"const[{protocol}, int8]"},
                        {"name": "length", "type": f"const[{option_length}, int8]"},
                        {"name": "data", "type": f"array[int8, {option_length - 2}]"},
                    ]},
                    {"name": data_type, "fields": [
                        {"name": "option", "type": f"ptr[in, {option_type}]"},
                        {"name": "length", "type": f"const[{option_length}, int32]"},
                        {"name": "transmit", "type": "const[1, int32]"},
                    ]},
                ])
                lines.extend([
                    f'openat${name}_ppp(dirfd const[-100], '
                    'pathname ptr[in, string["/dev/ppp"]], flags const[2], '
                    f'mode const[0]) {fd}',
                    f"ioctl${name}_ppp_newunit(fd {fd}, cmd const[3221517374], "
                    "arg ptr[inout, int32])",
                    f"ioctl${name}_ppp_attach(fd {fd}, cmd const[1074033725], "
                    "arg ptr[in, int32])",
                    f"ioctl${name}_ppp_compress_{protocol}(fd {fd}, "
                    f"cmd const[1074820173], arg ptr[in, {data_type}])",
                    f"write${name}_ppp_data(fd {fd}, "
                    "buf ptr[in, array[int8]], count len[buf])",
                ])
            evidence.append({"kind": "ppp_compressor_syscall_path",
                             "registration_api": "ppp_register_compressor",
                             "control_ioctl": "PPPIOCSCOMPRESS",
                             "source_compressor_protocols": [p for p, _ in profiles],
                             "source_registration": "PPP generic module lookup by compressor option"})

    if any(op in ("ioctl", "compat_ioctl") for op in ops):
        adapter_ioctl_rows = (adapter or {}).get("ioctl_commands", [])
        external_entry_rows = (adapter or {}).get("external_entry_commands", [])
        resource_rows = (adapter or {}).get("return_resource_bindings", [])
        helper_summary = (adapter or {}).get("helper_summary", {})
        adapter_commands = [row["command"] for row in adapter_ioctl_rows]
        external_entry_commands = [row["command"] for row in external_entry_rows]
        if ((adapter or {}).get("command_set_complete") and
                not (adapter or {}).get("command_values_from_analysis")):
            commands = sorted(set(adapter_commands))
        else:
            commands = sorted(set((analysis.get("command_values", []) if analysis else []) +
                                  [row["value"] for row in resolved_commands] +
                                  helper_summary.get("commands", []) +
                                  adapter_commands + external_entry_commands))
        commands = [command for command in commands
                    if command not in (adapter or {}).get("excluded_commands", [])]
        if not commands:
            partial.append("no_ioctl_command_recovered")
        for raw_command in commands:
            command = int(raw_command)
            schema_row = audit.get((handler.get("version"), module["id"],
                                    handler["name"], command))
            helper_sources = [row for row in helper_summary.get("command_sources", [])
                              if int(row.get("command", -1)) == command]
            if not schema_row:
                schema_row = next((audit.get((handler.get("version"), row["module"],
                                             row["handler"], command))
                                   for row in helper_sources
                                   if audit.get((handler.get("version"), row["module"],
                                                 row["handler"], command))), None)
            if schema_row:
                inferred_types.extend(schema_row.get("type_definitions", []))
            adapter_row = next((row for row in adapter_ioctl_rows
                                if int(row["command"]) == command), None)
            external_entry_row = next((row for row in external_entry_rows
                                       if int(row["command"]) == command), None)
            resource_row = next((row for row in resource_rows
                                 if int(row["command"]) == command), None)
            schema = (adapter_row.get("argument_schema") if adapter_row else
                      schema_row.get("argument_schema") if schema_row else None)
            verified_scalar = bool(schema_row and schema_row.get("shape")=="scalar" and
                                    schema_row.get("source_proven_scalar"))
            if external_entry_row and external_entry_row.get("argument_schema"):
                schema = external_entry_row["argument_schema"]
            encoding = ioctl_encoding(command)
            if schema and (schema not in ("intptr", "pointer_shape_incomplete") or
                           adapter_row is not None or external_entry_row is not None or
                           verified_scalar):
                arg = schema
                source = ("external_entry_adapter" if external_entry_row and
                          external_entry_row.get("argument_schema") else
                          adapter_row.get("schema_source", "source_adapter_audit")
                          if adapter_row else
                          "source_proven_scalar_argument" if verified_scalar else
                          "source_schema_audit")
            elif encoding["encoded_size"] and encoding["direction_bits"] in (1, 2, 3):
                direction = {1: "in", 2: "out", 3: "inout"}[encoding["direction_bits"]]
                arg = f"ptr[{direction}, array[int8, {encoding['encoded_size']}]]"
                source = "_IOC_direction_and_size"
                partial.append(f"opaque_ioctl_payload:{command:#x}")
            else:
                partial.append(f"ioctl_argument_shape_unresolved:{command:#x}")
                continue
            suffix = f"_{command:x}"
            returned_resource = ((adapter_row or {}).get("return_resource") or
                                 (resource_row or {}).get("return_resource"))
            lines.append(
                f"ioctl${name}{suffix}(fd {fd}, cmd const[{command}], arg {arg})" +
                (f" {ident(returned_resource)}" if returned_resource else ""))
            evidence.append({"kind": "ioctl", "command": command,
                             "argument_schema": arg, "schema_source": source,
                             "external_entry": bool(external_entry_row),
                             "native_command_discovery_scored": not bool(external_entry_row),
                             "helper_summary_sources": helper_sources,
                             **encoding})
            if external_entry_row:
                evidence.append({"kind": "external_entry_command_mapping",
                                 "command": command,
                                 "dispatch_source": external_entry_row.get("dispatch_source"),
                                 "command_provenance": external_entry_row.get("command_provenance"),
                                 "native_command_discovery_scored": False})
        if helper_summary:
            evidence.append({"kind": "cross_module_helper_summary",
                             "direct_commands": helper_summary.get("direct_commands", []),
                             "commands": helper_summary.get("commands", []),
                             "edges": helper_summary.get("helper_edges", [])})

    for setup in (adapter or {}).get("setup_syscalls", []):
        lines.append(
            f"ioctl${name}_{ident(setup['id'])}(fd {fd}, "
            f"cmd const[{setup['command']}], arg {setup['argument_schema']})")
        evidence.append({"kind": "activation_setup", **setup})
    activation_profile = ((adapter or {}).get("activation_profile") or
                          handler.get("activation_profile"))
    if activation_profile:
        evidence.append({"kind": "activation_profile",
                         "description": activation_profile})

    socket_creator = socket and "socket" in ops and bool((adapter or {}).get("socket_profiles"))
    if socket_creator and not any(line.startswith(("ioctl$", "read$", "write$",
                                                   "sendto$", "recvfrom$"))
                                  for line in lines):
        lines.append(
            f"sendto${name}_payload(fd {fd}, buf ptr[in, array[int8]], "
            "len len[buf], f const[0], addr ptr[in, array[int8], opt], "
            "addrlen len[addr])")
        evidence.append({"kind": "socket_resource_consumer",
                         "description": "sendto consumes the source-mapped socket resource"})
    if socket and not socket_creator and not any(
            line.startswith(("ioctl$", "read$", "write$", "sendto$", "recvfrom$"))
            for line in lines):
        lines=[line for line in lines if not line.startswith("socket$")]
        partial.append("socket_entry_without_consumable_handler")

    return lines, evidence, sorted(set(partial)), inferred_types


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--analysis-dir", type=Path, required=True)
    p.add_argument("--command-dir", type=Path,
                   help="directory of resolve_ioctl_commands.py outputs")
    p.add_argument("--schema-audit", type=Path)
    p.add_argument("--entry-adapters", type=Path,
                   help="source-audited nonstandard syscall resource/ABI adapters")
    p.add_argument("--helper-summaries", type=Path,
                   help="EAGER cross-module command summaries from source-verified call edges")
    p.add_argument("--protocol", type=Path,
                   help="experiment protocol identity for this model batch")
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--version", action="append", help="restrict to listed version(s)")
    a = p.parse_args()

    manifest = load_json(a.manifest)
    audit_rows = load_json(a.schema_audit)["records"] if a.schema_audit else []
    audit = {}
    for row in audit_rows:
        inferred = row.get("inferred", {})
        schema = inferred.get("argument_schema")
        command = int(row["command"], 0)
        type_definitions = inferred.get("type_definitions", row.get("type_definitions", []))
        audit[(row["version"], row["module"], row["handler"], command)] = {
            "argument_schema": schema,
            "shape": inferred.get("shape"),
            "source": row.get("source"),
            "type_definitions": apply_alignment_constraints(
                type_definitions, inferred.get("field_constraints", [])),
            "source_proven_scalar": bool(inferred.get("source_call_conversion") or
                                          inferred.get("source_cast") or
                                          inferred.get("source_use")),
        }
    adapters = {}
    if a.entry_adapters:
        adapter_document = load_json(a.entry_adapters)
        for row in adapter_document.get("records", []):
            for version in row.get("versions", manifest["versions"]):
                adapters[(version, row["module"], row["handler"])] = row
        # A source-verified socket profile belongs to its registered proto_ops
        # table, so sibling callbacks in that exact table share the same
        # socket() producer. Do not propagate across different tables/families.
        cohort_path = Path(manifest.get("cohort_path") or "")
        if not cohort_path.is_absolute() and not cohort_path.is_file():
            local_candidates = (a.manifest.resolve().parent / cohort_path.name,
                                a.manifest.resolve().parents[2] / cohort_path)
            cohort_path = next((path for path in local_candidates if path.is_file()),
                               cohort_path)
        if cohort_path.is_file():
            bindings = {}
            for record in load_json(cohort_path).get("records", []):
                for binding in record.get("bindings", []):
                    bindings[(record["version"], record["module"],
                              record["handler"])] = binding
            profiles_by_table = {}
            for row in adapter_document.get("records", []):
                for version in row.get("versions", manifest["versions"]):
                    seed = bindings.get((version, row["module"], row["handler"]))
                    seed_table = seed.get("table") if seed else None
                    for profile in row.get("socket_profiles", []):
                        table = profile.get("registration_site") or seed_table
                        if table:
                            profiles_by_table.setdefault(
                                (version, row["module"], table), []).append(profile)
                            family_table = None
                            if table.endswith("_sock_ops"):
                                family_table = table[:-len("_sock_ops")] + "_sock_family_ops"
                            elif row["module"] == "tipc" and table in (
                                    "msg_ops", "packet_ops", "stream_ops"):
                                family_table = "tipc_family_ops"
                            elif row["module"] == "ieee802154_socket":
                                family_table = "ieee802154_family_ops"
                            if family_table:
                                profiles_by_table.setdefault(
                                    (version, row["module"], family_table), []).append(profile)
            for key, binding in bindings.items():
                version, module_id, _ = key
                profiles = profiles_by_table.get(
                    (version, module_id, binding.get("table")), [])
                if profiles and not adapters.get(key, {}).get("socket_profiles"):
                    adapter = dict(adapters.get(key, {}))
                    adapter["socket_profiles"] = profiles
                    adapter["socket_profile_source"] = (
                        "same source-registered proto_ops table")
                    adapters[key] = adapter
    helper_summaries = {}
    if a.helper_summaries:
        for row in load_json(a.helper_summaries).get("records", []):
            helper_summaries[(row["version"], row["module"], row["handler"])] = row

    selected_versions = set(a.version or manifest["versions"])
    command_results = {}
    if a.command_dir:
        matrix = a.command_dir / "resolution-matrix.json"
        if matrix.is_file():
            for row in load_json(matrix).get("records", []):
                result_path = row.get("result")
                if result_path and Path(result_path).is_file():
                    command_results[(row["version"], row["module"], row["handler"])] = (
                        Path(result_path), load_json(result_path))
    a.output_dir.mkdir(parents=True, exist_ok=True)
    module_rows = []
    for version in manifest["versions"]:
        if version not in selected_versions:
            continue
        for module in manifest["modules"]:
            if version not in module.get("versions", []):
                continue
            decls, task_rows, module_partial = [], [], []
            type_defs = []
            extra_resources = {}
            for handler in module["handlers"]:
                if version not in handler.get("versions", module.get("versions", [])):
                    continue
                stem = f"{version}-{module['id']}-{handler['name']}-eager.json"
                analysis_path = a.analysis_dir / stem
                analysis = load_json(analysis_path) if analysis_path.is_file() else None
                local_handler = dict(handler, version=version)
                adapter = adapters.get((version, module["id"], handler["name"]), {})
                adapter = dict(adapter)
                if (handler.get("operation") == "socket" and
                        not adapter.get("socket_profiles") and
                        module["id"] in MODULE_SOCKET_PROFILES):
                    adapter["socket_profiles"] = MODULE_SOCKET_PROFILES[module["id"]]
                    adapter["socket_profile_source"] = (
                        "source-mapped protocol registration in dependent modules")
                if (not adapter.get("socket_profiles") and
                        (module["id"] in MODULE_SOCKET_PROFILES) and
                        ("hci_register_dev" in handler.get("registration_api", "") or
                         "vsock_core_register" in handler.get("registration_api", "") or
                         (module["id"] == "btintel" and
                          "hci_dev setup" in handler.get("registration_api", "")))):
                    adapter["socket_profiles"] = MODULE_SOCKET_PROFILES[module["id"]]
                    adapter["socket_profile_source"] = (
                        "source-mapped protocol registration in module callback table")
                ops = handler.get("operations_by_version", {}).get(
                    version, handler.get("operations", [handler.get("operation")]))
                if (any(op in ("ioctl", "compat_ioctl") for op in ops) and
                        ("SIOCETHTOOL" in handler.get("registration_api", "") or
                         "mii_if_info" in handler.get("registration_api", "")) and
                        not adapter.get("ioctl_commands")):
                    adapter["command_set_complete"] = True
                    if "SIOCETHTOOL" in handler.get("registration_api", ""):
                        commands = [0x8946]
                        source = "SIOCETHTOOL outer ifreq dispatch"
                    else:
                        commands = [0x8948] if "read" in handler["name"] else [0x8949]
                        source = "MII ioctl dispatch via mii_if_info"
                    adapter["ioctl_commands"] = [
                        {"command": command,
                         "argument_schema": "ptr[inout, array[int8, 40]]",
                         "schema_source": source}
                        for command in commands]
                if (any(op in ("ioctl", "compat_ioctl") for op in ops) and
                        ("cross-module hci_dev_ops callback" in handler.get("registration_api", "") or
                         "exported HCI helper imported by btusb/hci_uart" in handler.get("registration_api", "")) and
                        not adapter.get("ioctl_commands")):
                    adapter["command_set_complete"] = True
                    adapter["ioctl_commands"] = [{
                        "command": 1074022601,
                        "argument_schema": "ptr[in, int32]",
                        "schema_source": "HCIDEVUP dispatch to HCI device setup callback",
                    }]
                helper_summary = helper_summaries.get((version, module["id"], handler["name"]))
                if helper_summary:
                    adapter["helper_summary"] = helper_summary
                local_handler.update(adapter.get("binding_overrides", {}))
                type_defs.extend(format_type_definitions(adapter.get("types", [])))
                type_defs.extend(format_type_definitions(
                    adapter.get("external_entry_type_definitions", [])))
                for resource in adapter.get("resource_definitions", []):
                    extra_resources[resource["name"]] = resource.get("base", "fd")
                command_path = None
                resolved_commands = []
                if a.command_dir:
                    resolved = command_results.get((version, module["id"], handler["name"]))
                    if resolved:
                        command_path, command_result = resolved
                        resolved_commands = command_result.get("commands", [])
                    else:
                        command_path = (a.command_dir /
                                        f"{version}-{ident(module['id'])}-"
                                        f"{ident(handler['name'])}-ioctl-commands.json")
                        if command_path.is_file():
                            command_result = load_json(command_path)
                            resolved_commands = command_result.get("commands", [])
                analysis_required = handler.get("symbolic_analysis_required", True)
                analysis_ok = (analysis and analysis.get("status") == "analyzed") or (
                    not analysis_required and analysis and analysis.get("status") == "not_required")
                if not analysis_ok:
                    issue = "path_analysis_missing_or_failed"
                    task_rows.append({"handler": handler["name"], "status": "incomplete",
                                      "model_usable": False,
                                      "issues": [issue],
                                      "analysis": str(analysis_path)})
                    module_partial.append(issue)
                    continue
                lines, evidence, issues, inferred_types = operation_models(
                    module, local_handler, analysis, audit, resolved_commands, adapter)
                type_defs.extend(format_type_definitions(inferred_types))
                decls.extend(lines)
                blockers = [issue for issue in issues if any(
                    issue == prefix or issue.startswith(prefix) for prefix in MODEL_BLOCKERS)]
                task_usable = bool(lines) and not blockers
                task_rows.append({"handler": handler["name"],
                                  "status": "usable_model" if task_usable else "incomplete",
                                  "model_usable": task_usable,
                                  "quality_complete": not issues,
                                  "operations": handler.get("operations_by_version", {}).get(
                                      version, handler.get("operations", [handler.get("operation")])),
                                  "declarations": lines, "evidence": evidence,
                                  "inferred_type_definitions": inferred_types,
                                  "issues": issues, "model_blockers": blockers,
                                  "analysis": str(analysis_path),
                                  "analysis_sha256": sha256(analysis_path),
                                  "command_resolution": str(command_path) if command_path else None,
                                  "command_resolution_sha256": sha256(command_path)
                                  if command_path and command_path.is_file() else None})
                module_partial.extend(issues)

            decls = list(dict.fromkeys(decls))
            type_defs = list(dict.fromkeys(type_defs))
            resource_defs = "".join(
                f"resource {ident(resource)}[{base}]\n"
                for resource, base in sorted(extra_resources.items()))
            model_text = ('meta arches["arm64"]\n\n'
                          'resource fd[int32]: -1\n'
                          f'resource fd_{ident(module["id"])}[fd]\n'
                          + resource_defs + "\n"
                          + ("\n\n".join(type_defs) + "\n\n" if type_defs else "")
                          + "\n".join(decls) + "\n")
            output = a.output_dir / f"{version}-{ident(module['id'])}.syz"
            if decls:
                output.write_text(model_text)
            complete = bool(task_rows) and all(x["model_usable"] for x in task_rows)
            module_rows.append({
                "version": version, "module": module["id"],
                "status": "complete_model" if complete else "incomplete_model",
                "model_usable": complete,
                "usable_handler_count": sum(x["model_usable"] for x in task_rows),
                "handler_count": len(task_rows),
                "handlers": task_rows, "model": str(output) if decls else None,
                "model_sha256": sha256(output) if decls else None,
                "declaration_count": len(decls),
                "issues": sorted(set(module_partial)),
            })

    index = {
        "schema": "eager-r3-exported-specs-v1",
        "formal_measurement": False,
        "manifest": str(a.manifest), "manifest_sha256": sha256(a.manifest),
        "analysis_dir": str(a.analysis_dir),
        "command_matrix": str(a.command_dir / "resolution-matrix.json")
        if a.command_dir and (a.command_dir / "resolution-matrix.json").is_file() else None,
        "command_matrix_sha256": sha256(a.command_dir / "resolution-matrix.json")
        if a.command_dir and (a.command_dir / "resolution-matrix.json").is_file() else None,
        "schema_audit": str(a.schema_audit) if a.schema_audit else None,
        "schema_audit_sha256": sha256(a.schema_audit) if a.schema_audit else None,
        "entry_adapters": str(a.entry_adapters) if a.entry_adapters else None,
        "entry_adapters_sha256": sha256(a.entry_adapters) if a.entry_adapters else None,
        "helper_summaries": str(a.helper_summaries) if a.helper_summaries else None,
        "helper_summaries_sha256": sha256(a.helper_summaries) if a.helper_summaries else None,
        "protocol": str(a.protocol) if a.protocol else None,
        "protocol_sha256": sha256(a.protocol) if a.protocol else None,
        "models": module_rows,
    }
    index_path = a.output_dir / "index.json"
    index_path.write_text(json.dumps(index, indent=2) + "\n")
    print(json.dumps({
        "module_versions": len(module_rows),
        "usable_models": sum(row["model_usable"] for row in module_rows),
        "incomplete_models": sum(not row["model_usable"] for row in module_rows),
        "declarations": sum(row["declaration_count"] for row in module_rows),
        "index": str(index_path),
    }, indent=2))


if __name__ == "__main__":
    main()
