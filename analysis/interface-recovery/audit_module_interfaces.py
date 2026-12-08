#!/usr/bin/env python3
"""Create a traceable source-side candidate inventory for built kernel modules.

The output deliberately labels syntactic matches as candidates. A handler is not
counted as a user entry until the registration chain and reachability are audited.
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path


OPS = {
    "file_operations": {
        "open": "open", "read": "read", "read_iter": "read",
        "write": "write", "write_iter": "write", "unlocked_ioctl": "ioctl",
        "compat_ioctl": "compat_ioctl", "mmap": "mmap", "llseek": "llseek",
        "poll": "poll",
    },
    "proc_ops": {
        "proc_open": "open", "proc_read": "read", "proc_read_iter": "read",
        "proc_write": "write", "proc_write_iter": "write",
        "proc_lseek": "llseek", "proc_poll": "poll",
    },
    "device_attribute": {"show": "read", "store": "write"},
    "class_attribute": {"show": "read", "store": "write"},
    "driver_attribute": {"show": "read", "store": "write"},
    "bus_attribute": {"show": "read", "store": "write"},
    "module_attribute": {"show": "read", "store": "write"},
    "kobj_attribute": {"show": "read", "store": "write"},
    "bin_attribute": {"read": "read", "write": "write"},
    "proto_ops": {"read": "read", "write": "write", "ioctl": "ioctl",
                   "compat_ioctl": "compat_ioctl", "sendmsg": "sendmsg",
                   "recvmsg": "recvmsg", "poll": "poll"},
    "net_proto_family": {"create": "socket"},
    "sock_diag_handler": {"dump": "netlink", "get_info": "netlink",
                          "destroy": "netlink_aux"},
    "vsock_transport": {
        "connect": "connect", "shutdown": "shutdown", "dgram_bind": "bind",
        "dgram_enqueue": "sendmsg", "stream_enqueue": "sendmsg",
        "seqpacket_enqueue": "sendmsg", "dgram_dequeue": "recvmsg",
        "stream_dequeue": "recvmsg", "seqpacket_dequeue": "recvmsg",
    },
    "virtio_transport": {
        "connect": "connect", "shutdown": "shutdown", "dgram_bind": "bind",
        "dgram_enqueue": "sendmsg", "stream_enqueue": "sendmsg",
        "seqpacket_enqueue": "sendmsg", "dgram_dequeue": "recvmsg",
        "stream_dequeue": "recvmsg", "seqpacket_dequeue": "recvmsg",
    },
    "p9_trans_module": {"create": "mount", "request": "p9_request"},
    "driver_info": {"bind": "device_probe", "unbind": "device_lifecycle",
                     "rx_fixup": "net_device", "tx_fixup": "net_device",
                     "status": "net_device", "manage_power": "device_lifecycle"},
    "tcp_ulp_ops": {"init": "setsockopt", "release": "setsockopt",
                     "get_info": "getsockopt"},
    "compressor": {"compress": "ppp_data", "decompress": "ppp_data",
                        "incomp": "ppp_data", "comp_alloc": "ppp_data",
                        "comp_free": "ppp_data", "decomp_init": "ppp_data",
                        "comp_init": "ppp_data"},
    "hci_dev_ops": {"open": "open", "close": "close", "send": "sendmsg",
                    "flush": "sendmsg", "set_bdaddr": "sendmsg",
                    "setup": "device_probe"},
    "proto_dynamic_ops": {"setsockopt": "setsockopt", "getsockopt": "getsockopt",
                           "sendmsg": "sendmsg", "recvmsg": "recvmsg",
                           "poll": "poll"},
    "ptp_clock_info": {
        "adjfine": "clock_adjtime", "adjtime": "clock_adjtime",
        "adjphase": "clock_adjtime", "gettime64": "clock_gettime",
        "getcrosststamp": "clock_gettime", "settime64": "clock_settime",
        "enable": "ptp_ioctl",
    },
    "genl_ops": {"doit": "netlink", "dumpit": "netlink",
                  "start": "netlink_aux", "done": "netlink_aux",
                  "pre_doit": "netlink_aux", "post_doit": "netlink_aux"},
    "l2tp_nl_cmd_ops": {"session_create": "netlink", "session_delete": "netlink",
                        "tunnel_create": "netlink", "tunnel_delete": "netlink"},
    "rtnl_link_ops": {"newlink": "netlink", "changelink": "netlink",
                       "dellink": "netlink", "validate": "netlink",
                       "setup": "netlink_aux",
                       "get_size": "netlink_read", "fill_info": "netlink_read",
                       "get_xstats_size": "netlink_read", "fill_xstats": "netlink_read",
                       "get_link_net": "netlink_read", "get_link_af_size": "netlink_read",
                       "fill_link_af": "netlink_read"},
    "tty_operations": {"open": "open", "write": "write", "ioctl": "ioctl",
                        "compat_ioctl": "compat_ioctl"},
    "tty_ldisc_ops": {"open": "open", "write": "write", "ioctl": "ioctl",
                       "compat_ioctl": "compat_ioctl"},
    "usb_serial_driver": {"open": "open", "write": "write", "ioctl": "ioctl",
                           "tiocmget": "ioctl", "tiocmset": "ioctl"},
    "block_device_operations": {"open": "open", "ioctl": "ioctl",
                                 "compat_ioctl": "compat_ioctl", "getgeo": "ioctl"},
    "blk_mq_ops": {"queue_rq": "block_io"},
    "hwrng": {"read": "read"},
    "seq_operations": {"show": "read"},
    "net_device_ops": {"ndo_do_ioctl": "ioctl", "ndo_siocdevprivate": "ioctl"},
}
REGISTRATION = re.compile(
    r"\b(misc_register|cdev_add|cdev_device_add|register_chrdev|__register_chrdev|"
    r"tty_register_driver|tty_register_device|tty_port_register_device|tty_set_operations|tty_register_ldisc|"
    r"usb_serial_register|module_usb_serial_driver|register_blkdev|add_disk|device_add_disk|"
    r"hwrng_register|devm_hwrng_register|ptp_clock_register|"
    r"register_netdev|register_netdevice|can_proto_register|"
    r"proc_create(?:_(?:data|seq_private|seq|net|net_data|single|single_data))?|proc_mkdir|proc_net_mkdir|"
    r"sysfs_create_(?:group|groups|file|bin_file)|device_create_(?:file|groups?)|"
    r"class_create_file|debugfs_create_file|register_chrdev_region|"
    r"sock_register|proto_register|bt_sock_register|genl_register_family(?:_with_ops(?:_groups)?)?|"
    r"rtnl_link_register|rtnl_register(?:_module)?|sock_diag_register|vsock_core_register|"
    r"l2tp_nl_register_ops|ppp_register_compressor|hci_register_dev|hci_uart_register_proto|"
    r"v9fs_register_trans|tcp_register_ulp|module_usb_driver|usb_register|"
    r"module_lowpan_nhc|lowpan_nhc_add)\s*\("
)
INITIALIZER = re.compile(
    r"(?:const\s+)?struct\s+(file_operations|proc_ops|device_attribute|kobj_attribute|"
    r"bin_attribute|proto_ops|net_proto_family|sock_diag_handler|l2tp_nl_cmd_ops|"
    r"vsock_transport|virtio_transport|"
    r"p9_trans_module|driver_info|tcp_ulp_ops|compressor|hci_dev_ops|ptp_clock_info|net_device_ops|tty_operations|tty_ldisc_ops|"
    r"usb_serial_driver|block_device_operations|blk_mq_ops|hwrng|seq_operations|"
    r"class_attribute|driver_attribute|bus_attribute|module_attribute|"
    r"genl_ops|rtnl_link_ops)\s+(\w+)(?:\s*\[[^\]]*\])?(?:\s+__\w+)*\s*=\s*\{", re.M
)
DEVICE_ATTR_SHORT = re.compile(r"\bDEVICE_ATTR_(RO|WO|RW)\s*\(\s*(\w+)\s*\)")
DEVICE_ATTR_FULL = re.compile(
    r"\bDEVICE_ATTR\s*\(\s*(\w+)\s*,\s*[^,]+,\s*([\w]+|NULL)\s*,\s*([\w]+|NULL)\s*\)"
)
GENERIC_ATTR_SHORT = re.compile(
    r"\b(CLASS|DRIVER|BUS|MODULE)_ATTR_(RO|RW|WO)\s*\(\s*(\w+)\s*\)"
)
GENERIC_ATTR_FULL = re.compile(
    r"\b(CLASS|DRIVER|BUS|MODULE)_ATTR\s*\(\s*(\w+)\s*,\s*([^,]+),\s*([\w]+|NULL)\s*,\s*([\w]+|NULL)\s*\)"
)
RAW_ATTRIBUTE = re.compile(
    r"\b__ATTR\s*\(\s*(\w+)\s*,\s*[^,]+,\s*([\w]+|NULL)\s*,\s*([\w]+|NULL)\s*\)"
)
ATTRIBUTE_GROUPS = re.compile(r"\bATTRIBUTE_GROUPS\s*\(\s*(\w+)\s*\)")
ARRAY_INITIALIZER = re.compile(
    r"struct\s+attribute\s*\*\s*(\w+)\s*\[\s*\]\s*=\s*\{", re.M
)
ATTRIBUTE_GROUP_INITIALIZER = re.compile(
    r"struct\s+attribute_group\s+(\w+)\s*=\s*\{", re.M
)
MISC_INIT = re.compile(r"struct\s+miscdevice\s+(\w+)\s*=\s*\{", re.M)
MISC_COMPOUND = re.compile(r"\(struct\s+miscdevice\)\s*\{", re.M)


def balanced_body(text, start):
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    return None


def strip_c_comments(text):
    """Blank comments while preserving strings and original line positions."""
    output = list(text)
    i = 0
    state = "code"
    while i < len(text):
        if state == "code":
            if text.startswith("//", i):
                output[i] = output[i + 1] = " "
                i += 2
                state = "line"
                continue
            if text.startswith("/*", i):
                output[i] = output[i + 1] = " "
                i += 2
                state = "block"
                continue
            if text[i] == '"':
                state = "string"
            elif text[i] == "'":
                state = "char"
        elif state == "line":
            if text[i] == "\n":
                state = "code"
            else:
                output[i] = " "
        elif state == "block":
            if text.startswith("*/", i):
                output[i] = output[i + 1] = " "
                i += 2
                state = "code"
                continue
            if text[i] != "\n":
                output[i] = " "
        elif state in ("string", "char"):
            if text[i] == "\\":
                i += 2
                continue
            if (state == "string" and text[i] == '"') or (state == "char" and text[i] == "'"):
                state = "code"
        i += 1
    return "".join(output)


def macro_definition_spans(text):
    """Return ranges occupied by preprocessor macro bodies, not invocations."""
    spans = []
    offset = 0
    start = None
    for line in text.splitlines(keepends=True):
        if start is None and re.match(r"\s*#\s*define\b", line):
            start = offset
        if start is not None and not line.rstrip("\r\n").rstrip().endswith("\\"):
            spans.append((start, offset + len(line)))
            start = None
        offset += len(line)
    if start is not None:
        spans.append((start, len(text)))
    return spans


def in_ranges(offset, ranges):
    return any(start <= offset < end for start, end in ranges)


def call_arguments(text, open_paren):
    """Split a C call's arguments while respecting nested delimiters and strings."""
    args, start = [], open_paren + 1
    stack = []
    quote = None
    escaped = False
    pairs = {"(": ")", "[": "]", "{": "}"}
    for i in range(open_paren + 1, len(text)):
        char = text[i]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ('"', "'"):
            quote = char
        elif char in pairs:
            stack.append(pairs[char])
        elif stack and char == stack[-1]:
            stack.pop()
        elif char == "," and not stack:
            args.append(text[start:i].strip())
            start = i + 1
        elif char == ")" and not stack:
            tail = text[start:i].strip()
            if tail:
                args.append(tail)
            return args
    return []


def function_signature(text, name):
    spans = macro_definition_spans(text)
    token = re.compile(r"\b" + re.escape(name) + r"\s*\(")
    for match in token.finditer(text):
        if in_ranges(match.start(), spans):
            continue
        open_paren = text.find("(", match.start())
        args = call_arguments(text, open_paren)
        if args is None:
            continue
        depth, quote, escaped, close = 0, None, False, None
        for i in range(open_paren + 1, len(text)):
            char = text[i]
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
                continue
            if char in ('"', "'"):
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                if depth == 0:
                    close = i
                    break
                depth -= 1
        if close is None:
            continue
        tail = text[close + 1:close + 160]
        definition = re.match(r"\s*(?:(?:__\w+\s*)*)\{", tail)
        if not definition:
            continue
        params = []
        if not (len(args) == 1 and args[0] == "void"):
            for index, declaration in enumerate(args):
                names = re.findall(r"[A-Za-z_]\w*", declaration)
                params.append({"index": index,
                               "name": names[-1] if names else None,
                               "declaration": declaration})
        return {"parameters": params,
                "line": text.count("\n", 0, match.start()) + 1}
    return None


def sysfs_group_references(text):
    """Map registered sysfs groups to the attribute object names they contain."""
    arrays = {}
    for match in ARRAY_INITIALIZER.finditer(text):
        body = balanced_body(text, text.find("{", match.start()))
        if body is not None:
            arrays[match.group(1)] = sorted(set(re.findall(
                r"&\s*((?:dev|class|driver|bus|module)_attr_\w+)\.attr", body)))

    groups = {}
    for match in ATTRIBUTE_GROUPS.finditer(text):
        prefix = match.group(1)
        groups[prefix + "_groups"] = prefix + "_attrs"
    for match in ATTRIBUTE_GROUP_INITIALIZER.finditer(text):
        name = match.group(1)
        body = balanced_body(text, text.find("{", match.start()))
        if body is None:
            continue
        attrs = re.search(r"\.attrs\s*=\s*&?(\w+)", body)
        if attrs:
            groups[name] = attrs.group(1)

    group_pointer_array = re.compile(
        r"(?:const\s+)?struct\s+attribute_group\s*\*\s*(\w+)\s*\[\s*\]\s*=\s*\{", re.M
    )
    aliases = {}
    for match in group_pointer_array.finditer(text):
        body = balanced_body(text, text.find("{", match.start()))
        if body is None:
            continue
        aliases[match.group(1)] = [name for name in re.findall(r"&\s*(\w+)", body)
                                   if name in groups]
    for alias, members in aliases.items():
        groups[alias] = sorted({groups[member] for member in members})

    registered = {}
    for group, group_array in groups.items():
        attr_arrays = group_array if isinstance(group_array, list) else [group_array]
        attrs = sorted({attr for array in attr_arrays for attr in arrays.get(array, [])})
        if not attrs:
            continue
        escaped = re.escape(group)
        reachable = (
            re.search(r"(?:\.|->)(?:dev_groups|class_groups|drv_groups|bus_groups|groups)\s*=\s*&?" + escaped + r"\b", text) or
            re.search(r"(?:sysfs_groups|dev_groups|drv_groups)\s*\[[^]]+\]\s*=\s*&?" + escaped + r"\b", text) or
            re.search(r"\b(?:device_add_disk|sysfs_create_groups|device_add_groups)\s*\([^;]*\b" + escaped + r"\b", text, re.S) or
            re.search(r"\b(?:sysfs_create_group|device_add_group)\s*\([^;]*&\s*" + escaped + r"\b", text, re.S)
        )
        if reachable:
            for attr in attrs:
                registered.setdefault(attr, []).append({
                    "group": group,
                    "attribute_arrays": attr_arrays,
                    "registration_api": "sysfs_attribute_group",
                })
    return registered


def analyze_source(path):
    text = strip_c_comments(path.read_text(errors="replace"))
    macro_spans = macro_definition_spans(text)
    registrations = sorted(set(m.group(1) for m in REGISTRATION.finditer(text)))
    tables = []
    for match in INITIALIZER.finditer(text):
        kind, name = match.groups()
        body = balanced_body(text, text.find("{", match.start()))
        if body is None:
            continue
        callbacks = []
        for field, operation in OPS[kind].items():
            for callback in re.finditer(r"\." + re.escape(field) + r"\s*=\s*&?([\w]+)", body):
                callbacks.append({"operation": operation, "field": field,
                                  "handler": callback.group(1)})
        if kind == "net_device_ops":
            for callback in re.finditer(r"\.(ndo_[A-Za-z0-9_]+)\s*=\s*&?([\w]+)", body):
                field, handler = callback.groups()
                if field not in OPS[kind]:
                    callbacks.append({"operation": "net_device", "field": field,
                                      "handler": handler})
        if callbacks:
            tables.append({"type": kind, "name": name,
                           "line": text.count("\n", 0, match.start()) + 1,
                           "callbacks": callbacks})
    # LOWPAN_NHC expands into a struct lowpan_nhc plus init/exit registration.
    # Its final two macro arguments are uncompress/compress callbacks in both
    # the 5.15 and 6.12 kernel macro signatures.
    for match in re.finditer(r"\bLOWPAN_NHC\s*\(", text):
        if in_ranges(match.start(), macro_spans):
            continue
        args = call_arguments(text, text.find("(", match.start()))
        if len(args) < 8:
            continue
        callbacks = []
        for index, operation, field in ((-2, "net_device", "uncompress"),
                                        (-1, "net_device", "compress")):
            handler = args[index].strip()
            if re.fullmatch(r"[A-Za-z_]\w*", handler) and handler != "NULL":
                callbacks.append({"operation": operation, "field": field,
                                  "handler": handler})
        tables.append({"type": "lowpan_nhc", "name": args[0].strip(),
                       "line": text.count("\n", 0, match.start()) + 1,
                       "source_macro": "LOWPAN_NHC",
                       "callback_slots": {"uncompress": args[-2].strip(),
                                          "compress": args[-1].strip()},
                       "callbacks": callbacks})
    dynamic_proto = {}
    for match in re.finditer(
            r"\b(\w+)(?:\[[^\]]+\])*\s*\.\s*(setsockopt|getsockopt|sendmsg|recvmsg|poll)"
            r"\s*=\s*&?([\w]+)", text):
        object_name, field, handler = match.groups()
        row = dynamic_proto.setdefault(object_name, {
            "line": text.count("\n", 0, match.start()), "callbacks": []})
        operation = OPS["proto_dynamic_ops"][field]
        callback = {"operation": operation, "field": field, "handler": handler}
        if callback not in row["callbacks"]:
            row["callbacks"].append(callback)
    for object_name, row in dynamic_proto.items():
        tables.append({"type": "proto_dynamic_ops", "name": f"dynamic_{object_name}",
                       "line": row["line"], "source_dynamic_assignment": object_name,
                       "callbacks": row["callbacks"]})
    dynamic_hci = {}
    for match in re.finditer(
            r"\b(\w+)->(open|close|send|flush|set_bdaddr|setup)\s*=\s*&?([\w]+)", text):
        object_name, field, handler = match.groups()
        row = dynamic_hci.setdefault(object_name, {
            "line": text.count("\n", 0, match.start()), "callbacks": []})
        operation = OPS["hci_dev_ops"][field]
        callback = {"operation": operation, "field": field, "handler": handler}
        if callback not in row["callbacks"]:
            row["callbacks"].append(callback)
    for object_name, row in dynamic_hci.items():
        tables.append({"type": "hci_dev_ops", "name": f"hci_dev_{object_name}",
                       "line": row["line"], "source_dynamic_assignment": object_name,
                       "callbacks": row["callbacks"]})
    for match in re.finditer(r"\bDEFINE_SHOW_ATTRIBUTE\s*\(\s*(\w+)\s*\)", text):
        name = match.group(1)
        tables.append({"type": "file_operations", "name": f"{name}_fops",
                       "line": text.count("\n", 0, match.start()) + 1,
                       "source_macro": "DEFINE_SHOW_ATTRIBUTE",
                       "callbacks": [{"operation": "read", "field": "show",
                                      "handler": f"{name}_show"}]})
    for match in re.finditer(
            r"\b(?:DEFINE_SIMPLE_ATTRIBUTE|DEFINE_DEBUGFS_ATTRIBUTE)\s*\(\s*"
            r"(\w+)\s*,\s*([\w]+|NULL)\s*,\s*([\w]+|NULL)\s*,", text):
        name, getter, setter = match.groups()
        callbacks = []
        if getter != "NULL":
            callbacks.append({"operation": "read", "field": "get", "handler": getter})
        if setter != "NULL":
            callbacks.append({"operation": "write", "field": "set", "handler": setter})
        tables.append({"type": "file_operations", "name": name,
                       "line": text.count("\n", 0, match.start()) + 1,
                       "source_macro": match.group(0).split("(", 1)[0],
                       "callbacks": callbacks})
    for match in DEVICE_ATTR_SHORT.finditer(text):
        if in_ranges(match.start(), macro_spans):
            continue
        mode, name = match.groups()
        callbacks = []
        if mode in ("RO", "RW"):
            callbacks.append({"operation": "read", "field": "show",
                              "handler": f"{name}_show"})
        if mode in ("WO", "RW"):
            callbacks.append({"operation": "write", "field": "store",
                              "handler": f"{name}_store"})
        tables.append({"type": "device_attribute", "name": f"dev_attr_{name}",
                       "line": text.count("\n", 0, match.start()) + 1,
                       "callbacks": callbacks, "definition": match.group(0)})
    for match in DEVICE_ATTR_FULL.finditer(text):
        if in_ranges(match.start(), macro_spans):
            continue
        name, show, store = match.groups()
        callbacks = []
        if show != "NULL":
            callbacks.append({"operation": "read", "field": "show", "handler": show})
        if store != "NULL":
            callbacks.append({"operation": "write", "field": "store", "handler": store})
        tables.append({"type": "device_attribute", "name": f"dev_attr_{name}",
                       "line": text.count("\n", 0, match.start()) + 1,
                       "callbacks": callbacks, "definition": match.group(0)})
    attribute_type = {"DEVICE": "device_attribute", "CLASS": "class_attribute",
                      "DRIVER": "driver_attribute", "BUS": "bus_attribute",
                      "MODULE": "module_attribute"}
    object_prefix = {"DEVICE": "dev_attr", "CLASS": "class_attr",
                     "DRIVER": "driver_attr", "BUS": "bus_attr",
                     "MODULE": "module_attr"}
    for match in GENERIC_ATTR_SHORT.finditer(text):
        if in_ranges(match.start(), macro_spans):
            continue
        family, mode, name = match.groups()
        callbacks = []
        if mode in ("RO", "RW"):
            callbacks.append({"operation": "read", "field": "show",
                              "handler": name + "_show"})
        if mode in ("WO", "RW"):
            callbacks.append({"operation": "write", "field": "store",
                              "handler": name + "_store"})
        tables.append({"type": attribute_type[family],
                       "name": object_prefix[family] + "_" + name,
                       "line": text.count("\n", 0, match.start()) + 1,
                       "callbacks": callbacks, "definition": match.group(0)})
    for match in GENERIC_ATTR_FULL.finditer(text):
        if in_ranges(match.start(), macro_spans):
            continue
        family, name, mode, show, store = match.groups()
        callbacks = []
        if show != "NULL":
            callbacks.append({"operation": "read", "field": "show", "handler": show})
        if store != "NULL":
            callbacks.append({"operation": "write", "field": "store", "handler": store})
        tables.append({"type": attribute_type[family],
                       "name": object_prefix[family] + "_" + name,
                       "line": text.count("\n", 0, match.start()) + 1,
                       "callbacks": callbacks, "definition": match.group(0)})
    for match in RAW_ATTRIBUTE.finditer(text):
        if in_ranges(match.start(), macro_spans):
            continue
        name, show, store = match.groups()
        context = text[max(0, match.start() - 160):match.start()]
        declaration = re.search(
            r"struct\s+(device|class|driver|bus|module)_attribute\s+(\w+)\s*=\s*$",
            context,
        )
        if not declaration:
            continue
        family, object_name = declaration.groups()
        callbacks = []
        if show != "NULL":
            callbacks.append({"operation": "read", "field": "show", "handler": show})
        if store != "NULL":
            callbacks.append({"operation": "write", "field": "store", "handler": store})
        tables.append({"type": family + "_attribute", "name": object_name,
                       "line": text.count("\n", 0, match.start()) + 1,
                       "callbacks": callbacks, "definition": match.group(0)})

    # Expand the two small source macros used by the selected sysfs modules.
    for match in re.finditer(r"\bSHOW_FMT\s*\(\s*(\w+)\s*,", text):
        if in_ranges(match.start(), macro_spans):
            continue
        name = match.group(1)
        tables.append({"type": "device_attribute", "name": f"dev_attr_{name}",
                       "line": text.count("\n", 0, match.start()) + 1,
                       "callbacks": [{"operation": "read", "field": "show",
                                      "handler": f"{name}_show"}],
                       "definition": match.group(0)})
    for match in re.finditer(r"\bNCM_PARM_ATTR\s*\(\s*(\w+)\s*,", text):
        if in_ranges(match.start(), macro_spans):
            continue
        name = match.group(1)
        tables.append({"type": "device_attribute", "name": f"dev_attr_{name}",
                       "line": text.count("\n", 0, match.start()) + 1,
                       "callbacks": [{"operation": "read", "field": "show",
                                      "handler": f"cdc_ncm_show_{name}"}],
                       "definition": match.group(0)})
    if re.search(r"\b(?:devm_hwrng_register|hwrng_register)\s*\(", text):
        hwrng_reads = list(re.finditer(
            r"\b(?:[\w]+->)?[\w]+\.read\s*=\s*&?([\w]+)", text))
        if hwrng_reads:
            tables.append({"type": "hwrng", "name": "rng",
                           "line": text.count("\n", 0, hwrng_reads[0].start()) + 1,
                           "callbacks": [{"operation": "read", "field": "read",
                                          "handler": match.group(1)} for match in hwrng_reads]})
    table_by_name = {table["name"]: table for table in tables
                     if table["type"] == "file_operations"}
    misc_objects = {}
    for match in MISC_INIT.finditer(text):
        name = match.group(1)
        body = balanced_body(text, text.find("{", match.start()))
        if body is None:
            continue
        dev_name = re.search(r"\.name\s*=\s*([^,}\n]+)", body)
        fops = re.search(r"\.fops\s*=\s*&?([\w]+)", body)
        misc_objects[name] = {
            "object": name,
            "name_expression": dev_name.group(1).strip() if dev_name else None,
            "fops": fops.group(1) if fops else None,
            "line": text.count("\n", 0, match.start()) + 1,
        }
    misc_compounds = []
    for match in MISC_COMPOUND.finditer(text):
        body = balanced_body(text, text.find("{", match.start()))
        if body is None:
            continue
        dev_name = re.search(r"\.name\s*=\s*([^,}\n]+)", body)
        fops = re.search(r"\.fops\s*=\s*&?([\w]+)", body)
        misc_compounds.append({
            "object": "<compound miscdevice>",
            "name_expression": dev_name.group(1).strip() if dev_name else None,
            "fops": fops.group(1) if fops else None,
            "line": text.count("\n", 0, match.start()) + 1,
        })
    bindings = []
    for match in re.finditer(r"\b(proc_create_single|proc_create_single_data)\s*\(", text):
        args = call_arguments(text, text.find("(", match.start()))
        if len(args) < 4:
            continue
        callback = re.search(r"([A-Za-z_]\w*)\s*$", args[3])
        if not callback:
            continue
        bindings.append({"registration_api": match.group(1),
                         "object": callback.group(1), "fops": callback.group(1),
                         "line": text.count("\n", 0, match.start()) + 1,
                         "path_expression": args[0],
                         "callbacks": [{"operation": "read", "field": "show",
                                        "handler": callback.group(1)}],
                         "source": str(path),
                         "binding_status": "proc_single_linked_candidate"})
    misc_reg_args = re.findall(r"\bmisc_register\s*\(\s*([^)]*)\)", text)
    for name, obj in misc_objects.items():
        if not any(name in argument for argument in misc_reg_args):
            continue
        table = table_by_name.get(obj["fops"])
        bindings.append({"registration_api": "misc_register", **obj,
                         "registered": True,
                         "callbacks": table["callbacks"] if table else [],
                         "source": str(path),
                         "binding_status": "fops_linked_candidate" if table else "fops_unresolved"})
    if misc_reg_args:
        for obj in misc_compounds:
            table = table_by_name.get(obj["fops"])
            bindings.append({"registration_api": "misc_register", **obj,
                             "registered": True,
                             "callbacks": table["callbacks"] if table else [],
                             "source": str(path),
                             "binding_status": "fops_linked_candidate" if table else "fops_unresolved"})
    for match in re.finditer(r"\b(__register_chrdev|register_chrdev)\s*\(([^;]+)\)", text):
        api, argument_text = match.groups()
        args = [part.strip() for part in argument_text.split(",")]
        fops_index = 4 if api == "__register_chrdev" else 2
        if len(args) > fops_index:
            fops_name = args[fops_index].lstrip("&")
            table = table_by_name.get(fops_name)
            bindings.append({"registration_api": "register_chrdev",
                             "name_expression": args[3] if api == "__register_chrdev" else args[1],
                             "fops": fops_name,
                             "line": text.count("\n", 0, match.start()) + 1,
                             "callbacks": table["callbacks"] if table else [],
                             "source": str(path),
                             "binding_status": "fops_linked_candidate" if table else "fops_unresolved"})
    cdev_ops = []
    for match in re.finditer(r"\bcdev_init\s*\(\s*([^,]+),\s*&?([\w]+)", text):
        cdev_ops.append({"object": match.group(1).strip(), "fops": match.group(2),
                         "line": text.count("\n", 0, match.start()) + 1})
    for match in re.finditer(r"([\w.>\-]+)->ops\s*=\s*&?([\w]+)", text):
        cdev_ops.append({"object": match.group(1).strip(), "fops": match.group(2),
                         "line": text.count("\n", 0, match.start()) + 1})
    cdev_registrations = sorted(set(re.findall(r"\b(cdev_add|cdev_device_add)\s*\(", text)))
    if cdev_registrations:
        for obj in cdev_ops:
            table = table_by_name.get(obj["fops"])
            bindings.append({"registration_api": "+".join(cdev_registrations), **obj,
                             "callbacks": table["callbacks"] if table else [],
                             "source": str(path),
                             "binding_status": "fops_linked_candidate" if table else "fops_unresolved"})

    registration_set = set(registrations)
    family_apis = {
        "file_operations": {"debugfs_create_file"},
        "proto_ops": {"proto_register", "sock_register", "bt_sock_register",
                      "can_proto_register"},
        "net_proto_family": {"sock_register"},
        "sock_diag_handler": {"sock_diag_register"},
        "vsock_transport": {"vsock_core_register"},
        "virtio_transport": {"vsock_core_register"},
        "p9_trans_module": {"v9fs_register_trans"},
        "driver_info": {"module_usb_driver", "usb_register"},
        "tcp_ulp_ops": {"tcp_register_ulp"},
        "compressor": {"ppp_register_compressor"},
        "hci_dev_ops": {"hci_register_dev"},
        "proto_dynamic_ops": {"tcp_register_ulp", "proto_register"},
        "ptp_clock_info": {"ptp_clock_register"},
        "lowpan_nhc": {"module_lowpan_nhc"},
        "genl_ops": {"genl_register_family", "genl_register_family_with_ops",
                     "genl_register_family_with_ops_groups"},
        "rtnl_link_ops": {"rtnl_link_register"},
        "net_device_ops": {"register_netdev", "register_netdevice", "rtnl_link_register"},
        "tty_operations": {"tty_register_driver", "tty_register_device",
                           "tty_port_register_device", "tty_set_operations"},
        "tty_ldisc_ops": {"tty_register_ldisc"},
        "usb_serial_driver": {"usb_serial_register", "module_usb_serial_driver"},
        "block_device_operations": {"register_blkdev", "add_disk", "device_add_disk"},
        "blk_mq_ops": {"register_blkdev", "add_disk", "device_add_disk"},
        "hwrng": {"hwrng_register", "devm_hwrng_register"},
        "seq_operations": {"proc_create_seq", "proc_create_seq_private", "proc_create_net"},
        "proc_ops": {"proc_create", "proc_create_data", "proc_create_seq",
                     "proc_create_seq_private", "proc_create_net", "proc_create_net_data",
                     "proc_create_single", "proc_create_single_data"},
        "device_attribute": {"device_create_file", "sysfs_create_file",
                             "sysfs_create_group", "ptp_clock_register", "sysfs_attribute_group"},
        "class_attribute": {"class_create_file", "sysfs_create_group", "sysfs_attribute_group"},
        "driver_attribute": {"driver_create_file", "sysfs_create_group", "sysfs_attribute_group"},
        "bus_attribute": {"bus_create_file", "sysfs_create_group", "sysfs_attribute_group"},
        "module_attribute": {"module_create_file", "sysfs_create_group", "sysfs_attribute_group"},
        "kobj_attribute": {"class_create_file", "sysfs_create_file",
                           "sysfs_create_group", "sysfs_attribute_group"},
        "bin_attribute": {"sysfs_create_bin_file", "sysfs_create_group", "sysfs_attribute_group"},
    }
    for table in tables:
        apis = family_apis.get(table["type"], set()) & registration_set
        if not apis:
            continue
        bindings.append({"registration_api": "+".join(sorted(apis)),
                         "object": table["name"], "fops": table["name"],
                         "line": table["line"], "callbacks": table["callbacks"],
                         "source": str(path),
                         "binding_status": "family_registration_candidate"})
    for attr, groups in sysfs_group_references(text).items():
        table = next((item for item in tables if item["name"] == attr), None)
        if table is None:
            continue
        for group in groups:
            bindings.append({"registration_api": group["registration_api"],
                             "object": attr, "fops": attr,
                             "line": table["line"],
                             "callbacks": table["callbacks"],
                             "source": str(path),
                             "registration_evidence": {"group": group["group"],
                                                       "attribute_arrays": group["attribute_arrays"]},
                             "binding_status": "sysfs_group_linked_candidate"})
    return tables, registrations, bindings


def module_source_files(source_root, rel_module):
    """Resolve a module's own Kbuild object list to C translation units."""
    module_obj = Path(rel_module)
    directory = source_root / module_obj.parent
    makefile = directory / "Makefile"
    if not makefile.exists():
        makefile = directory / "Kbuild"
    if not makefile.exists():
        return set(), []
    name = module_obj.stem
    norm = lambda value: value.replace("-", "_")
    files, flattened, seen = [], [], set()

    def load_makefile(current):
        if current in seen or not current.is_file():
            return
        seen.add(current)
        raw = current.read_text(errors="replace").replace("\\\n", " ")
        lines = [line.split("#", 1)[0].strip() for line in raw.splitlines()]
        files.append((current, lines))
        for line in lines:
            include = re.match(r"include\s+(.+)$", line)
            if include:
                value = include.group(1).strip().replace("$(srctree)", str(source_root))
                candidate = Path(value)
                if not candidate.is_absolute():
                    candidate = directory / candidate
                load_makefile(candidate)
            else:
                flattened.append(line)

    load_makefile(makefile)

    variables = {"srctree": str(source_root)}
    assignments = []
    for line in flattened:
        match = re.match(r"([\w.$()/-]+)\s*([?:+]?=)\s*(.*)$", line)
        if match:
            assignments.append(match.groups())
    for key, operator, value in assignments:
        if operator == "?=" and key in variables:
            continue
        if operator == "+=":
            variables[key] = (variables.get(key, "") + " " + value).strip()
        else:
            variables[key] = value

    def expand(value):
        for _ in range(8):
            updated = re.sub(r"\$\(([^)]+)\)", lambda m: variables.get(m.group(1), m.group(0)), value)
            if updated == value:
                break
            value = updated
        return value

    targets, composite = [], []
    for line in flattened:
        match = re.match(r"(?:obj-[^\s]+)\s*[+:]?=\s*(.*)", line)
        if match:
            targets.extend(token for token in expand(match.group(1)).split() if token.endswith(".o"))
        match = re.match(r"([\w.-]+)-(?:y|objs)\s*[+:]?=\s*(.*)", line)
        if match and norm(match.group(1)) == norm(name):
            composite.extend(token for token in expand(match.group(2)).split() if token.endswith(".o"))
    own_targets = [target for target in targets if norm(Path(target).stem) == norm(name)]
    object_names = composite if composite else own_targets
    if not object_names:
        return set(), [str(path.relative_to(source_root)) for path, _ in files]
    sources = set()
    for obj in object_names:
        object_path = Path(obj)
        if not object_path.is_absolute():
            object_path = directory / object_path
        candidate = object_path.with_suffix(".c").resolve()
        if candidate.exists():
            sources.add(candidate)
        else:
            # Generated or nested objects remain explicit in provenance.
            nested = object_path.with_suffix("").resolve()
            sources.update(nested.rglob("*.c") if nested.is_dir() else [])
    return sources, [str(path.relative_to(source_root)) for path, _ in files]


def modules_order_artifact_name(item):
    """Normalize Kbuild object entries and packaged .ko entries to one name."""
    name = Path(item).name
    return name[:-2] + ".ko" if name.endswith(".o") else name


def modules_order_source_path(item):
    """Resolve a modules.order entry to the source-tree path prefix."""
    rel = Path(item)
    # Object entries are already source-relative. Packaged .ko entries keep
    # their source directory (for example kernel/kheaders.ko -> kernel/kheaders.c).
    return rel


def module_sources_from_build_manifest(build_root, rel_module, source_root):
    """Use Kbuild's emitted .mod object list to honor enabled conditional objects."""
    manifest = build_root / Path(rel_module).with_suffix(".mod")
    if not manifest.is_file():
        return None
    raw = manifest.read_bytes()
    objects = sorted({line.strip() for line in raw.decode(errors="replace").splitlines()
                      if line.strip() and line.strip().endswith(".o")})
    sources = set()
    for item in objects:
        source = source_root / Path(item).with_suffix(".c")
        if source.is_file():
            sources.add(source.resolve())
    return {
        "manifest": str(manifest),
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "objects": objects,
        "sources": sources,
    }


GENERIC_KERNEL_CALLBACKS = {
    "simple_open", "default_llseek", "noop_llseek", "no_llseek", "seq_read", "seq_write",
    "seq_lseek", "seq_release", "single_open", "single_release", "sock_no_ioctl",
    "sock_no_ioctlcmd", "sock_no_sendmsg", "sock_no_recvmsg", "sock_no_mmap",
    "sock_no_poll", "datagram_poll", "bt_sock_poll", "compat_ptr_ioctl",
}


def module_binary_symbols(build_root, rel_module):
    if not build_root:
        return None
    rel = Path(rel_module)
    binary = build_root / (rel.with_suffix(".ko") if rel.suffix == ".o" else rel)
    if not binary.is_file():
        return {"path": str(binary), "status": "missing_binary"}
    nm = shutil.which("llvm-nm") or shutil.which("nm")
    if not nm:
        return {"path": str(binary), "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "status": "nm_unavailable"}
    run = subprocess.run([nm, "--defined-only", str(binary)], text=True,
                         capture_output=True, check=False)
    if run.returncode:
        return {"path": str(binary), "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "status": "nm_error", "error": run.stderr.strip()}
    symbols = {line.split()[-1] for line in run.stdout.splitlines() if line.split()}
    return {"path": str(binary), "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "status": "ok", "symbols": symbols}


def cross_translation_unit_binding_candidates(tables, registrations, bindings):
    """Link callback tables to module-level registration signals as audit leads."""
    apis = {api for _, names in registrations for api in names}
    family_apis = {
        "file_operations": {"misc_register", "register_chrdev", "__register_chrdev",
                            "cdev_add", "cdev_device_add", "debugfs_create_file"},
        "proto_ops": {"proto_register", "sock_register", "bt_sock_register",
                      "can_proto_register"},
        "net_proto_family": {"sock_register"},
        "sock_diag_handler": {"sock_diag_register"},
        "vsock_transport": {"vsock_core_register"},
        "virtio_transport": {"vsock_core_register"},
        "p9_trans_module": {"v9fs_register_trans"},
        "driver_info": {"module_usb_driver", "usb_register"},
        "tcp_ulp_ops": {"tcp_register_ulp"},
        "compressor": {"ppp_register_compressor"},
        "hci_dev_ops": {"hci_register_dev"},
        "proto_dynamic_ops": {"tcp_register_ulp", "proto_register"},
        "ptp_clock_info": {"ptp_clock_register"},
        "genl_ops": {"genl_register_family", "genl_register_family_with_ops",
                     "genl_register_family_with_ops_groups"},
        "rtnl_link_ops": {"rtnl_link_register"},
        "net_device_ops": {"register_netdev", "register_netdevice", "rtnl_link_register"},
        "tty_operations": {"tty_register_driver", "tty_register_device",
                            "tty_port_register_device", "tty_set_operations"},
        "tty_ldisc_ops": {"tty_register_ldisc"},
        "usb_serial_driver": {"usb_serial_register", "module_usb_serial_driver"},
        "block_device_operations": {"register_blkdev", "add_disk", "device_add_disk"},
        "blk_mq_ops": {"register_blkdev", "add_disk", "device_add_disk"},
        "hwrng": {"hwrng_register", "devm_hwrng_register"},
        "seq_operations": {"proc_create_seq", "proc_create_seq_private", "proc_create_net"},
        "proc_ops": {"proc_create", "proc_create_data", "proc_create_seq",
                     "proc_create_seq_private", "proc_create_net", "proc_create_net_data",
                     "proc_create_single", "proc_create_single_data"},
        "device_attribute": {"device_create_file", "sysfs_create_file",
                             "sysfs_create_group", "ptp_clock_register"},
        "kobj_attribute": {"class_create_file", "sysfs_create_file",
                           "sysfs_create_group"},
        "bin_attribute": {"sysfs_create_bin_file", "sysfs_create_group"},
    }
    already_bound = {(item.get("source"), item.get("fops")) for item in bindings}
    candidates = []
    for table in tables:
        compatible = family_apis.get(table["type"], set()) & apis
        key = (table["source"], table["name"])
        if compatible and key not in already_bound:
            candidates.append({
                "registration_api": "+".join(sorted(compatible)),
                "object": table["name"], "fops": table["name"],
                "line": table["line"], "callbacks": table["callbacks"],
                "source": table["source"],
                "binding_status": "module_scope_candidate_needs_manual_link",
            })
    return candidates


def explicit_extended_interface_bindings(tables, module_sources_text, source_root):
    """Link debugfs, genetlink, and rtnetlink tables to explicit registration calls."""
    table_index = {(item.get("type"), item.get("name")): item for item in tables}
    table_names = {item.get("name") for item in tables if item.get("name")}
    source_texts = {str(source.relative_to(source_root)): text
                    for source, text in module_sources_text.items()}
    family_ops = {}
    for source, text in source_texts.items():
        pattern = re.compile(r"(?:const\s+)?struct\s+genl_family\s+(\w+)(?:\s+__\w+)*\s*=\s*\{", re.M)
        for match in pattern.finditer(text):
            body = balanced_body(text, text.find("{", match.start()))
            if body is None:
                continue
            operations = re.search(r"\.ops\s*=\s*&?(\w+)", body)
            if operations:
                family_ops[match.group(1)] = {
                    "ops": operations.group(1), "source": source,
                    "line": text.count("\n", 0, match.start()) + 1,
                }

    result = []
    seen = set()

    def add(table_type, table_name, api, source, line, evidence, path_expression=None):
        table = table_index.get((table_type, table_name))
        if table is None:
            return
        key = (api, table_type, table_name, source, line)
        if key in seen:
            return
        seen.add(key)
        row = {"registration_api": api, "object": table_name, "fops": table_name,
               "line": line, "callbacks": table.get("callbacks", []),
               "source": table.get("source", source),
               "registration_evidence": evidence,
               "binding_status": "explicit_call_table_link_candidate"}
        if path_expression is not None:
            row["path_expression"] = path_expression
        result.append(row)

    for source, text in source_texts.items():
        for match in re.finditer(r"\b(debugfs_create_file(?:_unsafe)?)\s*\(", text):
            args = call_arguments(text, text.find("(", match.start()))
            if len(args) < 5:
                continue
            fops_arg = args[-1]
            for name in table_names:
                if not re.search(r"\b" + re.escape(name) + r"\b", fops_arg):
                    continue
                add("file_operations", name, match.group(1), source,
                    text.count("\n", 0, match.start()) + 1,
                    {"kind": "debugfs_fops_argument", "call_source": source,
                     "fops_argument": fops_arg}, args[0])

        for match in re.finditer(r"\b(rtnl_link_register)\s*\(", text):
            args = call_arguments(text, text.find("(", match.start()))
            if not args:
                continue
            argument = args[0]
            for name in table_names:
                if re.search(r"\b" + re.escape(name) + r"\b", argument):
                    add("rtnl_link_ops", name, match.group(1), source,
                        text.count("\n", 0, match.start()) + 1,
                        {"kind": "rtnl_link_register_argument", "call_source": source,
                         "ops_argument": argument})

        for match in re.finditer(r"\bsock_register\s*\(", text):
            args = call_arguments(text, text.find("(", match.start()))
            if not args:
                continue
            argument = args[0]
            for table in tables:
                if table.get("type") == "net_proto_family" and re.search(
                        r"\b" + re.escape(table["name"]) + r"\b", argument):
                    add("net_proto_family", table["name"], "sock_register", source,
                        text.count("\n", 0, match.start()) + 1,
                        {"kind": "socket_family_registration_argument",
                         "call_source": source, "family_ops_argument": argument})

        for match in re.finditer(r"\bhci_register_dev\s*\(", text):
            args = call_arguments(text, text.find("(", match.start()))
            if not args:
                continue
            device_arg = args[0]
            for table in tables:
                if table.get("type") != "hci_dev_ops":
                    continue
                object_name = table.get("source_dynamic_assignment")
                if object_name and re.search(r"\b" + re.escape(object_name) + r"\b", device_arg):
                    add("hci_dev_ops", table["name"], "hci_register_dev", source,
                        text.count("\n", 0, match.start()) + 1,
                        {"kind": "hci_dev_ops_registration", "call_source": source,
                         "device_argument": device_arg, "ops_variable": object_name})

        for api, table_type, argument_index in (
                ("sock_diag_register", "sock_diag_handler", 0),
                ("vsock_core_register", "virtio_transport", 0),
                ("vsock_core_register", "vsock_transport", 0),
                ("v9fs_register_trans", "p9_trans_module", 0),
                ("tcp_register_ulp", "tcp_ulp_ops", 0)):
            for match in re.finditer(r"\b" + api + r"\s*\(", text):
                args = call_arguments(text, text.find("(", match.start()))
                if len(args) <= argument_index:
                    continue
                argument = args[argument_index]
                for table in tables:
                    if table.get("type") != table_type:
                        continue
                    if re.search(r"\b" + re.escape(table["name"]) + r"\b", argument):
                        add(table_type, table["name"], api, source,
                            text.count("\n", 0, match.start()) + 1,
                            {"kind": table_type + "_registration_argument",
                             "call_source": source, "table_argument": argument})

        for match in re.finditer(r"\bppp_register_compressor\s*\(", text):
            args = call_arguments(text, text.find("(", match.start()))
            if not args:
                continue
            argument = args[0]
            for table in tables:
                if table.get("type") != "compressor":
                    continue
                if re.search(r"\b" + re.escape(table["name"]) + r"\b", argument):
                    add("compressor", table["name"], "ppp_register_compressor", source,
                        text.count("\n", 0, match.start()) + 1,
                        {"kind": "compressor_registration_argument",
                         "call_source": source, "compressor_argument": argument})

        for match in re.finditer(r"\brtnl_register(?:_module)?\s*\(", text):
            args = call_arguments(text, text.find("(", match.start()))
            api = match.group(0).split("(", 1)[0].strip()
            module_registration = api.endswith("_module")
            indices = (3, 4) if module_registration else (2, 3)
            if len(args) <= max(indices):
                continue
            for index in indices:
                handler_match = re.search(r"\b([A-Za-z_]\w*)\s*$", args[index])
                if not handler_match:
                    continue
                handler = handler_match.group(1)
                if handler in {"NULL", "0"}:
                    continue
                table_name = f"rtnl_register_{handler}"
                callback_field = "doit" if index == indices[0] else "dumpit"
                table = {"type": "rtnl_message_ops", "name": table_name,
                         "source": source, "line": text.count("\n", 0, match.start()) + 1,
                         "callbacks": [{"operation": "netlink", "field": callback_field,
                                        "handler": handler}]}
                tables.append(table)
                table_index[("rtnl_message_ops", table_name)] = table
                add("rtnl_message_ops", table_name, api, source,
                    text.count("\n", 0, match.start()) + 1,
                    {"kind": "rtnl_callback_argument", "call_source": source,
                     "registration_arguments": args, "callback_argument_index": index})

        for match in re.finditer(r"\b(genl_register_family(?:_with_ops(?:_groups)?)?)\s*\(", text):
            args = call_arguments(text, text.find("(", match.start()))
            if not args:
                continue
            family_arg = args[0]
            family_name_match = re.search(r"&?\s*(\w+)\s*$", family_arg)
            family_name = family_name_match.group(1) if family_name_match else None
            ops_names = set()
            if family_name in family_ops:
                ops_names.add(family_ops[family_name]["ops"])
            for argument in args[1:]:
                ops_names.update(name for name in table_names
                                 if ("genl_ops", name) in table_index and
                                 re.search(r"\b" + re.escape(name) + r"\b", argument))
            for name in sorted(ops_names):
                add("genl_ops", name, match.group(1), source,
                    text.count("\n", 0, match.start()) + 1,
                    {"kind": "genl_family_ops_link", "call_source": source,
                     "family": family_name, "ops": name,
                     "family_source": family_ops.get(family_name, {}).get("source")})

        for match in re.finditer(r"\bl2tp_nl_register_ops\s*\(", text):
            args = call_arguments(text, text.find("(", match.start()))
            if len(args) < 2:
                continue
            ops_argument = args[1]
            for table in tables:
                table_type = table.get("type")
                if table_type not in ("genl_ops", "l2tp_nl_cmd_ops"):
                    continue
                if re.search(r"\b" + re.escape(table["name"]) + r"\b", ops_argument):
                    add(table_type, table["name"], "l2tp_nl_register_ops", source,
                        text.count("\n", 0, match.start()) + 1,
                        {"kind": "l2tp_genl_ops_argument", "call_source": source,
                         "ops_argument": ops_argument, "registration_arguments": args})

        for match in re.finditer(r"\bptp_clock_register\s*\(", text):
            args = call_arguments(text, text.find("(", match.start()))
            if not args:
                continue
            clock_arg = args[0]
            for table in tables:
                if table.get("type") != "ptp_clock_info":
                    continue
                table_name = table.get("name")
                direct = re.search(r"\b" + re.escape(table_name) + r"\b", clock_arg)
                copies = []
                for assignment in re.finditer(
                        r"([\w.>]+)\s*=\s*&?" + re.escape(table_name) + r"\b", text):
                    target = assignment.group(1)
                    if re.search(r"\b" + re.escape(target) + r"\b", clock_arg):
                        copies.append({"source_object": table_name,
                                       "registered_object": target,
                                       "assignment_line": text.count("\n", 0, assignment.start()) + 1})
                if direct or copies:
                    add("ptp_clock_info", table_name, "ptp_clock_register", source,
                        text.count("\n", 0, match.start()) + 1,
                        {"kind": "ptp_clock_info_registration",
                         "call_source": source, "clock_info_argument": clock_arg,
                         "copy_flow": copies})
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--module-inventory", type=Path, required=True)
    p.add_argument("--modules-order", type=Path, required=True)
    p.add_argument("--source-root", type=Path, required=True)
    p.add_argument("--build-root", type=Path,
                   help="matching Kbuild output tree; use emitted .mod lists for exact module objects")
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    inventory = json.loads(a.module_inventory.read_text())
    order = [line.strip() for line in a.modules_order.read_text().splitlines() if line.strip()]
    by_file = {Path(row["file"]).name: row for row in inventory["modules"]}
    order_by_file = {}
    for item in order:
        order_by_file.setdefault(modules_order_artifact_name(item), []).append(item)

    rows = []
    for filename, module in sorted(by_file.items()):
        matches = order_by_file.get(filename, [])
        source_dirs, source_files, makefiles = set(), set(), set()
        module_objects, mod_manifests, module_binaries = set(), [], []
        for item in matches:
            # modules.order paths use the staged "kernel/" prefix.
            rel = modules_order_source_path(item)
            source_obj = a.source_root / rel
            source_dir = source_obj.parent
            if source_dir.is_dir():
                source_dirs.add(source_dir)
                if a.build_root:
                    binary_info = module_binary_symbols(a.build_root, rel)
                    if binary_info and binary_info not in module_binaries:
                        module_binaries.append(binary_info)
                exact = (module_sources_from_build_manifest(a.build_root, rel, a.source_root)
                         if a.build_root else None)
                if exact is not None:
                    source_files.update(exact["sources"])
                    module_objects.update(exact["objects"])
                    mod_manifests.append({"path": exact["manifest"],
                                          "sha256": exact["manifest_sha256"]})
                else:
                    module_files, module_makefiles = module_source_files(a.source_root, rel)
                    source_files.update(module_files)
                    makefiles.update(module_makefiles)
        tables, registrations, bindings = [], set(), []
        for source in sorted(source_files):
            try:
                found, regs, source_bindings = analyze_source(source)
            except OSError:
                continue
            for table in found:
                tables.append({"source": str(source.relative_to(a.source_root)), **table})
            for binding in source_bindings:
                binding["source"] = str(source.relative_to(a.source_root))
                bindings.append(binding)
            if regs:
                registrations.add((str(source.relative_to(a.source_root)), tuple(regs)))
        module_sources_text = {
            source: strip_c_comments(source.read_text(errors="replace"))
            for source in source_files
        }
        module_group_links = sysfs_group_references("\n".join(module_sources_text.values()))
        for attr, groups in module_group_links.items():
            table = next((item for item in tables if item["name"] == attr), None)
            if table is None:
                continue
            for group in groups:
                source_refs = []
                token = re.compile(r"(?:\.|->)(?:dev_groups|class_groups|drv_groups|bus_groups|groups)\s*=\s*&?" +
                                   re.escape(group["group"]) + r"\b|" +
                                   r"\b(?:device_add_disk|sysfs_create_groups|device_add_groups)\s*\([^;]*\b" +
                                   re.escape(group["group"]) + r"\b", re.S)
                for source, text in module_sources_text.items():
                    match = token.search(text)
                    if match:
                        source_refs.append({"source": str(source.relative_to(a.source_root)),
                                            "line": text.count("\n", 0, match.start()) + 1})
                if not source_refs:
                    continue
                duplicate = any(item.get("fops") == attr and
                                item.get("registration_evidence", {}).get("group") == group["group"]
                                for item in bindings)
                if duplicate:
                    continue
                bindings.append({"registration_api": "sysfs_attribute_group",
                                 "object": attr, "fops": attr,
                                 "line": table["line"],
                                 "callbacks": table["callbacks"],
                                 "source": table["source"],
                                 "registration_evidence": {"group": group["group"],
                                                           "attribute_arrays": group["attribute_arrays"],
                                                           "registration_sources": source_refs},
                                 "binding_status": "sysfs_group_linked_candidate"})
        extended_links = explicit_extended_interface_bindings(
            tables, module_sources_text, a.source_root)
        exact_link_keys = {(item.get("source"), item.get("fops"))
                           for item in extended_links}
        bindings = [item for item in bindings
                    if not (item.get("binding_status") == "family_registration_candidate" and
                            (item.get("source"), item.get("fops")) in exact_link_keys)]
        bindings.extend(extended_links)
        module_name = module["modinfo"].get("name", [filename[:-3]])[0]
        bindings.extend(cross_translation_unit_binding_candidates(
            tables, registrations, bindings))
        compiled_symbols = set().union(*(item.get("symbols", set()) for item in module_binaries))
        signature_cache = {}
        for collection in (tables, bindings):
            for item in collection:
                for callback in item.get("callbacks", []):
                    name = callback.get("handler")
                    if name and name not in signature_cache:
                        signature_cache[name] = next((
                            {"signature": signature, "source": str(source.relative_to(a.source_root))}
                            for source, text in module_sources_text.items()
                            if (signature := function_signature(text, name)) is not None
                        ), None)
                    if signature_cache.get(name):
                        callback["function_parameters"] = signature_cache[name]["signature"]["parameters"]
                        callback["function_definition_source"] = signature_cache[name]["source"]
                    if name in GENERIC_KERNEL_CALLBACKS:
                        callback["module_symbol_status"] = "generic_kernel_callback"
                    elif module_binaries and compiled_symbols:
                        callback["module_symbol_status"] = (
                            "present" if name in compiled_symbols else "absent_from_module_elf")
                    else:
                        callback["module_symbol_status"] = "unverified"
        test_name_hint = any(token in module_name.lower() for token in ("test", "kunit"))
        candidate_signal = bool(tables or registrations)
        if test_name_hint:
            triage_reason = "module name suggests test/KUnit purpose; inspect Kconfig and source before exclusion"
        elif candidate_signal:
            triage_reason = "supported callback/registration patterns found; verify binding and userspace reachability"
        else:
            triage_reason = "no supported pattern found; inspect other APIs and composite/provider paths before exclusion"
        rows.append({
            "module": module_name,
            "artifact": filename,
            "artifact_sha256": module["sha256"],
            "vermagic": module["modinfo"].get("vermagic", [None])[0],
            "module_order_paths": matches,
            "source_directories": sorted(str(x.relative_to(a.source_root)) for x in source_dirs),
            "kbuild_files": sorted(makefiles),
            "module_translation_units": sorted(str(x.relative_to(a.source_root)) for x in source_files),
            "module_object_list_source": "build_mod_manifest" if mod_manifests else "kbuild_source_fallback",
            "module_object_manifests": mod_manifests,
            "module_object_files": sorted(module_objects),
            "module_binaries": [{k: v for k, v in item.items() if k != "symbols"}
                                for item in module_binaries],
            "candidate_operation_tables": tables,
            "candidate_user_bindings": bindings,
            "candidate_registration_sites": [
                {"source": source, "apis": list(apis)} for source, apis in sorted(registrations)
            ],
            "test_name_hint": test_name_hint,
            "candidate_signal": candidate_signal,
            "triage_reason": triage_reason,
            "audit_status": "source_candidates_need_registration_and_reachability_review"
            if matches else "no_modules_order_match",
        })
    result = {
        "schema": "eager-aosp-module-interface-candidates-v1",
        "source_commit": next((s.get("commit") for s in inventory.get("sources", [])
                               if s.get("commit")), None),
        "module_artifact_count": len(by_file),
        "modules_order_entry_count": len(order),
        "matched_artifact_count": sum(bool(order_by_file.get(name)) for name in by_file),
        "note": "Regex-discovered operations and registration APIs are leads for source audit, not ground-truth user interfaces.",
        "modules": rows,
    }
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: result[k] for k in ("module_artifact_count", "modules_order_entry_count", "matched_artifact_count")}))


if __name__ == "__main__":
    main()
