"""Bulk object generator: address and policy lines -> ScreenOS CLI commands.

Input is CSV-like text, one object per line, '#' starts a comment.
  addresses:  zone, name, address            e.g.  trust, web-srv, 10.1.1.10
              address may be a host or a CIDR network (10.1.1.0/24)
  policies:   name, from, to, src, dst[, service[, action]]
              service defaults to ANY, action to permit (permit|deny|reject)
Output is ScreenOS CLI lines. Nothing here touches a device.
Syntax follows ScreenOS 'set address' / 'set policy name' and is unverified on a real SSG.
"""
import ipaddress, re

NAME = re.compile(r"^[A-Za-z0-9_.-]{1,31}$")
ACTIONS = {"permit", "deny", "reject"}


def _lines(text):
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip() if not raw.strip().startswith("#") else ""
        if line:
            yield n, [p.strip() for p in line.split(",")]


def parse_addresses(text: str):
    """Return (commands, errors, {name: zone})."""
    cmds, errors, defined = [], [], {}
    for n, parts in _lines(text):
        if len(parts) != 3:
            errors.append("line %d: expected zone, name, address" % n)
            continue
        zone, name, addr = parts
        if not NAME.match(zone) or not NAME.match(name):
            errors.append("line %d: bad zone or name %r" % (n, name))
            continue
        try:
            net = ipaddress.ip_network(addr, strict=False)
        except ValueError:
            errors.append("line %d: bad address %r" % (n, addr))
            continue
        if name in defined:
            errors.append("line %d: duplicate name %r" % (n, name))
            continue
        defined[name] = zone
        cmds.append('set address "%s" "%s" %s %s'
                    % (zone, name, net.network_address, net.netmask))
    return cmds, errors, defined


def parse_policies(text: str, addresses=()):
    """Return (commands, errors, warnings). addresses: names defined in the same batch."""
    cmds, errors, warnings = [], [], []
    for n, parts in _lines(text):
        if not 5 <= len(parts) <= 7:
            errors.append("line %d: expected name, from, to, src, dst[, service[, action]]" % n)
            continue
        name, z1, z2, src, dst = parts[:5]
        svc = parts[5] if len(parts) > 5 and parts[5] else "ANY"
        action = (parts[6] if len(parts) > 6 and parts[6] else "permit").lower()
        if not NAME.match(name) or not NAME.match(z1) or not NAME.match(z2):
            errors.append("line %d: bad name or zone" % n)
            continue
        if action not in ACTIONS:
            errors.append("line %d: action must be permit, deny or reject" % n)
            continue
        for end in (src, dst):
            if end.lower() != "any" and end not in addresses:
                warnings.append("line %d: %r is not in this batch; it must already exist on the device"
                                % (n, end))
        s = "any" if src.lower() == "any" else '"%s"' % src
        d = "any" if dst.lower() == "any" else '"%s"' % dst
        cmds.append('set policy name "%s" from "%s" to "%s" %s %s %s %s'
                    % (name, z1, z2, s, d, svc, action))
    return cmds, errors, warnings


def build(addresses_text: str, policies_text: str):
    """Return (commands, errors, warnings) for both sections, addresses first."""
    acmds, aerr, defined = parse_addresses(addresses_text)
    pcmds, perr, pwarn = parse_policies(policies_text, addresses=set(defined))
    return acmds + pcmds, aerr + perr, pwarn


def selftest():
    cmds, errors, warnings = build(
        "# web tier\ntrust, web-srv, 10.1.1.10\nuntrust, pub-net, 203.0.113.0/24\n",
        "allow-web, untrust, trust, pub-net, web-srv, HTTP\n"
        "bad line here\n"
        "deny-all, trust, untrust, web-srv, any, ANY, deny\n"
        "x, trust, untrust, nosuch, any, ANY, permit\n"
        "y, trust, untrust, any, any, ANY, maybe\n")
    assert cmds[0] == 'set address "trust" "web-srv" 10.1.1.10 255.255.255.255', cmds[0]
    assert cmds[1] == 'set address "untrust" "pub-net" 203.0.113.0 255.255.255.0', cmds[1]
    assert cmds[2] == ('set policy name "allow-web" from "untrust" to "trust" "pub-net" '
                       '"web-srv" HTTP permit'), cmds[2]
    assert cmds[3] == ('set policy name "deny-all" from "trust" to "untrust" "web-srv" any '
                       'ANY deny'), cmds[3]
    assert len(errors) == 2 and "line 2" in errors[0] and "line 5" in errors[1], errors
    assert "action" in errors[1], errors
    assert any("nosuch" in w for w in warnings) and not any("web-srv" in w for w in warnings)
    print("config_gen selftest OK")


if __name__ == "__main__":
    selftest()
