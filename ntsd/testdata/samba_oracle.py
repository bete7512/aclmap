#!/usr/bin/env python3
"""Answer questions about security descriptors with Samba's own library.

Used by the tests of this package as an independent reference: it shares no
code with the Go implementation. One request per line on standard input:

    sddl <text>     parse the SDDL; print "ok <hex of the packed descriptor>"
    bytes <hex>     unpack the descriptor and pack it again; print
                    "ok <hex> <SDDL as Samba writes it>", with "-" for the
                    SDDL when Samba has no text for the descriptor

A request Samba refuses is answered with "err". Samba marks every ACL it
parses from SDDL as revision 4; Windows uses revision 2 unless object entries
are present, and so does this package, so the "sddl" answer is packed with
revision 2.
"""
import sys

from samba.dcerpc import security
from samba.ndr import ndr_pack, ndr_unpack

DOMAIN = security.dom_sid("S-1-5-21-1-2-3")


def answer(line):
    kind, _, arg = line.partition(" ")
    if kind == "sddl":
        sd = security.descriptor.from_sddl(arg, DOMAIN)
        for acl in (sd.dacl, sd.sacl):
            if acl is not None:
                acl.revision = security.SECURITY_ACL_REVISION_NT4
        return "ok " + ndr_pack(sd).hex()
    if kind == "bytes":
        sd = ndr_unpack(security.descriptor, bytes.fromhex(arg))
        try:
            text = sd.as_sddl(DOMAIN)
        except Exception:
            text = "-"
        return "ok " + ndr_pack(sd).hex() + " " + text
    raise ValueError(kind)


for line in sys.stdin:
    line = line.rstrip("\n")
    try:
        print(answer(line), flush=True)
    except Exception:  # Samba raises several unrelated types
        print("err", flush=True)
