#!/usr/bin/env python3
"""Ask Samba's access check what a token may do with a security descriptor.

Used by the tests of this package as an independent reference for NTGranted.
One request per line on standard input:

    <hex of the descriptor> <desired access, hex> <SID>,<SID>,...

The SIDs are the token: the user first, then the groups. The answer is
"ok <granted access, hex>" or "denied". Asking for 0x2000000
(MAXIMUM_ALLOWED) returns everything the token may have.
"""
import sys

import samba.security
from samba.dcerpc import security
from samba.ndr import ndr_unpack

for line in sys.stdin:
    raw, desired, sids = line.split()
    try:
        sd = ndr_unpack(security.descriptor, bytes.fromhex(raw))
        token = security.token()
        members = [security.dom_sid(s) for s in sids.split(",")]
        token.sids = members
        # The binding reads sids back through num_sids, so len(token.sids)
        # is still 0 here.
        token.num_sids = len(members)
        granted = samba.security.access_check(sd, token, int(desired, 16))
        print("ok %x" % granted, flush=True)
    except Exception:  # an access denial is raised as a generic error
        print("denied", flush=True)
