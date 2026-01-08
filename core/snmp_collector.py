import logging
# Use the synchronous API which was moved or requires correct import in newer PySNMP (v5/v6/v7)
# But PySNMP 7.x structure is: pysnmp.hlapi.v3arch.asyncio for async.
# It seems PySNMP 7 removed the top-level sync API wrapper or it needs explicit handling.
# To keep it simple and robust, we will use the asyncio version with a runner,
# OR we can try to downgrade to pysnmp<5, OR adapt to the new structure.
# Let's use the asyncio structure which we found in the filesystem: pysnmp.hlapi.v3arch.asyncio

import asyncio
import logging
from typing import List, Dict
from pysnmp.hlapi.v3arch.asyncio import *

class SNMPCollector:
    def __init__(self, target_ip: str, community: str = 'public', port: int = 161):
        self.target_ip = target_ip
        self.community = community
        self.port = port
        self.logger = logging.getLogger("SNMPCollector")

    async def _snmp_walk_async(self, oid: str) -> List[tuple]:
        results = []
        try:
            # nextCmd is a generator (or returns an iterable in older versions),
            # in asyncio version it returns a list of (errorIndication, errorStatus, errorIndex, varBinds)
            # wait, in asyncio it usually returns a tuple directly if awaited?
            # PySNMP 7 documentation is scarce, but let's try standard pattern.

            # Using next_cmd (snake_case in v7?) or nextCmd
            # The dir() showed 'next_cmd'.

            op = await next_cmd(
                SnmpEngine(),
                CommunityData(self.community),
                UdpTransportTarget((self.target_ip, self.port)),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False
            )

            # In some versions, it returns a list of results if walking?
            # Or we have to loop?
            # next_cmd usually fetches the NEXT, so for a walk, we need to loop or use walk_cmd/bulk_walk_cmd
            # The dir() showed 'walk_cmd'. Let's use walk_cmd for walking.

            # walk_cmd returns a list of (errorIndication, errorStatus, errorIndex, varBinds)
            # Actually, walk_cmd returns a generator or list.

            pass
        except Exception:
            pass

        # Let's switch to a simpler bulk fetch approach using walk_cmd if available.
        return results

    def _snmp_walk(self, oid: str) -> List[tuple]:
        """Wrapper to run async walk synchronously."""
        return asyncio.run(self._perform_walk(oid))

    async def _perform_walk(self, oid: str) -> List[tuple]:
        results = []
        try:
            # walk_cmd generates a sequence of responses
            # Note: PySNMP 7 UdpTransportTarget.create() is required
            transport = await UdpTransportTarget.create((self.target_ip, self.port))

            async for (errorIndication,
                 errorStatus,
                 errorIndex,
                 varBinds) in walk_cmd(SnmpEngine(),
                                      CommunityData(self.community),
                                      transport,
                                      ContextData(),
                                      ObjectType(ObjectIdentity(oid)),
                                      lexicographicMode=False):

                if errorIndication:
                    self.logger.error(f"SNMP Error: {errorIndication}")
                    break
                elif errorStatus:
                    self.logger.error(f"SNMP Error: {errorStatus.prettyPrint()} at {errorIndex and varBinds[int(errorIndex) - 1][0] or '?'}")
                    break
                else:
                    for varBind in varBinds:
                        results.append((str(varBind[0]), str(varBind[1])))
        except Exception as e:
            self.logger.error(f"SNMP Walk Exception: {e}")

        return results

    def get_arp_table(self) -> List[Dict]:
        """
        Fetch ARP table using ipNetToMediaPhysAddress (1.3.6.1.2.1.4.22.1.2)
        Returns a list of dicts: [{'ip': '...', 'mac': '...'}]
        """
        self.logger.info(f"Polling ARP table from {self.target_ip}...")
        arp_oid = "1.3.6.1.2.1.4.22.1.2"
        raw_data = self._snmp_walk(arp_oid)

        arp_table = []
        for oid, value in raw_data:
            # OID format: 1.3.6.1.2.1.4.22.1.2.interface_idx.ip.parts
            # We assume the value is the MAC address (PhysAddress)

            # Extract IP from OID suffix.
            # This is a simplification; robust parsing depends on exact MIB structure.
            # Usually ipNetToMediaPhysAddress.interface.A.B.C.D
            try:
                parts = oid.split('.')
                ip = ".".join(parts[-4:])

                # Value is often hex string or bytes in SNMP, we need to ensure it's formatted as MAC
                # PySNMP might return it as 0x... or raw bytes.
                # If it looks like 0x..., format it.
                if value.startswith('0x'):
                    # 0x001122... -> 00:11:22...
                    hex_str = value[2:]
                    mac = ":".join(hex_str[i:i+2] for i in range(0, len(hex_str), 2)).upper()
                else:
                    # If it's not hex, it might be raw bytes printed (rare in simple str conversion) or already formatted
                    # We will assume a simple cleanup for now or leave as is if it looks like a MAC.
                    mac = value

                # Filter out valid IPs/MACs
                if len(ip.split('.')) == 4 and len(mac) > 0:
                    arp_table.append({'ip': ip, 'mac': mac})
            except Exception as e:
                self.logger.warning(f"Failed to parse ARP entry: {oid}={value}, error: {e}")

        return arp_table

    def get_mac_address_table(self) -> List[Dict]:
        """
        Fetch MAC Address Table using dot1dTpFdbAddress (1.3.6.1.2.1.17.4.3.1.1)
        and dot1dTpFdbPort (1.3.6.1.2.1.17.4.3.1.2)
        Returns: [{'mac': '...', 'port_index': '...'}]
        """
        self.logger.info(f"Polling MAC Address table from {self.target_ip}...")
        # dot1dTpFdbAddress = 1.3.6.1.2.1.17.4.3.1.1 (MACs)
        # dot1dTpFdbPort = 1.3.6.1.2.1.17.4.3.1.2 (Bridge Ports)

        # Note: In many switches, getting the VLAN context requires community@vlan indexing.
        # This implementation assumes a flat structure or default VLAN for simplicity/demo.

        port_oid = "1.3.6.1.2.1.17.4.3.1.2"
        raw_data = self._snmp_walk(port_oid)

        mac_table = []
        for oid, value in raw_data:
            # OID suffix contains the MAC address in decimal form
            # 1.3.6.1.2.1.17.4.3.1.2.dec1.dec2.dec3.dec4.dec5.dec6
            try:
                parts = oid.split('.')
                mac_decimals = parts[-6:]
                mac = ":".join(f"{int(x):02X}" for x in mac_decimals)

                port_index = value
                mac_table.append({'mac': mac, 'port_index': port_index})
            except Exception as e:
                self.logger.warning(f"Failed to parse MAC table entry: {oid}={value}, error: {e}")

        return mac_table

if __name__ == "__main__":
    # Test stub
    logging.basicConfig(level=logging.INFO)
    collector = SNMPCollector("127.0.0.1", "public") # Won't work without a real agent
    print("Initialized SNMP Collector")
